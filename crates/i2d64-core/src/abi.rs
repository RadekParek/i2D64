/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Darwin ARM64 ABI bridge.
//!
//! Guest code runs natively, so this module is the boundary:
//!
//! * Guest -> host: patched sites and host stubs branch to assembly
//!   entry points ([host_entry_call] / [host_entry_patch] in the
//!   global_asm below) which save the guest registers into a [Regs]
//!   struct on the stack and call [i2d64_dispatch_asm]. Host functions
//!   have the uniform signature `fn(&mut Environment, &mut Regs)` and
//!   read/write arguments and results through the [Regs] helpers.
//!   (touchHLE instead generates a typed wrapper per host function;
//!   with native execution the register file is already in memory, so
//!   the uniform signature is simpler and just as fast.)
//! * Host -> guest: [call_guest_function] loads a [Regs] into the
//!   hardware registers, switches to a guest stack and branches to the
//!   guest function; a landing pad stores `x0/x1/v0/v1` back.
//!
//! Argument layout follows the Darwin ARM64 rules, verified against
//! clang output for `aarch64-macos`: integer/pointer args in
//! `x0..x7`, floating-point args in `v0..v7`, overflow and *all*
//! variadic args on the stack in 8-byte slots in declaration order,
//! `va_list` is a plain `char*` to the next stack slot, and indirect
//! struct results use `x8`.

use crate::env::Environment;
use crate::mem::{ConstPtr, GuestUSize, MutPtr};
use std::ffi::c_void;

/// Saved guest register file. Layout is part of the assembly ABI —
/// the trampolines below use these exact offsets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Regs {
    /// x0..x30 (x29 = fp, x30 = lr as seen by the guest). Slot 31 is
    /// padding: it keeps `v` at a 16-byte-aligned offset so the
    /// assembly save/restore sequences can use `stp`/`ldp` on q
    /// registers. Each pair occupies 32 bytes.
    pub x: [u64; 32],
    /// v0..v7 as (low, high) 64-bit halves.
    pub v: [[u64; 2]; 8],
    /// Guest stack pointer at call entry.
    pub sp: u64,
    /// Return address execution should resume at (for patch sites:
    /// `site + 4`; for calls: the guest `lr`).
    pub pc: u64,
    /// The guest's own `lr` (preserved across patch sites).
    pub guest_lr: u64,
}

pub const REGS_X_OFFSET: usize = 0;
pub const REGS_V_OFFSET: usize = 32 * 8;
pub const REGS_SP_OFFSET: usize = REGS_V_OFFSET + 8 * 16;
pub const REGS_PC_OFFSET: usize = REGS_SP_OFFSET + 8;
pub const REGS_GUEST_LR_OFFSET: usize = REGS_PC_OFFSET + 8;
/// Size of the assembly save frame (Regs rounded up to 16).
pub const REGS_FRAME_SIZE: usize = 416;
/// Byte offset in the patch-entry frame of the syscall error flag
/// (8 bytes, in the frame padding past the [Regs] struct). The
/// patch entry zeroes it before dispatch; a syscall handler sets
/// it to the Darwin errno on failure, and the trampoline tail
/// turns it into the carry flag (`subs` semantics) that Darwin
/// `svc` wrappers test.
pub const PATCH_ERROR_FLAG_OFFSET: usize = 408;

/// Set the patch-entry carry flag outcome: `errno == 0` clears the
/// carry (success), nonzero sets it (failure; the handler should
/// also leave the errno in `x0`). Only meaningful for syscall
/// patch sites.
pub fn set_patch_error(regs: &mut Regs, errno: i32) {
    // SAFETY: regs points at the patch trampoline's 416-byte frame;
    // offset 408 is inside it (see PATCH_ERROR_FLAG_OFFSET). For
    // call-entry frames this writes padding that is never read.
    unsafe {
        let slot = (regs as *mut Regs as *mut u8).add(PATCH_ERROR_FLAG_OFFSET) as *mut u64;
        std::ptr::write_unaligned(slot, errno as u64);
    }
}

impl Regs {
    pub fn new() -> Regs {
        Regs::default()
    }

    /// Integer/pointer argument `i` (0-based over all integer-class
    /// arguments): registers first, then stack slots.
    pub fn arg_int(&self, i: usize) -> u64 {
        if i < 8 {
            self.x[i]
        } else {
            self.stack_u64(((i - 8) * 8) as u64)
        }
    }

    pub fn arg_i64(&self, i: usize) -> i64 {
        self.arg_int(i) as i64
    }

    pub fn arg_i32(&self, i: usize) -> i32 {
        self.arg_int(i) as u32 as i32
    }

    pub fn arg_u32(&self, i: usize) -> u32 {
        self.arg_int(i) as u32
    }

    pub fn arg_u16(&self, i: usize) -> u16 {
        self.arg_int(i) as u16
    }

    pub fn arg_u8(&self, i: usize) -> u8 {
        self.arg_int(i) as u8
    }

    /// Darwin `bool` arrives zero-extended in a register; the low byte
    /// is the value.
    pub fn arg_bool(&self, i: usize) -> bool {
        self.arg_int(i) as u8 != 0
    }

    pub fn arg_ptr<T>(&self, i: usize) -> ConstPtr<T> {
        ConstPtr::from_bits(self.arg_int(i))
    }

    pub fn arg_mut_ptr<T>(&self, i: usize) -> MutPtr<T> {
        MutPtr::from_bits(self.arg_int(i))
    }

    /// Floating-point argument `i` as f64 (v register, then stack).
    pub fn arg_f64(&self, i: usize) -> f64 {
        if i < 8 {
            f64::from_bits(self.v[i][0])
        } else {
            f64::from_bits(self.stack_u64(((i - 8) * 8) as u64))
        }
    }

    /// Floating-point argument `i` as f32 (low half of the v register).
    pub fn arg_f32(&self, i: usize) -> f32 {
        if i < 8 {
            f32::from_bits(self.v[i][0] as u32)
        } else {
            f32::from_bits(self.stack_u64(((i - 8) * 8) as u64) as u32)
        }
    }

    /// Read an 8-byte stack slot at `byte_offset` from the guest `sp`
    /// at call entry.
    pub fn stack_u64(&self, byte_offset: u64) -> u64 {
        if self.sp == 0 {
            return 0;
        }
        // SAFETY: `sp` points into the caller's stack (guest stack, or
        // a test buffer arranged to look like one). Reading past the
        // end of the caller's frame would be a guest ABI violation;
        // the stack is mapped memory in practice.
        unsafe { ((self.sp + byte_offset) as *const u64).read_unaligned() }
    }

    pub fn stack_u32(&self, byte_offset: u64) -> u32 {
        self.stack_u64(byte_offset) as u32
    }

    /// Indirect-result (sret) pointer from `x8`.
    pub fn sret_ptr<T>(&self) -> MutPtr<T> {
        MutPtr::from_bits(self.x[8])
    }

    pub fn set_ret_int(&mut self, value: u64) {
        self.x[0] = value;
    }

    pub fn set_ret_i64(&mut self, value: i64) {
        self.x[0] = value as u64;
    }

    pub fn set_ret_i32(&mut self, value: i32) {
        self.x[0] = value as i64 as u64;
    }

    pub fn set_ret_u32(&mut self, value: u32) {
        self.x[0] = value as u64;
    }

    pub fn set_ret_bool(&mut self, value: bool) {
        self.x[0] = value as u64;
    }

    pub fn set_ret_ptr<T>(&mut self, value: ConstPtr<T>) {
        self.x[0] = value.to_bits();
    }

    pub fn set_ret_f64(&mut self, value: f64) {
        self.v[0] = [value.to_bits(), 0];
    }

    pub fn set_ret_f32(&mut self, value: f32) {
        self.v[0] = [value.to_bits() as u64, 0];
    }

    /// Second result register (for 128-bit integer returns).
    pub fn set_ret_int2(&mut self, value: u64) {
        self.x[1] = value;
    }
}

/// Number of 8-byte stack slots consumed by named arguments before the
/// variadic area starts. `other_stack_slots` counts stack-passed
/// named arguments that are neither plain integers nor scalars
/// (e.g. a 32-byte CGRect argument = 4 slots).
pub fn named_stack_slots(int_args: usize, fp_args: usize, other_stack_slots: usize) -> usize {
    int_args.saturating_sub(8) + fp_args.saturating_sub(8) + other_stack_slots
}

/// Cursor over a guest variadic argument area (Darwin: 8-byte slots
/// starting at the first variadic stack slot; `va_list` is a `char*`
/// to the next slot).
pub struct VariadicArgs {
    cursor: GuestUSize,
}

impl VariadicArgs {
    /// Start after the named arguments of a call received in `regs`.
    pub fn after_named(regs: &Regs, named_slots: usize) -> VariadicArgs {
        VariadicArgs {
            cursor: regs.sp + (named_slots as GuestUSize) * 8,
        }
    }

    /// Start at an explicit guest `va_list` pointer.
    pub fn from_pointer(ptr: GuestUSize) -> VariadicArgs {
        VariadicArgs { cursor: ptr }
    }

    pub fn pointer(&self) -> GuestUSize {
        self.cursor
    }

    fn take_u64(&mut self) -> u64 {
        let value = if self.cursor == 0 {
            0
        } else {
            // SAFETY: the cursor walks a mapped guest stack (or a
            // va_list the guest built on its stack), 8 bytes at a time.
            unsafe { (self.cursor as *const u64).read_unaligned() }
        };
        self.cursor += 8;
        value
    }

    pub fn next_int(&mut self) -> u64 {
        self.take_u64()
    }

    pub fn next_i64(&mut self) -> i64 {
        self.take_u64() as i64
    }

    pub fn next_i32(&mut self) -> i32 {
        self.take_u64() as u32 as i32
    }

    pub fn next_u32(&mut self) -> u32 {
        self.take_u64() as u32
    }

    pub fn next_bool(&mut self) -> bool {
        self.take_u64() as u8 != 0
    }

    pub fn next_ptr<T>(&mut self) -> ConstPtr<T> {
        ConstPtr::from_bits(self.take_u64())
    }

    pub fn next_mut_ptr<T>(&mut self) -> MutPtr<T> {
        MutPtr::from_bits(self.take_u64())
    }

    /// Variadic FP arguments are promoted to `double` in their stack
    /// slot by the default promotions.
    pub fn next_f64(&mut self) -> f64 {
        f64::from_bits(self.take_u64())
    }

    pub fn next_f32(&mut self) -> f32 {
        self.next_f64() as f32
    }
}

/// Builds a call to a guest function from the host: assigns registers
/// and stack slots following the Darwin rules (see module docs).
#[derive(Default)]
pub struct GuestCallBuilder {
    regs: Regs,
    stack: Vec<u8>,
    next_x: usize,
    next_v: usize,
}

impl GuestCallBuilder {
    pub fn new() -> GuestCallBuilder {
        GuestCallBuilder::default()
    }

    fn push_stack_u64(&mut self, value: u64) {
        self.stack.extend_from_slice(&value.to_le_bytes());
    }

    pub fn arg_int(&mut self, value: u64) {
        if self.next_x < 8 {
            self.regs.x[self.next_x] = value;
            self.next_x += 1;
        } else {
            self.push_stack_u64(value);
        }
    }

    pub fn arg_ptr(&mut self, value: GuestUSize) {
        self.arg_int(value);
    }

    pub fn arg_bool(&mut self, value: bool) {
        self.arg_int(value as u64);
    }

    pub fn arg_f64(&mut self, value: f64) {
        if self.next_v < 8 {
            self.regs.v[self.next_v] = [value.to_bits(), 0];
            self.next_v += 1;
        } else {
            self.push_stack_u64(value.to_bits());
        }
    }

    pub fn arg_f32(&mut self, value: f32) {
        if self.next_v < 8 {
            self.regs.v[self.next_v] = [value.to_bits() as u64, 0];
            self.next_v += 1;
        } else {
            self.push_stack_u64(value.to_bits() as u64);
        }
    }

    /// Two-integer struct (e.g. `NSRange`) passed by value.
    pub fn arg_struct_2xu64(&mut self, a: u64, b: u64) {
        if self.next_x + 1 < 8 {
            self.regs.x[self.next_x] = a;
            self.regs.x[self.next_x + 1] = b;
            self.next_x += 2;
        } else {
            self.push_stack_u64(a);
            self.push_stack_u64(b);
        }
    }

    /// Two-double struct (e.g. `CGPoint`/`CGSize`) passed by value.
    pub fn arg_struct_2xf64(&mut self, a: f64, b: f64) {
        if self.next_v + 1 < 8 {
            self.regs.v[self.next_v] = [a.to_bits(), 0];
            self.regs.v[self.next_v + 1] = [b.to_bits(), 0];
            self.next_v += 2;
        } else {
            self.push_stack_u64(a.to_bits());
            self.push_stack_u64(b.to_bits());
        }
    }

    /// Raw struct bytes (>16 bytes, or any stack-passed value). The
    /// stack area is kept 8-byte aligned by construction.
    pub fn arg_bytes(&mut self, bytes: &[u8]) {
        self.stack.extend_from_slice(bytes);
        while self.stack.len() % 8 != 0 {
            self.stack.push(0);
        }
    }

    /// Variadic arguments always go on the stack on Darwin ARM64.
    pub fn variadic_int(&mut self, value: u64) {
        self.push_stack_u64(value);
    }

    pub fn variadic_ptr(&mut self, value: GuestUSize) {
        self.push_stack_u64(value);
    }

    pub fn variadic_f64(&mut self, value: f64) {
        self.push_stack_u64(value.to_bits());
    }

    /// Indirect result location (struct returns >16 bytes).
    pub fn set_sret(&mut self, ptr: GuestUSize) {
        self.regs.x[8] = ptr;
    }

    pub fn finish(mut self) -> (Regs, Vec<u8>) {
        while self.stack.len() % 8 != 0 {
            self.stack.push(0);
        }
        (
            std::mem::take(&mut self.regs),
            std::mem::take(&mut self.stack),
        )
    }
}

/// A host function callable from guest code.
pub type HostFn = fn(&mut Environment, &mut Regs);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestCallError {
    /// Host architecture cannot execute guest code (not aarch64).
    UnsupportedHostArch,
    /// The target address is not a guest function we can call.
    BadAddress(u64),
}

impl std::fmt::Display for GuestCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GuestCallError::UnsupportedHostArch => {
                write!(f, "guest execution requires an aarch64 host")
            }
            GuestCallError::BadAddress(addr) => write!(f, "bad guest function address {addr:#x}"),
        }
    }
}

impl std::error::Error for GuestCallError {}

/// Call a guest function (or a host stub masquerading as one) with the
/// arguments already laid out in `regs`/`stack_args`.
///
/// `stack_top` is the exclusive top of the guest stack to use; the
/// stack arguments are copied just below it and the guest `sp` starts
/// there, 16-byte aligned. Results come back in `regs`.
pub fn call_guest_function(
    env: &mut Environment,
    addr: GuestUSize,
    regs: &mut Regs,
    stack_args: &[u8],
    stack_top: GuestUSize,
) -> Result<(), GuestCallError> {
    if let Some(index) = env.host_stub_index(addr) {
        env.dispatch(index, regs);
        return Ok(());
    }
    #[cfg(all(target_arch = "aarch64", unix))]
    {
        if !env.memory.is_mapped(addr, 4) {
            return Err(GuestCallError::BadAddress(addr));
        }
        let resolved_stack_top = if stack_top != 0 {
            stack_top
        } else {
            let cur = env.threads.current_stack_top();
            if cur != 0 {
                cur
            } else {
                let _ = env.threads.register_current(&mut env.memory, true, addr, 0);
                env.threads.current_stack_top()
            }
        };
        let local_marker: u64 = 0;
        let host_sp = (&local_marker as *const u64) as usize as GuestUSize;
        let effective_top =
            if host_sp < resolved_stack_top && host_sp + 0x78_0000 >= resolved_stack_top {
                crate::mem::align_down(host_sp.saturating_sub(256), 16)
            } else if host_sp < resolved_stack_top && host_sp + 0x80_0000 >= resolved_stack_top {
                // Near the bottom of the 8 MB guest stack: wrap safely inside the
                // mapped region rather than stepping below the stack guard.
                crate::mem::align_down(resolved_stack_top.saturating_sub(0x4_0000), 16)
            } else {
                resolved_stack_top
            };
        let saved_caller_sp = regs.sp;
        let forwarded_len = env
            .memory
            .region_containing(saved_caller_sp)
            .filter(|region| {
                region.prot & crate::memory::PROT_READ != 0 && region.contains(saved_caller_sp, 1)
            })
            .map_or(0, |region| (region.end() - saved_caller_sp).min(64));
        let sp = if !stack_args.is_empty() {
            let s = crate::mem::align_down(
                effective_top.saturating_sub(stack_args.len() as GuestUSize),
                16,
            );
            // SAFETY: effective_top..effective_top-args_len is inside the
            // caller's guest stack mapping (the caller allocated it).
            unsafe {
                std::ptr::copy_nonoverlapping(stack_args.as_ptr(), s as *mut u8, stack_args.len());
            }
            s
        } else if forwarded_len != 0 {
            // Forward only the bytes available before the caller's stack ends.
            let s = crate::mem::align_down(effective_top.saturating_sub(forwarded_len), 16);
            unsafe {
                std::ptr::copy(
                    saved_caller_sp as *const u8,
                    s as *mut u8,
                    forwarded_len as usize,
                );
            }
            s
        } else {
            effective_top
        };
        regs.sp = sp;
        if current_env_ptr().is_null() {
            set_current_env(env);
        }
        ensure_signal_handlers_installed();
        clear_pending_signal_crash();
        let lock = env.lock.clone();
        let depth = lock.release_all();
        // SAFETY: i2d64_call_guest_asm preserves host callee-saved
        // registers, switches stacks, and returns with results stored
        // back into `regs`. `env` outlives the call.
        unsafe {
            i2d64_call_guest_asm(
                env as *mut Environment as *mut c_void,
                addr,
                regs as *mut Regs,
                sp,
            )
        };
        lock.reacquire(depth);
        regs.sp = saved_caller_sp;
        if let Some(sig_crash) = take_pending_signal_crash() {
            env.force_unlock_current_thread();
            let mut crash_regs = Regs::new();
            for i in 0..31 {
                crash_regs.x[i] = sig_crash.x[i];
            }
            crash_regs.sp = sig_crash.sp;
            crash_regs.pc = sig_crash.pc;
            crash_regs.guest_lr = sig_crash.lr;
            let reason = env.describe_signal_crash(
                sig_crash.sig,
                sig_crash.si_code,
                sig_crash.fault_addr,
                &crash_regs,
            );
            env.stop_with_report(&reason, &crash_regs);
        }
        if let Some(stop) = env.take_pending_stop() {
            std::panic::panic_any(stop);
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "aarch64", unix)))]
    {
        let _ = (env, addr, regs, stack_args, stack_top);
        Err(GuestCallError::UnsupportedHostArch)
    }
}

/// Enter an already registered worker without an exclusive Rust environment
/// borrow across guest execution. Each HLE call acquires the session lock.
///
/// # Safety
/// The caller owns the session and has registered the stack and entry address.
pub unsafe fn run_guest_worker(
    env: *mut Environment,
    entry: u64,
    argument: u64,
    stack: u64,
) -> Result<u64, String> {
    #[cfg(all(target_arch = "aarch64", unix))]
    {
        let mut regs = Regs::new();
        regs.x[0] = argument;
        ensure_signal_handlers_installed();
        set_current_env(env);
        clear_pending_signal_crash();
        unsafe { i2d64_call_guest_asm(env.cast(), entry, &mut regs, stack) };
        set_current_env(std::ptr::null_mut());
        if let Some(crash) = take_pending_signal_crash() {
            unsafe { (*env).force_unlock_current_thread() };
            return Err(format!(
                "guest worker received signal {} at {:#x}",
                crash.sig, crash.pc
            ));
        }
        if let Some(stop) = unsafe { (*env).take_pending_stop() } {
            return stop.exit_code.map(|code| code as u64).ok_or(stop.reason);
        }
        Ok(regs.x[0])
    }
    #[cfg(not(all(target_arch = "aarch64", unix)))]
    {
        let _ = (env, entry, argument, stack);
        Err("guest workers require an AArch64 host".to_string())
    }
}

#[cfg(not(target_os = "macos"))]
std::thread_local! {
    static THREAD_ENV: std::cell::Cell<*mut Environment> = const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// The currently running guest environment, for the assembly entry
/// points. One guest app runs per process, so a single slot suffices;
/// set by the loader before any guest code runs.
#[no_mangle]
pub static I2D64_CURRENT_ENV: std::sync::atomic::AtomicPtr<Environment> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// The environment the trampolines dispatch into (null before the
/// loader runs). Host worker threads (GCD queues, pthread start
/// routines) use this to re-enter HLE code.
pub fn current_env_ptr() -> *mut Environment {
    #[cfg(target_os = "macos")]
    return I2D64_CURRENT_ENV.load(std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_os = "macos"))]
    THREAD_ENV.with(|current| current.get())
}

/// Set the environment the trampolines should dispatch into.
pub fn set_current_env(env: *mut Environment) {
    #[cfg(target_os = "macos")]
    I2D64_CURRENT_ENV.store(env, std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_os = "macos"))]
    THREAD_ENV.with(|current| current.set(env));
}

/// Address of the host-entry assembly (call path), for trampoline
/// literals. 0 on hosts that cannot run guest code.
pub fn host_entry_call_addr() -> GuestUSize {
    #[cfg(all(target_arch = "aarch64", unix))]
    {
        i2d64_host_entry_call as usize as GuestUSize
    }
    #[cfg(not(all(target_arch = "aarch64", unix)))]
    {
        0
    }
}

/// Address of the host-entry assembly (patch-site path).
pub fn host_entry_patch_addr() -> GuestUSize {
    #[cfg(all(target_arch = "aarch64", unix))]
    {
        i2d64_host_entry_patch as usize as GuestUSize
    }
    #[cfg(not(all(target_arch = "aarch64", unix)))]
    {
        0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SignalCrashRecord {
    pub sig: i32,
    pub si_code: i32,
    pub fault_addr: u64,
    pub pc: u64,
    pub sp: u64,
    pub lr: u64,
    pub x: [u64; 31],
}

std::thread_local! {
    static HOST_SP_STACK: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    static PENDING_SIGNAL_CRASH: std::cell::Cell<Option<SignalCrashRecord>> = const { std::cell::Cell::new(None) };
    static ALT_SIGNAL_STACK_INSTALLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[no_mangle]
pub extern "C" fn i2d64_push_host_sp(sp: u64) {
    HOST_SP_STACK.with(|s| s.borrow_mut().push(sp));
}

#[no_mangle]
pub extern "C" fn i2d64_pop_host_sp() -> u64 {
    HOST_SP_STACK.with(|s| s.borrow_mut().pop().unwrap_or(0))
}

pub fn has_active_guest_frame() -> bool {
    HOST_SP_STACK.with(|s| !s.borrow().is_empty())
}

static NULL_FAULT_LAST_PC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static NULL_FAULT_REPEAT_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static SAFE_DUMMY_PAGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn get_safe_dummy_ptr() -> u64 {
    let cur = SAFE_DUMMY_PAGE.load(std::sync::atomic::Ordering::Relaxed);
    if cur != 0 {
        return cur + 0x8000;
    }
    let buf = Box::into_raw(vec![0u8; 64 * 1024].into_boxed_slice()) as *mut u8 as usize as u64;
    SAFE_DUMMY_PAGE.store(buf, std::sync::atomic::Ordering::Relaxed);
    buf + 0x8000
}

pub fn clear_pending_signal_crash() {
    PENDING_SIGNAL_CRASH.with(|c| c.set(None));
    NULL_FAULT_LAST_PC.store(0, std::sync::atomic::Ordering::Relaxed);
    NULL_FAULT_REPEAT_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
}

pub fn take_pending_signal_crash() -> Option<SignalCrashRecord> {
    PENDING_SIGNAL_CRASH.with(|c| c.take())
}

#[cfg(all(target_arch = "aarch64", unix, not(target_os = "macos")))]
mod signal_guard {
    use super::*;
    use std::ffi::c_void;
    use std::sync::Once;

    static INSTALL_ONCE: Once = Once::new();

    const SIGILL: i32 = 4;
    const SIGTRAP: i32 = 5;
    const SIGABRT: i32 = 6;
    const SIGBUS: i32 = 7;
    const SIGFPE: i32 = 8;
    const SIGSEGV: i32 = 11;

    const SA_SIGINFO: u32 = 0x0000_0004;
    const SA_ONSTACK: u32 = 0x0800_0000;
    const SA_NODEFER: u32 = 0x4000_0000;

    #[repr(C)]
    struct StackT {
        ss_sp: *mut c_void,
        ss_flags: i32,
        ss_size: usize,
    }

    #[cfg(target_os = "android")]
    #[repr(C)]
    struct KernelSigAction {
        sa_flags: u32,
        _pad: u32,
        sa_sigaction: usize,
        sa_mask: u64,
        sa_restorer: usize,
    }

    #[cfg(not(target_os = "android"))]
    #[repr(C)]
    struct KernelSigAction {
        sa_sigaction: usize,
        sa_mask: [u64; 16],
        sa_flags: i32,
        _pad: i32,
        sa_restorer: usize,
    }

    unsafe extern "C" {
        fn sigaction(signum: i32, act: *const KernelSigAction, oldact: *mut KernelSigAction)
            -> i32;
        fn sigaltstack(ss: *const StackT, old_ss: *mut StackT) -> i32;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    }

    pub fn ensure_installed() {
        ALT_SIGNAL_STACK_INSTALLED.with(|installed| {
            if !installed.get() {
                installed.set(true);
                let size = 64 * 1024usize;
                let buf = Box::into_raw(vec![0u8; size].into_boxed_slice()) as *mut c_void;
                let ss = StackT {
                    ss_sp: buf,
                    ss_flags: 0,
                    ss_size: size,
                };
                unsafe {
                    let _ = sigaltstack(&ss, std::ptr::null_mut());
                }
            }
        });

        // Pre-allocate the 64 KB zero-filled dummy page for fault recovery.
        let _ = super::get_safe_dummy_ptr();

        INSTALL_ONCE.call_once(|| unsafe {
            let flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;
            #[cfg(target_os = "android")]
            let act = KernelSigAction {
                sa_flags: flags,
                _pad: 0,
                sa_sigaction: guest_signal_handler as usize,
                sa_mask: 0,
                sa_restorer: 0,
            };
            #[cfg(not(target_os = "android"))]
            let act = KernelSigAction {
                sa_sigaction: guest_signal_handler as usize,
                sa_mask: [0; 16],
                sa_flags: flags as i32,
                _pad: 0,
                sa_restorer: 0,
            };
            for &sig in &[SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGABRT] {
                let _ = sigaction(sig, &act, std::ptr::null_mut());
            }
        });
    }

    /// POSIX `SA_SIGINFO` signal handler for guest ARM64 faults (HyperHLE-Reborn style).
    ///
    /// On Linux/Android `aarch64`, `ucontext_t.uc_mcontext` (`struct sigcontext`)
    /// begins at byte offset 176 (`0xb0`):
    /// - `+0`:   `fault_address: u64`
    /// - `+8`:   `regs: [u64; 31]` (`x0..x30`)
    /// - `+256`: `sp: u64`
    /// - `+264`: `pc: u64`
    /// - `+272`: `pstate: u64`
    unsafe extern "C" fn guest_signal_handler(sig: i32, info: *const u8, uctx: *mut u8) {
        if uctx.is_null() || !super::has_active_guest_frame() {
            return;
        }
        let mctx = unsafe { uctx.add(176) };
        let mctx_fault = unsafe { *(mctx.add(0) as *const u64) };
        let si_code = if !info.is_null() {
            unsafe { *(info.add(8) as *const i32) }
        } else {
            0
        };
        let si_addr = if !info.is_null() {
            unsafe { *(info.add(16) as *const u64) }
        } else {
            0
        };
        let fault_addr = if mctx_fault != 0 { mctx_fault } else { si_addr };
        let regs_ptr = unsafe { mctx.add(8) as *mut u64 };
        let sp = unsafe { *(mctx.add(256) as *const u64) };
        let pc_ptr = unsafe { mctx.add(264) as *mut u64 };
        let pc = unsafe { *pc_ptr };

        // Fast recovery for unpatched `mrs xRt, tpidrro_el0` / `tpidr_el0` on SIGILL.
        if sig == SIGILL && pc >= 0x10000 && (pc & 3) == 0 {
            let insn = unsafe { *(pc as *const u32) };
            if let Some(rt) = crate::patcher::mrs_tls_dest(insn) {
                let tls = crate::thread::current_guest_tls_base();
                if (rt as usize) < 31 {
                    unsafe {
                        *regs_ptr.add(rt as usize) = tls;
                    }
                }
                unsafe {
                    *pc_ptr = pc.wrapping_add(4);
                }
                return;
            }
            // Fast recovery for unpatched system counter reads (`mrs xRt,
            // cntfrq_el0` / `cntpct_el0` / `cntvct_el0`): many hosts trap
            // EL0 counter access (SIGILL), so emulate the read with the
            // same values the patch dispatcher fills in.
            if let Some((rt, reg)) = crate::patcher::mrs_counter_dest(insn) {
                let value = crate::patcher::emulated_counter_value(reg);
                if (rt as usize) < 31 {
                    unsafe {
                        *regs_ptr.add(rt as usize) = value;
                    }
                }
                unsafe {
                    *pc_ptr = pc.wrapping_add(4);
                }
                return;
            }
        }

        // Fast recovery for `SEGV_ACCERR` (`si_code == 2`) when writing to a read-only
        // mapped page or guard page (`fault_addr >= 0x10000`).
        if sig == SIGSEGV && si_code == 2 && fault_addr >= 0x10000 && fault_addr != pc {
            let page_base = (fault_addr & !0xfff) as *mut c_void;
            let rc = unsafe {
                mprotect(
                    page_base,
                    0x4000,
                    crate::memory::PROT_READ | crate::memory::PROT_WRITE | crate::memory::PROT_EXEC,
                )
            };
            let ok = if rc == 0 {
                true
            } else {
                unsafe {
                    mprotect(
                        page_base,
                        0x4000,
                        crate::memory::PROT_READ | crate::memory::PROT_WRITE,
                    ) == 0
                }
            };
            if ok {
                return;
            }
        }

        // Fast recovery when guest jumps to a NULL or unmapped function pointer
        // (`pc < 0x1000` or `pc == fault_addr`) with a valid return address in
        // `x30` (`lr >= 0x10000`): treat as a callback returning 0.
        let lr_reg = unsafe { *regs_ptr.add(30) };
        if (sig == SIGSEGV || sig == SIGBUS)
            && (pc < 0x1000 || pc == fault_addr)
            && lr_reg >= 0x10000
            && lr_reg != pc
        {
            unsafe {
                *regs_ptr.add(0) = 0;
                *pc_ptr = lr_reg;
            }
            return;
        }

        // Fast recovery for unmapped/null/corrupt pointer data load/store
        // (`pc >= 0x10000`, `pc != fault_addr`, `(pc & 3) == 0`): zero destination
        // GP register(s) on load, redirect the base register `rn` (`<= 28`) to a
        // zero-filled 64 KB dummy page so subsequent accesses in the same block
        // succeed natively, and skip the 4-byte instruction (max 256 repeats at one PC).
        if (sig == SIGSEGV || sig == SIGBUS) && pc >= 0x10000 && pc != fault_addr && (pc & 3) == 0 {
            let prev_pc = super::NULL_FAULT_LAST_PC.swap(pc, std::sync::atomic::Ordering::Relaxed);
            let count = if prev_pc == pc {
                super::NULL_FAULT_REPEAT_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1
            } else {
                super::NULL_FAULT_REPEAT_COUNT.store(1, std::sync::atomic::Ordering::Relaxed);
                1
            };
            if count <= 256 {
                let insn = unsafe { *(pc as *const u32) };
                // Load/store class instruction (bits 27:25 == xx0, bit 27 == 1)
                let is_ldst = (insn & 0x0a00_0000) == 0x0800_0000;
                if is_ldst {
                    let is_simd = (insn & (1 << 26)) != 0;
                    let opc = (insn >> 22) & 0x3;
                    let is_pair = (insn & 0x3a00_0000) == 0x2800_0000;
                    let rn = ((insn >> 5) & 0x1f) as usize;
                    let dummy_base = super::get_safe_dummy_ptr();
                    if rn <= 28 && dummy_base != 0 {
                        unsafe {
                            std::ptr::write_bytes((dummy_base - 256) as *mut u8, 0, 512);
                            *regs_ptr.add(rn) = dummy_base;
                        }
                    }
                    if !is_simd && opc != 0 {
                        let rt = (insn & 0x1f) as usize;
                        if rt < 31 {
                            unsafe { *regs_ptr.add(rt) = 0 };
                        }
                        if is_pair && (opc & 1) != 0 {
                            let rt2 = ((insn >> 10) & 0x1f) as usize;
                            if rt2 < 31 {
                                unsafe { *regs_ptr.add(rt2) = 0 };
                            }
                        }
                    }
                    unsafe {
                        *pc_ptr = pc.wrapping_add(4);
                    }
                    return;
                }
            }
        }

        let saved_host_sp = super::i2d64_pop_host_sp();
        if saved_host_sp == 0 {
            return;
        }

        let mut x = [0u64; 31];
        for i in 0..31 {
            x[i] = unsafe { *regs_ptr.add(i) };
        }
        let lr = x[30];
        super::PENDING_SIGNAL_CRASH.with(|c| {
            c.set(Some(super::SignalCrashRecord {
                sig,
                si_code,
                fault_addr,
                pc,
                sp,
                lr,
                x,
            }));
        });

        unsafe {
            *regs_ptr.add(0) = saved_host_sp;
            *regs_ptr.add(18) = *(saved_host_sp as *const u64);
            *pc_ptr = super::i2d64_guest_abort as usize as u64;
        }
    }
}

#[cfg(all(target_arch = "aarch64", unix, not(target_os = "macos")))]
fn ensure_signal_handlers_installed() {
    signal_guard::ensure_installed();
}

#[cfg(not(all(target_arch = "aarch64", unix, not(target_os = "macos"))))]
fn ensure_signal_handlers_installed() {}

/// Dispatcher invoked from assembly. `index` is the raw `x16` value
/// the stub loaded (host-function index, or PATCH_INDEX_TAG | site).
/// Returns 0 to resume guest execution, or a non-zero saved host `sp`
/// to abort the current guest call frame and return to `call_guest_function`.
#[no_mangle]
pub extern "C-unwind" fn i2d64_dispatch_asm(
    env: *mut Environment,
    index: u64,
    regs: *mut Regs,
) -> u64 {
    let env = if env.is_null() {
        current_env_ptr()
    } else {
        env
    };
    unsafe { Environment::dispatch_from_asm(env, index as u32, regs) }
}

#[cfg(all(target_arch = "aarch64", unix))]
unsafe extern "C" {
    fn i2d64_host_entry_call();
    fn i2d64_host_entry_patch();
    fn i2d64_guest_abort();
    fn i2d64_call_guest_asm(
        env: *mut c_void,
        addr: GuestUSize,
        regs: *mut Regs,
        stack_top: GuestUSize,
    );
}

// The save/restore sequences below must match the Regs layout offsets
// at the top of this file. The frame is 416 bytes: Regs (408) rounded
// up to a 16-byte multiple so the stack stays 16-byte aligned for the
// Rust call (the guest sp is 16-byte aligned at a call, and each
// stub push is 16 bytes, so alignment is preserved throughout).
#[cfg(all(target_arch = "aarch64", unix, target_os = "macos"))]
core::arch::global_asm!(
    r#"
    .text
    .p2align 4

    .globl i2d64_host_entry_call
    .type i2d64_host_entry_call, %function
i2d64_host_entry_call:
    sub sp, sp, #416
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18, [sp, #144]
    stp x19, x20, [sp, #152]
    stp x21, x22, [sp, #168]
    stp x23, x24, [sp, #184]
    stp x25, x26, [sp, #200]
    stp x27, x28, [sp, #216]
    str x29, [sp, #232]
    str x30, [sp, #240]
    stp q0, q1, [sp, #256]
    stp q2, q3, [sp, #288]
    stp q4, q5, [sp, #320]
    stp q6, q7, [sp, #352]
    add x9, sp, #416
    str x9, [sp, #384]
    str x30, [sp, #392]
    str x30, [sp, #400]
    adrp x9, I2D64_CURRENT_ENV@PAGE
    add x9, x9, I2D64_CURRENT_ENV@PAGEOFF
    ldr x0, [x9]
    mov x1, x16
    mov x2, sp
    bl i2d64_dispatch_asm
    ldp q6, q7, [sp, #352]
    ldp q4, q5, [sp, #320]
    ldp q2, q3, [sp, #288]
    ldp q0, q1, [sp, #256]
    ldr x30, [sp, #240]
    ldr x29, [sp, #232]
    ldp x27, x28, [sp, #216]
    ldp x25, x26, [sp, #200]
    ldp x23, x24, [sp, #184]
    ldp x21, x22, [sp, #168]
    ldp x19, x20, [sp, #152]
    ldr x18, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    ldr x17, [sp, #384]
    mov sp, x17
    ret

    .globl i2d64_host_entry_patch
    .type i2d64_host_entry_patch, %function
i2d64_host_entry_patch:
    sub sp, sp, #416
    str xzr, [sp, #408]
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18, [sp, #144]
    stp x19, x20, [sp, #152]
    stp x21, x22, [sp, #168]
    stp x23, x24, [sp, #184]
    stp x25, x26, [sp, #200]
    stp x27, x28, [sp, #216]
    str x29, [sp, #232]
    str x30, [sp, #240]
    stp q0, q1, [sp, #256]
    stp q2, q3, [sp, #288]
    stp q4, q5, [sp, #320]
    stp q6, q7, [sp, #352]
    ldr x9, [sp, #416]
    str x9, [sp, #128]
    add x9, sp, #448
    str x9, [sp, #384]
    str x30, [sp, #392]
    ldr x9, [sp, #432]
    str x9, [sp, #400]
    adrp x9, I2D64_CURRENT_ENV@PAGE
    add x9, x9, I2D64_CURRENT_ENV@PAGEOFF
    ldr x0, [x9]
    mov x1, x16
    mov x2, sp
    bl i2d64_dispatch_asm
    cbnz x0, i2d64_guest_abort
    ldr x16, [sp, #408]
    subs xzr, x16, #1
    ldr x17, [sp, #392]
    str x17, [sp, #432]
    ldr x30, [sp, #400]
    ldp q6, q7, [sp, #352]
    ldp q4, q5, [sp, #320]
    ldp q2, q3, [sp, #288]
    ldp q0, q1, [sp, #256]
    ldr x29, [sp, #232]
    ldp x27, x28, [sp, #216]
    ldp x25, x26, [sp, #200]
    ldp x23, x24, [sp, #184]
    ldp x21, x22, [sp, #168]
    ldp x19, x20, [sp, #152]
    ldr x18, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #432
    ldr x17, [sp], #16
    br x17

    .globl i2d64_call_guest_asm
    .type i2d64_call_guest_asm, %function
i2d64_call_guest_asm:
    stp x29, x30, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x19, x20, [sp, #-16]!
    mov x19, x2
    mov x20, x1
    mov x21, x3
    mov x22, sp
    mov x0, sp
    bl i2d64_push_host_sp
    ldp x0, x1, [x19, #0]
    ldp x2, x3, [x19, #16]
    ldp x4, x5, [x19, #32]
    ldp x6, x7, [x19, #48]
    ldr x8, [x19, #64]
    ldp q0, q1, [x19, #256]
    ldp q2, q3, [x19, #288]
    ldp q4, q5, [x19, #320]
    ldp q6, q7, [x19, #352]
    mov sp, x21
    adr x30, i2d64_guest_return
    br x20
i2d64_guest_return:
    stp x0, x1, [x19, #0]
    stp q0, q1, [x19, #256]
    stp q2, q3, [x19, #288]
    mov sp, x22
    bl i2d64_pop_host_sp
i2d64_guest_abort_restore:
    ldp x19, x20, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x29, x30, [sp], #16
    ret
    .globl i2d64_guest_abort
    .type i2d64_guest_abort, %function
i2d64_guest_abort:
    mov sp, x0
    b i2d64_guest_abort_restore
    "#
);

/// Saved host `x18` (Android's Shadow Call Stack register) so guest code
/// that clobbers `x18` never corrupts host Rust function prologues.
#[no_mangle]
pub static I2D64_HOST_X18: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Saved host `sp` for the innermost active `i2d64_call_guest_asm` frame.
#[no_mangle]
pub static I2D64_LAST_HOST_SP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

// ELF variant (Linux/Android): identical except for the
// page-relocation syntax used to address I2D64_CURRENT_ENV.
#[cfg(all(target_arch = "aarch64", unix, not(target_os = "macos")))]
core::arch::global_asm!(
    r#"
    .text
    .p2align 4
    .hidden i2d64_dispatch_asm
    .hidden i2d64_push_host_sp
    .hidden i2d64_pop_host_sp
    .hidden i2d64_host_entry_call
    .hidden i2d64_host_entry_patch
    .hidden i2d64_call_guest_asm
    .hidden i2d64_guest_abort


    .globl i2d64_host_entry_call
    .type i2d64_host_entry_call, %function
i2d64_host_entry_call:
    sub sp, sp, #416
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18, [sp, #144]
    stp x19, x20, [sp, #152]
    stp x21, x22, [sp, #168]
    stp x23, x24, [sp, #184]
    stp x25, x26, [sp, #200]
    stp x27, x28, [sp, #216]
    str x29, [sp, #232]
    str x30, [sp, #240]
    stp q0, q1, [sp, #256]
    stp q2, q3, [sp, #288]
    stp q4, q5, [sp, #320]
    stp q6, q7, [sp, #352]
    add x9, sp, #416
    str x9, [sp, #384]
    str x30, [sp, #392]
    str x30, [sp, #400]
    // x18 is reserved by both Darwin and Android.
    mov x0, xzr
    mov x1, x16
    mov x2, sp
    bl i2d64_dispatch_asm
    cbnz x0, i2d64_guest_abort
    ldp q6, q7, [sp, #352]
    ldp q4, q5, [sp, #320]
    ldp q2, q3, [sp, #288]
    ldp q0, q1, [sp, #256]
    ldr x30, [sp, #240]
    cbnz x30, 1f
    ldr x30, [sp, #392]
1:
    ldr x29, [sp, #232]
    ldp x27, x28, [sp, #216]
    ldp x25, x26, [sp, #200]
    ldp x23, x24, [sp, #184]
    ldp x21, x22, [sp, #168]
    ldp x19, x20, [sp, #152]
    ldr x18, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    ldr x17, [sp, #384]
    mov sp, x17
    ret

    .globl i2d64_host_entry_patch
    .type i2d64_host_entry_patch, %function
i2d64_host_entry_patch:
    sub sp, sp, #416
    str xzr, [sp, #408]
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    str x18, [sp, #144]
    stp x19, x20, [sp, #152]
    stp x21, x22, [sp, #168]
    stp x23, x24, [sp, #184]
    stp x25, x26, [sp, #200]
    stp x27, x28, [sp, #216]
    str x29, [sp, #232]
    str x30, [sp, #240]
    stp q0, q1, [sp, #256]
    stp q2, q3, [sp, #288]
    stp q4, q5, [sp, #320]
    stp q6, q7, [sp, #352]
    ldr x9, [sp, #416]
    str x9, [sp, #128]
    add x9, sp, #448
    str x9, [sp, #384]
    str x30, [sp, #392]
    ldr x9, [sp, #432]
    str x9, [sp, #400]
    // x18 is reserved by both Darwin and Android.
    mov x0, xzr
    mov x1, x16
    mov x2, sp
    bl i2d64_dispatch_asm
    cbnz x0, i2d64_guest_abort
    ldr x16, [sp, #408]
    subs xzr, x16, #1
    ldr x17, [sp, #392]
    str x17, [sp, #432]
    ldr x30, [sp, #400]
    ldp q6, q7, [sp, #352]
    ldp q4, q5, [sp, #320]
    ldp q2, q3, [sp, #288]
    ldp q0, q1, [sp, #256]
    ldr x29, [sp, #232]
    ldp x27, x28, [sp, #216]
    ldp x25, x26, [sp, #200]
    ldp x23, x24, [sp, #184]
    ldp x21, x22, [sp, #168]
    ldp x19, x20, [sp, #152]
    ldr x18, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #432
    ldr x17, [sp], #16
    br x17

    .globl i2d64_call_guest_asm
    .type i2d64_call_guest_asm, %function
i2d64_call_guest_asm:
    stp x29, x30, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x19, x20, [sp, #-16]!
    stp x18, x2, [sp, #-16]!
    mov x19, x2
    mov x20, x1
    mov x21, x3
    mov x22, sp
    mov x0, sp
    bl i2d64_push_host_sp
    ldp x0, x1, [x19, #0]
    ldp x2, x3, [x19, #16]
    ldp x4, x5, [x19, #32]
    ldp x6, x7, [x19, #48]
    ldr x8, [x19, #64]
    ldp q0, q1, [x19, #256]
    ldp q2, q3, [x19, #288]
    ldp q4, q5, [x19, #320]
    ldp q6, q7, [x19, #352]
    mov sp, x21
    adr x30, i2d64_guest_return
    br x20
i2d64_guest_return:
    // x22 is callee-saved across the guest call.
    mov sp, x22
    ldr x19, [sp, #8]
    stp x0, x1, [x19, #0]
    stp q0, q1, [x19, #256]
    stp q2, q3, [x19, #288]
    ldr x18, [sp]
    bl i2d64_pop_host_sp
i2d64_guest_abort_restore:
    ldr x18, [sp], #16
    ldp x19, x20, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x29, x30, [sp], #16
    ret
    .globl i2d64_guest_abort
    .type i2d64_guest_abort, %function
i2d64_guest_abort:
    mov sp, x0
    b i2d64_guest_abort_restore
    "#
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regs_layout_matches_asm() {
        assert_eq!(std::mem::offset_of!(Regs, x), REGS_X_OFFSET);
        assert_eq!(std::mem::offset_of!(Regs, v), REGS_V_OFFSET);
        assert_eq!(std::mem::offset_of!(Regs, sp), REGS_SP_OFFSET);
        assert_eq!(std::mem::offset_of!(Regs, pc), REGS_PC_OFFSET);
        assert_eq!(std::mem::offset_of!(Regs, guest_lr), REGS_GUEST_LR_OFFSET);
        assert_eq!(std::mem::size_of::<Regs>(), PATCH_ERROR_FLAG_OFFSET);
    }

    #[test]
    fn builder_assigns_registers_then_stack() {
        let mut b = GuestCallBuilder::new();
        for i in 0..10u64 {
            b.arg_int(100 + i);
        }
        b.arg_f64(2.5);
        b.arg_struct_2xu64(7, 8);
        let (regs, stack) = b.finish();
        assert_eq!(regs.x[0], 100);
        assert_eq!(regs.x[7], 107);
        // 9th and 10th ints overflowed to the stack.
        assert_eq!(u64::from_le_bytes(stack[0..8].try_into().unwrap()), 108);
        assert_eq!(u64::from_le_bytes(stack[8..16].try_into().unwrap()), 109);
        assert_eq!(regs.v[0][0], 2.5f64.to_bits());
        // Struct pair no longer fits in x regs (next_x == 8): stack.
        assert_eq!(u64::from_le_bytes(stack[16..24].try_into().unwrap()), 7);
        assert_eq!(u64::from_le_bytes(stack[24..32].try_into().unwrap()), 8);
    }

    #[test]
    fn builder_variadic_always_stack() {
        let mut b = GuestCallBuilder::new();
        b.variadic_int(42);
        b.arg_int(1);
        let (regs, stack) = b.finish();
        assert_eq!(regs.x[0], 1);
        assert_eq!(u64::from_le_bytes(stack[0..8].try_into().unwrap()), 42);
    }

    #[test]
    fn builder_sret_uses_x8() {
        let mut b = GuestCallBuilder::new();
        b.set_sret(0xdead_0000);
        b.arg_int(5);
        let (regs, _) = b.finish();
        assert_eq!(regs.x[8], 0xdead_0000);
        assert_eq!(regs.x[0], 5);
    }

    #[test]
    fn regs_arg_accessors() {
        // Fake stack buffer behind `sp`.
        let mut backing = [0u64; 4];
        backing[0] = 0x1122_3344_5566_7788;
        backing[1] = 99;
        let mut regs = Regs::new();
        regs.x[0] = 10;
        regs.x[1] = 20;
        regs.v[0] = [3.25f64.to_bits(), 0];
        regs.sp = backing.as_ptr() as u64;
        assert_eq!(regs.arg_int(0), 10);
        assert_eq!(regs.arg_int(8), 0x1122_3344_5566_7788);
        assert_eq!(regs.arg_i32(8), 0x5566_7788u32 as i32);
        assert_eq!(regs.arg_f64(0), 3.25);
        regs.set_ret_bool(true);
        assert_eq!(regs.x[0], 1);
        regs.set_ret_f32(1.5);
        assert_eq!(f32::from_bits(regs.v[0][0] as u32), 1.5f32);
    }

    #[test]
    fn variadic_cursor_offsets() {
        let mut backing = [0u64; 4];
        backing[0] = 111;
        backing[1] = 222;
        backing[2] = 2.5f64.to_bits();
        let mut regs = Regs::new();
        regs.sp = backing.as_ptr() as u64;
        // 9 named ints + 1 named double: 1 stack slot used by named.
        assert_eq!(named_stack_slots(9, 1, 0), 1);
        let mut va = VariadicArgs::after_named(&regs, named_stack_slots(9, 1, 0));
        assert_eq!(va.next_int(), 222);
        assert_eq!(va.next_f64(), 2.5);
        let mut va2 = VariadicArgs::from_pointer(backing.as_ptr() as u64);
        assert_eq!(va2.next_int(), 111);
    }
}

// ---------------------------------------------------------------------------
// Guest C++ exception forwarding (Itanium ABI).
//
// Guest code links libc++ statically but imports the cxxabi runtime symbols
// (`__cxa_throw`, `__gxx_personality_v0`, ...) from libSystem. Resolving
// those imports to the HOST's real libc++abi makes guest `throw` perform
// real DWARF unwinding on the guest stack, so guest `catch` handlers run:
// library code that throws internally (HTTP clients, JSON parsers) no
// longer kills its thread / the app. Guest images are registered with the
// host unwinder at load time so their FDEs are findable.
//
// Everything degrades gracefully: symbols that fail to resolve keep their
// old HLE stubs (log + stop), matching the pre-forwarding behaviour.
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod cxxabi {
    use super::GuestUSize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    #[allow(non_camel_case_types)]
    type CxaThrowFn = unsafe extern "C" fn(*mut core::ffi::c_void, *mut core::ffi::c_void, usize);
    #[allow(non_camel_case_types)]
    type CxaFreeFn = unsafe extern "C" fn(*mut core::ffi::c_void);
    #[allow(non_camel_case_types)]
    type CxaAllocFn = unsafe extern "C" fn(usize) -> *mut core::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CxaCatchFn = unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CxaVoidFn = unsafe extern "C" fn();
    #[allow(non_camel_case_types)]
    type TerminateSetter = unsafe extern "C" fn(usize) -> usize;

    extern "C" {
        fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
        fn dlsym(handle: *mut core::ffi::c_void, name: *const core::ffi::c_char) -> *mut core::ffi::c_void;
        fn pthread_exit(retval: *mut core::ffi::c_void) -> !;
    }
    const RTLD_NOW: i32 = 2;
    const RTLD_GLOBAL: i32 = 0x100;

    pub struct Cxxabi {
        pub throw: Option<CxaThrowFn>,
        pub rethrow: Option<CxaVoidFn>,
        pub allocate: Option<CxaAllocFn>,
        pub free: Option<CxaFreeFn>,
        pub begin_catch: Option<CxaCatchFn>,
        pub end_catch: Option<CxaVoidFn>,
    }

    static CXXABI: OnceLock<Cxxabi> = OnceLock::new();
    static mut SAVED_THROW_LR: u64 = 0;

    fn find_sym(name: &str) -> Option<*mut core::ffi::c_void> {
        let cname = std::ffi::CString::new(name).ok()?;
        unsafe {
            let mut ptr = dlsym(core::ptr::null_mut(), cname.as_ptr());
            if ptr.is_null() {
                for lib in [b"libc++.so\0".as_slice(), b"libc++_shared.so\0".as_slice()] {
                    let handle = dlopen(lib.as_ptr() as *const core::ffi::c_char, RTLD_NOW | RTLD_GLOBAL);
                    if !handle.is_null() {
                        ptr = dlsym(handle, cname.as_ptr());
                        if !ptr.is_null() {
                            break;
                        }
                    }
                }
            }
            (!ptr.is_null()).then_some(ptr)
        }
    }

    /// True on the guest's main thread (set by the LC_MAIN runner); the
    /// terminate fallback exits the process there and only the thread on
    /// workers, mirroring the old stub behaviour.
    thread_local! {
        static MAIN_GUEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    pub fn mark_main_guest_thread() {
        MAIN_GUEST.with(|m| m.set(true));
    }

    unsafe extern "C" fn terminate_handler() {
        let what = find_sym("__cxa_current_exception_type").and_then(|p| {
            let f: unsafe extern "C" fn() -> *mut core::ffi::c_void = std::mem::transmute(p);
            let tinfo = f();
            if tinfo.is_null() {
                None
            } else {
                // type_info = { vptr, name* } (Itanium); name is NUL-terminated.
                let name_ptr = *((tinfo as usize + 8) as *const u64) & !(1u64 << 63);
                if name_ptr == 0 {
                    return None;
                }
                let mut bytes = Vec::new();
                let mut p = name_ptr as usize;
                for _ in 0..200 {
                    let b = *(p as *const u8);
                    if b == 0 {
                        break;
                    }
                    bytes.push(b);
                    p += 1;
                }
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
        });
        i2d64_log::log_error!(
            "guest C++ exception escaped all handlers ({}) - no catch clause matched (throw site lr {:#x})",
            what.unwrap_or_else(|| "<unknown>".into()),
            SAVED_THROW_LR,
        );
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        if MAIN_GUEST.with(|m| m.get()) {
            // Main guest thread: treat as the app crash it is (exit code 70
            // matches Environment::stop_with_report).
            std::process::exit(70);
        }
        pthread_exit(core::ptr::null_mut());
    }

    /// Forward `__cxa_throw` itself: log the thrown type for diagnostics,
    /// then tail-call the real runtime so DWARF unwinding reaches guest
    /// catch handlers on the guest stack.
    #[no_mangle]
    pub unsafe extern "C" fn i2d64_cxa_throw_fwd(
        exception: *mut core::ffi::c_void,
        tinfo: *mut core::ffi::c_void,
        dest: usize,
    ) {
        #[cfg(target_arch = "aarch64")]
        let lr: u64 = {
            let v: u64;
            core::arch::asm!("mov {}, x30", out(reg) v, options(nomem, nostack));
            v
        };
        #[cfg(not(target_arch = "aarch64"))]
        let lr: u64 = 0;
        SAVED_THROW_LR = lr;
        let name = if tinfo.is_null() {
            "<unknown>".to_string()
        } else {
            let name_ptr = (*((tinfo as usize + 8) as *const u64)) & !(1u64 << 63);
            if name_ptr == 0 {
                "<unknown>".to_string()
            } else {
                let mut bytes = Vec::new();
                let mut p = name_ptr as usize;
                for _ in 0..200 {
                    let b = *(p as *const u8);
                    if b == 0 {
                        break;
                    }
                    bytes.push(b);
                    p += 1;
                }
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };
        i2d64_log::log_warn!("guest C++ throw: {name} (forwarding to guest handlers)");
        let Some(fwd) = CXXABI.get().and_then(|c| c.throw) else {
            // No host runtime: fall back to the old "throw is fatal" path.
            crate::abi::cxxabi_throw_unavailable();
            return;
        };
        fwd(exception, tinfo, dest);
        // __cxa_throw never returns.
        std::process::abort();
    }

    /// Install forwarding for the cxxabi import surface. Called once per
    /// session before guest images load, so `resolve_symbol` maps these
    /// names to real host functions instead of HLE stubs.
    pub fn install(env: &mut crate::env::Environment) {
        let mut resolved = Vec::new();
        let mut missing = Vec::new();
        macro_rules! bind {
            ($name:literal, $field:ident, $ty:ty) => {{
                match find_sym($name) {
                    Some(p) => {
                        resolved.push($name);
                        Some(unsafe { std::mem::transmute::<*mut core::ffi::c_void, $ty>(p) })
                    }
                    None => {
                        missing.push($name);
                        None
                    }
                }
            }};
        }
        let cxxabi = Cxxabi {
            throw: bind!("__cxa_throw", throw, CxaThrowFn),
            rethrow: bind!("__cxa_rethrow", rethrow, CxaVoidFn),
            allocate: bind!("__cxa_allocate_exception", allocate, CxaAllocFn),
            free: bind!("__cxa_free_exception", free, CxaFreeFn),
            begin_catch: bind!("__cxa_begin_catch", begin_catch, CxaCatchFn),
            end_catch: bind!("__cxa_end_catch", end_catch, CxaVoidFn),
        };
        let _ = CXXABI.set(cxxabi);

        // `__cxa_throw` goes through our logging wrapper (same signature).
        // Only when the host runtime exists: otherwise the old stub (log +
        // stop) stays in charge.
        if CXXABI.get().and_then(|c| c.throw).is_some() {
            env.register_hle_variable("__cxa_throw", i2d64_cxa_throw_fwd as usize as GuestUSize);
        }
        for (name, addr) in [
            ("__cxa_rethrow", find_sym("__cxa_rethrow")),
            ("__cxa_allocate_exception", find_sym("__cxa_allocate_exception")),
            ("__cxa_free_exception", find_sym("__cxa_free_exception")),
            ("__cxa_begin_catch", find_sym("__cxa_begin_catch")),
            ("__cxa_end_catch", find_sym("__cxa_end_catch")),
            ("__gxx_personality_v0", find_sym("__gxx_personality_v0")),
            ("_ZSt17current_exceptionv", find_sym("_ZSt17current_exceptionv")),
            ("_ZNSt13exception_ptrC1ERKS_", find_sym("_ZNSt13exception_ptrC1ERKS_")),
            ("_ZNSt13exception_ptraSERKS_", find_sym("_ZNSt13exception_ptraSERKS_")),
            ("_ZNSt13exception_ptrD1Ev", find_sym("_ZNSt13exception_ptrD1Ev")),
        ] {
            if let Some(p) = addr {
                env.register_hle_variable(name, p as usize as GuestUSize);
                if !resolved.contains(&name) {
                    resolved.push(name);
                }
            } else if !missing.contains(&name) {
                missing.push(name);
            }
        }

        // Last-resort safety: an exception that matches no handler used to
        // reach the old stub; with forwarding it reaches std::terminate.
        // Log + crash-report on the main thread, thread-exit on workers.
        if let Some(p) = find_sym("_ZSt13set_terminatePFvvE") {
            let setter: TerminateSetter = unsafe { std::mem::transmute(p) };
            unsafe { setter(terminate_handler as usize) };
        } else if let Some(p) = find_sym("set_terminate") {
            let setter: TerminateSetter = unsafe { std::mem::transmute(p) };
            unsafe { setter(terminate_handler as usize) };
        }

        if !missing.is_empty() {
            i2d64_log::log_warn!(
                "guest C++ EH forwarding: {} symbol(s) resolved; missing (old stubs kept): {}",
                resolved.len(),
                missing.join(", ")
            );
        } else {
            i2d64_log::log_info!(
                "guest C++ EH forwarding active: {} cxxabi symbol(s) resolved to the host runtime",
                resolved.len()
            );
        }
    }

    /// Register a guest image's `__eh_frame` with the host unwinder so its
    /// FDEs (and LSDA catch tables) are found during C++ unwinding.
    pub fn register_eh_frame(addr: u64, size: u64) {
        static REGISTER_LOGGED: AtomicBool = AtomicBool::new(false);
        static REGISTER_FRAME: OnceLock<Option<unsafe extern "C" fn(*mut core::ffi::c_void)>> =
            OnceLock::new();
        static ADD_DYNAMIC_FDE: OnceLock<Option<unsafe extern "C" fn(*mut core::ffi::c_void)>> =
            OnceLock::new();
        if addr == 0 || size == 0 {
            return;
        }
        let rf = REGISTER_FRAME.get_or_init(|| {
            find_sym("__register_frame")
                .map(|p| unsafe { std::mem::transmute(p) })
        });
        let ad = ADD_DYNAMIC_FDE.get_or_init(|| {
            find_sym("__unw_add_dynamic_fde")
                .map(|p| unsafe { std::mem::transmute(p) })
        });
        if let Some(f) = *rf {
            unsafe { f(addr as *mut core::ffi::c_void) };
            if !REGISTER_LOGGED.swap(true, Ordering::Relaxed) {
                i2d64_log::log_info!("guest eh_frame registration: __register_frame");
            }
        } else if let Some(f) = *ad {
            unsafe { f(addr as *mut core::ffi::c_void) };
            if !REGISTER_LOGGED.swap(true, Ordering::Relaxed) {
                i2d64_log::log_info!("guest eh_frame registration: __unw_add_dynamic_fde");
            }
        } else if !REGISTER_LOGGED.swap(true, Ordering::Relaxed) {
            i2d64_log::log_warn!(
                "guest eh_frame registration unavailable on this runtime - C++ catch handlers in guest code may not run"
            );
        }
    }
}

#[cfg(unix)]
pub use cxxabi::{install as install_cxxabi_forwarding, mark_main_guest_thread, register_eh_frame};

#[cfg(not(unix))]
pub fn install_cxxabi_forwarding(_env: &mut crate::env::Environment) {}
#[cfg(not(unix))]
pub fn mark_main_guest_thread() {}
#[cfg(not(unix))]
pub fn register_eh_frame(_addr: u64, _size: u64) {}

/// Old-stub fallback for `__cxa_throw` when no host cxxabi is available.
#[cfg(unix)]
pub(crate) fn cxxabi_throw_unavailable() {
    i2d64_log::log_error!("guest C++ throw with no host cxxabi available - treating as fatal");
}

#[cfg(not(unix))]
pub(crate) fn cxxabi_throw_unavailable() {}
