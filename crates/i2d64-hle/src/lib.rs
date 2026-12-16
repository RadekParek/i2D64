// Style-lint policy: this codebase ports C/C++ decoder and runtime code
// where indexed walks, fixed argument lists, and explicit loops are the
// faithful form; these classes are allowed project-wide while every
// warning stays an error (`-D warnings` gate).
#![allow(
    clippy::doc_lazy_continuation,
    clippy::explicit_counter_loop,
    clippy::manual_c_str_literals,
    clippy::manual_clamp,
    clippy::missing_transmute_annotations,
    clippy::needless_range_loop,
    clippy::only_used_in_recursion,
    clippy::result_unit_err,
    clippy::same_item_push,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::while_let_loop
)]
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! High-level emulation of iOS system libraries.
//!
//! Every function registered here is really implemented (and unit
//! tested where it has host-testable logic) or routed to
//! [Environment::unimplemented]. The rule from the project docs: a
//! wrong "success" hides bugs for hours; a loud
//! unimplemented-symbol report names the exact symbol and guest
//! caller. The one deliberate exception is the opt-in auto-stub
//! setting (off by default), which fakes a return of 0 for missing
//! symbols while logging each fake loudly — see
//! [i2d64_core::settings::Settings::auto_stub].
//!
//! Registration happens in [register_all] before any guest image is
//! loaded. Per-framework modules own their slice of [State] and a
//! `register` function that fills a [DyldRegistry] table.
//!
//! Implemented so far: [libc] (libSystem's C library surface).
//! libobjc, CoreFoundation/Foundation, QuartzCore/CoreGraphics,
//! OpenGLES, UIKit, AudioToolbox, networking and the dyld HLE APIs
//! land in their own modules in later milestones; until a module
//! exists, symbols from its library route to
//! [Environment::unimplemented] (or the opt-in auto-stub).

#![allow(non_snake_case)]

use i2d64_core::abi::Regs;
use i2d64_core::env::Environment;
use i2d64_core::mem::{ConstVoidPtr, GuestUSize, MutVoidPtr, MAX_C_STRING};
use i2d64_core::memory::DARWIN_EINVAL;

/// Native C helpers (src/native/fastmem.c, built by build.rs when a C
/// compiler is available): ARM NEON raster fills with scalar fallbacks.
#[cfg(i2d64_fastmem_c)]
pub(crate) mod fastmem {
    extern "C" {
        pub fn i2d64_fill_rgba_span(dst: *mut u8, count: usize, px: u32);
        #[allow(dead_code)] // C-side API kept for parity
        pub fn i2d64_fill_bytes(dst: *mut u8, count: usize, b: u8);
        #[allow(dead_code)]
        pub fn i2d64_f32_to_i16(dst: *mut i16, src: *const f32, n: usize);
    }
}

#[cfg(target_os = "android")]
mod android_gles;

/// Driver cache namespace for the ANGLE program cache (see android_gles).
#[cfg(target_os = "android")]
pub fn set_program_cache_variant(variant: &str) {
    android_gles::set_program_cache_variant(variant);
}
#[cfg(not(target_os = "android"))]
pub fn set_program_cache_variant(_variant: &str) {}
pub mod shader_cache;
pub mod availability;
pub mod crypto;
mod darwin_math;
pub mod dispatch_pthread;
pub mod eh;
pub mod regex_lite;
pub mod extra_apis;
pub mod foundation;
mod legacy_nib;
pub mod libc;
pub mod metal_vk;
pub mod objc;
pub mod perf_cpu;
pub mod msl;
pub mod audio_file;
pub mod swift;
pub mod xml;

/// All HLE state for one guest run. Stored in
/// [Environment::hle_state]; the environment lock serializes access.
pub struct State {
    pub libc: libc::LibcState,
    pub objc: objc::ObjCState,
    pub dispatch: dispatch_pthread::DispatchPthreadState,
    pub foundation: foundation::FoundationState,
    pub graphics: metal_vk::GraphicsState,
    pub swift: swift::SwiftState,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    pub fn new() -> State {
        State {
            libc: libc::LibcState::new(),
            objc: objc::ObjCState::new(),
            dispatch: dispatch_pthread::DispatchPthreadState::new(),
            foundation: foundation::FoundationState::new(),
            graphics: metal_vk::GraphicsState::new(),
            swift: swift::SwiftState::new(),
        }
    }
}

/// Get (lazily installing) the HLE state.
pub fn state(env: &mut Environment) -> &mut State {
    if env.hle_opt::<State>().is_none() {
        env.set_hle_state(State::new());
        // Async signal delivery: run queued guest handlers at every HLE
        // dispatch safe point.
        env.dispatch_hook = Some(crate::libc::pump_pending_signals);
    }
    env.hle::<State>()
}

/// Run `f` with the environment, for host worker threads (GCD queue
/// workers, pthread entry trampolines) that need to call guest code.
/// Returns `None` if no guest run is active.
pub fn with_env<R>(f: impl FnOnce(&mut Environment) -> R) -> Option<R> {
    let ptr = i2d64_core::abi::current_env_ptr();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the loader published this pointer before starting any
    // guest thread, and it stays valid for the whole run.
    let env_ref = unsafe { &*ptr };
    let _guard = env_ref.lock_env();
    // SAFETY: we hold the environment lock, so no other thread is
    // inside HLE code on this environment right now.
    let env_mut = unsafe { &mut *ptr };
    Some(f(env_mut))
}

// ---- errno helpers -------------------------------------------------------------

/// Set the guest thread's errno (Darwin numbering).
pub fn set_errno(env: &Environment, darwin_errno: i32) {
    env.threads.set_errno(darwin_errno);
}

/// Common failure return: -1 in x0 and errno set.
pub fn fail(env: &Environment, regs: &mut Regs, darwin_errno: i32) {
    regs.set_ret_i64(-1);
    set_errno(env, darwin_errno);
}

/// Common failure return for pointer-returning functions: NULL + errno.
pub fn fail_ptr(env: &Environment, regs: &mut Regs, darwin_errno: i32) {
    regs.set_ret_int(0);
    set_errno(env, darwin_errno);
}

// ---- guest memory helpers ---------------------------------------------------------
//
// Guest addresses are host addresses (guest mappings are real mmap
// regions and the guest allocator uses the host allocator), so these
// are plain pointer operations. Every caller must guarantee the
// guest pointer/range is valid — the same contract the guest itself
// has with real hardware.

/// Read a NUL-terminated guest string (lossy UTF-8).
///
/// # Safety
/// `ptr` must be a valid guest C string (or null).
pub unsafe fn guest_string(ptr: GuestUSize) -> Option<String> {
    // SAFETY: forwarded from the caller contract above.
    unsafe { i2d64_core::mem::read_string(ConstVoidPtr::from_bits(ptr), MAX_C_STRING) }
}

/// Safely read a NUL-terminated string from mapped guest memory (`env.memory`).
pub fn guest_string_checked(env: &Environment, ptr: GuestUSize) -> Option<String> {
    if ptr < 0x10000 {
        return None;
    }
    let reg = env.memory.region_containing(ptr)?;
    let max_len = (reg.end().saturating_sub(ptr) as usize).min(MAX_C_STRING);
    if max_len == 0 {
        return None;
    }
    unsafe {
        let slice = std::slice::from_raw_parts(ptr as *const u8, max_len);
        let nul = slice.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }
}

/// Read a NUL-terminated string from any plausible guest pointer.
///
/// `guest_string_checked` only accepts addresses inside tracked
/// regions, but guests also hand us strings on memory they got from
/// `malloc`/`calloc` (queue labels, format strings, file paths), which
/// live in host allocations. Fall back to a guarded raw read for
/// canonical user-space addresses.
pub fn guest_cstring(env: &Environment, ptr: GuestUSize) -> Option<String> {
    if let Some(text) = guest_string_checked(env, ptr) {
        return Some(text);
    }
    if ptr < 0x10000 {
        return None;
    }
    let top_byte = ptr >> 56;
    let untagged = ptr & 0x00ff_ffff_ffff_ffff;
    if (top_byte != 0 && top_byte != 0xb4) || untagged >= (1u64 << 48) {
        return None;
    }
    // SAFETY: canonical user-space address inside the guest's 48-bit
    // address space; read_string stops at NUL or MAX_C_STRING bytes.
    unsafe { guest_string(ptr) }
}

/// Read raw guest bytes.
///
/// # Safety
/// `[ptr, ptr+len)` must be valid guest memory.
pub unsafe fn guest_read(ptr: GuestUSize, len: usize) -> Vec<u8> {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) || len == 0 {
        return Vec::new();
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec()
}

/// Write raw bytes to guest memory.
///
/// # Safety
/// `[ptr, ptr+bytes.len())` must be writable guest memory.
pub unsafe fn guest_write(ptr: GuestUSize, bytes: &[u8]) {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) || bytes.is_empty() {
        return;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
    }
}

/// Write a NUL-terminated string to guest memory.
///
/// # Safety
/// `ptr` must have room for `text.len() + 1` bytes.
pub unsafe fn guest_write_string(ptr: GuestUSize, text: &str) {
    // SAFETY: forwarded from the caller contract above.
    unsafe {
        i2d64_core::mem::write_c_string(MutVoidPtr::from_bits(ptr), text.as_bytes());
    }
}

/// Read a little-endian u64 from guest memory.
///
/// # Safety
/// `ptr` must point to at least 8 readable guest bytes.
pub unsafe fn guest_read_u64(ptr: GuestUSize) -> u64 {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) {
        return 0;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::ptr::read_unaligned(ptr as *const u64) }
}

/// Write a little-endian u64 to guest memory.
///
/// # Safety
/// `ptr` must point to at least 8 writable guest bytes.
pub unsafe fn guest_write_u64(ptr: GuestUSize, value: u64) {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) {
        return;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::ptr::write_unaligned(ptr as *mut u64, value) }
}

/// Read a little-endian u32 from guest memory.
///
/// # Safety
/// `ptr` must point to at least 4 readable guest bytes.
pub unsafe fn guest_read_u32(ptr: GuestUSize) -> u32 {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) {
        return 0;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::ptr::read_unaligned(ptr as *const u32) }
}

/// Write a little-endian u32 to guest memory.
///
/// # Safety
/// `ptr` must point to at least 4 writable guest bytes.
pub unsafe fn guest_write_u32(ptr: GuestUSize, value: u32) {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) {
        return;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::ptr::write_unaligned(ptr as *mut u32, value) }
}

/// Zero-fill guest memory.
///
/// # Safety
/// `[ptr, ptr+len)` must be writable guest memory.
pub unsafe fn guest_zero(ptr: GuestUSize, len: usize) {
    if !i2d64_core::mem::is_valid_guest_ptr(ptr) || len == 0 {
        return;
    }
    // SAFETY: forwarded from the caller contract above.
    unsafe { std::ptr::write_bytes(ptr as *mut u8, 0, len) }
}

/// Allocate a guest C string copy (guest-allocator memory).
pub fn guest_strdup(text: &str) -> GuestUSize {
    let ptr = i2d64_core::memory::guest_malloc(text.len() as GuestUSize + 1);
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: fresh allocation of exactly text.len()+1 bytes.
    unsafe { guest_write_string(ptr.to_bits(), text) };
    ptr.to_bits()
}

/// Argument pointer as a raw guest address.
pub fn arg_addr(regs: &Regs, i: usize) -> GuestUSize {
    regs.arg_int(i)
}

/// Validate a guest pointer argument for a syscall-style API: null is
/// EINVAL. Returns the address or sets errno and returns None.
pub fn require_ptr(env: &Environment, regs: &mut Regs, ptr: GuestUSize) -> Option<GuestUSize> {
    if ptr == 0 {
        fail(env, regs, DARWIN_EINVAL);
        None
    } else {
        Some(ptr)
    }
}

/// Register every implemented HLE library into the environment's
/// dyld registry and install the syscall dispatcher.
///
/// Call before loading the main executable.
pub fn register_all(env: &mut Environment) {
    let _ = state(env);
    let mut tables: Vec<(&'static str, i2d64_core::abi::HostFn)> = Vec::new();
    libc::register(&mut tables);
    crypto::register(&mut tables);
    extra_apis::register(&mut tables);
    availability::register(&mut tables);
    darwin_math::register(&mut tables);
    objc::register(&mut tables);
    dispatch_pthread::register(&mut tables);
    dispatch_pthread::native::register(&mut tables);
    foundation::register(&mut tables);
    metal_vk::register(&mut tables);
    audio_file::register(&mut tables);
    swift::register(&mut tables);
    xml::register(&mut tables);
    #[cfg(target_os = "android")]
    {
        android_gles::register(&mut tables);
        android_gles::register_texture_overrides(&mut tables);
        android_gles::register_es1(&mut tables);
        android_gles::register_glu(&mut tables);
    }
    #[cfg(target_os = "android")]
    shader_cache::register(&mut tables);
    // Bare (lock-free) handlers FIRST: these names must end up with
    // BARE_TAG dispatcher indices; the ordinary register() keeps the
    // first registration for a name.
    let mut bare: Vec<(&'static str, i2d64_core::dyld::BareFn, i2d64_core::abi::HostFn)> =
        Vec::new();
    bare.extend(darwin_math::bare_table());
    bare.extend(libc::bare_table());
    bare.extend(dispatch_pthread::bare_table());
    bare.extend(objc::bare_table());
    env.dyld.register_all_bare(&bare);
    env.dyld.register_all(&tables);
    env.syscall_fn = Some(libc::syscall_dispatch);
    libc::init(env);
    objc::init(env);
    // Route unresolved symbols from whole known families (all std::string
    // operator+/comparison overloads, to_string, stoi) to real handlers
    // instead of dead return-0 stubs — future manglings included.
    env.on_missing_symbol_fn = Some(dispatch_pthread::family_resolve);
    dispatch_pthread::init(env);
    foundation::init(env);
    metal_vk::init(env);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_uniform_query_signals_end_of_enumeration() {
        let mut env = Environment::new(Default::default());
        let mut regs = Regs::new();
        metal_vk::s_glGetActiveAttribOrUniform(&mut env, &mut regs);
        metal_vk::s_glGetError(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0x0501);
        metal_vk::s_glGetError(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn objc_property_write_reaches_guest_heap_storage() {
        let mut env = Environment::new(Default::default());
        let object = state(&mut env).objc.alloc_object("ExampleOutletOwner");
        let outlet = state(&mut env).objc.alloc_object("ExampleOutlet");
        let mut regs = Regs::new();
        regs.x[0] = object;
        regs.x[2] = 16;
        regs.x[3] = outlet;

        objc::s_objc_setProperty(&mut env, &mut regs);
        assert_eq!(unsafe { guest_read_u64(object + 16) }, outlet);

        // A compiled setter can also write the field directly.
        unsafe { guest_write_u64(object + 16, 0) };
        regs.x[0] = object;
        objc::s_objc_getProperty(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn state_installs_lazily() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        assert!(env.hle_opt::<State>().is_none());
        let _ = state(&mut env);
        assert!(env.hle_opt::<State>().is_some());
    }

    #[test]
    fn resolves_reported_missing_symbols_and_executes_cleanly() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        register_all(&mut env);

        for sym in [
            "__ZNSt3__16thread20hardware_concurrencyEv",
            "_CFUUIDGetUUIDBytes",
            "_if_nametoindex",
            "__ZNSt3__112__next_primeEm",
            "_vm_read_overwrite",
            "_CC_MD5",
            "_SCNetworkReachabilityGetFlags",
            "_SecItemCopyMatching",
            "_inflateInit2_",
            "_class_getInstanceMethod",
            "_method_exchangeImplementations",
        ] {
            assert!(
                env.dyld.lookup(sym).is_some(),
                "expected symbol {sym} to be registered in HLE"
            );
        }

        // Verify hardware_concurrency returns 4
        let hc_idx = env
            .dyld
            .lookup("__ZNSt3__16thread20hardware_concurrencyEv")
            .unwrap();
        let hc = env.dyld.entry(hc_idx).unwrap().func;
        let mut regs = Regs::new();
        hc(&mut env, &mut regs);
        assert_eq!(regs.x[0], 4);

        // Verify CFUUIDGetUUIDBytes returns non-zero 16-byte UUID in x0, x1
        let uuid_idx = env.dyld.lookup("_CFUUIDGetUUIDBytes").unwrap();
        let uuid_fn = env.dyld.entry(uuid_idx).unwrap().func;
        let mut regs = Regs::new();
        uuid_fn(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0);
        assert_ne!(regs.x[1], 0);

        // Verify if_nametoindex("en0") returns 1
        let if_idx = env.dyld.lookup("_if_nametoindex").unwrap();
        let if_fn = env.dyld.entry(if_idx).unwrap().func;
        let en0 = guest_strdup("en0");
        let mut regs = Regs::new();
        regs.x[0] = en0;
        if_fn(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
    }

    #[test]
    fn objc_method_swizzling_exchanges_implementations() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        register_all(&mut env);
        let cls = state(&mut env)
            .objc
            .ensure_class("SwizzleTestObj", Some("NSObject"));
        state(&mut env).objc.add_instance_method(
            "SwizzleTestObj",
            "origSel",
            objc::MethodImp::Guest(0x1111_0000),
        );
        state(&mut env).objc.add_instance_method(
            "SwizzleTestObj",
            "swizSel",
            objc::MethodImp::Guest(0x2222_0000),
        );

        let sel_orig = state(&mut env).objc.intern_sel("origSel");
        let sel_swiz = state(&mut env).objc.intern_sel("swizSel");

        let mut regs = Regs::new();
        regs.x[0] = cls;
        regs.x[1] = sel_orig;
        objc::s_class_getInstanceMethod(&mut env, &mut regs);
        let m1 = regs.x[0];
        assert_ne!(m1, 0);

        let mut regs = Regs::new();
        regs.x[0] = cls;
        regs.x[1] = sel_swiz;
        objc::s_class_getInstanceMethod(&mut env, &mut regs);
        let m2 = regs.x[0];
        assert_ne!(m2, 0);

        let mut regs = Regs::new();
        regs.x[0] = m1;
        regs.x[1] = m2;
        objc::s_method_exchangeImplementations(&mut env, &mut regs);

        let mut regs = Regs::new();
        regs.x[0] = m1;
        objc::s_method_getImplementation(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0x2222_0000);

        let mut regs = Regs::new();
        regs.x[0] = m2;
        objc::s_method_getImplementation(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0x1111_0000);
    }

    #[test]
    fn eh_forwarding_resolves_or_falls_back_cleanly() {
        // Either the host libc++abi resolved (forwarding active) or it
        // cleanly declined (None, legacy fatal path) - never a panic and
        // never a half-initialized forwarder.
        let _ = crate::eh::host_eh();
        // Out-of-range addresses are ignored.
        crate::eh::register_eh_frame(0x1000, 16);
    }

    #[test]
    fn mach_host_audio_unit_and_runloop_work() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        register_all(&mut env);

        for sym in [
            "_host_info",
            "_host_statistics",
            "_host_statistics64",
            "_host_get_clock_service",
            "_clock_get_time",
            "_AudioUnitAddPropertyListener",
            "_AudioUnitGetProperty",
            "_OSSpinLockLock",
            "_os_unfair_lock_lock",
            "_sys_icache_invalidate",
            "_sys_dcache_flush",
        ] {
            assert!(
                env.dyld.lookup(sym).is_some(),
                "expected symbol {sym} to be registered in HLE"
            );
        }

        // Verify _host_info fills host_basic_info and returns KERN_SUCCESS (0)
        let info_buf = i2d64_core::memory::guest_malloc(64).to_bits();
        let cnt_buf = i2d64_core::memory::guest_malloc(8).to_bits();
        unsafe { guest_write_u32(cnt_buf, 12) };
        let mut regs = Regs::new();
        regs.x[0] = 0x103;
        regs.x[1] = 1; // HOST_BASIC_INFO
        regs.x[2] = info_buf;
        regs.x[3] = cnt_buf;
        libc::s_host_info(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(unsafe { guest_read_u32(info_buf) }, 6); // max_cpus = 6

        // Verify _AudioUnitGetProperty writes 44100.0 Hz sample rate for property 8
        let asbd = i2d64_core::memory::guest_malloc(40).to_bits();
        let size_ptr = i2d64_core::memory::guest_malloc(4).to_bits();
        unsafe { guest_write_u32(size_ptr, 40) };
        let mut regs = Regs::new();
        regs.x[0] = 0x6000_2000;
        regs.x[1] = 8; // kAudioUnitProperty_StreamFormat
        regs.x[4] = asbd;
        regs.x[5] = size_ptr;
        metal_vk::s_AudioUnitGetProperty(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(unsafe { guest_read_u64(asbd) }, 44100.0f64.to_bits());

        // Verify CFRunLoopRunInMode returns 1 (kCFRunLoopRunFinished) so games don't hang in while(CFRunLoopRunInMode(...) == 4)
        let mut regs = Regs::new();
        foundation::s_CFRunLoopRunInMode(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);

        // Verify +[NSBundle bundleWithIdentifier:] returns mainBundle
        let cls_bundle = state(&mut env)
            .objc
            .ensure_class("NSBundle", Some("NSObject"));
        let sel_bwi = state(&mut env).objc.intern_sel("bundleWithIdentifier:");
        let ident = state(&mut env).objc.alloc_nsstring("com.unity3d.framework");
        let mut regs = Regs::new();
        regs.x[0] = cls_bundle;
        regs.x[1] = sel_bwi;
        regs.x[2] = ident;
        objc::s_objc_msgSend(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0);
    }

    #[test]
    fn strtoul_endptr_pac_scudo_fast_enum_and_gles_work() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        register_all(&mut env);

        // 1. Verify strtoul("17.0", &endptr, 10) parses 17 and writes endptr = str + 2 without panicking
        let ver_str = guest_strdup("17.0");
        let endptr_cell = i2d64_core::memory::guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = ver_str;
        regs.x[1] = endptr_cell;
        regs.x[2] = 10;
        libc::s_strtoul(&mut env, &mut regs);
        assert_eq!(regs.x[0], 17);
        assert_eq!(unsafe { guest_read_u64(endptr_cell) }, ver_str + 2);

        // 2. Verify strip_pac_preserve_scudo preserves Android Scudo 0xb4 tag and strips PAC 0x80 tag
        assert_eq!(
            objc::strip_pac_preserve_scudo(0xb400_0076_852a_81c0),
            0xb400_0076_852a_81c0
        );
        assert_eq!(
            objc::strip_pac_preserve_scudo(0x8015_0001_0003_a1b4),
            0x0000_0001_0003_a1b4
        );

        // 3. Verify NSFastEnumeration (`for (id x in set)`) iterates NSSet elements
        let set_obj = state(&mut env).objc.alloc_object("NSSet");
        let item1 = state(&mut env).objc.alloc_nsstring("touch1");
        let item2 = state(&mut env).objc.alloc_nsstring("touch2");
        if let Some(o) = state(&mut env).objc.objects.get_mut(&set_obj) {
            o.array_val.push(item1);
            o.array_val.push(item2);
        }
        let enum_state = i2d64_core::memory::guest_malloc(64).to_bits();
        let stack_buf = i2d64_core::memory::guest_malloc(128).to_bits();
        unsafe { guest_zero(enum_state, 64) };
        let sel_enum = state(&mut env)
            .objc
            .intern_sel("countByEnumeratingWithState:objects:count:");
        let mut regs = Regs::new();
        regs.x[0] = set_obj;
        regs.x[1] = sel_enum;
        regs.x[2] = enum_state;
        regs.x[3] = stack_buf;
        regs.x[4] = 16;
        objc::s_objc_msgSend(&mut env, &mut regs);
        assert_eq!(regs.x[0], 2);
        let items_ptr = unsafe { guest_read_u64(enum_state + 8) };
        assert_eq!(unsafe { guest_read_u64(items_ptr) }, item1);
        assert_eq!(unsafe { guest_read_u64(items_ptr + 8) }, item2);

        // 4. Verify glGetRenderbufferParameteriv and glGetShaderOrProgramiv
        let out_param = i2d64_core::memory::guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = 0x8d41; // GL_RENDERBUFFER
        regs.x[1] = 0x8d42; // GL_RENDERBUFFER_WIDTH
        regs.x[2] = out_param;
        metal_vk::s_glGetRenderbufferParameteriv(&mut env, &mut regs);
        assert!(unsafe { guest_read_u32(out_param) } >= 64);

        let mut regs = Regs::new();
        regs.x[0] = 1;
        regs.x[1] = 0x8b84; // GL_INFO_LOG_LENGTH -> 0
        regs.x[2] = out_param;
        metal_vk::s_glGetShaderOrProgramiv(&mut env, &mut regs);
        assert_eq!(unsafe { guest_read_u32(out_param) }, 0);

        let mut regs = Regs::new();
        regs.x[0] = 1;
        regs.x[1] = 0x8b81; // GL_COMPILE_STATUS -> 1
        regs.x[2] = out_param;
        metal_vk::s_glGetShaderOrProgramiv(&mut env, &mut regs);
        assert_eq!(unsafe { guest_read_u32(out_param) }, 1);
    }
}
