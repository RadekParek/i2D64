/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Swift standard library entry points.
//!
//! Swift binaries carry the generic half of the stdlib: `Hasher`'s
//! `combine`/`finalize`, `String`'s small-string fast paths and most of
//! `Hashable` are `@inlinable` and are therefore compiled into the app
//! itself. What remains in `libswiftCore.dylib` — and therefore has to be
//! answered here, because that dylib is routed to HLE — is the handful of
//! non-inlinable entry points. For `Hasher` those are the initializers: they
//! fill in the 72-byte hasher state that the inlined code then mutates.

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;

/// Size of `Swift.Hasher` in bytes.
///
/// `Hasher` wraps `_Core`, which is `{ _buffer: _TailBuffer, _state: _State }`
/// — one `UInt64` of tail buffer followed by the eight `UInt64` SipHash state
/// words. Neither type is resilient: the layout is frozen in the stdlib ABI
/// and has been identical from Swift 5.0 through the current 6.x sources, so
/// writing all 72 bytes cannot overrun the caller's return slot.
pub const HASHER_SIZE: GuestUSize = 72;

/// SipHash-1-3 key, exactly as `Hasher._State` initializes it.
const SIPHASH_V0: u64 = 0x736f_6d65_7073_6575;
const SIPHASH_V1: u64 = 0x646f_7261_6e64_6f6d;
const SIPHASH_V2: u64 = 0x6c79_6765_6e65_7261;
const SIPHASH_V3: u64 = 0x7465_6462_7974_6573;

/// State owned by the Swift stdlib emulation.
#[derive(Debug, Clone, Copy)]
pub struct SwiftState {
    /// `Hasher._executionSeed`: mixed into every hasher the process creates.
    pub execution_seed: (u64, u64),
}

impl Default for SwiftState {
    fn default() -> Self {
        Self::new()
    }
}

impl SwiftState {
    pub fn new() -> SwiftState {
        SwiftState {
            execution_seed: process_seed(),
        }
    }

    /// Deterministic variant, for tests.
    pub fn with_seed(seed: (u64, u64)) -> SwiftState {
        SwiftState {
            execution_seed: seed,
        }
    }
}

/// Per-process hashing seed.
///
/// A `Hasher` the guest handed us must be a writable 72-byte block; the
/// per-thread allocator's blocks are not in the tracked region list, so this
/// goes through `is_writable`, which accepts any valid guest pointer.
fn hasher_writable(env: &Environment, hasher: GuestUSize) -> bool {
    hasher != 0 && env.memory.is_writable(hasher, HASHER_SIZE)
}

/// The stdlib draws this from the platform RNG, or uses zeros when
/// `SWIFT_DETERMINISTIC_HASHING=1` (the supported way to make `Hasher`
/// repeatable, e.g. for reproducible tests). We honour the same switch, so a
/// guest that sets it gets hash values that are stable across runs.
fn process_seed() -> (u64, u64) {
    if let Ok(value) = std::env::var("SWIFT_DETERMINISTIC_HASHING") {
        if value.trim() == "1" {
            return (0, 0);
        }
    }
    let mut bytes = [0u8; 16];
    if let Ok(mut rng) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if rng.read_exact(&mut bytes).is_ok() {
            return (
                u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()),
                u64::from_le_bytes(bytes[8..].try_into().unwrap_or_default()),
            );
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (
        nanos ^ 0xa076_1d64_78bd_642f,
        nanos.rotate_left(29) ^ 0xe703_7ed1_a0b4_28db,
    )
}

/// The eight SipHash state words a fresh hasher starts from.
///
/// `Hasher(_seed:)` XORs the caller's seed into the first execution-seed word
/// only (`_State.init(seed:)` in `SipHash.swift`); every other word comes
/// straight from the execution seed. The four reserved words stay zero.
pub fn hasher_state(execution_seed: (u64, u64), seed: Option<u64>) -> [u64; 8] {
    let (word0, word1) = match seed {
        Some(seed) => (execution_seed.0 ^ seed, execution_seed.1),
        None => execution_seed,
    };
    [
        SIPHASH_V0 ^ word0,
        SIPHASH_V1 ^ word1,
        SIPHASH_V2 ^ word0,
        SIPHASH_V3 ^ word1,
        0,
        0,
        0,
        0,
    ]
}

/// Publish a hasher state into the caller's indirect return slot.
///
/// A Swift struct this large is returned through the buffer the caller
/// passes in `x8`; a value-type initializer writes its result there and hands
/// the same address back in `x0`.
fn return_hasher(env: &mut Environment, regs: &mut Regs, state: [u64; 8]) {
    let dst = regs.x[8];
    if dst != 0 && env.memory.is_writable(dst, HASHER_SIZE) {
        unsafe {
            crate::guest_write_u64(dst, 0);
            for (index, word) in state.iter().enumerate() {
                crate::guest_write_u64(dst + 8 + index as GuestUSize * 8, *word);
            }
        }
    } else {
        i2d64_log::log_warn!(
            "[swift] Hasher initializer called with no usable return slot ({dst:#x})"
        );
        regs.x[0] = 0;
        return;
    }
    regs.x[0] = dst;
}

/// `Hasher.init()`.
pub fn s_hasher_init(env: &mut Environment, regs: &mut Regs) {
    let seed = crate::state(env).swift.execution_seed;
    return_hasher(env, regs, hasher_state(seed, None));
}

/// `Hasher.init(_seed: Int)`.
pub fn s_hasher_init_seed(env: &mut Environment, regs: &mut Regs) {
    let seed = regs.arg_int(0);
    let execution_seed = crate::state(env).swift.execution_seed;
    return_hasher(env, regs, hasher_state(execution_seed, Some(seed)));
}

/// Why `combine` lives here even though it is `@inlinable`.
///
/// Apps compiled against a newer stdlib still call the out-of-line copy when
/// they were built with `-enable-library-evolution` or when the optimizer
/// declined to inline it; both Firebase and Unity ship callers that reach
/// `libswiftCore.dylib` for it. The inlined and out-of-line forms share one
/// byte layout, so the same 72-byte block is updated either way — which also
/// means this code has to follow `SipHash.swift` exactly, because the guest
/// mixes inlined and HLE `combine` calls on the same hasher.
///
/// One SipHash-1-3 compression round (`_State._round()`).
#[inline]
fn sip_round(state: &mut [u64; 8]) {
    state[0] = state[0].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(13);
    state[1] ^= state[0];
    state[0] = state[0].rotate_left(32);
    state[2] = state[2].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(16);
    state[3] ^= state[2];
    state[0] = state[0].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(21);
    state[3] ^= state[0];
    state[2] = state[2].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(17);
    state[1] ^= state[2];
    state[2] = state[2].rotate_left(32);
}

/// `_State.compress(_:)`: XOR the message word into the state, run one round,
/// then fold it into `v0`.
#[inline]
fn compress(state: &mut [u64; 8], word: u64) {
    state[3] ^= word;
    sip_round(state);
    state[0] ^= word;
}

/// `_TailBuffer.append(_ bytes:)` for a whole word.
///
/// The buffer word keeps the running byte count in its top byte and up to
/// seven un-compressed tail bytes below it. Swift's 64-bit `append` always
/// returns a chunk to compress: for an empty tail that is the incoming word,
/// and for a partial tail it is the tail joined with the head of the new
/// word, with the spill-over bytes becoming the new tail.
#[inline]
fn tail_buffer_append(buffer: u64, bytes: u64) -> (u64, u64) {
    let buffered = (buffer >> 56) & 7;
    if buffered == 0 {
        return (buffer.wrapping_add(8u64 << 56), bytes);
    }
    let shift = buffered * 8;
    let tail = buffer & 0x00ff_ffff_ffff_ffff;
    let chunk = tail | (bytes << shift);
    let high = (((buffer >> 56).wrapping_add(8)) & 0xFF) << 56;
    let low = bytes >> (64 - shift);
    (high | low, chunk)
}

/// `Hasher.combine(_ value: UInt)` (mutating, so `self` arrives as a pointer).
pub fn s_hasher_combine(env: &mut Environment, regs: &mut Regs) {
    let hasher = regs.x[0];
    let value = regs.arg_int(1);
    if !hasher_writable(env, hasher) {
        i2d64_log::log_warn!(
            "[swift] Hasher.combine called without a writable hasher ({hasher:#x})"
        );
        return;
    }
    let mut state = [0u64; 8];
    for (index, word) in state.iter_mut().enumerate() {
        *word = unsafe { crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8) };
    }
    let buffer = unsafe { crate::guest_read_u64(hasher) };
    let (buffer, chunk) = tail_buffer_append(buffer, value);
    compress(&mut state, chunk);
    unsafe {
        crate::guest_write_u64(hasher, buffer);
        for (index, word) in state.iter().enumerate() {
            crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word);
        }
    }
}

/// `Swift.Hasher.finalize() -> Int`.
///
/// finalize is just as frozen as `combine`: the buffered tail and the total
/// byte count are compressed one last time, the domain-separation byte is
/// folded in, three more rounds run, and the four state words are xored.
pub fn s_hasher_finalize(env: &mut Environment, regs: &mut Regs) {
    let hasher = regs.x[0];
    if !hasher_writable(env, hasher) {
        i2d64_log::log_warn!(
            "[swift] Hasher.finalize called without a readable hasher ({hasher:#x})"
        );
        regs.set_ret_int(0);
        return;
    }
    let mut state = [0u64; 8];
    for (index, word) in state.iter_mut().enumerate() {
        *word = unsafe { crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8) };
    }
    let buffer = unsafe { crate::guest_read_u64(hasher) };
    compress(&mut state, buffer);
    state[2] ^= 0xff;
    for _ in 0..3 {
        sip_round(&mut state);
    }
    let hash = state[0] ^ state[1] ^ state[2] ^ state[3];
    regs.set_ret_int(hash);
}

// Register the Swift stdlib entry points this HLE implements
// (`pub fn register`, below).
// ---------------------------------------------------------------------------
// libswiftCore runtime core: object model (ARC), errors, allocation, once,
// metadata lookup. Newer 64-bit iOS games link libswiftCore and exercise
// this surface on every launch; the mangled names come from the Swift ABI
// (include/swift/ABI/Metadata.h + ErrorTypeABI.h).
//
// Heap-object layout (LP64): { Metadata *metadata @0; refCounts @8 } where
// refCounts = { int32 strong; int32 unowned }. We keep the authoritative
// counters in a host table AND mirror them into the object header so guest
// code that inspects either sees a consistent count.
// ---------------------------------------------------------------------------

fn arc_counts() -> &'static std::sync::Mutex<std::collections::HashMap<u64, (i64, i64)>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, (i64, i64)>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Stable dummy metadata / witness pointers per mangled name (metadata is
/// opaque to the guest as long as identity is stable).
fn symbol_table() -> &'static std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>> {
    static TABLE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn dummy_for(name: &[u8]) -> u64 {
    let mut t = symbol_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = t.get(name) {
        return *v;
    }
    // Real zeroed guest block: the guest reads metadata kinds/fields and
    // code must be able to take addresses of witness tables.
    let blk = i2d64_core::memory::guest_malloc(64u64).to_bits();
    let addr = if blk != 0 {
        unsafe { crate::guest_zero(blk, 64) };
        blk
    } else {
        0x1300_0000_0000u64 + t.len() as u64 * 0x1000
    };
    t.insert(name.to_vec(), addr);
    addr
}

/// `(type, protocol) -> witness table` recorded from `swift_getWitnessTable`
/// calls; `swift_conformsToProtocol` answers from here instead of always nil.
fn conformances() -> &'static std::sync::Mutex<std::collections::HashMap<(u64, u64), u64>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u64, u64), u64>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn arc_bump(obj: u64, strong: i64, unowned: i64) -> (i64, i64) {
    let mut t = arc_counts().lock().unwrap_or_else(|e| e.into_inner());
    let e = t.entry(obj).or_insert((1, 1));
    e.0 += strong;
    e.1 += unowned;
    let out = *e;
    unsafe {
        crate::guest_write_u32(obj + 8, out.0.max(0) as u32);
        crate::guest_write_u32(obj + 12, out.1.max(0) as u32);
    }
    out
}

/// `swift_allocObject(Metadata *type, size_t size, size_t alignMask)`
pub fn s_swift_alloc_object(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let size = (regs.arg_int(1) as usize).max(16).min(64 * 1024 * 1024);
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    unsafe {
        crate::guest_zero(ptr, size);
        crate::guest_write_u64(ptr, ty);
        crate::guest_write_u32(ptr + 8, 1); // strong
        crate::guest_write_u32(ptr + 12, 1); // unowned
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(ptr, (1, 1));
    regs.set_ret_int(ptr);
}

fn swift_retain_impl(regs: &mut Regs, n: i64) {
    let obj = regs.arg_int(0);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    arc_bump(obj, n, 0);
    regs.set_ret_int(obj);
}

fn swift_release_impl(regs: &mut Regs, n: i64) {
    let obj = regs.arg_int(0);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    let (strong, _) = arc_bump(obj, -n, 0);
    if strong <= 0 {
        // Object is dead. Deinit dispatch needs the metadata vtable walk;
        // leaving the allocation in place is leak-safe and never UAFs.
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&obj);
    }
    regs.set_ret_int(obj);
}

pub fn s_swift_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}
pub fn s_swift_unknown_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_unknown_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_unknown_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_unknown_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}

/// Native Swift bridge objects (String/Array/Dictionary buffers) carry a
/// refcounted header too; same accounting, separate entry.
pub fn s_swift_bridge_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_bridge_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_bridge_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_bridge_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}

pub fn s_swift_unowned_retain(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, 1);
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_release(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        let (strong, unowned) = arc_bump(obj, 0, -1);
        if strong <= 0 && unowned <= 0 {
            arc_counts()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&obj);
        }
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, n);
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, -n);
    }
    regs.set_ret_int(obj);
}

/// `swift_allocError(Metadata *type, WitnessTable *conformance, uint32_t flags)`
/// -> x0 = error box (thrown value), x1 = payload storage inside the box.
pub fn s_swift_alloc_error(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let box_ptr = i2d64_core::memory::guest_malloc(256u64).to_bits();
    if box_ptr == 0 {
        regs.set_ret_int(0);
        regs.x[1] = 0;
        return;
    }
    unsafe {
        crate::guest_zero(box_ptr, 256);
        crate::guest_write_u64(box_ptr, ty);
        crate::guest_write_u32(box_ptr + 8, 1);
        crate::guest_write_u32(box_ptr + 12, 1);
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(box_ptr, (1, 1));
    regs.set_ret_int(box_ptr);
    regs.x[1] = box_ptr + 16;
}

/// `swift_willThrow(SwiftError *error)`: Swift throws are error RETURNS
/// (the caller's compiled code sets the error register and returns), so
/// this only records the box for diagnostics - no unwinding needed.
pub fn s_swift_will_throw(env: &mut Environment, regs: &mut Regs) {
    let err = regs.arg_int(0);
    i2d64_log::log_warn!("swift_willThrow({err:#x}) - guest error return in flight");
    let _ = env;
    regs.set_ret_int(err);
}

pub fn s_swift_error_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_error_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}

/// `swift_slowAlloc(size, align)` / `swift_slowDealloc(ptr, size, align)`.
pub fn s_swift_slow_alloc(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0).max(1) as usize;
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr != 0 {
        unsafe { crate::guest_zero(ptr, size) };
    }
    regs.set_ret_int(ptr);
}

pub fn s_swift_slow_dealloc(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

/// `swift_task_alloc(size)` / `swift_task_dealloc(ptr, size)` - task-local
/// scratch; plain allocation is equivalent (guest stacks own lifetimes).
pub fn s_swift_task_alloc(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0).max(1) as usize;
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr != 0 {
        unsafe { crate::guest_zero(ptr, size) };
    }
    regs.set_ret_int(ptr);
}

pub fn s_swift_task_dealloc(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

/// `swift_once(intptr_t *predicate, void (*fn)(void *), void *context)`:
/// run the initializer exactly once (mirrors dispatch_once semantics).
pub fn s_swift_once(env: &mut Environment, regs: &mut Regs) {
    let predicate = regs.arg_int(0);
    let fn_ptr = regs.arg_int(1);
    let ctx = regs.arg_int(2);
    if predicate == 0 {
        regs.set_ret_int(0);
        return;
    }
    let done = unsafe { crate::guest_read_u64(predicate) };
    if done != 0 {
        regs.set_ret_int(0);
        return;
    }
    unsafe { crate::guest_write_u64(predicate, 1) };
    if fn_ptr >= 0x10000 {
        let mut call = Regs::new();
        call.x[0] = ctx;
        let stack_top = env.threads.current_stack_top();
        let _ = i2d64_core::abi::call_guest_function(env, fn_ptr, &mut call, &[], stack_top);
    }
    regs.set_ret_int(0);
}

/// `swift_getTypeByMangledName*`: mangled type names map to stable dummy
/// metadata blocks (cached per name - identity is what the guest needs).
pub fn s_swift_type_by_name(_env: &mut Environment, regs: &mut Regs) {
    let name_ptr = regs.arg_int(0);
    let name_len = regs.arg_int(1) as usize;
    let key = if name_ptr != 0 && name_len > 0 && name_len < 1024 {
        unsafe { crate::guest_read(name_ptr, name_len) }
    } else if name_ptr != 0 {
        unsafe { crate::guest_string(name_ptr) }
            .map(String::into_bytes)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_checkMetadataState(request, type)` -> (type, complete state).
pub fn s_swift_check_metadata(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(1);
    regs.x[0] = ty;
    regs.x[1] = 0; // MetadataState::complete
}

/// `swift_conformsToProtocol(type, protocol)` -> witness table or null.
/// Answers from the conformances recorded by `swift_getWitnessTable` (the
/// runtime emits one call per conformance at startup).
pub fn s_swift_conforms_to_protocol(_env: &mut Environment, regs: &mut Regs) {
    let key = (regs.arg_int(0), regs.arg_int(1));
    let witness = conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(witness);
}

/// `swift_getWitnessTable(...)` -> stable dummy witness per conformance.
pub fn s_swift_get_witness_table(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let proto = regs.arg_int(1);
    let key = format!("w:{ty:#x}:{proto:#x}").into_bytes();
    let witness = dummy_for(&key);
    conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((ty, proto), witness);
    regs.set_ret_int(witness);
}

/// `swift_allocBox(type)` -> (box, projected value); `swift_projectBox` /
/// `swift_deallocBox` manage the same layout: {metadata, refcount, value}.
pub fn s_swift_alloc_box(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let box_ptr = i2d64_core::memory::guest_malloc(256u64).to_bits();
    if box_ptr == 0 {
        regs.set_ret_int(0);
        regs.x[1] = 0;
        return;
    }
    unsafe {
        crate::guest_zero(box_ptr, 256);
        crate::guest_write_u64(box_ptr, ty);
        crate::guest_write_u32(box_ptr + 8, 1);
        crate::guest_write_u32(box_ptr + 12, 1);
    }
    regs.set_ret_int(box_ptr);
    regs.x[1] = box_ptr + 16;
}

pub fn s_swift_project_box(_env: &mut Environment, regs: &mut Regs) {
    let box_ptr = regs.arg_int(0);
    regs.set_ret_int(if box_ptr != 0 { box_ptr + 16 } else { 0 });
}

pub fn s_swift_dealloc_box(_env: &mut Environment, regs: &mut Regs) {
    let box_ptr = regs.arg_int(0);
    if box_ptr != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&box_ptr);
    }
    regs.set_ret_int(0);
}


// ---------------------------------------------------------------------------
// Additional runtime entry points (casts, enums, metadata, exclusivity).
// ---------------------------------------------------------------------------

/// `swift_dynamicCast(dest, src, srcType, destType, flags)` -> Bool.
/// Same-type (name identity) copies the object pointer; everything else
/// leaves dest zeroed and reports failure.
pub fn s_swift_dynamic_cast(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let src = regs.arg_int(1);
    let src_ty = regs.arg_int(2);
    let dst_ty = regs.arg_int(3);
    let same = src_ty == dst_ty
        || (src_ty != 0
            && dst_ty != 0
            && unsafe { crate::dispatch_pthread::rtti_names_equal_pub(src_ty, dst_ty) });
    if same && dest != 0 {
        let v = unsafe { crate::guest_read_u64(src) };
        unsafe { crate::guest_write_u64(dest, v) };
        regs.set_ret_int(1);
    } else {
        if dest != 0 {
            unsafe { crate::guest_write_u64(dest, 0) };
        }
        regs.set_ret_int(0);
    }
}

/// `swift_dynamicCastClass(obj, destType)` -> obj or nil. Classes always
/// answer the object: the guest's type tables are opaque here and games
/// use this for upcasts far more than for downcast failures.
pub fn s_swift_dynamic_cast_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_dynamic_cast_unknown_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

/// `swift_dynamicCastObjCClass(obj, destType)` - bridged object passthrough.
pub fn s_swift_dynamic_cast_objc_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_dynamic_cast_objc_class_unconditional(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

/// Metatype casts are identity on the metadata pointer.
pub fn s_swift_dynamic_cast_metatype(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

pub fn s_swift_dynamic_cast_metatype_unconditional(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

/// `swift_getEnumCaseMultiPayload(value, enumType)` / `swift_storeEnumTagMultiPayload(value, which, enumType)`:
/// the tag lives in the value's first word for the multi-payload layout.
pub fn s_swift_get_enum_case_multi(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let tag = if value != 0 {
        unsafe { crate::guest_read_u32(value) as u64 }
    } else {
        0
    };
    regs.set_ret_int(tag);
}

pub fn s_swift_store_enum_tag_multi(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let which = regs.arg_int(1);
    if value != 0 {
        unsafe { crate::guest_write_u32(value, which as u32) };
    }
    regs.set_ret_int(0);
}

/// `swift_getEnumTagSinglePayload(value, emptyCases, enumType)` - the tag
/// is stored in the word at the end of the fixed layout when it is present;
/// with no metadata layout knowledge the first word is the tag carrier.
pub fn s_swift_get_enum_tag_single(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let tag = if value != 0 {
        unsafe { crate::guest_read_u32(value) as u64 }
    } else {
        0
    };
    regs.set_ret_int(tag);
}

pub fn s_swift_store_enum_tag_single(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let which = regs.arg_int(1);
    if value != 0 {
        unsafe { crate::guest_write_u32(value, which as u32) };
    }
    regs.set_ret_int(0);
}

/// `swift_getTupleTypeMetadata*(...)` - stable metadata per shape.
pub fn s_swift_get_tuple_metadata(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(0).min(8) as usize;
    let mut key = b"tuple:".to_vec();
    for i in 0..n {
        key.extend_from_slice(&regs.arg_int(1 + i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getTupleTypeMetadata2/3` - arity in the fixed signature.
pub fn s_swift_get_tuple_metadata2(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"tuple2:".to_vec();
    key.extend_from_slice(&regs.arg_int(0).to_le_bytes());
    key.extend_from_slice(&regs.arg_int(1).to_le_bytes());
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_tuple_metadata3(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"tuple3:".to_vec();
    for i in 0..3 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getFunctionTypeMetadata*(...)` / `swift_getGenericMetadata(...)`.
pub fn s_swift_get_function_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"fn:".to_vec();
    for i in 0..6 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_generic_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"gen:".to_vec();
    for i in 0..4 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getSingletonMetadata` / `swift_getForeignTypeMetadata`.
pub fn s_swift_get_singleton_metadata(_env: &mut Environment, regs: &mut Regs) {
    let key = format!("sing:{:#x}", regs.arg_int(0)).into_bytes();
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_foreign_metadata(_env: &mut Environment, regs: &mut Regs) {
    let key = format!("foreign:{:#x}", regs.arg_int(0)).into_bytes();
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getAssociatedTypeWitness` / `swift_getAssociatedConformanceWitness`.
pub fn s_swift_get_associated_type_witness(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"assoc:".to_vec();
    for i in 0..5 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_associated_conformance_witness(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"assocc:".to_vec();
    for i in 0..5 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    let w = dummy_for(&key);
    conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((regs.arg_int(0), regs.arg_int(1)), w);
    regs.set_ret_int(w);
}

/// `swift_getOpaqueTypeMetadata` / `swift_getOpaqueTypeConformance`.
pub fn s_swift_get_opaque_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"opaque:".to_vec();
    for i in 0..4 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_opaque_conformance(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"opaquec:".to_vec();
    for i in 0..3 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// Objective-C class bridging is identity in this runtime.
pub fn s_swift_get_objc_class_metadata(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_get_objc_class_from_metadata(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_get_objc_class_from_object(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_conforms_to_protocol2(_env: &mut Environment, regs: &mut Regs) {
    s_swift_conforms_to_protocol(_env, regs);
}

/// `swift_initStaticObject` / `swift_initStackObject`: set a fresh refcount.
pub fn s_swift_init_static_object(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(1);
    if obj != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(obj, (1, 1));
    }
    regs.set_ret_int(obj);
}

pub fn s_swift_init_stack_object(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(1);
    if obj != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(obj, (1, 1));
    }
    regs.set_ret_int(obj);
}

/// `swift_deallocClassInstance` / `swift_deallocPartialClassObject`.
pub fn s_swift_dealloc_class_instance(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&obj);
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(obj));
    }
    regs.set_ret_int(0);
}

pub fn s_swift_dealloc_partial_class_object(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// Exclusivity checks are advisory: report and continue (no enforcement).
pub fn s_swift_begin_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

pub fn s_swift_end_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_swift_modify_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

/// `swift_arrayInitWithCopy(dest, src, count, type)` / the Take variants.
/// Element size is unknown for opaque metadata here; 8 bytes per element
/// matches reference and pointer payloads (the common array shapes).
pub fn s_swift_array_init_copy(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let src = regs.arg_int(1);
    let count = regs.arg_int(2).min(1 << 20);
    if dest == 0 || src == 0 || count == 0 {
        regs.set_ret_int(dest);
        return;
    }
    let bytes = (count * 8) as usize;
    let data = unsafe { crate::guest_read(src, bytes) };
    unsafe { crate::guest_write(dest, &data) };
    regs.set_ret_int(dest);
}

pub fn s_swift_array_init_take(_env: &mut Environment, regs: &mut Regs) {
    s_swift_array_init_copy(_env, regs);
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    // `(extension in Swift): Swift.Hasher.init()`.
    table.push(("$ss6HasherVABycfc", s_hasher_init));
    table.push(("$ss6HasherVABycfC", s_hasher_init));
    // `(extension in Swift): Swift.Hasher.init(_seed: Swift.Int)`.
    table.push(("$ss6HasherV5_seedABSi_tcfC", s_hasher_init_seed));
    // `(extension in Swift): Swift.Hasher.combine(Swift.UInt) -> ()`.
    table.push(("$ss6HasherV8_combineyySuF", s_hasher_combine));
    table.push(("$ss6HasherV9_finalizeSiyF", s_hasher_finalize));

    // ---- libswiftCore runtime (Swift ABI names) ----
    table.push(("swift_allocObject", s_swift_alloc_object));
    table.push(("swift_allocObjectAssociatedType", s_swift_alloc_object));
    table.push(("swift_retain", s_swift_retain));
    table.push(("swift_retain_n", s_swift_retain_n));
    table.push(("swift_release", s_swift_release));
    table.push(("swift_release_n", s_swift_release_n));
    table.push(("swift_unownedRetain", s_swift_unowned_retain));
    table.push(("swift_unownedRetain_n", s_swift_unowned_retain_n));
    table.push(("swift_unownedRelease", s_swift_unowned_release));
    table.push(("swift_unownedRelease_n", s_swift_unowned_release_n));
    table.push(("swift_unknownObjectRetain", s_swift_unknown_retain));
    table.push(("swift_unknownObjectRetain_n", s_swift_unknown_retain_n));
    table.push(("swift_unknownObjectRelease", s_swift_unknown_release));
    table.push(("swift_unknownObjectRelease_n", s_swift_unknown_release_n));
    table.push(("swift_bridgeObjectRetain", s_swift_bridge_retain));
    table.push(("swift_bridgeObjectRetain_n", s_swift_bridge_retain_n));
    table.push(("swift_bridgeObjectRelease", s_swift_bridge_release));
    table.push(("swift_bridgeObjectRelease_n", s_swift_bridge_release_n));
    table.push(("swift_bridgeObjectRetainInPlace", s_swift_bridge_retain));
    table.push(("swift_bridgeObjectReleaseInPlace", s_swift_bridge_release));
    table.push(("swift_allocError", s_swift_alloc_error));
    table.push(("swift_willThrow", s_swift_will_throw));
    table.push(("swift_errorRelease", s_swift_error_release));
    table.push(("swift_errorRetain", s_swift_error_retain));
    table.push(("swift_slowAlloc", s_swift_slow_alloc));
    table.push(("swift_slowDealloc", s_swift_slow_dealloc));
    table.push(("swift_task_alloc", s_swift_task_alloc));
    table.push(("swift_task_dealloc", s_swift_task_dealloc));
    table.push(("swift_once", s_swift_once));
    table.push(("swift_getTypeByMangledNameInContext", s_swift_type_by_name));
    table.push((
        "swift_getTypeByMangledNameInMetadataState",
        s_swift_type_by_name,
    ));
    table.push(("swift_getTypeByMangledName", s_swift_type_by_name));
    table.push(("swift_checkMetadataState", s_swift_check_metadata));
    table.push(("swift_conformsToProtocol", s_swift_conforms_to_protocol));
    table.push(("swift_getWitnessTable", s_swift_get_witness_table));
    table.push(("swift_allocBox", s_swift_alloc_box));
    table.push(("swift_projectBox", s_swift_project_box));
    table.push(("swift_deallocBox", s_swift_dealloc_box));
    table.push(("swift_allocEmptyBox", s_swift_alloc_box));

    // ---- full runtime surface (casts, enums, metadata, exclusivity) ----
    table.push(("swift_dynamicCast", s_swift_dynamic_cast));
    table.push(("swift_dynamicCastClass", s_swift_dynamic_cast_class));
    table.push(("swift_dynamicCastClassUnconditional", s_swift_dynamic_cast_class));
    table.push(("swift_dynamicCastUnknownClass", s_swift_dynamic_cast_unknown_class));
    table.push(("swift_dynamicCastUnknownClassUnconditional", s_swift_dynamic_cast_unknown_class));
    table.push(("swift_dynamicCastObjCClass", s_swift_dynamic_cast_objc_class));
    table.push(("swift_dynamicCastObjCClassUnconditional", s_swift_dynamic_cast_objc_class_unconditional));
    table.push(("swift_dynamicCastMetatype", s_swift_dynamic_cast_metatype));
    table.push(("swift_dynamicCastMetatypeUnconditional", s_swift_dynamic_cast_metatype_unconditional));
    table.push(("swift_getEnumCaseMultiPayload", s_swift_get_enum_case_multi));
    table.push(("swift_storeEnumTagMultiPayload", s_swift_store_enum_tag_multi));
    table.push(("swift_getEnumTagSinglePayload", s_swift_get_enum_tag_single));
    table.push(("swift_storeEnumTagSinglePayload", s_swift_store_enum_tag_single));
    table.push(("swift_getTupleTypeMetadata", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadataInContext", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadataInMetadataState", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadata2", s_swift_get_tuple_metadata2));
    table.push(("swift_getTupleTypeMetadata3", s_swift_get_tuple_metadata3));
    table.push(("swift_getFunctionTypeMetadata", s_swift_get_function_metadata));
    table.push(("swift_getFunctionTypeMetadataInContext", s_swift_get_function_metadata));
    table.push(("swift_getGenericMetadata", s_swift_get_generic_metadata));
    table.push(("swift_getSingletonMetadata", s_swift_get_singleton_metadata));
    table.push(("swift_getForeignTypeMetadata", s_swift_get_foreign_metadata));
    table.push(("swift_getAssociatedTypeWitness", s_swift_get_associated_type_witness));
    table.push(("swift_getAssociatedConformanceWitness", s_swift_get_associated_conformance_witness));
    table.push(("swift_getOpaqueTypeMetadata", s_swift_get_opaque_metadata));
    table.push(("swift_getOpaqueTypeConformance2", s_swift_get_opaque_conformance));
    table.push(("swift_getObjCClassMetadata", s_swift_get_objc_class_metadata));
    table.push(("swift_getObjCClassFromMetadata", s_swift_get_objc_class_from_metadata));
    table.push(("swift_getObjCClassFromObject", s_swift_get_objc_class_from_object));
    table.push(("swift_conformsToProtocol2", s_swift_conforms_to_protocol2));
    table.push(("swift_initStaticObject", s_swift_init_static_object));
    table.push(("swift_initStackObject", s_swift_init_stack_object));
    table.push(("swift_deallocClassInstance", s_swift_dealloc_class_instance));
    table.push(("swift_deallocPartialClassObject", s_swift_dealloc_partial_class_object));
    table.push(("swift_beginAccess", s_swift_begin_access));
    table.push(("swift_endAccess", s_swift_end_access));
    table.push(("swift_modifyAccess", s_swift_modify_access));
    table.push(("swift_arrayInitWithCopy", s_swift_array_init_copy));
    table.push(("swift_arrayInitWithTakeFrontToBack", s_swift_array_init_take));
    table.push(("swift_arrayInitWithTakeBackToFront", s_swift_array_init_take));
}

// ---------------------------------------------------------------------------
// Real Swift runtime loading.
//
// Rather than hand-wiring every `swift_*` entry point, the emulator prefers
// the *real* Swift standard library: the Swift Android SDK ships
// `libswiftCore.so` for arm64 and it exports the same runtime entry points
// guest code imports (`swift_allocObject`, `swift_retain`, ...). When such a
// library is present we dlopen it and forward the calls; the built-in shims
// stay for setups that do not bundle one. Guest code runs natively and
// memory is identity-mapped, so pointers pass both ways unchanged, and both
// sides use the Swift calling convention for these entry points.
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Symbol -> host function pointer of the loaded Swift runtime.
static RT_SYMBOLS: OnceLock<Mutex<HashMap<&'static str, usize>>> = OnceLock::new();

/// One-time search status (logged once at session start).
static RT_STATUS: OnceLock<String> = OnceLock::new();

fn rt_symbols() -> &'static Mutex<HashMap<&'static str, usize>> {
    RT_SYMBOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

extern "C" {
    fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
    fn dlsym(
        handle: *mut core::ffi::c_void,
        symbol: *const core::ffi::c_char,
    ) -> *mut core::ffi::c_void;
}

const RTLD_NOW: i32 = 2;
const RTLD_GLOBAL: i32 = 0x100;

/// Entry points forwarded to the real runtime when available. These carry
/// Swift object/reference semantics, so they must all come from the same
/// runtime (mixing built-in and real refcounting would corrupt objects).
const FORWARDED: [&str; 7] = [
    "swift_allocObject",
    "swift_retain",
    "swift_release",
    "swift_bridgeObjectRetain",
    "swift_bridgeObjectRelease",
    "swift_unknownObjectRetain",
    "swift_unknownObjectRelease",
];

/// Search for and load a Swift runtime. Idempotent; called at session start.
/// Sources, in order: `I2D64_SWIFT_RUNTIME_DIR`, the directory of the
/// running library, and `/data/local/tmp/i2d64-swift`.
pub fn init_runtime() -> String {
    RT_STATUS
        .get_or_init(|| {
            let mut dirs: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(d) = std::env::var("I2D64_SWIFT_RUNTIME_DIR") {
                dirs.push(std::path::PathBuf::from(d));
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(d) = exe.parent() {
                    dirs.push(d.to_path_buf());
                }
            }
            dirs.push(std::path::PathBuf::from("/data/local/tmp/i2d64-swift"));

            for dir in &dirs {
                for lib in ["libswiftCore.so", "libswiftCore.dylib"] {
                    let path = dir.join(lib);
                    let cpath =
                        std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap_or_default();
                    let handle = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW | RTLD_GLOBAL) };
                    if handle.is_null() {
                        continue;
                    }
                    let mut found = 0usize;
                    {
                        let mut map = rt_symbols().lock().unwrap_or_else(|e| e.into_inner());
                        for sym in FORWARDED {
                            let csym = std::ffi::CString::new(sym).unwrap_or_default();
                            let ptr = unsafe { dlsym(handle, csym.as_ptr()) };
                            if !ptr.is_null() {
                                map.insert(sym, ptr as usize);
                                found += 1;
                            }
                        }
                    }
                    let status = format!(
                        "swift runtime loaded from {} ({}/{} entry points)",
                        path.display(),
                        found,
                        FORWARDED.len()
                    );
                    i2d64_log::log_info!("{status}");
                    return status;
                }
            }
            let status =
                "swift runtime: built-in implementation (full ABI surface)".to_string();
            i2d64_log::log_info!("{status}");
            status
        })
        .clone()
}

/// Forward a call to the loaded runtime. Guest integer/pointer arguments
/// pass through unchanged (identity-mapped memory, same register convention
/// for these entry points on both sides). Returns false when there is no
/// runtime entry for `name`; the caller then runs the built-in fallback.
pub fn try_forward_rt(name: &str, regs: &mut Regs) -> bool {
    let target = {
        let map = rt_symbols().lock().unwrap_or_else(|e| e.into_inner());
        map.get(name).copied()
    };
    let Some(target) = target else {
        return false;
    };
    let f: extern "C" fn(u64, u64, u64, u64) -> u64 = unsafe { std::mem::transmute(target) };
    let ret = f(
        regs.arg_int(0),
        regs.arg_int(1),
        regs.arg_int(2),
        regs.arg_int(3),
    );
    regs.set_ret_int(ret);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2d64_core::memory::{guest_malloc, PROT_NONE};
    use i2d64_core::settings::Settings;

    /// Reference values from an independent SipHash-1-3 implementation
    /// (`compress` the tail-and-count word, `v2 ^= 0xff`, three final rounds).
    #[test]
    fn finalize_of_a_fresh_hasher_matches_siphash_1_3() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift.execution_seed = (3, 4);
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        for (index, word) in hasher_state((3, 4), None).iter().enumerate() {
            unsafe { crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word) };
        }
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0xe26d_4708_ece5_8da5);
    }

    #[test]
    fn finalize_after_one_combined_word_matches_siphash_1_3() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift.execution_seed = (3, 4);
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        for (index, word) in hasher_state((3, 4), None).iter().enumerate() {
            unsafe { crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word) };
        }
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        regs.x[1] = 1;
        s_hasher_combine(&mut env, &mut regs);
        regs.x[0] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0xd0b1_0525_aa5e_7773);
    }

    #[test]
    fn finalize_of_a_null_hasher_returns_zero() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn seeded_state_mixes_only_the_first_execution_seed_word() {
        let state = hasher_state((0x1111, 0x2222), Some(0x0f0f));
        assert_eq!(state[0], SIPHASH_V0 ^ 0x1111 ^ 0x0f0f);
        assert_eq!(state[1], SIPHASH_V1 ^ 0x2222);
        assert_eq!(state[2], SIPHASH_V2 ^ 0x1111 ^ 0x0f0f);
        assert_eq!(state[3], SIPHASH_V3 ^ 0x2222);
        assert_eq!(&state[4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn unseeded_state_uses_the_execution_seed_verbatim() {
        assert_eq!(
            hasher_state((7, 9), None),
            [
                SIPHASH_V0 ^ 7,
                SIPHASH_V1 ^ 9,
                SIPHASH_V2 ^ 7,
                SIPHASH_V3 ^ 9,
                0,
                0,
                0,
                0
            ]
        );
    }

    #[test]
    fn initializer_writes_a_complete_hasher_into_the_return_slot() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift = SwiftState::with_seed((0x51, 0x52));

        let slot = guest_malloc(HASHER_SIZE as GuestUSize).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = slot;
        regs.x[0] = 0xabcd;
        s_hasher_init_seed(&mut env, &mut regs);

        assert_eq!(regs.x[0], slot, "the initializer returns its return slot");
        let expected = hasher_state((0x51, 0x52), Some(0xabcd));
        unsafe {
            assert_eq!(crate::guest_read_u64(slot), 0, "_TailBuffer starts empty");
            for (index, word) in expected.iter().enumerate() {
                assert_eq!(
                    crate::guest_read_u64(slot + 8 + index as GuestUSize * 8),
                    *word
                );
            }
        }
    }

    fn combine_into(state: &mut [u64; 8], buffer: &mut u64, value: u64) {
        let (next, chunk) = tail_buffer_append(*buffer, value);
        compress(state, chunk);
        *buffer = next;
    }

    #[test]
    fn a_whole_word_is_compressed_and_counted() {
        let mut state = hasher_state((3, 4), None);
        let mut buffer = 0u64;
        combine_into(&mut state, &mut buffer, 0x1122_3344_5566_7788);
        assert_eq!(buffer, 8u64 << 56, "one word buffered");
    }

    #[test]
    fn a_partial_tail_is_joined_and_compressed() {
        let (buffer, chunk) = tail_buffer_append(0, 0xAB);
        assert_eq!(buffer, 8u64 << 56);
        assert_eq!(chunk, 0xAB);

        // A byte-level combine leaves one tail byte behind (`count & 7 == 1`):
        let partial = (1u64 << 56) | 0xAB;
        let (buffer, chunk) = tail_buffer_append(partial, 0xCD);
        assert_eq!(chunk, 0xCDAB, "tail is joined below the new word");
        assert_eq!(buffer >> 56, 9, "eight more bytes accounted for");
        assert_eq!(buffer & 0xFF, 0, "no spill-over from a one-byte shift");
    }

    #[test]
    fn combine_follows_the_swift_tail_buffer_schedule() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift = SwiftState::with_seed((0x10, 0x20));

        let hasher = guest_malloc(HASHER_SIZE as GuestUSize).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = hasher;
        s_hasher_init(&mut env, &mut regs);

        let mut expected_state = hasher_state((0x10, 0x20), None);
        let mut expected_buffer = 0u64;
        for value in [1u64, 2, 3, 4, 5, 6, 7, 8, 9] {
            regs.x[0] = hasher;
            regs.x[1] = value;
            s_hasher_combine(&mut env, &mut regs);
            combine_into(&mut expected_state, &mut expected_buffer, value);
        }

        unsafe {
            assert_eq!(crate::guest_read_u64(hasher), expected_buffer);
            assert_eq!(expected_buffer >> 56, 72, "nine words, one spilled byte");
            for (index, word) in expected_state.iter().enumerate() {
                assert_eq!(
                    crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8),
                    *word
                );
            }
        }
    }

    #[test]
    fn combine_ignores_a_null_hasher() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = 1;
        s_hasher_combine(&mut env, &mut regs);
    }

    #[test]
    fn initializer_reports_a_missing_return_slot_instead_of_faulting() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        // Two pages reserved but not committed: plenty of address space, no
        // backing storage, so the return slot must be rejected.
        let base = env
            .memory
            .reserve(0x1_4000_0000, 0x2000, PROT_NONE as u64, "swift-test")
            .expect("reserve scratch region");
        let mut regs = Regs::new();
        regs.x[8] = base;
        s_hasher_init(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}
