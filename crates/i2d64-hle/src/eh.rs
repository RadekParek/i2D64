//! Real C++ exception forwarding.
//!
//! Guest `throw`/`catch` pairs are guest-internal control flow: the guest's
//! own `__cxa_throw` lands in our HLE (it is an imported symbol), and the
//! old handler stopped the whole session - so EVERY game that recovers from
//! a parse error with a C++ exception died at the first `throw`. The fix is
//! to use the host's real libc++abi: guest frames are native ARM64 frames
//! with real DWARF, so once each image's `__eh_frame` is registered with
//! the unwinder the host machinery can walk guest frames and land in the
//! guest's own `catch` blocks. When the host pieces are unavailable we keep
//! the old fatal behavior - never worse than before.

use std::sync::OnceLock;

/// Signatures of the libc++abi entry points we forward to.
pub struct HostEh {
    pub allocate_exception: unsafe extern "C" fn(u64) -> *mut u8,
    pub free_exception: unsafe extern "C" fn(*mut u8),
    pub throw: unsafe extern "C" fn(*mut u8, *mut u8, usize),
    pub begin_catch: unsafe extern "C" fn(*mut u8) -> *mut u8,
    pub end_catch: unsafe extern "C" fn(),
    pub rethrow: unsafe extern "C" fn(),
    pub current_exception: unsafe extern "C" fn() -> *mut u8,
    pub get_exception_ptr: unsafe extern "C" fn(*mut u8) -> *mut u8,
    /// `__gxx_personality_v0` - the C++ unwinder's personality routine;
    /// without it landing pads can never match.
    pub personality: unsafe extern "C" fn(i32, i32, u64, *mut u8, *mut u8) -> i32,
    /// GCC-compat eh_frame registration (whole blob per call).
    pub register_frame: Option<unsafe extern "C" fn(*const u8)>,
}

static HOST_EH: OnceLock<Option<HostEh>> = OnceLock::new();

/// Resolve the host EH machinery once (RTLD_DEFAULT first, then the NDK
/// C++ runtime explicitly). `None` = keep the legacy fatal behavior.
pub fn host_eh() -> Option<&'static HostEh> {
    HOST_EH.get_or_init(|| unsafe { resolve() }).as_ref()
}

unsafe fn resolve() -> Option<HostEh> {
    extern "C" {
        fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
        fn dlsym(handle: *mut core::ffi::c_void, sym: *const core::ffi::c_char)
            -> *mut core::ffi::c_void;
    }
    const RTLD_NOW: i32 = 2;
    const RTLD_DEFAULT: *mut core::ffi::c_void = std::ptr::null_mut::<core::ffi::c_void>();

    let lookup = |name: &str| -> *mut core::ffi::c_void {
        let cname = std::ffi::CString::new(name).ok();
        let Some(cname) = cname else {
            return std::ptr::null_mut();
        };
        let p = dlsym(RTLD_DEFAULT, cname.as_ptr());
        if !p.is_null() {
            return p;
        }
        for lib in ["libc++_shared.so", "libc++abi.so", "libc++.so"] {
            if let Ok(clib) = std::ffi::CString::new(lib) {
                let h = dlopen(clib.as_ptr(), RTLD_NOW);
                if !h.is_null() {
                    let p = dlsym(h, cname.as_ptr());
                    if !p.is_null() {
                        return p;
                    }
                }
            }
        }
        std::ptr::null_mut()
    };

    let sym = |name: &str| -> usize { lookup(name) as usize };

    let eh = HostEh {
        allocate_exception: std::mem::transmute(sym("__cxa_allocate_exception")),
        free_exception: std::mem::transmute(sym("__cxa_free_exception")),
        throw: std::mem::transmute(sym("__cxa_throw")),
        begin_catch: std::mem::transmute(sym("__cxa_begin_catch")),
        end_catch: std::mem::transmute(sym("__cxa_end_catch")),
        rethrow: std::mem::transmute(sym("__cxa_rethrow")),
        current_exception: std::mem::transmute(sym("__cxa_current_exception")),
        get_exception_ptr: std::mem::transmute(sym("__cxa_get_exception_ptr")),
        personality: std::mem::transmute(sym("__gxx_personality_v0")),
        register_frame: if sym("__register_frame") != 0 {
            Some(std::mem::transmute(sym("__register_frame")))
        } else {
            None
        },
    };
    // Critical set: throw + personality + the catch pair. Without these we
    // cannot promise anything and the old fatal path is strictly safer.
    if (eh.throw as usize) == 0
        || (eh.personality as usize) == 0
        || (eh.begin_catch as usize) == 0
        || (eh.allocate_exception as usize) == 0
    {
        i2d64_log::log_warn!(
            "EH forwarding unavailable (host libc++abi not found); guest C++ exceptions stay fatal"
        );
        return None;
    }
    i2d64_log::log_info!(
        "EH forwarding active: guest C++ exceptions unwind to guest catch blocks (frame registration: {})",
        if eh.register_frame.is_some() { "yes" } else { "no" }
    );
    Some(eh)
}

/// Register a guest image's `__eh_frame` blob with the host unwinder so
/// its frames can be walked during exception unwinding.
///
/// Two hard constraints shape this function:
///
/// 1. **The blob must stay at its live address.** DWARF FDE pointer
///    fields (initial location, LSDA) use PC-relative encodings that are
///    decoded against the field's own address - copying the section
///    (an earlier approach) silently retargets every landing pad into
///    heap garbage.
/// 2. **The host parser scans until a zero-length terminator entry**,
///    which Mach-O `__eh_frame` sections are NOT required to carry. An
///    unterminated section makes the parser register bogus FDEs built
///    from whatever bytes follow the section (ABSW2's JSON ParseError
///    landed in unmapped memory exactly this way; MC 1.17's worker
///    threads lost their `web::http` catches the same way).
///
/// So: validate the section with a bounded walk; when it already
/// terminates, register it in place untouched; when it does not,
/// temporarily zero the 4 bytes at the section end (saved and restored)
/// around the registration call so the scan stops exactly at the
/// boundary. Registration parses eagerly and keeps pointers into the
/// original blob, so restoring the bytes afterwards is safe.
pub fn register_eh_frame(eh_frame_runtime_addr: u64, eh_frame_size: u64) {
    if eh_frame_runtime_addr < 0x10000
        || eh_frame_size == 0
        || eh_frame_size > 64 * 1024 * 1024
    {
        return;
    }
    let Some(eh) = host_eh() else { return };
    let Some(reg) = eh.register_frame else { return };
    let (addr, size) = (eh_frame_runtime_addr, eh_frame_size);
    match eh_frame_walk(addr, size) {
        EhWalk::Terminated => unsafe { reg(addr as *const u8) },
        EhWalk::Unterminated => terminate_and_register(addr, size, reg),
        EhWalk::Malformed => {
            i2d64_log::log_warn!(
                "eh_frame at {addr:#x} ({size} bytes) has malformed entries; skipping registration"
            );
        }
    }
}

/// Result of the bounded section walk.
enum EhWalk {
    /// A zero-length terminator entry exists inside the section.
    Terminated,
    /// Entries exactly cover the section but no terminator follows.
    Unterminated,
    /// An entry is truncated or runs past the section end.
    Malformed,
}

/// Walk the CIE/FDE entries of `[addr, addr+size)` without reading past
/// the section. Mirrors the DWARF entry format: a 4-byte length (with
/// `0xffffffff` meaning a 64-bit extended length follows), the payload,
/// and a zero length marking the terminator.
fn eh_frame_walk(addr: u64, size: u64) -> EhWalk {
    let end = addr + size;
    let mut p = addr;
    while p < end {
        if end - p < 4 {
            return EhWalk::Malformed;
        }
        // SAFETY: the section is guest memory mapped readable; the walk
        // never leaves [addr, end).
        let len32 = unsafe { std::ptr::read_unaligned(p as *const u32) };
        if len32 == 0 {
            return EhWalk::Terminated;
        }
        let entry_len = if len32 == 0xffff_ffff {
            if end - p < 12 {
                return EhWalk::Malformed;
            }
            let len64 = unsafe { std::ptr::read_unaligned((p + 4) as *const u64) };
            12u64.saturating_add(len64)
        } else {
            4u64 + len32 as u64
        };
        // An entry is at least a CIE/FDE header; the whole entry must fit
        // in the remaining section (`end - p` is valid: the loop guard
        // guarantees at least 4 bytes remain when we get here).
        if entry_len < 8 || entry_len > end - p {
            return EhWalk::Malformed;
        }
        p += entry_len;
        if p > end {
            return EhWalk::Malformed;
        }
    }
    EhWalk::Unterminated
}

/// Read the protection bits of the page containing `addr` from
/// `/proc/self/maps` (0 = unknown).
fn page_prot(addr: u64) -> i32 {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return 0;
    };
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(prot) = parts.next() else { continue };
        let Some((lo, hi)) = range.split_once('-') else {
            continue;
        };
        let (Ok(lo), Ok(hi)) = (u64::from_str_radix(lo, 16), u64::from_str_radix(hi, 16))
        else {
            continue;
        };
        if addr >= lo && addr < hi {
            let mut bits = 0;
            let b = prot.as_bytes();
            if b.first() == Some(&b'r') {
                bits |= 0x1;
            }
            if b.get(1) == Some(&b'w') {
                bits |= 0x2;
            }
            if b.get(2) == Some(&b'x') {
                bits |= 0x4;
            }
            return bits;
        }
    }
    0
}

/// Unterminated section: register in place with a temporarily installed
/// terminator entry at `addr+size` (saved and restored).
fn terminate_and_register(
    addr: u64,
    size: u64,
    reg: unsafe extern "C" fn(*const u8),
) {
    let end = addr + size;
    let page = end & !0xfff;
    let prot = page_prot(end);
    if prot == 0 {
        i2d64_log::log_warn!(
            "eh_frame at {addr:#x}: cannot locate the page after the section; skipping registration"
        );
        return;
    }
    let need_mprotect = prot & 0x2 == 0;
    if need_mprotect {
        // SAFETY: single anonymous page of our own process; made
        // writable around a 4-byte save/restore below.
        let rc = unsafe {
            mprotect(
                page as *mut std::ffi::c_void,
                ((end + 4) - page) as usize,
                0x1 | 0x2,
            )
        };
        if rc != 0 {
            i2d64_log::log_warn!(
                "eh_frame at {addr:#x}: mprotect failed; skipping registration"
            );
            return;
        }
    }
    // SAFETY: [end, end+4) lies in the (now) writable page - page_prot
    // resolved it and mprotect covered it. Save, zero, register
    // (which parses eagerly until the terminator), restore.
    unsafe {
        let slot = end as *mut u32;
        let saved = std::ptr::read_volatile(slot);
        std::ptr::write_volatile(slot, 0);
        reg(addr as *const u8);
        std::ptr::write_volatile(slot, saved);
    }
    if need_mprotect {
        // SAFETY: restoring the original protection bits.
        unsafe {
            mprotect(page as *mut std::ffi::c_void, ((end + 4) - page) as usize, prot);
        }
    }
}

// The `mprotect` syscall (same extern as the memory manager).
#[cfg(unix)]
unsafe extern "C" {
    fn mprotect(addr: *mut std::ffi::c_void, len: usize, prot: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_accepts_terminated_section() {
        // CIE-like entry (len 16) then a zero terminator.
        let mut blob = [0u8; 32];
        blob[0..4].copy_from_slice(&16u32.to_le_bytes());
        blob[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob.as_ptr() as u64, 24),
            EhWalk::Terminated
        ));
    }

    #[test]
    fn walk_reports_unterminated_exact_cover() {
        // Two entries covering exactly 32 bytes, no terminator.
        let mut blob = [0u8; 32];
        blob[0..4].copy_from_slice(&12u32.to_le_bytes());
        blob[16..20].copy_from_slice(&12u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob.as_ptr() as u64, 32),
            EhWalk::Unterminated
        ));
    }

    #[test]
    fn walk_rejects_truncated_and_oversized() {
        // Entry length runs past the section end.
        let mut blob = [0u8; 16];
        blob[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob.as_ptr() as u64, 16),
            EhWalk::Malformed
        ));
        // One 9-byte entry leaves a 1-byte tail - too small for any
        // entry header, so the section is malformed (not clean cover).
        let mut blob2 = [0u8; 10];
        blob2[0..4].copy_from_slice(&5u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob2.as_ptr() as u64, 10),
            EhWalk::Malformed
        ));
    }

    #[test]
    fn walk_accepts_64bit_extended_length() {
        let mut blob = [0u8; 40];
        blob[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        blob[4..12].copy_from_slice(&24u64.to_le_bytes()); // 12 + 24 = 36
        blob[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob.as_ptr() as u64, 40),
            EhWalk::Terminated
        ));
    }
}
