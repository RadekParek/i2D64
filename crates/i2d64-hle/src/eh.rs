//! Host C++ exception ABI forwarding (`__cxa_throw` & friends) so guest
//! `throw` becomes a real host unwinding.
//!
//! An ARM64 guest that throws re-enters the host `__cxa_throw` with a
//! *host* `type_info`, which the host personality can actually read.
//! Guest frames are plain host frames (the translator only rewrites the
//! prologue/epilogue), so host-side unwinding walks them naturally.
//!
//! Registration: Apple images carry their unwinding metadata in
//! `__TEXT,__eh_frame` (raw FDE stream, no binary search header), and the
//! lookup encodings are pcrel against the live section, so the section
//! must be registered IN PLACE at the linked base (a relocated copy
//! would decode the addresses wrong - the frames a throw passes through
//! are at the in-image addresses).
//!
//! The per-entry registration is the critical part: LLVM libunwind (the
//! unwinder Android ships, and the one Rust links) exposes
//! `__register_frame(fde)` as a thin alias of `__unw_add_dynamic_fde`,
//! which registers **exactly one FDE per call** (the JIT API). Passing a
//! whole `__eh_frame` section base (what an older rev of this file did)
//! registers at most one bogus entry, so a covering FDE is never found
//! and the personality reads garbage (LSDA from a heap pointer) and
//! lands the throw on a heap address - the SIGILL-on-data crashes seen
//! in Angry Birds Star Wars II and friends. We therefore walk the
//! section ourselves (bounds-checked) and register each FDE entry
//! individually, skipping CIEs (id word == 0) and validating that each
//! FDE's CIE backward pointer resolves inside the section.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// How many FDEs the registration walks actually handed to the unwinder.
static FDES_REGISTERED: AtomicU64 = AtomicU64::new(0);

/// Total FDEs registered across all images (0 = guest unwinding is NOT
/// wired up and throws must be contained instead of forwarded).
pub fn fdes_registered() -> u64 {
    FDES_REGISTERED.load(Ordering::Relaxed)
}

/// Whether a guest `__cxa_throw` may be forwarded to the host unwinder:
/// only when the registration API exists AND at least one FDE made it
/// into the cache. Forwarding without registration lets the unwinder
/// run out of frames and `std::terminate()` aborts the WHOLE process -
/// for a caught-in-game exception (Minecraft's http_exception) that
/// would kill the session where the old code merely lost one worker.
pub fn can_forward_throws() -> bool {
    host_eh().and_then(|e| e.register_frame).is_some() && fdes_registered() > 0
}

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
    /// Per-FDE registration (`__unw_add_dynamic_fde`, or the
    /// identically-behaving `__register_frame`): exactly ONE FDE per
    /// call - never a whole section.
    pub register_frame: Option<unsafe extern "C" fn(*const u8)>,
}

// `dlopen`/`dlsym` (same extern as the memory manager's).
#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
    fn dlsym(handle: *mut core::ffi::c_void, sym: *const core::ffi::c_char)
        -> *mut core::ffi::c_void;
}

const RTLD_NOW: i32 = 2;
const RTLD_DEFAULT: *mut core::ffi::c_void = std::ptr::null_mut();

/// Resolve the host EH machinery once. `None` = keep the legacy fatal
/// behavior.
///
/// Library pairing matters: `__cxa_throw` runs inside whichever .so
/// provides it and consults THAT copy's unwinder. If the FDE
/// registration were taken from a different copy (e.g. the unwinder
/// statically linked into our own module), registrations would land in
/// a cache nobody reads. So we pick the library by `__cxa_throw` and
/// take every other symbol from that same library.
pub fn host_eh() -> Option<&'static HostEh> {
    static HOST_EH: OnceLock<Option<HostEh>> = OnceLock::new();
    HOST_EH
        .get_or_init(|| {
            // SAFETY: resolves runtime symbols once; no invariants to hold.
            let eh = unsafe { resolve() };
            i2d64_log::log_info!(
                "EH forwarding active (host runtime: {}, frame registration: {})",
                if eh.is_some() { "yes" } else { "no" },
                if eh.as_ref().and_then(|e| e.register_frame).is_some() {
                    "yes"
                } else {
                    "no"
                }
            );
            eh
        })
        .as_ref()
}

unsafe fn resolve() -> Option<HostEh> {
    let lookup_in = |handle: *mut core::ffi::c_void, name: &str| -> *mut core::ffi::c_void {
        let Ok(cname) = std::ffi::CString::new(name) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `cname` is NUL-terminated; the handle is a `dlopen`
        // result or the RTLD_DEFAULT pseudo-handle.
        unsafe { dlsym(handle, cname.as_ptr()) }
    };

    // SAFETY: dlopen/dlsym on runtime library names; handles are kept
    // for the process lifetime (symbols stay valid).
    unsafe {
        // Prefer the shared C++ runtimes where the throw/registration
        // pair is guaranteed to share one unwinder instance, then fall
        // back to the default namespace (macOS dev hosts).
        const LIBS: [&str; 3] = ["libc++_shared.so", "libc++abi.so", "libc++.so"];
        let mut chosen: Option<*mut core::ffi::c_void> = None;
        for lib in LIBS {
            let Ok(clib) = std::ffi::CString::new(lib) else {
                continue;
            };
            let h = dlopen(clib.as_ptr(), RTLD_NOW);
            if !h.is_null() && !lookup_in(h, "__cxa_throw").is_null() {
                chosen = Some(h);
                break;
            }
        }
        if chosen.is_none() {
            if !lookup_in(RTLD_DEFAULT, "__cxa_throw").is_null() {
                chosen = Some(RTLD_DEFAULT);
            } else {
                return None;
            }
        }
        let h = chosen.unwrap();

        let sym = |name: &str| -> usize { lookup_in(h, name) as usize };
        if sym("__cxa_throw") == 0 {
            return None;
        }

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
            // Same instance as the throw: the explicit per-FDE API
            // first, then its `__register_frame` alias (identical
            // one-FDE semantics on LLVM libunwind and Apple's libunwind).
            register_frame: {
                let p = sym("__unw_add_dynamic_fde");
                let p = if p != 0 { p } else { sym("__register_frame") };
                // Best effort beyond the paired library: the default
                // namespace may surface another copy (some builds hide
                // the IPI symbols from the shared runtime but export the
                // GCC-compat `__register_frame`).
                let p = if p != 0 {
                    p
                } else {
                    lookup_in(RTLD_DEFAULT, "__unw_add_dynamic_fde") as usize
                };
                let p = if p != 0 {
                    p
                } else {
                    lookup_in(RTLD_DEFAULT, "__register_frame") as usize
                };
                if p != 0 {
                    Some(std::mem::transmute(p))
                } else {
                    None
                }
            },
        };
        Some(eh)
    }
}

// ---- eh_frame registration --------------------------------------------------

/// `DW_EH_PE_pcrel`-encoded pointers in `__eh_frame` are decoded against
/// the live field address, so the section is registered in place at its
/// linked base (no relocation, no copying).
///
/// Each FDE entry is registered individually (bounds-checked walk, no
/// terminator needed): `__unw_add_dynamic_fde` / `__register_frame`
/// take exactly ONE FDE per call.
pub fn register_eh_frame(eh_frame_runtime_addr: u64, eh_frame_size: u64) {
    let addr = eh_frame_runtime_addr;
    let size = eh_frame_size;
    if addr < 0x10000 || size == 0 || size > (64 << 20) {
        return;
    }
    let Some(eh) = host_eh() else {
        i2d64_log::note_eh_registration(format!(
            "eh_frame {addr:#x} ({size} B): host EH runtime unavailable - NOT registered"
        ));
        return;
    };
    let Some(add_fde) = eh.register_frame else {
        i2d64_log::note_eh_registration(format!(
            "eh_frame {addr:#x} ({size} B): unwinder exports no FDE registration - NOT registered"
        ));
        return;
    };
    let mut registered = 0u64;
    let mut skipped = 0u64;
    let walk = eh_frame_visit(addr, size, |entry| {
        if entry.cie_id == 0 {
            // CIE: referenced by its FDEs below; nothing to register.
            return;
        }
        // FDE: LLVM resolves its CIE as `id_field_addr - cie_id` (a
        // backward offset within .eh_frame). Require that to land in
        // this section before handing the entry to the unwinder.
        let cie = entry.id_field_addr.wrapping_sub(entry.cie_id);
        if cie >= addr && cie < addr + size {
            // SAFETY: `entry.start` points at an FDE entry header the
            // bounds-checked walk validated (length fits the section);
            // the CIE behind it resolves inside the section.
            unsafe { add_fde(entry.start as *const u8) };
            registered += 1;
        } else {
            skipped += 1;
        }
    });
    let coverage = match walk {
        EhWalk::Terminated | EhWalk::Unterminated => "complete",
        EhWalk::Malformed => "PARTIAL (malformed tail)",
    };
    FDES_REGISTERED.fetch_add(registered, Ordering::Relaxed);
    let line = format!(
        "eh_frame {addr:#x} ({size} B): {registered} FDEs registered, {skipped} skipped, {coverage}"
    );
    i2d64_log::note_eh_registration(line.clone());
    i2d64_log::log_info!("{line}");
}

/// Outcome of walking a raw `__eh_frame` stream (the pcrel-encoded
/// FDE form; `.eh_frame_hdr`-paired GNU-format sections are rejected
/// by the caller and skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EhWalk {
    /// Walked the entries and found a zero terminator inside the section.
    Terminated,
    /// Walked entries that exactly cover the section; no terminator word
    /// (clang omits it when the size is known from the Mach-O section).
    Unterminated,
    /// Truncated entry, undersized tail, or an entry length that runs
    /// past the section end. Registration must stop before this point.
    Malformed,
}

/// One `__eh_frame` entry header.
#[derive(Debug, Clone, Copy)]
struct EhEntry {
    /// Address of the entry start (its length word).
    start: u64,
    /// CIE pointer/id: 0 for a CIE, backward offset to the CIE for an FDE.
    cie_id: u64,
    /// Address of the id word (`start+4`, or `start+12` for extended length).
    id_field_addr: u64,
}

/// Walk the entries of a raw `__eh_frame` stream, invoking `f` for each
/// entry header. The walk is bounds-checked on every step.
fn eh_frame_visit(addr: u64, size: u64, mut f: impl FnMut(EhEntry)) -> EhWalk {
    let end = match addr.checked_add(size) {
        Some(e) => e,
        None => return EhWalk::Malformed,
    };
    let mut p = addr;
    loop {
        let remain = end - p;
        if remain == 0 {
            return EhWalk::Unterminated;
        }
        if remain < 4 {
            return EhWalk::Malformed;
        }
        // SAFETY: p..p+4 is inside [addr, end); the caller guarantees
        // the range is readable Mach-O section data.
        let len32 = unsafe { std::ptr::read_unaligned(p as *const u32) } as u64;
        if len32 == 0 {
            return EhWalk::Terminated;
        }
        if len32 == 0xffff_ffff {
            if end - p < 12 {
                return EhWalk::Malformed;
            }
            // SAFETY: p+4..p+12 is inside the section (checked above).
            let len64 = unsafe { std::ptr::read_unaligned((p + 4) as *const u64) };
            let entry_len = match (12u64).checked_add(len64) {
                Some(l) => l,
                None => return EhWalk::Malformed,
            };
            if entry_len > end - p {
                return EhWalk::Malformed;
            }
            // SAFETY: the id word sits at p+12, inside the entry (an
            // entry shorter than that cannot carry an id and is marked
            // malformed below via cie_id = u64::MAX).
            let cie_id = if entry_len >= 16 {
                unsafe { std::ptr::read_unaligned((p + 12) as *const u32) as u64 }
            } else {
                u64::MAX
            };
            f(EhEntry {
                start: p,
                cie_id,
                id_field_addr: p + 12,
            });
            p += entry_len;
        } else {
            let entry_len = len32 + 4;
            if entry_len > end - p {
                return EhWalk::Malformed;
            }
            // SAFETY: p+4..p+8 is inside the entry (len32 >= 4).
            let cie_id = if len32 >= 4 {
                unsafe { std::ptr::read_unaligned((p + 4) as *const u32) as u64 }
            } else {
                u64::MAX
            };
            f(EhEntry {
                start: p,
                cie_id,
                id_field_addr: p + 4,
            });
            p += entry_len;
        }
    }
}

/// Validation-only walk (kept for tests and diagnostics).
#[cfg(test)]
fn eh_frame_walk(addr: u64, size: u64) -> EhWalk {
    eh_frame_visit(addr, size, |_| {})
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

    #[test]
    fn visit_classifies_cie_and_fde_entries() {
        // CIE at 0 (len 16), FDE at 20 (len 12, CIE id = 24 = 24-0),
        // terminator at 36.
        let mut blob = [0u8; 44];
        blob[0..4].copy_from_slice(&16u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0u32.to_le_bytes()); // CIE id 0
        blob[20..24].copy_from_slice(&12u32.to_le_bytes());
        blob[24..28].copy_from_slice(&24u32.to_le_bytes()); // id field at 24
        blob[36..40].copy_from_slice(&0u32.to_le_bytes());
        let mut seen = Vec::new();
        let walk = eh_frame_visit(blob.as_ptr() as u64, 40, |e| {
            seen.push((e.start - blob.as_ptr() as u64, e.cie_id));
        });
        assert_eq!(walk, EhWalk::Terminated);
        assert_eq!(seen, vec![(0, 0), (20, 24)]);
    }

    #[test]
    fn visit_classifies_extended_length_id() {
        // Extended-length CIE: 0xffffffff, len64=20 => entry covers 32
        // bytes; id word at +12 = 0. Terminator at 32.
        let mut blob = [0u8; 40];
        blob[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        blob[4..12].copy_from_slice(&20u64.to_le_bytes());
        blob[12..16].copy_from_slice(&0u32.to_le_bytes());
        blob[32..36].copy_from_slice(&0u32.to_le_bytes());
        let mut seen = Vec::new();
        let walk = eh_frame_visit(blob.as_ptr() as u64, 36, |e| {
            seen.push((
                e.start - blob.as_ptr() as u64,
                e.cie_id,
                e.id_field_addr - blob.as_ptr() as u64,
            ));
        });
        assert_eq!(walk, EhWalk::Terminated);
        assert_eq!(seen, vec![(0, 0, 12)]);
    }
}
