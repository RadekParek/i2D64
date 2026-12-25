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
/// How many registered FDEs had a decodable pc range (coverage table).
static RANGES_PARSED: AtomicU64 = AtomicU64::new(0);
/// How many registered FDEs had an ENCODING we cannot decode. When this
/// is nonzero the coverage check stays permissive (assume covered).
static RANGES_UNPARSED: AtomicU64 = AtomicU64::new(0);
/// (pc_start, pc_end) of every registered FDE with a decoded range.
/// Written at image-load time only; read at throw time (rare).
static PC_RANGES: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());

/// Whether any registered unwind entry covers `pc`. Permissive when
/// some FDEs had undecodable ranges - containment must never fire on a
/// throw that COULD have unwound correctly.
pub fn covers_pc(pc: u64) -> bool {
    if RANGES_UNPARSED.load(Ordering::Relaxed) > 0 {
        return true;
    }
    let ranges = PC_RANGES.lock().unwrap_or_else(|e| e.into_inner());
    ranges.iter().any(|&(lo, hi)| lo <= pc && pc < hi)
}

/// One-line registration state for containment messages.
pub fn registration_summary() -> String {
    format!(
        "{} FDEs registered ({} with decoded pc ranges), register_frame={}, throw pc coverage table {}",
        fdes_registered(),
        RANGES_PARSED.load(Ordering::Relaxed),
        if host_eh().and_then(|e| e.register_frame).is_some() { "found" } else { "MISSING" },
        if RANGES_PARSED.load(Ordering::Relaxed) > 0 { "active" } else { "empty" },
    )
}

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

// ---- encoded-pointer decoding (throw-time coverage) -------------------------

/// DW_EH_PE_* format nibbles (dwarf2.h).
const PE_ABSPTR: u8 = 0x00;
const PE_ULEB128: u8 = 0x01;
const PE_UDATA2: u8 = 0x02;
const PE_UDATA4: u8 = 0x03;
const PE_UDATA8: u8 = 0x04;
const PE_SLEB128: u8 = 0x05;
const PE_SDATA2: u8 = 0x06;
const PE_SDATA4: u8 = 0x07;
const PE_SDATA8: u8 = 0x08;
const PE_PCREL: u8 = 0x10;
const PE_INDIRECT: u8 = 0x80;

/// Decode a DWARF ULEB128. Returns (value, next_addr).
fn read_uleb(addr: u64, lo: u64, hi: u64) -> Option<(u64, u64)> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    let mut p = addr;
    loop {
        if !sec_ok(p, 1, lo, hi) || shift >= 64 {
            return None;
        }
        // SAFETY: one byte inside the section.
        let byte = unsafe { std::ptr::read_unaligned(p as *const u8) };
        result |= ((byte & 0x7f) as u64) << shift;
        p += 1;
        if byte & 0x80 == 0 {
            return Some((result, p));
        }
        shift += 7;
    }
}

/// Bounds-check `addr..addr+len` against the section before any read.
fn sec_ok(addr: u64, len: u64, lo: u64, hi: u64) -> bool {
    addr >= lo && len <= hi.saturating_sub(addr)
}

/// Read one encoded pointer at `addr` exactly like libunwind's
/// AddressSpace::getEncodedP: pcrel values are relative to the FIELD's
/// own address (entries register in place, so that address is live).
/// Returns (value, next_field_addr).
fn read_encoded_p(addr: u64, enc: u8, lo: u64, hi: u64) -> Option<(u64, u64)> {
    let fmt = enc & 0x0f;
    let (val, next) = match fmt {
        PE_ABSPTR | PE_UDATA8 | PE_SDATA8 => {
            if !sec_ok(addr, 8, lo, hi) {
                return None;
            }
            // SAFETY: addr..addr+8 checked against the section above.
            let raw = unsafe { std::ptr::read_unaligned(addr as *const u64) };
            (raw, addr + 8)
        }
        PE_ULEB128 | PE_SLEB128 => read_uleb(addr, lo, hi)?,
        PE_UDATA2 | PE_SDATA2 => {
            if !sec_ok(addr, 2, lo, hi) {
                return None;
            }
            // SAFETY: addr..addr+2 checked above.
            let raw = unsafe { std::ptr::read_unaligned(addr as *const u16) } as u64;
            let v = if fmt == PE_SDATA2 {
                raw as u16 as i16 as i64 as u64
            } else {
                raw
            };
            (v, addr + 2)
        }
        PE_UDATA4 | PE_SDATA4 => {
            if !sec_ok(addr, 4, lo, hi) {
                return None;
            }
            // SAFETY: addr..addr+4 checked above.
            let raw = unsafe { std::ptr::read_unaligned(addr as *const u32) } as u64;
            let v = if fmt == PE_SDATA4 {
                raw as u32 as i32 as i64 as u64
            } else {
                raw
            };
            (v, addr + 4)
        }
        _ => return None,
    };
    if enc & PE_PCREL != 0 {
        return Some((addr.wrapping_add(val), next));
    }
    if enc & PE_INDIRECT != 0 {
        // The indirection target is irrelevant for range coverage.
        return Some((val, next));
    }
    if enc & 0x70 != 0 {
        // textrel/datarel/funcrel/aligned: unknown base, cannot verify.
        return None;
    }
    Some((val, next))
}

/// Decode the CIE at `cie_addr` and return its FDE pointer encoding
/// (the augmentation 'R' byte; default DW_EH_PE_absptr).
fn parse_cie_fde_encoding(cie_addr: u64, lo: u64, hi: u64) -> Option<u8> {
    if !sec_ok(cie_addr, 16, lo, hi) {
        return None;
    }
    // SAFETY: the CIE header was validated as in-section by the walk.
    let len32 = unsafe { std::ptr::read_unaligned(cie_addr as *const u32) } as u64;
    let (entry_len, mut p) = if len32 == 0xffff_ffff {
        if !sec_ok(cie_addr, 20, lo, hi) {
            return None;
        }
        // SAFETY: cie_addr+4..+12 checked above.
        let len64 = unsafe { std::ptr::read_unaligned((cie_addr + 4) as *const u64) };
        ((12u64).checked_add(len64)?, cie_addr + 12)
    } else {
        (len32 + 4, cie_addr + 4)
    };
    let end = cie_addr.checked_add(entry_len)?;
    if end > hi {
        return None;
    }
    // SAFETY: the id word sits at p inside the entry.
    let id = unsafe { std::ptr::read_unaligned(p as *const u32) };
    if id != 0 {
        return None; // not a CIE
    }
    p += 4;
    if !sec_ok(p, 1, lo, hi) {
        return None;
    }
    // SAFETY: p..p+1 inside the entry.
    let version = unsafe { std::ptr::read_unaligned(p as *const u8) };
    if version != 1 && version != 3 {
        return None;
    }
    p += 1;
    let mut aug_len = 0usize;
    while sec_ok(p + aug_len as u64, 1, lo, hi) {
        // SAFETY: byte inside the section.
        let b = unsafe { std::ptr::read_unaligned((p + aug_len as u64) as *const u8) };
        if b == 0 {
            break;
        }
        aug_len += 1;
        if aug_len > 256 {
            return None;
        }
    }
    let aug: &[u8] = unsafe { std::slice::from_raw_parts(p as *const u8, aug_len) };
    p += aug_len as u64 + 1;
    // codeAlign (ULEB), dataAlign (SLEB)
    let (_, p1) = read_uleb(p, lo, hi)?;
    let (_, p2) = read_uleb(p1, lo, hi)?;
    p = p2;
    if version >= 3 {
        p += 2; // addressSize + segmentDescriptorSize
    }
    p += 1; // returnAddressRegister (fixed-size byte, see parseCIE)
    if aug.first() == Some(&b'z') {
        let (aug_data_len, p1) = read_uleb(p, lo, hi)?;
        p = p1;
        let aug_end = p.checked_add(aug_data_len)?;
        if aug_end > end {
            return None;
        }
        for &ch in &aug[1..] {
            match ch {
                b'P' => {
                    if !sec_ok(p, 1, lo, hi) {
                        return None;
                    }
                    // SAFETY: one byte inside the section.
                    let enc = unsafe { std::ptr::read_unaligned(p as *const u8) };
                    p += 1;
                    let (_, p1) = read_encoded_p(p, enc, lo, hi)?;
                    p = p1;
                }
                b'L' => p += 1,
                b'R' => {
                    if !sec_ok(p, 1, lo, hi) {
                        return None;
                    }
                    // SAFETY: one byte inside the section.
                    return Some(unsafe { std::ptr::read_unaligned(p as *const u8) });
                }
                b'S' | b'B' => {}
                _ => return None,
            }
            if p > aug_end {
                return None;
            }
        }
    }
    Some(PE_ABSPTR)
}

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
    let mut ranges_parsed = 0u64;
    let mut ranges_unparsed = 0u64;
    let mut cie_enc: std::collections::HashMap<u64, u8> = std::collections::HashMap::new();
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
            // Decode the FDE's pc range for the throw-time coverage
            // check (mirrors libunwind's decodeFDE).
            let enc = *cie_enc
                .entry(cie)
                .or_insert_with(|| parse_cie_fde_encoding(cie, addr, addr + size).unwrap_or(0xff));
            let range = if enc == 0xff {
                None
            } else {
                read_encoded_p(entry.id_field_addr + 4, enc, addr, addr + size)
                    .and_then(|(start, next)| {
                        read_encoded_p(next, enc & 0x0f, addr, addr + size)
                            .filter(|&(len, _)| len > 0)
                            .map(|(len, _)| (start, start.wrapping_add(len)))
                    })
            };
            if let Some((lo, hi)) = range {
                PC_RANGES.lock().unwrap_or_else(|e| e.into_inner()).push((lo, hi));
                ranges_parsed += 1;
            } else {
                ranges_unparsed += 1;
            }
        } else {
            skipped += 1;
        }
    });
    let coverage = match walk {
        EhWalk::Complete => "complete",
        EhWalk::Malformed => "PARTIAL (malformed tail)",
    };
    FDES_REGISTERED.fetch_add(registered, Ordering::Relaxed);
    RANGES_PARSED.fetch_add(ranges_parsed, Ordering::Relaxed);
    RANGES_UNPARSED.fetch_add(ranges_unparsed, Ordering::Relaxed);
    let line = format!(
        "eh_frame {addr:#x} ({size} B): {registered} FDEs registered, {skipped} skipped, {ranges_parsed} pc-ranges decoded, {coverage}"
    );
    i2d64_log::note_eh_registration(line.clone());
    i2d64_log::log_info!("{line}");
}

/// Outcome of walking a raw `__eh_frame` stream (the pcrel-encoded
/// FDE form; `.eh_frame_hdr`-paired GNU-format sections are rejected
/// by the caller and skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EhWalk {
    /// Walked every entry through the section end. Interior zero words
    /// are alignment padding between the per-object subsections ld64
    /// concatenates into `__TEXT,__eh_frame` - NOT terminators (Apple's
    /// unwinder indexes via `__unwind_info` and never walks this section
    /// linearly), so they are skipped and the walk continues. This is
    /// what makes a big game's FDEs actually register (r59: only 3 FDEs
    /// registered before, dying at the first padded subsection edge).
    Complete,
    /// Truncated entry, or an entry length that runs past the section
    /// end. Registration must stop before this point.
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
            return EhWalk::Complete;
        }
        if remain < 4 {
            // A tail too small for any entry header: __eh_frame is
            // word-aligned, so this is truncation, not padding.
            return EhWalk::Malformed;
        }
        // SAFETY: p..p+4 is inside [addr, end); the caller guarantees
        // the range is readable Mach-O section data.
        let len32 = unsafe { std::ptr::read_unaligned(p as *const u32) } as u64;
        if len32 == 0 {
            // Alignment padding between subsections, not a terminator
            // (see EhWalk::Complete). Skip the word and keep walking.
            p += 4;
            continue;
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
// ---- compact unwind (`__TEXT,__unwind_info`) --------------------------------

// ld64 covers most arm64 functions with COMPACT unwind entries (kept in
// `__TEXT,__unwind_info`) and emits real DWARF FDEs in `__eh_frame` only
// for functions with exception tables. The host unwinder never sees the
// compact entries (the guest image is not registered with dyld), so a
// throw from such a function had no unwind info and the r57 guard
// contained it (the JSON::ParseError class in Angry Birds Star Wars II).
// This module parses the section and synthesizes a plain DWARF FDE for
// every compact entry, registering each one through the same per-FDE
// route as real FDEs. The CFI rules mirror Apple's own compact
// unwinder (LLVM libunwind `CompactUnwinder_arm64`):
//
//   FRAME (0x04xxxxxx):   CFA = fp + 16; x29 at [fp], x30 at [fp+8];
//                         saved pairs stack downwards from fp - 8.
//   FRAMELESS (0x02xxxxxx): CFA = sp + stackSize - 8 * saved_regs;
//                         x30 stays in the LR register; saved pairs
//                         stack downwards from sp + stackSize.
//   DWARF (0x03xxxxxx):   a real FDE already exists in `__eh_frame`
//                         (registered above) - always skipped here.

/// Big-endian u32 at `off`.
fn be_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Big-endian u16 at `off`.
fn be_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let sign = byte & 0x40 != 0;
        if (v == 0 && !sign) || (v == -1 && sign) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Synthesize the CFI instructions for one compact encoding, mirroring
/// the recovery rules of Apple's compact unwinder. `None` = the form is
/// not confidently decodable (or carries no unwind info) - the entry is
/// skipped and any throw there keeps hitting the containment guard.
fn encoding_to_cfi(enc: u32) -> Option<Vec<u8>> {
    // (mask, dwarf reg) for the five saved X pairs and four saved D
    // pairs. DWARF AArch64 numbers: x0-x30 = 0-30, sp = 31, d0-d31
    // = 64-95 (so d8..d15 = 72..79).
    const X_PAIRS: [(u32, u8, u8); 5] = [
        (0x0000_0001, 19, 20),
        (0x0000_0002, 21, 22),
        (0x0000_0004, 23, 24),
        (0x0000_0008, 25, 26),
        (0x0000_0010, 27, 28),
    ];
    const D_PAIRS: [(u32, u8, u8); 4] = [
        (0x0000_0100, 72, 73),
        (0x0000_0200, 74, 75),
        (0x0000_0400, 76, 77),
        (0x0000_0800, 78, 79),
    ];
    let mut pairs_in_order: Vec<(u8, u8)> = Vec::new();
    for (mask, a, b) in X_PAIRS {
        if enc & mask != 0 {
            pairs_in_order.push((a, b));
        }
    }
    for (mask, a, b) in D_PAIRS {
        if enc & mask != 0 {
            pairs_in_order.push((a, b));
        }
    }
    match enc & 0x0F00_0000 {
        // FRAMELESS: CFA = sp + stackSize; saved pairs sit at the top of
        // the frame, first pair at CFA (see CompactUnwinder_arm64).
        0x0200_0000 => {
            // Upstream CompactUnwinder_arm64: the caller's SP is
            // sp + stackSize (the CFA), and the first saved pair sits
            // exactly there: reg 0 at CFA, reg 1 at CFA - 8, then the
            // next pair one slot lower again.
            let units = ((enc & 0x00FF_F000) >> 12) as i64;
            if units == 0 {
                return None;
            }
            let stack_size = units * 16;
            let saved = (pairs_in_order.len() * 2) as i64;
            if 8 * saved > stack_size {
                // The saved registers would lie below sp: not a valid frame.
                return None;
            }
            let mut out = Vec::new();
            out.push(0x0c); // DW_CFA_def_cfa
            out.push(31); // sp
            uleb(&mut out, stack_size as u64);
            out.push(0x08); // DW_CFA_same_value
            out.push(30); // x30 stays in the LR register
            out.push(0x08); // DW_CFA_same_value
            out.push(29); // x29 not saved
            for (k, (a, b)) in pairs_in_order.iter().enumerate() {
                for (j, reg) in [*a, *b].into_iter().enumerate() {
                    // Factored offset n: saved at CFA + n * (-8).
                    let off = 2 * k as i64 + j as i64;
                    out.push(0x11); // DW_CFA_offset_extended_sf
                    out.push(reg);
                    sleb(&mut out, off);
                }
            }
            Some(out)
        }
        // FRAME: fp/lr pair at [fp], saved pairs stack downwards from
        // fp - 8. CFA = fp + 16.
        0x0400_0000 => {
            let mut out = Vec::new();
            out.push(0x0c); // DW_CFA_def_cfa
            out.push(29); // x29
            uleb(&mut out, 16);
            out.push(0x9d); // DW_CFA_offset x29, 2 -> [CFA-16]
            uleb(&mut out, 2);
            out.push(0x9e); // DW_CFA_offset x30, 1 -> [CFA-8]
            uleb(&mut out, 1);
            let mut off = 3u64; // x19 at [fp-8] = [CFA-24]
            for (a, b) in pairs_in_order {
                for reg in [a, b] {
                    out.push(0x80 | reg); // DW_CFA_offset reg, off
                    uleb(&mut out, off);
                    off += 1;
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// Parse a `__TEXT,__unwind_info` section into `(func_start, func_end,
/// encoding)` triples. Pure - works on a byte slice so it is unit
/// testable; the runtime wrapper copies the guest section first.
fn parse_unwind_entries(data: &[u8], text_base: u64) -> Vec<(u64, u64, u32)> {
    let mut starts: Vec<(u64, u32)> = Vec::new();
    match be_u32(data, 0) {
        // UNWIND_SECTION_VERSION is 1; some linkers emit 0 for the same
        // layout. Anything else is not parsed.
        Some(0) | Some(1) => {}
        _ => return Vec::new(),
    }
    let (Some(common_off), Some(common_cnt)) = (be_u32(data, 4), be_u32(data, 8)) else {
        return Vec::new();
    };
    let (Some(index_off), Some(index_cnt)) = (be_u32(data, 20), be_u32(data, 24)) else {
        return Vec::new();
    };
    if index_cnt == 0 || index_cnt > 1_000_000 {
        return Vec::new();
    }
    let common: Vec<u32> = (0..common_cnt.min(16_384))
        .filter_map(|i| be_u32(data, common_off as usize + 4 * i as usize))
        .collect();
    for e in 0..index_cnt {
        let base = index_off as usize + 12 * e as usize;
        let (Some(func_off), Some(pages_off), Some(_lsda)) =
            (be_u32(data, base), be_u32(data, base + 4), be_u32(data, base + 8))
        else {
            continue;
        };
        let page = pages_off as usize;
        let Some(kind) = be_u32(data, page) else {
            continue;
        };
        let (Some(entry_off), Some(entry_cnt)) = (be_u16(data, page + 4), be_u16(data, page + 6))
        else {
            continue;
        };
        match kind {
            // UNWIND_SECOND_LEVEL_REGULAR: (functionOffset, encoding).
            2 => {
                for i in 0..entry_cnt as usize {
                    let eo = page + entry_off as usize + 8 * i;
                    let (Some(fo), Some(enc)) = (be_u32(data, eo), be_u32(data, eo + 4)) else {
                        break;
                    };
                    starts.push((text_base.wrapping_add(fo as u64), enc));
                }
            }
            // UNWIND_SECOND_LEVEL_COMPRESSED: 32-bit (idx << 24 | delta),
            // functionOffset = page base + delta.
            3 => {
                let (Some(enc_off), Some(enc_cnt)) =
                    (be_u16(data, page + 8), be_u16(data, page + 10))
                else {
                    continue;
                };
                for i in 0..entry_cnt as usize {
                    let eo = page + entry_off as usize + 4 * i;
                    let Some(ent) = be_u32(data, eo) else {
                        break;
                    };
                    let idx = (ent >> 24) & 0xFF;
                    let delta = ent & 0x00FF_FFFF;
                    let enc = if idx < common_cnt {
                        common.get(idx as usize).copied()
                    } else {
                        let local = idx - common_cnt;
                        if local < enc_cnt as u32 {
                            be_u32(data, page + enc_off as usize + 4 * local as usize)
                        } else {
                            None
                        }
                    };
                    let Some(enc) = enc else {
                        continue;
                    };
                    starts.push((
                        text_base
                            .wrapping_add(func_off as u64)
                            .wrapping_add(delta as u64),
                        enc,
                    ));
                }
            }
            _ => {}
        }
    }
    if starts.is_empty() {
        return Vec::new();
    }
    starts.sort_unstable();
    starts.dedup_by_key(|&mut (start, _)| start);
    let mut ranges = Vec::with_capacity(starts.len());
    for i in 0..starts.len() {
        let (start, enc) = starts[i];
        let end = starts
            .get(i + 1)
            .map(|&(next, _)| next)
            .unwrap_or_else(|| start.wrapping_add(0x1000));
        if end > start {
            ranges.push((start, end, enc));
        }
    }
    ranges
}

/// Build one synthetic CIE (minimal DWARF32: augmentation "", return
/// address register x30) plus one FDE per decodable entry. Returns the
/// blob and the offsets of the FDEs inside it. The CIE pointer fields
/// are relative (FDE id field address - CIE address), so the blob is
/// position independent and only the FDE pc ranges carry runtime
/// addresses.
fn build_fde_blob(entries: &[(u64, u64, u32)]) -> (Vec<u8>, Vec<usize>) {
    let mut blob: Vec<u8> = Vec::new();
    // CIE: len32, id=0, version=1, augmentation "", code_align=1,
    // data_align=-8, return_address_register=30 (v1: one byte).
    blob.extend_from_slice(&9u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&[1, 0, 1, 0x78, 30]);
    let mut fdes = Vec::new();
    for &(start, end, enc) in entries {
        let Some(cfi) = encoding_to_cfi(enc) else {
            continue;
        };
        // Pad the instructions to 4 bytes inside the entry.
        let mut instr = cfi;
        while (20 + instr.len()) % 4 != 0 {
            instr.push(0x00); // DW_CFA_nop
        }
        let fde_off = blob.len();
        // length covers everything after the length word: id(4) +
        // initial_location(8) + address_range(8) + instructions.
        let total = 20 + instr.len();
        blob.extend_from_slice(&(total as u32).to_le_bytes());
        // CIE pointer: backward offset from the id WORD (fde+4) to the
        // CIE - the convention the eh_frame walker and LLVM's decodeFDE
        // both use (`cie = id_field_addr - cie_id`).
        let cie_ptr = (fde_off + 4) as u64;
        blob.extend_from_slice(&(cie_ptr as u32).to_le_bytes());
        blob.extend_from_slice(&start.to_le_bytes());
        blob.extend_from_slice(&(end.wrapping_sub(start)).to_le_bytes());
        blob.extend_from_slice(&instr);
        fdes.push(fde_off);
    }
    (blob, fdes)
}

/// Register synthetic FDEs for every decodable compact-unwind entry of
/// one image. Called once per image right after `__eh_frame`
/// registration; a missing/odd section is normal and silently ignored.
pub fn register_compact_unwind(addr: u64, size: u64, text_base: u64) {
    let note = |msg: String| {
        i2d64_log::note_eh_registration(msg.clone());
        i2d64_log::log_info!("{msg}");
    };
    if addr < 0x10000 || size < 28 || size > (64 << 20) || text_base < 0x10000 {
        note(format!(
            "unwind_info {addr:#x} ({size} B, text base {text_base:#x}): rejected by bounds check"
        ));
        return;
    }
    let Some(eh) = host_eh() else {
        note(format!(
            "unwind_info {addr:#x} ({size} B): host EH runtime unavailable - NOT registered"
        ));
        return;
    };
    let Some(add_fde) = eh.register_frame else {
        note(format!(
            "unwind_info {addr:#x} ({size} B): host __register_frame missing - NOT registered"
        ));
        return;
    };
    // SAFETY: the caller passes a mapped Mach-O section range (same
    // contract as `register_eh_frame`); copying it first keeps every
    // later parse bounds-checked on the copy.
    let data: Vec<u8> =
        unsafe { std::slice::from_raw_parts(addr as *const u8, size as usize) }.to_vec();
    let entries = parse_unwind_entries(&data, text_base);
    let entries_len = entries.len();
    let mut decodable = 0usize;
    let mut dwarf = 0usize;
    let mut empty = 0usize;
    let mut targets: Vec<(u64, u64, u32)> = Vec::with_capacity(entries.len());
    for (start, end, enc) in entries {
        if enc & 0x00FF_FFFF == 0 && enc & 0x0F00_0000 == 0 {
            empty += 1;
            continue;
        }
        if enc & 0x0F00_0000 == 0x0300_0000 {
            // DWARF mode: the real FDE lives in __eh_frame and was
            // registered by `register_eh_frame`.
            dwarf += 1;
            continue;
        }
        if encoding_to_cfi(enc).is_some() {
            targets.push((start, end, enc));
            decodable += 1;
        }
    }
    if targets.is_empty() {
        // Always leave a trace: the next crash log must show whether the
        // section was seen at all (and why nothing was synthesized).
        let line = format!(
            "unwind_info {addr:#x} ({size} B): 0 synthesizable compact entries ({dwarf} dwarf-mode, {empty} empty, {} raw)",
            entries_len
        );
        i2d64_log::note_eh_registration(line.clone());
        i2d64_log::log_info!("{line}");
        return;
    }
    let (blob, fdes) = build_fde_blob(&targets);
    if fdes.is_empty() {
        note(format!(
            "unwind_info {addr:#x} ({size} B): {decodable} entries decodable but no FDE was built"
        ));
        return;
    }
    // Leak the blob: the unwinder keeps these FDE pointers forever.
    let leaked: &'static [u8] = Box::leak(blob.into_boxed_slice());
    let base = leaked.as_ptr() as u64;
    for off in &fdes {
        // SAFETY: `off` indexes the leaked blob, which holds a complete
        // synthetic FDE at that offset (built above, 4-byte aligned).
        unsafe { add_fde(base.wrapping_add(*off as u64) as *const u8) };
    }
    let mut ranges = PC_RANGES.lock().unwrap_or_else(|e| e.into_inner());
    for &(start, end, _) in &targets {
        ranges.push((start, end));
    }
    drop(ranges);
    FDES_REGISTERED.fetch_add(decodable as u64, Ordering::Relaxed);
    RANGES_PARSED.fetch_add(decodable as u64, Ordering::Relaxed);
    let line = format!(
        "unwind_info {addr:#x} ({size} B): {decodable}/{entries_len} compact entries synthesized into FDEs ({dwarf} dwarf-mode skipped, {empty} empty)"
    );
    i2d64_log::note_eh_registration(line.clone());
    i2d64_log::log_info!("{line}");
}

#[cfg(test)]
fn eh_frame_walk(addr: u64, size: u64) -> EhWalk {
    eh_frame_visit(addr, size, |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal `zPLR` CIE (FDE pointer encoding `pcrel|sdata4`)
    /// followed by one FDE with pc_start=base+0x1000, pc_range=0x100 and
    /// a zero terminator. Returns the blob.
    fn cie_fde_blob() -> [u8; 64] {
        let mut blob = [0u8; 64];
        // CIE: len32=21, id=0, version=1, aug="zPLR\0", code=1,
        // data=-8 (sleb 0x78), ret=0x1e, augLen=7,
        // P: enc 0x17 + 4 bytes, L: 0x1b, R: 0x17.
        blob[0..4].copy_from_slice(&21u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0u32.to_le_bytes());
        blob[8] = 1; // version
        blob[9..14].copy_from_slice(b"zPLR\0");
        blob[14] = 1; // codeAlign
        blob[15] = 0x78; // dataAlign = -8
        blob[16] = 0x1e; // retAddr
        blob[17] = 7; // augLen
        blob[18] = 0x17; // P encoding
        blob[19..23].copy_from_slice(&0i32.to_le_bytes()); // P value
        blob[23] = 0x1b; // L
        blob[24] = 0x17; // R = fde pointer encoding
        // FDE at 25: len32=12, id at 29 (= 29 - 0 = cie back-offset),
        // pc_start field at 33 (pcrel|sdata4), pc_range at 37 (sdata4).
        blob[25..29].copy_from_slice(&12u32.to_le_bytes());
        blob[29..33].copy_from_slice(&29u32.to_le_bytes());
        blob[37..41].copy_from_slice(&0x100i32.to_le_bytes()); // pc range
        // terminator at 41
        blob[41..45].copy_from_slice(&0u32.to_le_bytes());
        blob
    }


    // ---- compact unwind synthesis --------------------------------------

    #[test]
    fn uleb_sleb_round_trip_shapes() {
        let mut b = Vec::new();
        uleb(&mut b, 0);
        uleb(&mut b, 16);
        uleb(&mut b, 300);
        assert_eq!(b, vec![0x00, 0x10, 0xAC, 0x02]);
        let mut b = Vec::new();
        sleb(&mut b, -8);
        sleb(&mut b, -72);
        sleb(&mut b, 3);
        assert_eq!(b, vec![0x78, 0xB8, 0x7F, 0x03]);
    }

    #[test]
    fn compact_encoding_cfi_frameless() {
        // frameless, stack size 2*16, x19/x20 + x27/x28 saved.
        let enc = 0x0200_0000 | (2 << 12) | 0x01 | 0x10;
        let cfi = encoding_to_cfi(enc).expect("decodable");
        // CFA = sp + 32 (the caller's sp); x30/x29 same_value; x19 at
        // CFA+0, x20 at CFA-8, x27 at CFA-16, x28 at CFA-24 (factored
        // offsets 0..3 with data_align -8).
        assert_eq!(
            cfi,
            vec![
                0x0c, 31, 0x20, // def_cfa sp, 32
                0x08, 30, // same_value x30
                0x08, 29, // same_value x29
                0x11, 19, 0x00, // offset_extended_sf x19, 0
                0x11, 20, 0x01, // offset_extended_sf x20, 1
                0x11, 27, 0x02, // offset_extended_sf x27, 2
                0x11, 28, 0x03, // offset_extended_sf x28, 3
            ]
        );
        // A zero stack size, or saved registers that do not fit in it,
        // is not decodable.
        assert!(encoding_to_cfi(0x0200_0000).is_none());
        assert!(encoding_to_cfi(0x0200_0000 | (1 << 12) | 0x1f).is_none());
    }

    #[test]
    fn compact_encoding_cfi_frame() {
        // frame-based, x19/x20 pair.
        let enc = 0x0400_0000 | 0x01;
        let cfi = encoding_to_cfi(enc).expect("decodable");
        assert_eq!(
            cfi,
            vec![
                0x0c, 29, 0x10, // def_cfa x29, 16
                0x9d, 0x02, // offset x29, 2
                0x9e, 0x01, // offset x30, 1
                0x93, 0x03, // offset x19, 3
                0x94, 0x04, // offset x20, 4
            ]
        );
        assert!(encoding_to_cfi(0x0300_0000 | 0x1234).is_none());
        assert!(encoding_to_cfi(0).is_none());
    }

    #[test]
    fn compact_unwind_parse_regular_and_compressed() {
        // Hand-built version-1 section: 1 common encoding (frameless 16
        // B), one regular page (2 entries), one compressed page (2
        // entries, one using common[0], one page-local).
        let mut s: Vec<u8> = Vec::new();
        fn push32(s: &mut Vec<u8>, v: u32) {
            s.extend_from_slice(&v.to_be_bytes());
        }
        fn push16(s: &mut Vec<u8>, v: u16) {
            s.extend_from_slice(&v.to_be_bytes());
        }
        push32(&mut s, 1); // version
        push32(&mut s, 28); // commonEncodingsArraySectionOffset
        push32(&mut s, 1); // commonEncodingsArrayCount
        push32(&mut s, 32); // personalityArraySectionOffset
        push32(&mut s, 0); // personalityArrayCount
        push32(&mut s, 32); // indexSectionOffset
        push32(&mut s, 2); // indexCount
        push32(&mut s, 0x0200_1000); // common[0]: frameless, 1*16
        // index[0] -> regular page at 56
        push32(&mut s, 0x1000); // functionOffset (base of page 0)
        push32(&mut s, 56);
        push32(&mut s, 0);
        // index[1] -> compressed page at 80 (right behind the regular
        // page's two 8-byte entries)
        push32(&mut s, 0x2000);
        push32(&mut s, 80);
        push32(&mut s, 0);
        // regular page at 56: kind=2, entryPageOffset=8, entryCount=2
        push32(&mut s, 2);
        push16(&mut s, 8);
        push16(&mut s, 2);
        push32(&mut s, 0x1000); // fn at text+0x1000
        push32(&mut s, 0x0400_0000 | 1); // frame, x19/x20
        push32(&mut s, 0x1800);
        push32(&mut s, 0x0200_2000); // frameless, 2*16
        // compressed page at 80: kind=3, entryPageOffset=12,
        // entryCount=2, encodingsPageOffset=20, encodingsCount=1
        push32(&mut s, 3);
        push16(&mut s, 12);
        push16(&mut s, 2);
        push16(&mut s, 20);
        push16(&mut s, 1);
        push32(&mut s, (0 << 24) | 0x000); // text+0x2000, common[0]
        push32(&mut s, (1 << 24) | 0x400); // text+0x2400, page-enc[0]
        push32(&mut s, 0x0400_0000); // page-local: frame, no pairs
        let entries = parse_unwind_entries(&s, 0x1000_0000);
        assert_eq!(
            entries,
            vec![
                (0x1000_1000, 0x1000_1800, 0x0400_0000 | 1),
                (0x1000_1800, 0x1000_2000, 0x0200_2000),
                (0x1000_2000, 0x1000_2400, 0x0200_1000),
                (0x1000_2400, 0x1000_3400, 0x0400_0000),
            ]
        );
    }

    #[test]
    fn synthetic_blob_survives_the_eh_frame_walk() {
        let entries = [
            (0x1000_1000u64, 0x1000_1800u64, 0x0400_0000u32 | 1),
            (0x1000_1800, 0x1000_2000, 0x0200_1000),
        ];
        let (blob, fdes) = build_fde_blob(&entries);
        assert_eq!(fdes.len(), 2);
        // The same bounds-checked walk used on real __eh_frame must
        // accept the synthetic blob and resolve both FDEs' CIEs inside
        // it, with the encoded pc ranges intact.
        let mut seen = Vec::new();
        let walk = eh_frame_visit(blob.as_ptr() as u64, blob.len() as u64, |e| {
            if e.cie_id != 0 {
                let cie = e.id_field_addr.wrapping_sub(e.cie_id);
                assert_eq!(cie, blob.as_ptr() as u64);
                let lo = u64::from_le_bytes(
                    blob[(e.id_field_addr + 4 - blob.as_ptr() as u64) as usize..][..8]
                        .try_into()
                        .unwrap(),
                );
                let len = u64::from_le_bytes(
                    blob[(e.id_field_addr + 12 - blob.as_ptr() as u64) as usize..][..8]
                        .try_into()
                        .unwrap(),
                );
                seen.push((lo, lo + len));
            }
        });
        assert_eq!(walk, EhWalk::Complete);
        assert_eq!(
            seen,
            vec![(0x1000_1000, 0x1000_1800), (0x1000_1800, 0x1000_2000)]
        );
    }

    #[test]
    fn parses_cie_fde_pointer_encoding() {
        let blob = cie_fde_blob();
        let base = blob.as_ptr() as u64;
        assert_eq!(
            parse_cie_fde_encoding(base, base, base + blob.len() as u64),
            Some(0x17)
        );
    }

    #[test]
    fn decodes_pcrel_pc_start_and_absolute_range() {
        let mut blob = cie_fde_blob();
        let base = blob.as_ptr() as u64;
        // pc_start target = base + 0x1000 => field value = 0x1000 - 33.
        let field = base + 33;
        let target = base + 0x1000;
        let rel = (target as i64 - field as i64) as i32;
        blob[33..37].copy_from_slice(&rel.to_le_bytes());
        // SAFETY: blob is a live allocation.
        let (pc_start, next) = read_encoded_p(field, 0x17, base, base + blob.len() as u64)
            .expect("pcrel sdata4 decodes");
        assert_eq!(pc_start, target);
        assert_eq!(next, base + 37);
        let (pc_len, end) = read_encoded_p(next, 0x07, base, base + blob.len() as u64)
            .expect("sdata4 range decodes");
        assert_eq!(pc_len, 0x100);
        assert_eq!(end, base + 41);
    }

    #[test]
    fn plain_cie_yields_absptr_encoding() {
        // Minimal version-1 CIE with an empty augmentation string.
        let mut blob = [0u8; 32];
        blob[0..4].copy_from_slice(&12u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0u32.to_le_bytes());
        blob[8] = 1; // version
        blob[9] = 0; // empty augmentation
        blob[10] = 1; // codeAlign
        blob[11] = 0x78; // dataAlign
        blob[12] = 0x1e; // retAddr
        let base = blob.as_ptr() as u64;
        assert_eq!(
            parse_cie_fde_encoding(base, base, base + blob.len() as u64),
            Some(PE_ABSPTR)
        );
    }

    #[test]
    fn walk_skips_interior_zero_padding() {
        // ld64 concatenates per-object __eh_frame subsections and pads
        // the seam with zero words. The walk must skip them and keep
        // registering later entries (r59: ABSW2 died after 3 FDEs).
        let mut blob = [0u8; 64];
        // CIE-like entry at 0 (len 16 => 20 bytes).
        blob[0..4].copy_from_slice(&16u32.to_le_bytes());
        // zero padding at 20..24 (subsection seam)
        // FDE-like entry at 24 (len 12 => 16 bytes, CIE id 24 = 48-24).
        blob[24..28].copy_from_slice(&12u32.to_le_bytes());
        blob[28..32].copy_from_slice(&24u32.to_le_bytes());
        // more zero padding at 40..48
        // FDE-like entry at 48 (len 12 => 16 bytes, CIE id 48 = 96-48...
        //   use the 24-word id: id_field at 52, cie = 52-28 = 24? no -
        //   cie must resolve to the CIE at 0: id = 52-0 = 52).
        blob[48..52].copy_from_slice(&12u32.to_le_bytes());
        blob[52..56].copy_from_slice(&52u32.to_le_bytes());
        let mut seen = Vec::new();
        let walk = eh_frame_visit(blob.as_ptr() as u64, 64, |e| {
            seen.push((e.start - blob.as_ptr() as u64, e.cie_id));
        });
        assert_eq!(walk, EhWalk::Complete);
        assert_eq!(seen, vec![(0, 0), (24, 24), (48, 52)]);
    }

    #[test]
    fn walk_accepts_trailing_zero_tail() {
        // CIE-like entry (len 16) then trailing zeros.
        let mut blob = [0u8; 32];
        blob[0..4].copy_from_slice(&16u32.to_le_bytes());
        blob[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            eh_frame_walk(blob.as_ptr() as u64, 24),
            EhWalk::Complete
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
            EhWalk::Complete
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
            EhWalk::Complete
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
        assert_eq!(walk, EhWalk::Complete);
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
        assert_eq!(walk, EhWalk::Complete);
        assert_eq!(seen, vec![(0, 0, 12)]);
    }
}
