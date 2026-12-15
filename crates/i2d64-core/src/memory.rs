/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Guest memory management.
//!
//! Guest images are mapped with `mmap(MAP_FIXED)` at their preferred
//! addresses when those are free (the normal case on Android, where the
//! host binary sits far away from the iOS load addresses). When the
//! preferred range is busy we reserve a PROT_NONE range nearby and map
//! into it, which is the slide the loader reports.
//!
//! Guest `malloc` is served by the host allocator: guest and host share
//! an address space, so a guest pointer returned by our `malloc` HLE
//! function is a real pointer the guest can dereference, and `free`
//! matches. This is also what makes the HLE layer testable on a desktop.

use crate::mem::{GuestUSize, MutVoidPtr};

pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

#[cfg(unix)]
const MAP_PRIVATE: i32 = 0x02;
#[cfg(unix)]
const MAP_ANONYMOUS: i32 = 0x20;
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
#[cfg(unix)]
const MAP_FIXED: i32 = 0x10;
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const MAP_NORESERVE: i32 = 0x4000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemError {
    /// `mmap`/`mprotect` failed with this host errno.
    Syscall(i32),
    /// This platform has no mmap-based memory manager (yet).
    UnsupportedPlatform,
    /// No free address range of the requested size was found.
    NoFreeRange(u64),
    /// Address/size not page aligned where alignment is required.
    Misaligned(u64),
}

impl std::fmt::Display for MemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemError::Syscall(e) => write!(f, "memory syscall failed (host errno {e})"),
            MemError::UnsupportedPlatform => {
                write!(f, "memory manager requires a Unix host")
            }
            MemError::NoFreeRange(size) => {
                write!(f, "no free address range of {size:#x} bytes")
            }
            MemError::Misaligned(addr) => write!(f, "address {addr:#x} is not page aligned"),
        }
    }
}

impl std::error::Error for MemError {}

/// One mapped guest region, for crash reports and bounds checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub base: GuestUSize,
    pub size: GuestUSize,
    pub prot: i32,
    pub label: String,
}

impl Region {
    pub fn end(&self) -> GuestUSize {
        self.base + self.size
    }

    pub fn contains(&self, addr: GuestUSize, len: GuestUSize) -> bool {
        addr >= self.base && addr.saturating_add(len) <= self.end()
    }

    pub fn prot_string(&self) -> String {
        let mut s = String::new();
        s.push(if self.prot & PROT_READ != 0 { 'r' } else { '-' });
        s.push(if self.prot & PROT_WRITE != 0 {
            'w'
        } else {
            '-'
        });
        s.push(if self.prot & PROT_EXEC != 0 { 'x' } else { '-' });
        s
    }

    pub fn describe(&self) -> String {
        format!(
            "{:#x}..{:#x} {} {}",
            self.base,
            self.end(),
            self.prot_string(),
            self.label
        )
    }
}

/// Host page size (4K on all supported targets, but ask anyway).
pub fn page_size() -> GuestUSize {
    #[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
    {
        // SAFETY: sysconf with a valid constant cannot fault.
        let v = unsafe { libc_sysconf(30) }; // _SC_PAGESIZE == 30 on Linux/glibc and bionic
        if v > 0 {
            return v as GuestUSize;
        }
    }
    4096
}

#[cfg(unix)]
unsafe extern "C" {
    fn mmap(
        addr: *mut std::ffi::c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut std::ffi::c_void;
    fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
    fn mprotect(addr: *mut std::ffi::c_void, len: usize, prot: i32) -> i32;
    fn sysconf(name: i32) -> i64;
    #[allow(dead_code)] // guest_malloc prefers calloc; malloc kept for parity
    fn malloc(size: usize) -> *mut std::ffi::c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut std::ffi::c_void;
    fn realloc(ptr: *mut std::ffi::c_void, size: usize) -> *mut std::ffi::c_void;
    fn free(ptr: *mut std::ffi::c_void);
    fn posix_memalign(memptr: *mut *mut std::ffi::c_void, alignment: usize, size: usize) -> i32;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut i32;
    #[cfg(target_os = "macos")]
    fn __error() -> *mut i32;
    #[cfg(all(unix, not(target_os = "android"), not(target_os = "macos")))]
    fn __errno_location() -> *mut i32;
}

#[cfg(unix)]
unsafe fn host_errno_ptr() -> *mut i32 {
    #[cfg(target_os = "android")]
    {
        unsafe { __errno() }
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { __error() }
    }
    #[cfg(all(unix, not(target_os = "android"), not(target_os = "macos")))]
    {
        unsafe { __errno_location() }
    }
}

#[cfg(unix)]
unsafe fn libc_sysconf(name: i32) -> i64 {
    // SAFETY: plain FFI call with a constant argument.
    unsafe { sysconf(name) }
}

/// Host errno of the calling thread (Linux/Android numbering).
pub fn host_errno() -> i32 {
    #[cfg(unix)]
    {
        unsafe { *host_errno_ptr() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Set the host thread's errno. Used sparingly: HLE code keeps guest
/// errno separately (see `thread`), this is for syscall wrappers.
pub fn set_host_errno(value: i32) {
    #[cfg(unix)]
    {
        // SAFETY: same contract as host_errno.
        unsafe { *host_errno_ptr() = value };
    }
    #[cfg(not(unix))]
    {
        let _ = value;
    }
}

/// Translate a Linux/Android host errno to the Darwin errno a guest
/// program expects. Values not listed are identical on both systems
/// (1..=34 match). Based on Darwin `sys/errno.h`.
pub fn translate_errno(host: i32) -> i32 {
    match host {
        11 => 35,  // EAGAIN -> EAGAIN (Linux 11, Darwin 35)
        35 => 11,  // EDEADLK
        36 => 63,  // ENAMETOOLONG
        38 => 78,  // ENOSYS
        39 => 66,  // ENOTEMPTY
        40 => 62,  // ELOOP
        42 => 91,  // ENOMSG
        43 => 90,  // EIDRM
        61 => 93,  // ENOATTR
        74 => 94,  // EBADMSG
        75 => 84,  // EOVERFLOW
        84 => 92,  // EILSEQ
        88 => 38,  // ENOTSOCK
        89 => 39,  // EDESTADDRREQ
        90 => 40,  // EMSGSIZE
        91 => 41,  // EPROTOTYPE
        92 => 42,  // ENOPROTOOPT
        93 => 43,  // EPROTONOSUPPORT
        94 => 44,  // ESOCKTNOSUPPORT
        95 => 45,  // EOPNOTSUPP
        96 => 46,  // EPFNOSUPPORT
        97 => 47,  // EAFNOSUPPORT
        98 => 48,  // EADDRINUSE
        99 => 49,  // EADDRNOTAVAIL
        100 => 50, // ENETDOWN
        101 => 51, // ENETUNREACH
        102 => 52, // ENETRESET
        103 => 53, // ECONNABORTED
        104 => 54, // ECONNRESET
        105 => 55, // ENOBUFS
        106 => 56, // EISCONN
        107 => 57, // ENOTCONN
        108 => 58, // ESHUTDOWN
        109 => 59, // ETOOMANYREFS
        110 => 60, // ETIMEDOUT
        111 => 61, // ECONNREFUSED
        112 => 64, // EHOSTDOWN
        113 => 65, // EHOSTUNREACH
        114 => 37, // EALREADY
        115 => 36, // EINPROGRESS
        116 => 70, // ESTALE
        117 => 71, // EREMOTE
        122 => 69, // EDQUOT
        125 => 89, // ECANCELED
        other => other,
    }
}

/// Darwin `ENOSYS` for guest code.
pub const DARWIN_ENOSYS: i32 = 78;
/// Darwin `EINVAL`.
pub const DARWIN_EINVAL: i32 = 22;
/// Darwin EAGAIN.
pub const DARWIN_EAGAIN: i32 = 35;
/// Darwin `EBADF`.
pub const DARWIN_EBADF: i32 = 9;
/// Darwin `ENOENT`.
pub const DARWIN_ENOENT: i32 = 2;
/// Darwin `EACCES`.
pub const DARWIN_EACCES: i32 = 13;
/// Darwin `EINTR`.
pub const DARWIN_EINTR: i32 = 4;

/// Darwin `EILSEQ` — invalid multi-byte sequence.
pub const DARWIN_EILSEQ: i32 = 92;

/// Guest `malloc` (host allocator; see module docs).
/// Uses `calloc` so uninitialized struct fields in C++/ObjC guest heap
/// objects never read recycled Android Scudo heap garbage.
pub fn guest_malloc(size: GuestUSize) -> MutVoidPtr {
    #[cfg(unix)]
    {
        let p = unsafe { calloc(1, size.max(1) as usize) };
        MutVoidPtr::from_bits(p as usize as GuestUSize)
    }
    #[cfg(not(unix))]
    {
        let _ = size;
        MutVoidPtr::null()
    }
}

/// Guest `calloc`.
pub fn guest_calloc(nmemb: GuestUSize, size: GuestUSize) -> MutVoidPtr {
    #[cfg(unix)]
    {
        // SAFETY: calloc handles overflow by returning null.
        let p = unsafe { calloc(nmemb as usize, size.max(1) as usize) };
        MutVoidPtr::from_bits(p as usize as GuestUSize)
    }
    #[cfg(not(unix))]
    {
        let _ = (nmemb, size);
        MutVoidPtr::null()
    }
}

/// Guest `realloc`.
pub fn guest_realloc(ptr: MutVoidPtr, size: GuestUSize) -> MutVoidPtr {
    #[cfg(unix)]
    {
        // SAFETY: ptr is either null or a live guest_malloc pointer;
        // realloc semantics match Darwin's.
        let p = unsafe { realloc(ptr.as_host_mut_ptr() as *mut _, size.max(1) as usize) };
        MutVoidPtr::from_bits(p as usize as GuestUSize)
    }
    #[cfg(not(unix))]
    {
        let _ = (ptr, size);
        MutVoidPtr::null()
    }
}

/// Guest `free`. Null is a no-op, as in C.
pub fn guest_free(ptr: MutVoidPtr) {
    if ptr.is_null() {
        return;
    }
    #[cfg(unix)]
    {
        // SAFETY: ptr came from guest_malloc/guest_calloc/guest_realloc
        // or a guest allocation we handed out; freeing others is a
        // guest bug that would corrupt any allocator equally.
        unsafe { free(ptr.as_host_mut_ptr() as *mut _) };
    }
    #[cfg(not(unix))]
    {
        let _ = ptr;
    }
}

/// Guest aligned allocation (`aligned_alloc`/`posix_memalign`).
pub fn guest_aligned_alloc(alignment: GuestUSize, size: GuestUSize) -> MutVoidPtr {
    #[cfg(unix)]
    {
        let align = alignment.max(16).next_power_of_two();
        let mut out: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: posix_memalign writes through memptr on success.
        let rc = unsafe { posix_memalign(&mut out, align as usize, size.max(1) as usize) };
        if rc == 0 {
            MutVoidPtr::from_bits(out as usize as GuestUSize)
        } else {
            MutVoidPtr::null()
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (alignment, size);
        MutVoidPtr::null()
    }
}

/// Flush the instruction cache for a range the host just wrote to
/// (loader copies and the patcher). Implemented directly with ARMv8-A
/// EL0 cache maintenance instructions (`dc cvau` + `ic ivau`) so the
/// shared library never depends on an external `__clear_cache` symbol
/// from `libclang_rt.builtins` (which Bionic `libc.so` does not export).
pub fn flush_icache(addr: GuestUSize, len: GuestUSize) {
    #[cfg(all(unix, target_arch = "aarch64"))]
    {
        if len == 0 {
            return;
        }
        // SAFETY: `addr..addr+len` is a mapped guest code region in our
        // address space; `ctr_el0`, `dc cvau`, and `ic ivau` are
        // unprivileged EL0 instructions mandated by ARMv8-A.
        unsafe {
            aarch64_clear_cache_range(addr as usize, (addr + len) as usize);
        }
    }
    #[cfg(not(all(unix, target_arch = "aarch64")))]
    {
        let _ = (addr, len);
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
#[inline]
unsafe fn aarch64_clear_cache_range(start: usize, end: usize) {
    if start >= end {
        return;
    }
    let ctr_el0: u64;
    // SAFETY: `ctr_el0` is readable from EL0 on Linux/Android/macOS ARM64.
    unsafe {
        core::arch::asm!(
            "mrs {ctr}, ctr_el0",
            ctr = out(reg) ctr_el0,
            options(nomem, nostack, preserves_flags),
        );
    }
    let dminline_shift = ((ctr_el0 >> 16) & 0xf) as usize;
    let iminline_shift = (ctr_el0 & 0xf) as usize;
    let dline = (4usize << dminline_shift).clamp(16, 4096);
    let iline = (4usize << iminline_shift).clamp(16, 4096);

    let mut daddr = start & !(dline - 1);
    while daddr < end {
        // SAFETY: `dc cvau` cleans data cache by VA to Point of Unification.
        unsafe {
            core::arch::asm!(
                "dc cvau, {p}",
                p = in(reg) daddr,
                options(nostack, preserves_flags),
            );
        }
        daddr = daddr.saturating_add(dline);
    }
    unsafe {
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    }

    let mut iaddr = start & !(iline - 1);
    while iaddr < end {
        // SAFETY: `ic ivau` invalidates instruction cache by VA to PoU.
        unsafe {
            core::arch::asm!(
                "ic ivau, {p}",
                p = in(reg) iaddr,
                options(nostack, preserves_flags),
            );
        }
        iaddr = iaddr.saturating_add(iline);
    }
    unsafe {
        core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags),);
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
#[no_mangle]
pub unsafe extern "C" fn __clear_cache(start: *mut std::ffi::c_void, end: *mut std::ffi::c_void) {
    unsafe {
        aarch64_clear_cache_range(start as usize, end as usize);
    }
}

/// The guest memory manager: tracks mapped regions and owns the
/// `mmap` calls. Not thread-safe by itself; the loader uses it during
/// load, then it is only read (regions) while the guest runs.
#[derive(Debug, Default)]
pub struct MemoryManager {
    regions: Vec<Region>,
}

impl MemoryManager {
    pub fn new() -> MemoryManager {
        MemoryManager {
            regions: Vec::new(),
        }
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn region_containing(&self, addr: GuestUSize) -> Option<&Region> {
        let untagged = addr & 0x0000_ffff_ffff_ffff;
        // `record` keeps `regions` sorted by base and non-overlapping, so
        // the only possible match for a query is the last region starting
        // at or below it. Both spellings (tagged and untagged) are tried
        // and the earlier of the two wins, exactly like the old linear
        // scan - just without the scan (it ran up to 4x per traced call).
        let hit = |a: GuestUSize| -> Option<&Region> {
            let i = self.regions.partition_point(|r| r.base <= a);
            self.regions
                .get(i.wrapping_sub(1))
                .filter(|r| r.contains(a, 1))
        };
        match (hit(addr), hit(untagged)) {
            (Some(a), Some(b)) => Some(if a.base <= b.base { a } else { b }),
            (Some(r), None) | (None, Some(r)) => Some(r),
            (None, None) => None,
        }
    }

    pub fn is_mapped(&self, addr: GuestUSize, len: GuestUSize) -> bool {
        let untagged = addr & 0x0000_ffff_ffff_ffff;
        // Same sorted/non-overlapping invariant as `region_containing`.
        let hit = |a: GuestUSize| -> bool {
            let i = self.regions.partition_point(|r| r.base <= a);
            self.regions
                .get(i.wrapping_sub(1))
                .is_some_and(|r| r.contains(a, len))
        };
        if hit(addr) || hit(untagged) {
            return true;
        }
        // HLE allocations (`guest_malloc`) live in host memory that is not
        // part of the guest region map — same fallback `is_writable` uses.
        // (Without this, every handler that validated a malloc'd buffer
        // with `is_mapped` rejected it: e.g. `CCCrypt` returned
        // kCCParamError for perfectly valid input and Angry Birds threw.)
        if !crate::mem::is_valid_guest_ptr(addr) {
            return false;
        }
        len == 0 || crate::mem::is_valid_guest_ptr(addr + len - 1)
    }

    /// True when `[addr, addr + len)` is mapped *and* writable.
    ///
    /// A reservation (`MAP_NORESERVE`, no permissions) is address space
    /// only: touching it would fault, so callers that write to a
    /// guest-supplied buffer must ask this instead of `is_mapped`.
    pub fn is_writable(&self, addr: GuestUSize, len: GuestUSize) -> bool {
        let untagged = addr & 0x0000_ffff_ffff_ffff;
        match self.region_containing(addr) {
            Some(region) => {
                region.prot & PROT_WRITE != 0
                    && (region.contains(addr, len) || region.contains(untagged, len))
            }
            // HLE allocations (`guest_malloc`) live in host memory that is
            // not part of the guest region map; fall back to the pointer
            // sanity check the write helpers use.
            None => crate::mem::is_valid_guest_ptr(addr),
        }
    }

    fn record(&mut self, base: GuestUSize, size: GuestUSize, prot: i32, label: &str) {
        // Replace any overlapping record (segments are mapped over the
        // reservation, which we do not record separately).
        self.regions
            .retain(|r| r.end() <= base || r.base >= base + size);
        self.regions.push(Region {
            base,
            size,
            prot,
            label: label.to_string(),
        });
        self.regions.sort_by_key(|r| r.base);
    }

    /// Map `size` bytes at exactly `addr` (page aligned), replacing
    /// anything there. Used for guest segments and trampolines.
    pub fn map_fixed(
        &mut self,
        addr: GuestUSize,
        size: GuestUSize,
        prot: i32,
        label: &str,
    ) -> Result<GuestUSize, MemError> {
        #[cfg(unix)]
        {
            let page = page_size();
            if addr % page != 0 {
                return Err(MemError::Misaligned(addr));
            }
            let rounded = crate::mem::align_up(size.max(1), page);
            // SAFETY: plain mmap FFI. MAP_FIXED replaces any existing
            // mapping at addr, which is the point: the loader owns the
            // guest address range it asked us to map.
            let p = unsafe {
                mmap(
                    addr as *mut std::ffi::c_void,
                    rounded as usize,
                    prot,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if p as isize == -1 {
                return Err(MemError::Syscall(host_errno()));
            }
            debug_assert_eq!(p as usize as GuestUSize, addr);
            self.record(addr, rounded, prot, label);
            Ok(addr)
        }
        #[cfg(not(unix))]
        {
            let _ = (addr, size, prot, label);
            Err(MemError::UnsupportedPlatform)
        }
    }

    /// Reserve `size` bytes (PROT_NONE) at or near `hint`, returning the
    /// chosen base. Tries the hint first with MAP_FIXED_NOREPLACE where
    /// available, then steps away in 256MB strides.
    pub fn reserve(
        &mut self,
        size: GuestUSize,
        align: GuestUSize,
        hint: GuestUSize,
        label: &str,
    ) -> Result<GuestUSize, MemError> {
        #[cfg(unix)]
        {
            let page = page_size();
            let rounded = crate::mem::align_up(size.max(1), page);
            let align = align.max(page);
            let mut candidates: Vec<GuestUSize> = Vec::new();
            let aligned_hint = crate::mem::align_up(hint, align);
            candidates.push(aligned_hint);
            for i in 1..64u64 {
                candidates.push(aligned_hint + i * 0x1000_0000);
            }
            for i in 1..16u64 {
                if aligned_hint >= i * 0x1000_0000 + size {
                    candidates.push(aligned_hint - i * 0x1000_0000);
                }
            }
            for cand in candidates {
                if cand == 0 {
                    continue;
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
                // SAFETY: mmap FFI with a fresh anonymous mapping.
                let p = unsafe {
                    mmap(
                        cand as *mut std::ffi::c_void,
                        rounded as usize,
                        PROT_NONE,
                        flags,
                        -1,
                        0,
                    )
                };
                if p as isize != -1 && p as usize as GuestUSize == cand {
                    self.record(cand, rounded, PROT_NONE, label);
                    return Ok(cand);
                }
                if p as isize != -1 {
                    unsafe {
                        let _ = munmap(p, rounded as usize);
                    }
                }
            }
            // Fallback: let the kernel pick an unmapped range with alignment padding.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let fb_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let fb_flags = MAP_PRIVATE | MAP_ANONYMOUS;
            let over = rounded + align;
            let p = unsafe {
                mmap(
                    aligned_hint as *mut std::ffi::c_void,
                    over as usize,
                    PROT_NONE,
                    fb_flags,
                    -1,
                    0,
                )
            };
            if p as isize != -1 {
                let raw = p as usize as GuestUSize;
                let aligned = crate::mem::align_up(raw, align);
                self.record(aligned, rounded, PROT_NONE, label);
                return Ok(aligned);
            }
            Err(MemError::NoFreeRange(size))
        }
        #[cfg(not(unix))]
        {
            let _ = (size, align, hint, label);
            Err(MemError::UnsupportedPlatform)
        }
    }

    /// Change protection of a previously mapped range.
    pub fn protect(
        &mut self,
        addr: GuestUSize,
        size: GuestUSize,
        prot: i32,
    ) -> Result<(), MemError> {
        #[cfg(unix)]
        {
            let page = page_size();
            let start = crate::mem::align_down(addr, page);
            let end = crate::mem::align_up(addr + size, page);
            // SAFETY: mprotect on a range we mapped.
            let rc =
                unsafe { mprotect(start as *mut std::ffi::c_void, (end - start) as usize, prot) };
            if rc != 0 {
                return Err(MemError::Syscall(host_errno()));
            }
            for region in self.regions.iter_mut() {
                if region.base == start {
                    region.prot = prot;
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (addr, size, prot);
            Err(MemError::UnsupportedPlatform)
        }
    }

    /// Unmap a range and forget it.
    pub fn unmap(&mut self, addr: GuestUSize, size: GuestUSize) -> Result<(), MemError> {
        #[cfg(unix)]
        {
            // SAFETY: munmap on a range we mapped.
            let rc = unsafe { munmap(addr as *mut std::ffi::c_void, size as usize) };
            if rc != 0 {
                return Err(MemError::Syscall(host_errno()));
            }
            self.regions.retain(|r| !(r.base == addr && r.size == size));
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (addr, size);
            Err(MemError::UnsupportedPlatform)
        }
    }
}

impl Drop for MemoryManager {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            for r in self.regions.drain(..) {
                if r.base != 0 && r.size != 0 {
                    unsafe {
                        let _ = munmap(r.base as *mut std::ffi::c_void, r.size as usize);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_translation() {
        // Identical range.
        assert_eq!(translate_errno(2), 2);
        assert_eq!(translate_errno(22), 22);
        // Differing values.
        assert_eq!(translate_errno(11), 35); // EAGAIN
        assert_eq!(translate_errno(35), 11); // EDEADLK
        assert_eq!(translate_errno(111), 61); // ECONNREFUSED
        assert_eq!(translate_errno(38), 78); // ENOSYS
        assert_eq!(translate_errno(39), 66); // ENOTEMPTY
    }

    #[test]
    fn guest_malloc_round_trip() {
        let p = guest_malloc(64);
        assert!(!p.is_null());
        // SAFETY: p points to 64 writable bytes.
        unsafe {
            p.cast::<u8>().write(0xAB);
            assert_eq!(p.cast::<u8>().read(), 0xAB);
        }
        let p2 = guest_realloc(p, 128);
        assert!(!p2.is_null());
        guest_free(p2);
        guest_free(MutVoidPtr::null());
    }

    #[cfg(unix)]
    #[test]
    fn reserve_and_map() {
        let mut mm = MemoryManager::new();
        let base = mm.reserve(0x8000, 0x4000, 0x1000_0000, "test").unwrap();
        assert_eq!(base % 0x4000, 0);
        mm.map_fixed(base, 0x4000, PROT_READ | PROT_WRITE, "page")
            .unwrap();
        // SAFETY: we just mapped this page RW.
        unsafe {
            (base as *mut u64).write(42);
            assert_eq!((base as *const u64).read(), 42);
        }
        assert!(mm.is_mapped(base, 8));
        assert!(mm.region_containing(base).is_some());
        mm.protect(base, 0x1000, PROT_READ).unwrap();
        mm.unmap(base, 0x8000).unwrap();
    }
}

#[cfg(test)]
mod region_lookup_tests {
    use super::*;

    /// The binary-search lookup must agree with the old linear scan
    /// (sorted, non-overlapping regions; tagged and untagged queries;
    /// exact edges and gaps).
    #[test]
    fn region_lookup_matches_linear_scan_semantics() {
        let mut m = MemoryManager::new();
        for (addr, size) in [
            (0x2000_0000u64, 0x1000u64),
            (0x2000_2000, 0x1000),
            (0x2000_5000, 0x2000),
        ] {
            m.map_fixed(addr, size, PROT_READ | PROT_WRITE, "t")
                .unwrap();
        }
        for (addr, size) in [
            (0x2000_0000u64, 0x1000u64),
            (0x2000_2000, 0x1000),
            (0x2000_5000, 0x2000),
        ] {
            assert!(m.region_containing(addr).is_some(), "base {addr:#x}");
            assert!(m.region_containing(addr + size - 1).is_some(), "end {addr:#x}");
            assert!(m.is_mapped(addr, 1));
        }
        // Gaps and out-of-range stay unmapped.
        assert!(m.region_containing(0x2000_1000).is_none());
        assert!(m.region_containing(0x2000_4000).is_none());
        assert!(m.region_containing(0x3000_0000).is_none());
        assert!(m.region_containing(0x1000).is_none());
        // Heap-style tagged pointers resolve through the untagged form.
        let tagged = 0x2000_2000u64 | (0xb4u64 << 56);
        assert_eq!(
            m.region_containing(tagged).map(|r| r.base),
            Some(0x2000_2000)
        );
        // A mapping over an existing one replaces its record (sorted,
        // non-overlapping invariant preserved).
        m.map_fixed(0x2000_2000, 0x3000, PROT_READ, "t2").unwrap();
        let r = m.region_containing(0x2000_2fff).unwrap();
        assert_eq!(r.base, 0x2000_2000);
        assert_eq!(r.size, 0x3000);
        assert!(m.region_containing(0x2000_5000).is_some());
    }
}
