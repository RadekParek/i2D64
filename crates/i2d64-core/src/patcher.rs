/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Load-time code patching.
//!
//! Three instruction shapes in guest code cannot run as-is on a Linux /
//! Android host:
//!
//! * `svc #0` with the Darwin syscall number in `x16`. On the host this
//!   would be interpreted with the Linux convention (`x8`), so we
//!   replace it with a branch to a per-site trampoline that enters the
//!   host dispatcher (index tagged with [PATCH_INDEX_TAG]).
//! * `mrs xN, tpidrro_el0` (and `tpidr_el0`), which read the guest TLS
//!   base. Replaced the same way; the dispatcher fills `xN` with the
//!   current guest thread's TLS pointer.
//! * `mrs xN, cntpct_el0` / `cntvct_el0` / `cntfrq_el0`, which read the
//!   ARM64 system counters. Many hosts trap EL0 counter access (the
//!   guest sees `SIGILL`), and the counter frequency varies by device,
//!   so the reads are emulated instead: `cntfrq_el0` reports
//!   [COUNTER_FREQ_HZ] and the counters report monotonic nanoseconds
//!   ([emulated_counter_value]), a consistent pair that matches the
//!   `mach_absolute_time` HLE (nanoseconds, 1/1 timebase).
//!
//! Trampoline stubs live in a pool mapped near the guest image (within
//! ±128MB so the `b` patch reaches). Stubs load the host entry address
//! from a literal pool instead of branching directly, because the host
//! binary is usually much further than 128MB from the guest image.
//!
//! Entry/exit protocol (implemented in `abi`'s assembly):
//! * Host-function stubs are reached by a normal call, so `lr` is the
//!   return address and the entry point returns with `ret`.
//! * Patch stubs are reached by a plain `b` from mid-function, so the
//!   stub pushes the guest `lr` and `x16`, loads `lr = site + 4` and
//!   branches to the patch entry point, whose epilogue restores the
//!   guest `lr` and branches to `site + 4`. The epilogue clobbers
//!   `x17` (the IP1 scratch register); no compiler keeps a live value
//!   in `x17` across a syscall or a TLS access, so this is safe in
//!   practice and documented here rather than hidden.
//!
//! All encoders here are pure functions and are unit-tested against
//! known-good encodings (verified with an assembler).

use crate::mem::GuestUSize;

/// Dispatcher index tag for patch sites (host-function indices are
/// below this). The low bits are the patch-site id.
pub const PATCH_INDEX_TAG: u32 = 0x8000_0000;
/// Dispatcher index tag for the `mrs tpidr*` sites is the same space;
/// the site table tells syscalls from TLS reads.
pub const HOST_STUB_SIZE: usize = 32;
pub const PATCH_STUB_SIZE: usize = 48;

/// `svc #imm` (Darwin uses `svc #0` with the number in `x16`).
pub fn is_svc(insn: u32) -> bool {
    insn & 0xffe0_001f == 0xd400_0001
}

pub fn svc_imm(insn: u32) -> u32 {
    (insn >> 5) & 0xffff
}

/// `mrs xN, tpidrro_el0` base encoding (Rt in the low 5 bits).
pub const MRS_TPIDRRO_EL0: u32 = 0xd53b_d060;
/// `mrs xN, tpidr_el0` base encoding.
pub const MRS_TPIDR_EL0: u32 = 0xd53b_d040;
/// `mrs xN, cntfrq_el0` base encoding (counter frequency).
pub const MRS_CNTFRQ_EL0: u32 = 0xd53b_e000;
/// `mrs xN, cntpct_el0` base encoding (physical count).
pub const MRS_CNTPCT_EL0: u32 = 0xd53b_e020;
/// `mrs xN, cntvct_el0` base encoding (virtual count).
pub const MRS_CNTVCT_EL0: u32 = 0xd53b_e040;

pub fn mrs_tls_dest(insn: u32) -> Option<u32> {
    if insn & 0xffff_ffe0 == MRS_TPIDRRO_EL0 || insn & 0xffff_ffe0 == MRS_TPIDR_EL0 {
        Some(insn & 0x1f)
    } else {
        None
    }
}

/// Which emulated system counter a [`PatchKind::CounterRead`] site reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterReg {
    /// `cntfrq_el0`: counter frequency in ticks per second.
    Freq,
    /// `cntpct_el0` / `cntvct_el0`: counter value.
    Count,
}

/// Destination register and counter kind for `mrs xN, cnt*_el0`
/// (Rt in the low 5 bits).
pub fn mrs_counter_dest(insn: u32) -> Option<(u32, CounterReg)> {
    let reg = match insn & 0xffff_ffe0 {
        MRS_CNTFRQ_EL0 => CounterReg::Freq,
        MRS_CNTPCT_EL0 | MRS_CNTVCT_EL0 => CounterReg::Count,
        _ => return None,
    };
    Some((insn & 0x1f, reg))
}

/// Emulated `cntfrq_el0`: 1 GHz, so emulated counter ticks are
/// nanoseconds — the same convention as the `mach_absolute_time` HLE.
pub const COUNTER_FREQ_HZ: u64 = 1_000_000_000;

/// Value the emulated system counter registers report: `cntfrq_el0`
/// returns [COUNTER_FREQ_HZ]; `cntpct_el0` / `cntvct_el0` return
/// `CLOCK_MONOTONIC` nanoseconds.
///
/// Async-signal-safe (plain `clock_gettime`), so the SIGILL recovery in
/// `abi` can call it too. On non-Unix hosts (where guest code never
/// runs) the counter reads 0.
pub fn emulated_counter_value(reg: CounterReg) -> u64 {
    match reg {
        CounterReg::Freq => COUNTER_FREQ_HZ,
        CounterReg::Count => monotonic_nanos(),
    }
}

/// `CLOCK_MONOTONIC` value per platform (Rust's `std::time` exposes no
/// absolute monotonic reading).
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const CLOCK_MONOTONIC: i32 = 1;
#[cfg(all(unix, target_os = "macos"))]
const CLOCK_MONOTONIC: i32 = 6;
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
const CLOCK_MONOTONIC: i32 = 1; // best-effort for other hosts

#[cfg(unix)]
#[repr(C)]
struct HostTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(unix)]
fn monotonic_nanos() -> u64 {
    // SAFETY: `clock_gettime` is async-signal-safe and fills the
    // stack-local timespec; the clock id is the platform's
    // `CLOCK_MONOTONIC` and the struct layout matches the host's.
    unsafe {
        extern "C" {
            fn clock_gettime(clk: i32, ts: *mut HostTimespec) -> i32;
        }
        let mut ts = HostTimespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) != 0 {
            return 0;
        }
        (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
    }
}

#[cfg(not(unix))]
fn monotonic_nanos() -> u64 {
    0
}

/// Encode `b target` at `pc`, or `None` if out of range.
pub fn encode_b(pc: GuestUSize, target: GuestUSize) -> Option<u32> {
    let offset = (target as i64).wrapping_sub(pc as i64);
    if offset % 4 != 0 {
        return None;
    }
    let imm26 = offset / 4;
    if !(-0x200_0000..0x200_0000).contains(&imm26) {
        return None;
    }
    Some(0x1400_0000 | ((imm26 as u32) & 0x03ff_ffff))
}

/// Encode `bl target` at `pc`, or `None` if out of range.
pub fn encode_bl(pc: GuestUSize, target: GuestUSize) -> Option<u32> {
    let offset = (target as i64).wrapping_sub(pc as i64);
    if offset % 4 != 0 {
        return None;
    }
    let imm26 = offset / 4;
    if !(-0x200_0000..0x200_0000).contains(&imm26) {
        return None;
    }
    Some(0x9400_0000 | ((imm26 as u32) & 0x03ff_ffff))
}

/// `movz xRd, #imm16` (shift 0) or with `lsl #16` when `shift16`.
pub fn encode_movz(rd: u32, imm16: u16, shift16: bool) -> u32 {
    let hw = if shift16 { 1 } else { 0 };
    0xd280_0000 | (hw << 21) | ((imm16 as u32) << 5) | rd
}

/// `movk xRd, #imm16, lsl #16`.
pub fn encode_movk16(rd: u32, imm16: u16) -> u32 {
    0xf2a0_0000 | ((imm16 as u32) << 5) | rd
}

/// `ldr xRt, [pc, #byte_offset]` (literal, 64-bit).
pub fn encode_ldr_literal(rt: u32, byte_offset: i64) -> Option<u32> {
    if byte_offset % 4 != 0 {
        return None;
    }
    let imm19 = byte_offset / 4;
    if !(-0x4_0000..0x4_0000).contains(&imm19) {
        return None;
    }
    Some(0x5800_0000 | (((imm19 as u32) & 0x7_ffff) << 5) | rt)
}

/// `str xRt, [xRn, #-16]!` (pre-index immediate store).
pub fn encode_str_pre16(rt: u32, rn: u32) -> u32 {
    // imm9 = -16, mode = 3 (pre-index): verified encoding template.
    0xf81f_0fe0 | (rn << 5) & 0x3e0 | rt
}

/// `ldr xRt, [xRn], #16` (post-index immediate load).
pub fn encode_ldr_post16(rt: u32, rn: u32) -> u32 {
    0xf841_07e0 | (rn << 5) & 0x3e0 | rt
}

/// `br xRn`.
pub fn encode_br(rn: u32) -> u32 {
    0xd61f_0000 | (rn << 5)
}

/// `blr xRn`.
pub fn encode_blr(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}

/// `ret`.
pub fn encode_ret() -> u32 {
    0xd65f_03c0
}

/// `mov xRd, xRm` (ORR with XZR).
pub fn encode_mov_reg(rd: u32, rm: u32) -> u32 {
    0xaa00_03e0 | (rm << 16) | rd
}

/// `adrp xRd, page` at `pc` for an absolute page address.
pub fn encode_adrp(rd: u32, pc: GuestUSize, page: GuestUSize) -> Option<u32> {
    let imm = ((page as i64).wrapping_sub((pc & !0xfff) as i64) >> 12) as i64;
    if !(-0x10_0000..0x10_0000).contains(&imm) {
        return None;
    }
    let imm_u = imm as u32;
    Some(0x9000_0000 | ((imm_u & 0x3) << 29) | (((imm_u >> 2) & 0x7_ffff) << 5) | rd)
}

/// `add xRd, xRn, #imm12`.
pub fn encode_add_imm(rd: u32, rn: u32, imm12: u16) -> u32 {
    0x9100_0000 | ((imm12 as u32) << 10) | (rn << 5) | rd
}

/// `sub xRd, xRn, #imm12`.
pub fn encode_sub_imm(rd: u32, rn: u32, imm12: u16) -> u32 {
    0xd100_0000 | ((imm12 as u32) << 10) | (rn << 5) | rd
}

/// One patch site found in guest code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    /// Darwin syscall (`svc`), number arrives in `x16`.
    Syscall,
    /// TLS base read (`mrs xN, tpidrro_el0`); fill register `rt`.
    TlsRead { rt: u32 },
    /// System counter read (`mrs xN, cntfrq_el0` / `cntpct_el0` /
    /// `cntvct_el0`); fill register `rt` with
    /// [emulated_counter_value] of `reg`.
    CounterRead { rt: u32, reg: CounterReg },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchSite {
    pub addr: GuestUSize,
    pub kind: PatchKind,
}

impl PatchSite {
    /// Dispatcher index for this site (site ids are assigned by the
    /// loader in scan order and stored back into the site table).
    pub fn index(&self, site_id: u32) -> u32 {
        PATCH_INDEX_TAG | site_id
    }
}

/// Scan executable bytes for patchable instructions. `code_addr` is the
/// runtime address of `code[0]`. Only 4-byte aligned words are
/// considered (AArch64 instructions are always 4-byte aligned).
pub fn scan_sites(code: &[u8], code_addr: GuestUSize) -> Vec<PatchSite> {
    let mut sites = Vec::new();
    let mut off = 0usize;
    while off + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
        if is_svc(insn) {
            sites.push(PatchSite {
                addr: code_addr + off as GuestUSize,
                kind: PatchKind::Syscall,
            });
        } else if let Some(rt) = mrs_tls_dest(insn) {
            sites.push(PatchSite {
                addr: code_addr + off as GuestUSize,
                kind: PatchKind::TlsRead { rt },
            });
        } else if let Some((rt, reg)) = mrs_counter_dest(insn) {
            sites.push(PatchSite {
                addr: code_addr + off as GuestUSize,
                kind: PatchKind::CounterRead { rt, reg },
            });
        }
        off += 4;
    }
    sites
}

/// A trampoline pool: a mapped RW (later RX) region the loader fills
/// with stubs. Writes go through raw pointers; the pool memory must be
/// writable mapped memory for the pool's lifetime.
pub struct TrampolinePool {
    base: GuestUSize,
    capacity: usize,
    used: usize,
    host_entry_call: GuestUSize,
    host_entry_patch: GuestUSize,
}

impl TrampolinePool {
    /// `base` is the mapped pool start, `capacity` its size in bytes.
    /// `host_entry_call` / `host_entry_patch` are the absolute
    /// addresses of the assembly entry points in `abi`.
    pub fn new(
        base: GuestUSize,
        capacity: usize,
        host_entry_call: GuestUSize,
        host_entry_patch: GuestUSize,
    ) -> TrampolinePool {
        TrampolinePool {
            base,
            capacity,
            used: 0,
            host_entry_call,
            host_entry_patch,
        }
    }

    pub fn base(&self) -> GuestUSize {
        self.base
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn contains(&self, addr: GuestUSize) -> bool {
        addr >= self.base && addr < self.base + self.capacity as GuestUSize
    }

    /// Grow the pool's logical capacity. The caller must have mapped
    /// the extra range contiguously after the existing pool first.
    pub fn grow(&mut self, new_capacity: usize) {
        debug_assert!(new_capacity >= self.capacity);
        self.capacity = new_capacity;
    }

    fn write_words(&mut self, addr: GuestUSize, words: &[u32]) {
        // SAFETY: the pool is writable mapped memory owned by the
        // loader for the whole run; `addr` is inside it (checked by
        // the allocation helpers before calling).
        unsafe {
            let dst = addr as *mut u32;
            for (i, word) in words.iter().enumerate() {
                dst.add(i).write_unaligned(*word);
            }
        }
    }

    fn write_u64(&mut self, addr: GuestUSize, value: u64) {
        // SAFETY: same contract as write_words.
        unsafe {
            (addr as *mut u64).write_unaligned(value);
        }
    }

    /// Allocate a host-function stub for dispatcher `index`.
    /// Returns the stub address, or `None` when the pool is full.
    pub fn alloc_host_stub(&mut self, index: u32) -> Option<GuestUSize> {
        if self.used + HOST_STUB_SIZE > self.capacity {
            return None;
        }
        let addr = self.base + self.used as GuestUSize;
        let literal_at = addr + 16;
        let words = [
            encode_movz(16, (index & 0xffff) as u16, false),
            encode_movk16(16, (index >> 16) as u16),
            encode_ldr_literal(17, 8)?,
            encode_br(17),
        ];
        self.write_words(addr, &words);
        self.write_u64(literal_at, self.host_entry_call);
        self.used += HOST_STUB_SIZE;
        // Flush the I-cache over the new stub NOW: stubs can be allocated
        // at runtime (late-loaded frameworks, dynamic HLE synthesis) long
        // after the load-time flush, and executing a stale I-cache line
        // jumps to garbage - the "whole process dies, logs are empty" crash
        // in games that dlopen plugins.
        crate::memory::flush_icache(addr, HOST_STUB_SIZE as GuestUSize);
        Some(addr)
    }

    /// Allocate a patch-site stub. `site_addr` is the address of the
    /// patched instruction; execution resumes at `site_addr + 4`.
    pub fn alloc_patch_stub(&mut self, index: u32, site_addr: GuestUSize) -> Option<GuestUSize> {
        if self.used + PATCH_STUB_SIZE > self.capacity {
            return None;
        }
        let addr = self.base + self.used as GuestUSize;
        // Layout: str lr / str x16 / movz / movk / ldr x17 / ldr lr / br x17
        // then two literal slots at +28 and +36, padded to 48.
        let words = [
            encode_str_pre16(30, 31),
            encode_str_pre16(16, 31),
            encode_movz(16, (index & 0xffff) as u16, false),
            encode_movk16(16, (index >> 16) as u16),
            encode_ldr_literal(17, 0)?, // patched below (offset depends on layout)
            encode_ldr_literal(30, 0)?,
            encode_br(17),
        ];
        // Literal offsets: instruction 4 (index 4) loads from +28,
        // distance 28 - 16 = 12; instruction 5 loads from +36,
        // distance 36 - 20 = 16.
        let words = [
            words[0],
            words[1],
            words[2],
            words[3],
            encode_ldr_literal(17, 12)?,
            encode_ldr_literal(30, 16)?,
            words[6],
        ];
        self.write_words(addr, &words);
        self.write_u64(addr + 28, self.host_entry_patch);
        self.write_u64(addr + 36, site_addr + 4);
        self.used += PATCH_STUB_SIZE;
        // Same I-cache discipline as alloc_host_stub: every written stub is
        // executable immediately, including at runtime.
        crate::memory::flush_icache(addr, PATCH_STUB_SIZE as GuestUSize);
        Some(addr)
    }

    /// Flush the icache over the used part of the pool.
    pub fn flush(&self) {
        crate::memory::flush_icache(self.base, self.used as GuestUSize);
    }
}

/// The `b` instruction replacing a patched site, if in range.
pub fn encode_patch_branch(site_addr: GuestUSize, stub_addr: GuestUSize) -> Option<u32> {
    encode_b(site_addr, stub_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_encodings() {
        // Verified against an assembler (see module docs).
        assert_eq!(encode_movz(16, 300, false), 0xd280_2590);
        assert_eq!(encode_movk16(16, 0x1234), 0xf2a2_4690);
        assert_eq!(encode_br(17), 0xd61f_0220);
        assert_eq!(encode_blr(17), 0xd63f_0220);
        assert_eq!(encode_ret(), 0xd65f_03c0);
        assert_eq!(encode_str_pre16(30, 31), 0xf81f_0ffe);
        assert_eq!(encode_str_pre16(16, 31), 0xf81f_0ff0);
        assert_eq!(encode_ldr_post16(30, 31), 0xf841_07fe);
        assert_eq!(encode_ldr_literal(17, 8), Some(0x5800_0051));
        assert_eq!(encode_b(0x1000, 0x1004), Some(0x1400_0001));
        assert_eq!(encode_b(0x1000, 0x2000), Some(0x1400_0400));
        assert_eq!(encode_mov_reg(8, 0), 0xaa00_03e8);
        assert_eq!(encode_add_imm(0, 31, 16), 0x9100_43e0);
    }

    #[test]
    fn svc_and_mrs_detection() {
        assert!(is_svc(0xd400_0001));
        assert!(is_svc(0xd400_0021)); // svc #1
        assert_eq!(svc_imm(0xd400_0021), 1);
        assert!(!is_svc(0xd65f_03c0)); // ret
        assert_eq!(mrs_tls_dest(0xd53b_d068), Some(8)); // mrs x8, tpidrro_el0
        assert_eq!(mrs_tls_dest(0xd53b_d040), Some(0)); // mrs x0, tpidr_el0
        assert_eq!(mrs_tls_dest(0xd53b_d060), Some(0));
        assert_eq!(mrs_tls_dest(0xd65f_03c0), None);
    }

    #[test]
    fn mrs_counter_detection() {
        // The Minecraft 1.17 crash instruction: `mrs x0, cntpct_el0`.
        assert_eq!(mrs_counter_dest(0xd53b_e020), Some((0, CounterReg::Count)));
        assert_eq!(mrs_counter_dest(0xd53b_e025), Some((5, CounterReg::Count))); // mrs x5, cntpct_el0
        assert_eq!(mrs_counter_dest(0xd53b_e041), Some((1, CounterReg::Count))); // mrs x1, cntvct_el0
        assert_eq!(mrs_counter_dest(0xd53b_e008), Some((8, CounterReg::Freq))); // mrs x8, cntfrq_el0
        assert_eq!(mrs_counter_dest(0xd53b_d060), None); // tpidrro is not a counter
        assert_eq!(mrs_counter_dest(0xd53b_d040), None);
        assert_eq!(mrs_counter_dest(0xd65f_03c0), None); // ret
    }

    #[test]
    fn counter_values_are_consistent() {
        assert_eq!(emulated_counter_value(CounterReg::Freq), COUNTER_FREQ_HZ);
        let a = emulated_counter_value(CounterReg::Count);
        let b = emulated_counter_value(CounterReg::Count);
        assert!(b >= a, "counter must not go backwards");
    }

    #[test]
    fn scan_finds_sites() {
        let mut code = Vec::new();
        let push = |code: &mut Vec<u8>, insn: u32| code.extend_from_slice(&insn.to_le_bytes());
        push(&mut code, 0xd280_0020); // mov x0, #1
        push(&mut code, 0xd400_0001); // svc
        push(&mut code, 0xd53b_d061); // mrs x1, tpidrro_el0
        push(&mut code, 0xd53b_e020); // mrs x0, cntpct_el0
        push(&mut code, 0xd65f_03c0); // ret
        let sites = scan_sites(&code, 0x1000_4000);
        assert_eq!(sites.len(), 3);
        assert_eq!(sites[0].addr, 0x1000_4004);
        assert_eq!(sites[0].kind, PatchKind::Syscall);
        assert_eq!(sites[1].kind, PatchKind::TlsRead { rt: 1 });
        assert_eq!(
            sites[2].kind,
            PatchKind::CounterRead {
                rt: 0,
                reg: CounterReg::Count
            }
        );
    }

    #[test]
    fn branch_range() {
        assert!(encode_b(0x1000, 0x1000 + 0x1ff_ffff * 4).is_some());
        assert!(encode_b(0x1000, 0x1000 + 0x200_0000 * 4).is_none());
        assert!(encode_b(0x1000_0000, 0x1000_0000 - 0x200_0001 * 4).is_none());
    }

    #[test]
    fn pool_writes_expected_stub_bytes() {
        // Pool over a leaked buffer (test-only backing store).
        let backing: &'static mut [u8] = Box::leak(vec![0u8; 4096].into_boxed_slice());
        let base = backing.as_ptr() as GuestUSize;
        let mut pool = TrampolinePool::new(base, 4096, 0xAAAA_0000, 0xBBBB_0000);
        let stub = pool.alloc_host_stub(0x1234).unwrap();
        assert_eq!(stub, base);
        let word = |off: usize| -> u32 {
            u32::from_le_bytes([
                backing[off],
                backing[off + 1],
                backing[off + 2],
                backing[off + 3],
            ])
        };
        assert_eq!(word(0), encode_movz(16, 0x1234, false));
        assert_eq!(word(4), encode_movk16(16, 0));
        assert_eq!(word(8), 0x5800_0051); // ldr x17, +8
        assert_eq!(word(12), encode_br(17));
        let lit = u64::from_le_bytes(backing[16..24].try_into().unwrap());
        assert_eq!(lit, 0xAAAA_0000);

        let site = 0x1000_8000u64;
        let pstub = pool.alloc_patch_stub(PATCH_INDEX_TAG | 3, site).unwrap();
        assert_eq!(pstub, base + HOST_STUB_SIZE as GuestUSize);
        let off = HOST_STUB_SIZE;
        assert_eq!(word(off), encode_str_pre16(30, 31));
        assert_eq!(word(off + 4), encode_str_pre16(16, 31));
        assert_eq!(word(off + 8), encode_movz(16, 3, false));
        assert_eq!(word(off + 12), encode_movk16(16, 0x8000));
        let lit1 = u64::from_le_bytes(backing[off + 28..off + 36].try_into().unwrap());
        let lit2 = u64::from_le_bytes(backing[off + 36..off + 44].try_into().unwrap());
        assert_eq!(lit1, 0xBBBB_0000);
        assert_eq!(lit2, site + 4);
    }
}
