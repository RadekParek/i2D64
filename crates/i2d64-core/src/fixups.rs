/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! dyld fixup engines: classic rebase/bind opcode streams and chained
//! fixups (both the arm64e and plain arm64 pointer formats).
//!
//! The engines work over a small [MemoryAccess] trait so they can be
//! unit-tested against a flat arena instead of real mappings. The
//! loader implements the trait over mapped guest memory.
//!
//! Opcode values and chained-pointer bit layouts are from Apple's
//! `mach-o/fixup-chains.h` and `mach-o/loader.h`.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixupError {
    /// Opcode stream ran past its end.
    TruncatedStream,
    BadOpcode {
        opcode: u8,
        offset: usize,
    },
    SegmentOutOfRange(usize),
    /// A ULEB128 value overflowed 64 bits.
    Overflow,
    UnresolvedSymbol(String),
    UnsupportedPointerFormat(u16),
    /// Chained fixup header does not fit in the supplied data.
    BadChainedHeader(&'static str),
    /// A chain did not terminate (corrupt `next` fields).
    ChainTooLong,
    /// Memory access outside the test arena / mapping.
    AccessOutOfRange(u64),
}

impl fmt::Display for FixupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FixupError::TruncatedStream => write!(f, "fixup stream truncated"),
            FixupError::BadOpcode { opcode, offset } => {
                write!(f, "bad fixup opcode {opcode:#x} at stream offset {offset}")
            }
            FixupError::SegmentOutOfRange(i) => write!(f, "fixup segment index {i} out of range"),
            FixupError::Overflow => write!(f, "ULEB128 overflow"),
            FixupError::UnresolvedSymbol(name) => write!(f, "unresolved symbol {name}"),
            FixupError::UnsupportedPointerFormat(fmt) => {
                write!(f, "unsupported chained pointer format {fmt}")
            }
            FixupError::BadChainedHeader(what) => write!(f, "bad chained fixups header ({what})"),
            FixupError::ChainTooLong => write!(f, "chained fixup chain too long"),
            FixupError::AccessOutOfRange(addr) => {
                write!(f, "memory access out of range at {addr:#x}")
            }
        }
    }
}

impl std::error::Error for FixupError {}

/// Minimal memory access the fixup engines need.
pub trait MemoryAccess {
    fn read_u64(&mut self, addr: u64) -> Result<u64, FixupError>;
    fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), FixupError>;

    fn read_u32(&mut self, addr: u64) -> Result<u32, FixupError> {
        Ok(self.read_u64(addr)? as u32)
    }

    fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), FixupError> {
        let current = self.read_u64(addr)?;
        let shift = (addr & 4) * 8;
        let mask: u64 = 0xffff_ffff;
        let merged = (current & !(mask << shift)) | ((value as u64) << shift);
        self.write_u64(addr & !7, merged)
    }
}

/// Resolves one imported symbol to the address/value to bind.
pub trait BindResolver {
    fn resolve(
        &mut self,
        lib_ordinal: i64,
        symbol: &str,
        addend: i64,
        bind_type: u8,
    ) -> Result<u64, FixupError>;
}

/// Resolves one chained-fixup import.
pub trait ImportResolver {
    fn resolve_import(&mut self, import: &ChainedImport) -> Result<u64, FixupError>;
}

/// One bind that was applied (kept for logging and tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindRecord {
    pub segment_index: usize,
    pub offset_in_segment: u64,
    pub symbol: String,
    pub lib_ordinal: i64,
    pub addend: i64,
    pub bind_type: u8,
    pub weak: bool,
}

pub fn read_uleb128(data: &[u8], pos: &mut usize) -> Result<u64, FixupError> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos).ok_or(FixupError::TruncatedStream)?;
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7f) as u64) << shift;
        } else if shift > 70 {
            return Err(FixupError::Overflow);
        }
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

pub fn read_sleb128(data: &[u8], pos: &mut usize) -> Result<i64, FixupError> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos).ok_or(FixupError::TruncatedStream)?;
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7f) as i64) << shift;
        } else if shift > 70 {
            return Err(FixupError::Overflow);
        }
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= -1i64 << shift;
            }
            return Ok(result);
        }
    }
}

// ---- classic rebase opcodes -------------------------------------------------

const REBASE_OPCODE_MASK: u8 = 0xf0;
const REBASE_OPCODE_DONE: u8 = 0x00;
const REBASE_OPCODE_SET_TYPE_IMM: u8 = 0x10;
const REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB: u8 = 0x20;
const REBASE_OPCODE_ADD_ADDR_ULEB: u8 = 0x30;
const REBASE_OPCODE_ADD_ADDR_IMM_SCALED: u8 = 0x40;
const REBASE_OPCODE_DO_REBASE_IMM_TIMES: u8 = 0x50;
const REBASE_OPCODE_DO_REBASE_ULEB_TIMES: u8 = 0x60;
const REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB: u8 = 0x70;
const REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB: u8 = 0x80;

const REBASE_TYPE_POINTER: u8 = 1;
const REBASE_TYPE_TEXT_ABSOLUTE32: u8 = 2;
const REBASE_TYPE_TEXT_PCREL32: u8 = 3;

/// Apply a classic rebase stream. `segment_bases` are the *runtime*
/// addresses of each segment; the slide is added to stored values.
pub fn apply_rebase(
    mem: &mut dyn MemoryAccess,
    segment_bases: &[u64],
    stream: &[u8],
    slide: i64,
) -> Result<(), FixupError> {
    let mut pos = 0usize;
    let mut seg_index = 0usize;
    let mut seg_offset: u64 = 0;
    let mut ty = REBASE_TYPE_POINTER;
    while pos < stream.len() {
        let byte = stream[pos];
        pos += 1;
        let opcode = byte & REBASE_OPCODE_MASK;
        let imm = byte & 0x0f;
        match opcode {
            REBASE_OPCODE_DONE => break,
            REBASE_OPCODE_SET_TYPE_IMM => ty = imm,
            REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB => {
                seg_index = imm as usize;
                seg_offset = read_uleb128(stream, &mut pos)?;
            }
            REBASE_OPCODE_ADD_ADDR_ULEB => {
                seg_offset = seg_offset.wrapping_add(read_uleb128(stream, &mut pos)?);
            }
            REBASE_OPCODE_ADD_ADDR_IMM_SCALED => {
                seg_offset = seg_offset.wrapping_add(imm as u64 * 8);
            }
            REBASE_OPCODE_DO_REBASE_IMM_TIMES
            | REBASE_OPCODE_DO_REBASE_ULEB_TIMES
            | REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB
            | REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB => {
                let base = segment_base(segment_bases, seg_index)?;
                let (count, skip, extra_add) = match opcode {
                    REBASE_OPCODE_DO_REBASE_IMM_TIMES => (imm as u64, 0u64, 0u64),
                    REBASE_OPCODE_DO_REBASE_ULEB_TIMES => (read_uleb128(stream, &mut pos)?, 0, 0),
                    REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB => {
                        // Rebase 1 pointer at current offset, then advance by 8 + ULEB.
                        (1, 0, read_uleb128(stream, &mut pos)?)
                    }
                    _ => {
                        let c = read_uleb128(stream, &mut pos)?;
                        let s = read_uleb128(stream, &mut pos)?;
                        (c, s, 0)
                    }
                };
                for _ in 0..count {
                    let addr = base.wrapping_add(seg_offset);
                    match ty {
                        REBASE_TYPE_POINTER => {
                            let old = mem.read_u64(addr)?;
                            mem.write_u64(addr, old.wrapping_add(slide as u64))?;
                        }
                        REBASE_TYPE_TEXT_ABSOLUTE32 | REBASE_TYPE_TEXT_PCREL32 => {
                            let old = mem.read_u32(addr)?;
                            mem.write_u32(addr, old.wrapping_add(slide as u32))?;
                        }
                        _ => {
                            return Err(FixupError::BadOpcode {
                                opcode,
                                offset: pos,
                            })
                        }
                    }
                    seg_offset = seg_offset.wrapping_add(8 + skip);
                }
                seg_offset = seg_offset.wrapping_add(extra_add);
            }
            _ => {
                return Err(FixupError::BadOpcode {
                    opcode,
                    offset: pos - 1,
                })
            }
        }
    }
    Ok(())
}

fn segment_base(bases: &[u64], index: usize) -> Result<u64, FixupError> {
    bases
        .get(index)
        .copied()
        .ok_or(FixupError::SegmentOutOfRange(index))
}

// ---- classic bind opcodes ---------------------------------------------------

const BIND_OPCODE_MASK: u8 = 0xf0;
const BIND_OPCODE_DONE: u8 = 0x00;
const BIND_OPCODE_SET_DYLIB_ORDINAL_IMM: u8 = 0x10;
const BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB: u8 = 0x20;
const BIND_OPCODE_SET_DYLIB_SPECIAL_IMM: u8 = 0x30;
const BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM: u8 = 0x40;
const BIND_OPCODE_SET_TYPE_IMM: u8 = 0x50;
const BIND_OPCODE_SET_ADDEND_SLEB: u8 = 0x60;
const BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB: u8 = 0x70;
const BIND_OPCODE_ADD_ADDR_ULEB: u8 = 0x80;
const BIND_OPCODE_DO_BIND: u8 = 0x90;
const BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB: u8 = 0xa0;
const BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED: u8 = 0xb0;
const BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB: u8 = 0xc0;
const BIND_OPCODE_THREADED: u8 = 0xd0;
const BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB: u8 = 0x00;
const BIND_SUBOPCODE_THREADED_APPLY: u8 = 0x01;

pub const BIND_TYPE_POINTER: u8 = 1;
pub const BIND_TYPE_TEXT_ABSOLUTE32: u8 = 2;
pub const BIND_TYPE_TEXT_PCREL32: u8 = 3;

#[derive(Clone, Debug)]
struct ThreadedBindEntry {
    symbol: String,
    lib_ordinal: i64,
    addend: i64,
    ty: u8,
    weak: bool,
}

/// Apply a classic bind stream (non-lazy, weak or lazy — the loader
/// resolves lazily-bound symbols eagerly through their stubs, so the
/// semantics are identical). Returns one record per bound location.
pub fn apply_bind(
    mem: &mut dyn MemoryAccess,
    segment_bases: &[u64],
    stream: &[u8],
    resolver: &mut dyn BindResolver,
    weak: bool,
) -> Result<Vec<BindRecord>, FixupError> {
    apply_bind_with_slide(mem, segment_bases, stream, resolver, weak, 0)
}

/// Apply a classic or threaded bind stream with `slide` for threaded
/// rebases embedded in `BIND_SUBOPCODE_THREADED_APPLY` chains.
pub fn apply_bind_with_slide(
    mem: &mut dyn MemoryAccess,
    segment_bases: &[u64],
    stream: &[u8],
    resolver: &mut dyn BindResolver,
    weak: bool,
    slide: i64,
) -> Result<Vec<BindRecord>, FixupError> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut lib_ordinal: i64 = 0;
    let mut symbol = String::new();
    let mut sym_weak = weak;
    let mut ty: u8 = BIND_TYPE_POINTER;
    let mut addend: i64 = 0;
    let mut seg_index = 0usize;
    let mut seg_offset: u64 = 0;
    // Threaded-bind ordinal table: SET_BIND_ORDINAL_TABLE_SIZE_ULEB
    // announces how many following DO_BIND opcodes fill the table;
    // THREADED_APPLY then walks pointer chains in the segment.
    let mut threaded_table: Vec<ThreadedBindEntry> = Vec::new();
    let mut threaded_table_capacity: usize = 0;
    let mut in_threaded_table = false;

    while pos < stream.len() {
        let byte = stream[pos];
        pos += 1;
        let opcode = byte & BIND_OPCODE_MASK;
        let imm = byte & 0x0f;
        match opcode {
            BIND_OPCODE_DONE => {
                // In `lazy_bind_off` streams each symbol ends with its
                // own `BIND_OPCODE_DONE` (`0x00`); continuing until
                // `stream.len()` binds every lazy symbol in the table
                // and harmlessly skips any trailing 0x00 padding in
                // regular `bind_off` streams.
                in_threaded_table = false;
                continue;
            }
            BIND_OPCODE_SET_DYLIB_ORDINAL_IMM => lib_ordinal = imm as i64,
            BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB => {
                lib_ordinal = read_uleb128(stream, &mut pos)? as i64;
            }
            BIND_OPCODE_SET_DYLIB_SPECIAL_IMM => {
                // imm is a signed 4-bit value sign-extended from bit 3.
                let v = imm as i64;
                lib_ordinal = if v & 0x8 != 0 { v - 16 } else { v };
            }
            BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM => {
                sym_weak = weak || (imm & 0x1 != 0);
                let start = pos;
                let end = stream[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| start + p)
                    .ok_or(FixupError::TruncatedStream)?;
                symbol = String::from_utf8_lossy(&stream[start..end]).into_owned();
                pos = end + 1;
            }
            BIND_OPCODE_SET_TYPE_IMM => ty = imm,
            BIND_OPCODE_SET_ADDEND_SLEB => addend = read_sleb128(stream, &mut pos)?,
            BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB => {
                seg_index = imm as usize;
                seg_offset = read_uleb128(stream, &mut pos)?;
            }
            BIND_OPCODE_ADD_ADDR_ULEB => {
                seg_offset = seg_offset.wrapping_add(read_uleb128(stream, &mut pos)?);
            }
            BIND_OPCODE_THREADED => {
                match imm {
                    BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB => {
                        threaded_table.clear();
                        threaded_table_capacity = read_uleb128(stream, &mut pos)? as usize;
                        in_threaded_table = true;
                    }
                    BIND_SUBOPCODE_THREADED_APPLY => {
                        in_threaded_table = false;
                        let base = segment_base(segment_bases, seg_index)?;
                        let mut addr = base.wrapping_add(seg_offset);
                        let mut chain_offset = seg_offset;
                        for _ in 0..1_000_000u32 {
                            let threaded = mem.read_u64(addr)?;
                            let is_bind = (threaded & (1u64 << 62)) != 0;
                            let next = ((threaded >> 51) & 0x7ff) * 8;
                            if is_bind {
                                let ordinal = (threaded & 0xffff) as usize;
                                let entry = threaded_table
                                    .get(ordinal)
                                    .cloned()
                                    .ok_or(FixupError::BadChainedHeader("threaded bind ordinal"))?;
                                let resolved = resolver.resolve(
                                    entry.lib_ordinal,
                                    &entry.symbol,
                                    entry.addend,
                                    entry.ty,
                                )?;
                                let value = resolved.wrapping_add(entry.addend as u64);
                                mem.write_u64(addr, value)?;
                                records.push(record(
                                    seg_index,
                                    chain_offset,
                                    &entry.symbol,
                                    entry.lib_ordinal,
                                    entry.addend,
                                    entry.ty,
                                    entry.weak,
                                ));
                            } else {
                                // Threaded rebase inside the chain: in Apple's ld64/dyld,
                                // low 51 bits hold the runtime offset from the image's
                                // mach_header (`segment_bases[0]`), or a preferred vmaddr.
                                let target = threaded & 0x0007_ffff_ffff_ffff;
                                let image_base = segment_bases.first().copied().unwrap_or(0);
                                let value = if target < 0x1_0000_0000 && image_base >= 0x1_0000_0000
                                {
                                    image_base.wrapping_add(target)
                                } else {
                                    target.wrapping_add(slide as u64)
                                };
                                mem.write_u64(addr, value)?;
                            }
                            if next == 0 {
                                break;
                            }
                            addr = addr.wrapping_add(next);
                            chain_offset = chain_offset.wrapping_add(next);
                        }
                    }
                    _ => {
                        return Err(FixupError::BadOpcode {
                            opcode,
                            offset: pos - 1,
                        })
                    }
                }
            }
            BIND_OPCODE_DO_BIND
            | BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB
            | BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED
            | BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB => {
                if opcode == BIND_OPCODE_DO_BIND
                    && in_threaded_table
                    && threaded_table.len() < threaded_table_capacity
                {
                    threaded_table.push(ThreadedBindEntry {
                        symbol: symbol.clone(),
                        lib_ordinal,
                        addend,
                        ty,
                        weak: sym_weak,
                    });
                    continue;
                }
                let (count, skip, extra) = match opcode {
                    BIND_OPCODE_DO_BIND => (1u64, 0u64, 0u64),
                    BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB => (1, read_uleb128(stream, &mut pos)?, 0),
                    BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED => (1, (imm as u64) * 8, 0),
                    _ => {
                        let c = read_uleb128(stream, &mut pos)?;
                        let s = read_uleb128(stream, &mut pos)?;
                        (c, s, 0)
                    }
                };
                let base = segment_base(segment_bases, seg_index)?;
                for _ in 0..count {
                    let addr = base.wrapping_add(seg_offset);
                    let resolved = resolver.resolve(lib_ordinal, &symbol, addend, ty)?;
                    let value = resolved.wrapping_add(addend as u64);
                    match ty {
                        BIND_TYPE_POINTER => mem.write_u64(addr, value)?,
                        BIND_TYPE_TEXT_ABSOLUTE32 => mem.write_u32(addr, value as u32)?,
                        BIND_TYPE_TEXT_PCREL32 => {
                            let rel = (value as i64).wrapping_sub(addr as i64);
                            mem.write_u32(addr, rel as u32)?;
                        }
                        _ => {
                            return Err(FixupError::BadOpcode {
                                opcode,
                                offset: pos,
                            })
                        }
                    }
                    records.push(record(
                        seg_index,
                        seg_offset,
                        &symbol,
                        lib_ordinal,
                        addend,
                        ty,
                        sym_weak,
                    ));
                    seg_offset = seg_offset.wrapping_add(8 + skip);
                    let _ = extra;
                }
            }
            _ => {
                return Err(FixupError::BadOpcode {
                    opcode,
                    offset: pos - 1,
                })
            }
        }
    }
    Ok(records)
}

fn record(
    segment_index: usize,
    offset_in_segment: u64,
    symbol: &str,
    lib_ordinal: i64,
    addend: i64,
    bind_type: u8,
    weak: bool,
) -> BindRecord {
    BindRecord {
        segment_index,
        offset_in_segment,
        symbol: symbol.to_string(),
        lib_ordinal,
        addend,
        bind_type,
        weak,
    }
}

// ---- chained fixups ---------------------------------------------------------

pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
pub const DYLD_CHAINED_PTR_ARM64E_OFFSET: u16 = 7;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;

pub const CHAINED_START_NONE: u16 = 0xffff;
pub const CHAINED_START_MULTI: u16 = 0x8000;

/// One chained-fixups import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedImport {
    pub lib_ordinal: i64,
    pub weak: bool,
    pub name: String,
    /// Addend from ADDEND/ADDEND64 import formats (0 otherwise). The
    /// per-pointer addend of arm64e binds is applied on top.
    pub addend: i64,
}

/// Per-segment chain starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentStarts {
    pub pointer_format: u16,
    pub segment_offset: u64,
    pub page_size: u16,
    pub page_starts: Vec<u16>,
    pub chain_starts: Vec<u16>,
}

/// Parsed `LC_DYLD_CHAINED_FIXUPS` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedFixups {
    pub imports: Vec<ChainedImport>,
    pub starts: Vec<Option<SegmentStarts>>,
}

fn rd32(data: &[u8], off: usize) -> Result<u32, FixupError> {
    let b = data
        .get(off..off + 4)
        .ok_or(FixupError::BadChainedHeader("u32"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd16(data: &[u8], off: usize) -> Result<u16, FixupError> {
    let b = data
        .get(off..off + 2)
        .ok_or(FixupError::BadChainedHeader("u16"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn rd64(data: &[u8], off: usize) -> Result<u64, FixupError> {
    let b = data
        .get(off..off + 8)
        .ok_or(FixupError::BadChainedHeader("u64"))?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Parse a chained fixups payload (the bytes `LC_DYLD_CHAINED_FIXUPS`
/// points at).
pub fn parse_chained_fixups(data: &[u8]) -> Result<ChainedFixups, FixupError> {
    let starts_offset = rd32(data, 4)? as usize;
    let imports_offset = rd32(data, 8)? as usize;
    let symbols_offset = rd32(data, 12)? as usize;
    let imports_count = rd32(data, 16)? as usize;
    let imports_format = rd32(data, 20)?;

    // Imports.
    let mut imports = Vec::with_capacity(imports_count);
    let mut pos = imports_offset;
    for _ in 0..imports_count {
        let (lib_ordinal, weak, name_offset, addend) = match imports_format {
            1 => {
                // dyld_chained_import: lib_ordinal:8 weak:1 name_offset:23
                let raw = rd32(data, pos)?;
                pos += 4;
                (
                    sign_extend_ordinal((raw & 0xff) as u8),
                    raw & 0x100 != 0,
                    (raw >> 9) as usize,
                    0i64,
                )
            }
            2 => {
                // dyld_chained_import_addend: same + i32 addend.
                let raw = rd32(data, pos)?;
                let add = rd32(data, pos + 4)? as i32 as i64;
                pos += 8;
                (
                    sign_extend_ordinal((raw & 0xff) as u8),
                    raw & 0x100 != 0,
                    (raw >> 9) as usize,
                    add,
                )
            }
            3 => {
                // dyld_chained_import_addend64: lib_ordinal:16 weak:1
                // reserved:15 name_offset:32, then u64 addend.
                let raw = rd64(data, pos)?;
                let add = rd64(data, pos + 8)? as i64;
                pos += 16;
                (
                    (raw & 0xffff) as u16 as i16 as i64,
                    raw & (1 << 16) != 0,
                    (raw >> 32) as usize,
                    add,
                )
            }
            other => {
                return Err(FixupError::BadChainedHeader(match other {
                    _ => "imports_format",
                }))
            }
        };
        let name = cstr_at(data, symbols_offset + name_offset)?;
        imports.push(ChainedImport {
            lib_ordinal,
            weak,
            name,
            addend,
        });
    }

    // Starts.
    let seg_count = rd32(data, starts_offset)? as usize;
    let mut starts = Vec::with_capacity(seg_count);
    for i in 0..seg_count {
        let rel = rd32(data, starts_offset + 4 + i * 4)? as usize;
        if rel == 0 {
            starts.push(None);
            continue;
        }
        let base = starts_offset + rel;
        let page_size = rd16(data, base + 4)?;
        let pointer_format = rd16(data, base + 6)?;
        let segment_offset = rd64(data, base + 8)?;
        let page_count = rd16(data, base + 20)? as usize;
        let mut page_starts = Vec::with_capacity(page_count);
        for p in 0..page_count {
            page_starts.push(rd16(data, base + 22 + p * 2)?);
        }
        // Multi-start list follows the page_start array.
        let mut chain_starts = Vec::new();
        if page_starts.iter().any(|&s| s & CHAINED_START_MULTI != 0) {
            let mut cp = base + 22 + page_count * 2;
            loop {
                let v = rd16(data, cp)?;
                cp += 2;
                chain_starts.push(v);
                if v & CHAINED_START_MULTI != 0 || chain_starts.len() > 65536 {
                    break;
                }
            }
        }
        starts.push(Some(SegmentStarts {
            pointer_format,
            segment_offset,
            page_size,
            page_starts,
            chain_starts,
        }));
    }

    Ok(ChainedFixups { imports, starts })
}

fn sign_extend_ordinal(v: u8) -> i64 {
    // lib_ordinal is an 8-bit signed-ish field: values >= 0xf1 are
    // negative ordinals (-15..-1) in two's complement.
    if v >= 0xf1 {
        v as i8 as i64
    } else {
        v as i64
    }
}

fn cstr_at(data: &[u8], off: usize) -> Result<String, FixupError> {
    let bytes = data
        .get(off..)
        .ok_or(FixupError::BadChainedHeader("symbol string"))?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Apply chained fixups. `segment_runtime_bases[i]` is the runtime
/// address of segment `i`; `image_runtime_base` is the runtime address
/// of the image's preferred base (segment 0), used for offset formats.
pub fn apply_chained(
    mem: &mut dyn MemoryAccess,
    segment_runtime_bases: &[u64],
    image_runtime_base: u64,
    slide: i64,
    fixups: &ChainedFixups,
    resolver: &mut dyn ImportResolver,
) -> Result<(), FixupError> {
    for (seg_index, starts) in fixups.starts.iter().enumerate() {
        let Some(starts) = starts else { continue };
        let seg_base = segment_runtime_bases
            .get(seg_index)
            .copied()
            .ok_or(FixupError::SegmentOutOfRange(seg_index))?;
        let page_size = starts.page_size as u64;
        if page_size == 0 {
            return Err(FixupError::BadChainedHeader("page_size 0"));
        }
        for (page, &start) in starts.page_starts.iter().enumerate() {
            if start == CHAINED_START_NONE {
                continue;
            }
            let page_addr = seg_base + (page as u64) * page_size;
            let mut offsets: Vec<u64> = Vec::new();
            if start & CHAINED_START_MULTI != 0 {
                // Index into chain_starts; entries end with the high
                // bit set.
                let mut idx = (start & !CHAINED_START_MULTI) as usize;
                loop {
                    let entry = starts
                        .chain_starts
                        .get(idx)
                        .copied()
                        .ok_or(FixupError::BadChainedHeader("chain_starts index"))?;
                    offsets.push((entry & !CHAINED_START_MULTI) as u64);
                    idx += 1;
                    if entry & CHAINED_START_MULTI != 0 {
                        break;
                    }
                }
            } else {
                offsets.push(start as u64);
            }
            for off in offsets {
                walk_chain(
                    mem,
                    page_addr + off,
                    starts.pointer_format,
                    image_runtime_base,
                    slide,
                    fixups,
                    resolver,
                )?;
            }
        }
    }
    Ok(())
}

fn walk_chain(
    mem: &mut dyn MemoryAccess,
    first: u64,
    format: u16,
    image_runtime_base: u64,
    slide: i64,
    fixups: &ChainedFixups,
    resolver: &mut dyn ImportResolver,
) -> Result<(), FixupError> {
    let stride: u64 = match format {
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => 8,
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET | DYLD_CHAINED_PTR_ARM64E_OFFSET => 4,
        other => return Err(FixupError::UnsupportedPointerFormat(other)),
    };
    let mut loc = first;
    for _ in 0..1_000_000u32 {
        let raw = mem.read_u64(loc)?;
        let (next, new_value) = decode_pointer(
            raw,
            format,
            loc,
            image_runtime_base,
            slide,
            fixups,
            resolver,
        )?;
        mem.write_u64(loc, new_value)?;
        if next == 0 {
            return Ok(());
        }
        loc = loc.wrapping_add(next * stride);
    }
    Err(FixupError::ChainTooLong)
}

fn decode_pointer(
    raw: u64,
    format: u16,
    _loc: u64,
    image_runtime_base: u64,
    slide: i64,
    fixups: &ChainedFixups,
    resolver: &mut dyn ImportResolver,
) -> Result<(u64, u64), FixupError> {
    match format {
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_OFFSET
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => {
            let auth = raw & (1 << 63) != 0;
            let bind = raw & (1 << 62) != 0;
            let next = (raw >> 51) & 0x7ff;
            if bind {
                let (ordinal, addend) = if format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                    (
                        (raw & 0xff_ffff) as usize,
                        sign_extend((raw >> 32) & 0x7_ffff, 19),
                    )
                } else if auth {
                    ((raw & 0xffff) as usize, 0i64)
                } else {
                    (
                        (raw & 0xffff) as usize,
                        sign_extend((raw >> 32) & 0x7_ffff, 19),
                    )
                };
                let import = fixups
                    .imports
                    .get(ordinal)
                    .ok_or(FixupError::BadChainedHeader("import ordinal"))?;
                let resolved = resolver.resolve_import(import)?;
                let value = resolved
                    .wrapping_add(import.addend as u64)
                    .wrapping_add(addend as u64);
                Ok((next, value))
            } else if auth {
                // Authenticated rebase: target is a runtime offset.
                // PAC cannot be reproduced (and is not enforced when
                // guest code runs without kernel-managed keys), so we
                // store the plain offset-based pointer.
                let target = raw & 0xffff_ffff;
                Ok((next, image_runtime_base.wrapping_add(target)))
            } else {
                let target = raw & 0x7ff_ffff_ffff;
                let high8 = (raw >> 43) & 0xff;
                let value = if format == DYLD_CHAINED_PTR_ARM64E {
                    // Target is a preferred vmaddr; add the slide and
                    // restore the top byte from high8.
                    let v = target.wrapping_add(slide as u64);
                    (v & 0x00ff_ffff_ffff_ffff) | (high8 << 56)
                } else {
                    image_runtime_base.wrapping_add(target)
                };
                Ok((next, value))
            }
        }
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => {
            let bind = raw & (1 << 63) != 0;
            let next = (raw >> 51) & 0xfff;
            if bind {
                let ordinal = (raw & 0xff_ffff) as usize;
                let addend = ((raw >> 24) & 0xff) as i64;
                let import = fixups
                    .imports
                    .get(ordinal)
                    .ok_or(FixupError::BadChainedHeader("import ordinal"))?;
                let resolved = resolver.resolve_import(import)?;
                let value = resolved
                    .wrapping_add(import.addend as u64)
                    .wrapping_add(addend as u64);
                Ok((next, value))
            } else {
                let target = raw & 0xf_ffff_ffff;
                let high8 = (raw >> 36) & 0xff;
                let value = if format == DYLD_CHAINED_PTR_64 {
                    let v = target.wrapping_add(slide as u64);
                    (v & 0x00ff_ffff_ffff_ffff) | (high8 << 56)
                } else {
                    image_runtime_base.wrapping_add(target)
                };
                Ok((next, value))
            }
        }
        other => Err(FixupError::UnsupportedPointerFormat(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Flat arena memory with a base address, for tests.
    struct Arena {
        base: u64,
        data: Vec<u8>,
    }

    impl Arena {
        fn new(base: u64, size: usize) -> Arena {
            Arena {
                base,
                data: vec![0; size],
            }
        }
        fn off(&self, addr: u64) -> usize {
            (addr - self.base) as usize
        }
        fn put_u64(&mut self, addr: u64, v: u64) {
            let o = self.off(addr);
            self.data[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        fn get_u64(&self, addr: u64) -> u64 {
            let o = self.off(addr);
            u64::from_le_bytes([
                self.data[o],
                self.data[o + 1],
                self.data[o + 2],
                self.data[o + 3],
                self.data[o + 4],
                self.data[o + 5],
                self.data[o + 6],
                self.data[o + 7],
            ])
        }
    }

    impl MemoryAccess for Arena {
        fn read_u64(&mut self, addr: u64) -> Result<u64, FixupError> {
            if addr < self.base || addr as usize >= self.base as usize + self.data.len() - 7 {
                // bounds check without overflow tricks
                let o = addr.wrapping_sub(self.base);
                if o as usize + 8 > self.data.len() {
                    return Err(FixupError::AccessOutOfRange(addr));
                }
            }
            Ok(self.get_u64(addr))
        }
        fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), FixupError> {
            let o = addr.wrapping_sub(self.base) as usize;
            if o + 8 > self.data.len() {
                return Err(FixupError::AccessOutOfRange(addr));
            }
            self.put_u64(addr, value);
            Ok(())
        }
        fn read_u32(&mut self, addr: u64) -> Result<u32, FixupError> {
            let o = addr.wrapping_sub(self.base) as usize;
            if o + 4 > self.data.len() {
                return Err(FixupError::AccessOutOfRange(addr));
            }
            Ok(u32::from_le_bytes([
                self.data[o],
                self.data[o + 1],
                self.data[o + 2],
                self.data[o + 3],
            ]))
        }
        fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), FixupError> {
            let o = addr.wrapping_sub(self.base) as usize;
            if o + 4 > self.data.len() {
                return Err(FixupError::AccessOutOfRange(addr));
            }
            self.data[o..o + 4].copy_from_slice(&value.to_le_bytes());
            Ok(())
        }
    }

    struct FakeResolver {
        map: HashMap<String, u64>,
    }

    impl BindResolver for FakeResolver {
        fn resolve(
            &mut self,
            _lib: i64,
            symbol: &str,
            _addend: i64,
            _ty: u8,
        ) -> Result<u64, FixupError> {
            self.map
                .get(symbol)
                .copied()
                .ok_or_else(|| FixupError::UnresolvedSymbol(symbol.to_string()))
        }
    }

    impl ImportResolver for FakeResolver {
        fn resolve_import(&mut self, import: &ChainedImport) -> Result<u64, FixupError> {
            self.map
                .get(&import.name)
                .copied()
                .ok_or_else(|| FixupError::UnresolvedSymbol(import.name.clone()))
        }
    }

    fn uleb(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out
    }

    #[test]
    fn uleb_sleb_round_trip() {
        for v in [0u64, 1, 127, 128, 300, 1 << 40, u64::MAX] {
            let enc = uleb(v);
            let mut pos = 0;
            assert_eq!(read_uleb128(&enc, &mut pos).unwrap(), v);
        }
        // -1 in SLEB128 is 0x7f; -64 is 0x40.
        let mut pos = 0;
        assert_eq!(read_sleb128(&[0x7f], &mut pos).unwrap(), -1);
        let mut pos = 0;
        assert_eq!(read_sleb128(&[0x40], &mut pos).unwrap(), -64);
    }

    #[test]
    fn classic_rebase_applies_slide() {
        let base = 0x1000_0000u64;
        let mut arena = Arena::new(base, 0x4000);
        arena.put_u64(base + 0x100, 0x1000_0100);
        arena.put_u64(base + 0x108, 0x1000_0200);
        // SET_TYPE(1), SET_SEGMENT_AND_OFFSET(0, 0x100), DO_REBASE_IMM_TIMES(2), DONE
        let mut stream = vec![0x11, 0x20];
        stream.extend(uleb(0x100));
        stream.extend([0x52, 0x00]);
        apply_rebase(&mut arena, &[base], &stream, 0x20_0000).unwrap();
        assert_eq!(arena.get_u64(base + 0x100), 0x1020_0100);
        assert_eq!(arena.get_u64(base + 0x108), 0x1020_0200);
    }

    #[test]
    fn classic_bind_pointer_and_pcrel() {
        let base = 0x1000_0000u64;
        let mut arena = Arena::new(base, 0x4000);
        let mut map = HashMap::new();
        map.insert("_foo".to_string(), 0x5000_0000u64);
        map.insert("_bar".to_string(), 0x1000_0800u64);
        let mut resolver = FakeResolver { map };
        // SET_DYLIB_ORDINAL_IMM(1), SET_SYMBOL "_foo", SET_TYPE(1),
        // SET_SEGMENT_AND_OFFSET(0, 0x40), DO_BIND, DONE
        let mut stream = vec![0x11, 0x41];
        stream.extend(b"_foo\0");
        stream.extend([0x51, 0x70]);
        stream.extend(uleb(0x40));
        stream.extend([0x90, 0x00]);
        let records = apply_bind(&mut arena, &[base], &stream, &mut resolver, false).unwrap();
        assert_eq!(arena.get_u64(base + 0x40), 0x5000_0000);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].symbol, "_foo");
        assert_eq!(records[0].lib_ordinal, 1);

        // PCREL32: value = target - location.
        let mut stream2 = vec![0x41];
        stream2.extend(b"_bar\0");
        stream2.extend([0x53, 0x70]);
        stream2.extend(uleb(0x48));
        stream2.extend([0x90, 0x00]);
        apply_bind(&mut arena, &[base], &stream2, &mut resolver, false).unwrap();
        let rel = arena.read_u32(base + 0x48).unwrap() as i32;
        assert_eq!(rel, 0x800 - 0x48);
    }

    #[test]
    fn chained_arm64e_userland_rebase_and_bind() {
        let pref_base = 0x1000_0000u64;
        let runtime_base = pref_base + 0x8000;
        let mut arena = Arena::new(runtime_base, 0x8000);
        // rebase ptr at +0x40: target=0x140 (offset), next=0, bind=0, auth=0
        let rebase_raw: u64 = 0x140;
        arena.put_u64(runtime_base + 0x40, rebase_raw);
        // bind ptr at +0x48: ordinal=0, addend=0x10 (19-bit at bit32), bind=1<<62
        let bind_raw: u64 = (1u64 << 62) | (0x10u64 << 32);
        arena.put_u64(runtime_base + 0x48, bind_raw);

        let mut symbols = Vec::new();
        symbols.extend_from_slice(b"_thing\0");
        let mut data = vec![0u8; 0x400];
        let put32 = |data: &mut [u8], off: usize, v: u32| {
            data[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let put16 = |data: &mut [u8], off: usize, v: u16| {
            data[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put64 = |data: &mut [u8], off: usize, v: u64| {
            data[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut data, 0, 0); // fixups_version
        put32(&mut data, 4, 32); // starts_offset
        put32(&mut data, 8, 32 + 8 + 24); // imports_offset (after starts)
        put32(&mut data, 12, 32 + 8 + 24 + 4); // symbols_offset
        put32(&mut data, 16, 1); // imports_count
        put32(&mut data, 20, 1); // imports_format = DYLD_CHAINED_IMPORT
                                 // starts_in_image at 32: seg_count=1, seg_info_offset[0]=8
        put32(&mut data, 32, 1);
        put32(&mut data, 36, 8);
        // starts_in_segment at 40: size, page_size 0x1000, format 9,
        // segment_offset 0, max_valid_pointer, page_count 1, page_start[0]=0x40
        let sb = 40;
        put32(&mut data, sb, 24);
        put16(&mut data, sb + 4, 0x1000);
        put16(&mut data, sb + 6, DYLD_CHAINED_PTR_ARM64E_USERLAND);
        put64(&mut data, sb + 8, 0);
        put32(&mut data, sb + 16, 0);
        put16(&mut data, sb + 20, 1);
        put16(&mut data, sb + 22, 0x40);
        // second chain start is encoded via next=1 (stride 8) from 0x40 to 0x48:
        // rewrite first pointer with next=1.
        arena.put_u64(runtime_base + 0x40, rebase_raw | (1u64 << 51));
        // import at imports_offset: ordinal 1, weak 0, name_offset 0
        let ioff = 32 + 8 + 24;
        put32(&mut data, ioff, 1);
        // symbols
        let soff = ioff + 4;
        data[soff..soff + symbols.len()].copy_from_slice(&symbols);

        let fixups = parse_chained_fixups(&data).unwrap();
        assert_eq!(fixups.imports.len(), 1);
        assert_eq!(fixups.imports[0].name, "_thing");
        assert_eq!(fixups.imports[0].lib_ordinal, 1);

        let mut map = HashMap::new();
        map.insert("_thing".to_string(), 0x7000_0000u64);
        let mut resolver = FakeResolver { map };
        apply_chained(
            &mut arena,
            &[runtime_base],
            runtime_base,
            0x8000,
            &fixups,
            &mut resolver,
        )
        .unwrap();
        assert_eq!(arena.get_u64(runtime_base + 0x40), runtime_base + 0x140);
        assert_eq!(arena.get_u64(runtime_base + 0x48), 0x7000_0010);
    }

    #[test]
    fn chained_ptr64_vmaddr_rebase() {
        // format 2: target is vmaddr, slide added.
        let pref_base = 0x1000_0000u64;
        let runtime_base = pref_base + 0x9000;
        let mut arena = Arena::new(runtime_base, 0x4000);
        let target: u64 = 0x1000_0200;
        arena.put_u64(runtime_base + 0x20, target); // next=0, bind=0
        let starts = vec![Some(SegmentStarts {
            pointer_format: DYLD_CHAINED_PTR_64,
            segment_offset: 0,
            page_size: 0x1000,
            page_starts: vec![0x20],
            chain_starts: vec![],
        })];
        let fixups = ChainedFixups {
            imports: vec![],
            starts,
        };
        struct NoResolve;
        impl ImportResolver for NoResolve {
            fn resolve_import(&mut self, _i: &ChainedImport) -> Result<u64, FixupError> {
                Err(FixupError::UnresolvedSymbol("none".into()))
            }
        }
        apply_chained(
            &mut arena,
            &[runtime_base],
            runtime_base,
            0x9000,
            &fixups,
            &mut NoResolve,
        )
        .unwrap();
        assert_eq!(arena.get_u64(runtime_base + 0x20), target + 0x9000);
    }

    #[test]
    fn rebase_do_rebase_add_addr_uleb_single_operand() {
        let base = 0x2000_0000u64;
        let slide = 0x5000i64;
        let mut arena = Arena::new(base, 0x1000);
        arena.put_u64(base + 0x10, 0x1000_0100);
        arena.put_u64(base + 0x38, 0x1000_0200);
        let stream = [
            REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER,
            REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0,
            0x10,
            REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB,
            0x20, // extra = 0x20 -> next offset = 0x10 + 8 + 0x20 = 0x38
            REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1,
            REBASE_OPCODE_DONE,
        ];
        apply_rebase(&mut arena, &[base], &stream, slide).unwrap();
        assert_eq!(arena.get_u64(base + 0x10), 0x1000_5100);
        assert_eq!(arena.get_u64(base + 0x38), 0x1000_5200);
    }

    #[test]
    fn threaded_bind_apply_handles_zero_based_dylib_low_offset_rebase() {
        // In a 0x0-based MH_DYLIB (like UnityFramework), a threaded rebase at the end
        // of a chain (next = 0, is_bind = 0) targeting offset < 0x10000 has
        // `threaded < 0x10000` and must be rebased by `runtime_base`, not rejected as a bind ordinal.
        let runtime_base = 0x1_2000_0000u64;
        let mut arena = Arena::new(runtime_base, 0x1000);
        arena.put_u64(runtime_base + 0x20, 0x0180u64); // is_bind=0, next=0, target=0x180 < 0x10000
        let stream = [
            BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB,
            0x00,
            BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0,
            0x20,
            BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_APPLY,
            BIND_OPCODE_DONE,
        ];
        let mut resolver = FakeResolver {
            map: HashMap::new(),
        };
        apply_bind(&mut arena, &[runtime_base], &stream, &mut resolver, false).unwrap();
        assert_eq!(arena.get_u64(runtime_base + 0x20), runtime_base + 0x0180);
    }
}
