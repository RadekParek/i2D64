/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Pure Mach-O parsing: headers, load commands, segments, sections,
//! symbol tables and dyld info. No memory mapping and no `unsafe` code
//! live here, so the parser is fully unit-testable on any host and is
//! shared by the loader, the inspector tool and the IPA scanner.
//!
//! Only 64-bit little-endian images are parsed in detail. Fat binaries
//! are split into slices ([parse_fat_slices]) so callers can pick the
//! arm64 slice of a fat app, which is exactly what the Android library
//! does for its arch badge and launch checks.

use std::fmt;

/// `MH_MAGIC_64` read as a little-endian `u32` from a 64-bit Mach-O.
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// `FAT_MAGIC` read as a little-endian `u32` from a fat header.
pub const FAT_MAGIC: u32 = 0xbeba_feca;
/// `FAT_MAGIC_64` read as a little-endian `u32`.
pub const FAT_MAGIC_64: u32 = 0xbfba_feca;

pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
/// arm64e: subtype 2, usually with the `CPU_SUBTYPE_PTRAUTH_ABI` bit.
pub const CPU_SUBTYPE_ARM64E: u32 = 2;

pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;
pub const MH_BUNDLE: u32 = 8;

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | 0x8000_0000;
pub const LC_REEXPORT_DYLIB: u32 = 0x1f;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23;
pub const LC_RPATH: u32 = 0x1c | 0x8000_0000;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
pub const LC_DYLD_INFO: u32 = 0x20;
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | 0x8000_0000;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_MAIN: u32 = 0x28 | 0x8000_0000;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_UUID: u32 = 0x1b;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | 0x8000_0000;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | 0x8000_0000;
pub const LC_BUILD_VERSION: u32 = 0x32;

/// Section type mask (low byte of section `flags`).
pub const SECTION_TYPE_MASK: u32 = 0xff;
pub const S_REGULAR: u32 = 0x0;
pub const S_ZEROFILL: u32 = 0x1;
pub const S_CSTRING_LITERALS: u32 = 0x2;
pub const S_SYMBOL_STUBS: u32 = 0x8;
pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
pub const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: u32 = 0x15;
pub const S_INIT_FUNC_OFFSETS: u32 = 0x16;
pub const S_COALESCED: u32 = 0x16;

/// Segment flags: the segment is a thread-local segment.
pub const SG_FLAGS_THREAD_LOCAL: u32 = 0x8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachOError {
    /// Fewer bytes than the structure being read needs.
    Truncated(&'static str),
    BadMagic(u32),
    /// A load command extends past the end of the header area.
    BadLoadCommand {
        index: usize,
        cmd: u32,
        cmdsize: u32,
    },
    /// 32-bit Mach-O: detected and reported, not parsed.
    ThirtyTwoBit,
    /// A string offset points outside the file.
    StringOutOfRange(usize),
}

impl fmt::Display for MachOError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MachOError::Truncated(what) => write!(f, "truncated Mach-O ({what})"),
            MachOError::BadMagic(magic) => write!(f, "not a Mach-O (magic {magic:#010x})"),
            MachOError::BadLoadCommand {
                index,
                cmd,
                cmdsize,
            } => write!(
                f,
                "load command {index} (cmd {cmd:#x}, size {cmdsize}) out of range"
            ),
            MachOError::ThirtyTwoBit => write!(f, "32-bit Mach-O is not supported"),
            MachOError::StringOutOfRange(off) => {
                write!(f, "string offset {off} out of range")
            }
        }
    }
}

impl std::error::Error for MachOError {}

fn u32le(data: &[u8], off: usize) -> Result<u32, MachOError> {
    let bytes = data.get(off..off + 4).ok_or(MachOError::Truncated("u32"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64le(data: &[u8], off: usize) -> Result<u64, MachOError> {
    let bytes = data.get(off..off + 8).ok_or(MachOError::Truncated("u64"))?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn cstr(data: &[u8], off: usize) -> Result<String, MachOError> {
    let bytes = data.get(off..).ok_or(MachOError::StringOutOfRange(off))?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn fixed_name(data: &[u8], off: usize, len: usize) -> String {
    let bytes = &data[off..off + len.min(data.len().saturating_sub(off))];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// One slice of a fat binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchSlice {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

impl ArchSlice {
    pub fn arch_name(&self) -> &'static str {
        arch_name(self.cputype, self.cpusubtype)
    }

    pub fn is_arm64(&self) -> bool {
        self.cputype == CPU_TYPE_ARM64
    }

    pub fn is_arm32(&self) -> bool {
        self.cputype == CPU_TYPE_ARM
    }
}

/// Human-readable architecture name for a Mach-O cpu type/subtype.
pub fn arch_name(cputype: u32, cpusubtype: u32) -> &'static str {
    match cputype {
        CPU_TYPE_ARM64 => {
            if cpusubtype & !0x8000_0000u32 == CPU_SUBTYPE_ARM64E {
                "arm64e"
            } else {
                "arm64"
            }
        }
        CPU_TYPE_ARM => match cpusubtype & 0x00ff_ffff {
            0 => "arm",
            5 => "armv5",
            6 => "armv6",
            7 => "armv7",
            8 => "armv7f",
            9 => "armv7k",
            10 => "armv7s",
            11 => "armv7",
            12 => "armv7s",
            14 => "armv6m",
            15 => "armv7m",
            16 => "armv7em",
            _ => "arm32",
        },
        7 => "x86",
        0x0100_0007 => "x86_64",
        _ => "unknown",
    }
}

/// Summary of the architectures in a Mach-O file (fat or thin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchReport {
    pub slices: Vec<ArchSlice>,
}

impl ArchReport {
    pub fn has_arm64(&self) -> bool {
        self.slices.iter().any(|s| s.is_arm64())
    }

    pub fn has_arm32(&self) -> bool {
        self.slices.iter().any(|s| s.is_arm32())
    }

    /// The exact badge text the library grid shows.
    pub fn badge(&self) -> String {
        match (self.has_arm64(), self.has_arm32()) {
            (true, true) => "arm64 + arm32".to_string(),
            (true, false) => "arm64".to_string(),
            (false, true) => "arm32".to_string(),
            (false, false) => "unknown".to_string(),
        }
    }

    /// The slice to run, if any: arm64 is always preferred.
    pub fn preferred_slice(&self) -> Option<ArchSlice> {
        self.slices.iter().copied().find(|s| s.is_arm64())
    }
}

/// Split a fat binary into slices, or report a thin binary as one slice.
pub fn parse_fat_slices(data: &[u8]) -> Result<Vec<ArchSlice>, MachOError> {
    let magic = u32le(data, 0)?;
    if magic == MH_MAGIC_64 || magic == 0xfeed_face {
        let cputype = u32le(data, 4)?;
        let cpusubtype = u32le(data, 8)?;
        return Ok(vec![ArchSlice {
            cputype,
            cpusubtype,
            offset: 0,
            size: data.len() as u64,
            align: 0,
        }]);
    }
    if magic == FAT_MAGIC {
        let nfat = u32be(data, 4)? as usize;
        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let base = 8 + i * 20;
            slices.push(ArchSlice {
                cputype: u32be(data, base)?,
                cpusubtype: u32be(data, base + 4)?,
                offset: u32be(data, base + 8)? as u64,
                size: u32be(data, base + 12)? as u64,
                align: u32be(data, base + 16)?,
            });
        }
        return Ok(slices);
    }
    if magic == FAT_MAGIC_64 {
        let nfat = u32be(data, 4)? as usize;
        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let base = 8 + i * 32;
            slices.push(ArchSlice {
                cputype: u32be(data, base)?,
                cpusubtype: u32be(data, base + 4)?,
                offset: u64be(data, base + 8)?,
                size: u64be(data, base + 16)?,
                align: u32be(data, base + 24)?,
            });
        }
        return Ok(slices);
    }
    Err(MachOError::BadMagic(magic))
}

fn u32be(data: &[u8], off: usize) -> Result<u32, MachOError> {
    let bytes = data
        .get(off..off + 4)
        .ok_or(MachOError::Truncated("u32be"))?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64be(data: &[u8], off: usize) -> Result<u64, MachOError> {
    let bytes = data
        .get(off..off + 8)
        .ok_or(MachOError::Truncated("u64be"))?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Architecture report for a Mach-O file (fat-aware).
pub fn detect_archs(data: &[u8]) -> Result<ArchReport, MachOError> {
    Ok(ArchReport {
        slices: parse_fat_slices(data)?,
    })
}

/// `LC_ENCRYPTION_INFO_64` contents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EncryptionInfo {
    pub cryptoff: u32,
    pub cryptsize: u32,
    /// Non-zero means the executable is still encrypted (FairPlay).
    pub cryptid: u32,
}

impl EncryptionInfo {
    pub fn is_encrypted(&self) -> bool {
        self.cryptid != 0
    }
}

/// A file range in linkedit data commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkeditData {
    pub dataoff: u32,
    pub datasize: u32,
}

/// `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` contents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DyldInfo {
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub weak_bind_off: u32,
    pub weak_bind_size: u32,
    pub lazy_bind_off: u32,
    pub lazy_bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
}

impl DyldInfo {
    pub fn range(&self, off: u32, size: u32) -> (usize, usize) {
        (off as usize, size as usize)
    }
}

/// A loaded-library reference from `LC_LOAD_DYLIB` and friends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DylibRef {
    /// Index (1-based, in load-command order) used by bind opcodes.
    /// `lib_ordinal` values in dyld info refer to this numbering, with
    /// negative values meaning "self"/"flat namespace".
    pub ordinal: i64,
    pub name: String,
    pub weak: bool,
    pub reexport: bool,
}

/// One section of a segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub segment: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

impl Section {
    pub fn sect_type(&self) -> u32 {
        self.flags & SECTION_TYPE_MASK
    }

    /// File bytes of the section (empty for zerofill).
    pub fn file_bytes<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        if self.sect_type() == S_ZEROFILL || self.size == 0 {
            return &[];
        }
        let start = self.offset as usize;
        let end = start.saturating_add(self.size as usize).min(data.len());
        data.get(start..end).unwrap_or(&[])
    }
}

/// One `LC_SEGMENT_64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub flags: u32,
    pub sections: Vec<Section>,
}

impl Segment {
    pub fn is_writable(&self) -> bool {
        self.initprot & 0x2 != 0
    }

    pub fn is_executable(&self) -> bool {
        self.initprot & 0x4 != 0
    }
}

/// `LC_SYMTAB` contents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Symtab {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

/// `LC_DYSYMTAB` contents (only the fields we use).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dysymtab {
    pub indirect_symoff: u32,
    pub nindirectsyms: u32,
    pub extdefsymoff: u32,
    pub nextdefsyms: u32,
    pub undefsymoff: u32,
    pub nundefsyms: u32,
}

/// One undefined (imported) symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndefinedSymbol {
    pub name: String,
    /// Library ordinal this symbol is bound from (1-based, negative for
    /// flat/self), or 0 when unknown.
    pub lib_ordinal: i64,
}

/// A parsed 64-bit Mach-O image (one slice).
#[derive(Debug, Clone, PartialEq)]
pub struct MachO {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    /// `LC_ID_DYLIB` install name, if this image has one. Kept
    /// separate because it does not consume a bind ordinal.
    pub id_name: Option<String>,
    pub dylibs: Vec<DylibRef>,
    pub rpaths: Vec<String>,
    pub dyld_info: Option<DyldInfo>,
    pub chained_fixups: Option<LinkeditData>,
    pub exports_trie: Option<LinkeditData>,
    pub symtab: Option<Symtab>,
    pub dysymtab: Option<Dysymtab>,
    pub encryption: EncryptionInfo,
    /// `LC_MAIN` entry offset from the image base, or `LC_UNIXTHREAD` PC.
    pub entry_point: Option<u64>,
    pub entry_is_unixthread: bool,
    pub minos: Option<(u32, u32, u32)>,
    pub uuid: Option<[u8; 16]>,
    pub code_signature: Option<LinkeditData>,
    pub function_starts: Option<LinkeditData>,
}

impl MachO {
    /// Whether this image is still FairPlay-encrypted (`cryptid != 0`).
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_encrypted()
    }

    /// Parse one 64-bit slice starting at `data` (already sliced out of
    /// any fat container by the caller).
    pub fn parse(data: &[u8]) -> Result<MachO, MachOError> {
        let magic = u32le(data, 0)?;
        if magic == 0xfeed_face {
            return Err(MachOError::ThirtyTwoBit);
        }
        if magic != MH_MAGIC_64 {
            return Err(MachOError::BadMagic(magic));
        }
        let cputype = u32le(data, 4)?;
        let cpusubtype = u32le(data, 8)?;
        let filetype = u32le(data, 12)?;
        let ncmds = u32le(data, 16)? as usize;
        let sizeofcmds = u32le(data, 20)? as usize;
        let flags = u32le(data, 24)?;

        let mut macho = MachO {
            cputype,
            cpusubtype,
            filetype,
            flags,
            segments: Vec::new(),
            id_name: None,
            dylibs: Vec::new(),
            rpaths: Vec::new(),
            dyld_info: None,
            chained_fixups: None,
            exports_trie: None,
            symtab: None,
            dysymtab: None,
            encryption: EncryptionInfo::default(),
            entry_point: None,
            entry_is_unixthread: false,
            minos: None,
            uuid: None,
            code_signature: None,
            function_starts: None,
        };

        let header_size = 32usize;
        let cmds_end = header_size
            .checked_add(sizeofcmds)
            .ok_or(MachOError::Truncated("load commands"))?;
        if cmds_end > data.len() {
            return Err(MachOError::Truncated("load commands"));
        }

        let mut off = header_size;
        for index in 0..ncmds {
            let cmd = u32le(data, off)?;
            let cmdsize = u32le(data, off + 4)? as usize;
            if cmdsize < 8 || off + cmdsize > cmds_end {
                return Err(MachOError::BadLoadCommand {
                    index,
                    cmd,
                    cmdsize: cmdsize as u32,
                });
            }
            match cmd {
                LC_SEGMENT_64 => {
                    let segment = parse_segment(data, off)?;
                    macho.segments.push(segment);
                }
                LC_ID_DYLIB => {
                    // The image's own install name; not a dependency
                    // and does not consume a bind ordinal.
                    let name_off = u32le(data, off + 8)? as usize;
                    macho.id_name = Some(cstr(data, off + name_off)?);
                }
                LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB => {
                    let name_off = u32le(data, off + 8)? as usize;
                    let name = cstr(data, off + name_off)?;
                    let ordinal = macho.dylibs.len() as i64 + 1;
                    macho.dylibs.push(DylibRef {
                        ordinal,
                        name,
                        weak: cmd == LC_LOAD_WEAK_DYLIB,
                        reexport: cmd == LC_REEXPORT_DYLIB,
                    });
                }
                LC_RPATH => {
                    let name_off = u32le(data, off + 8)? as usize;
                    macho.rpaths.push(cstr(data, off + name_off)?);
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                    macho.dyld_info = Some(DyldInfo {
                        rebase_off: u32le(data, off + 8)?,
                        rebase_size: u32le(data, off + 12)?,
                        bind_off: u32le(data, off + 16)?,
                        bind_size: u32le(data, off + 20)?,
                        weak_bind_off: u32le(data, off + 24)?,
                        weak_bind_size: u32le(data, off + 28)?,
                        lazy_bind_off: u32le(data, off + 32)?,
                        lazy_bind_size: u32le(data, off + 36)?,
                        export_off: u32le(data, off + 40)?,
                        export_size: u32le(data, off + 44)?,
                    });
                }
                LC_DYLD_CHAINED_FIXUPS => {
                    macho.chained_fixups = Some(LinkeditData {
                        dataoff: u32le(data, off + 8)?,
                        datasize: u32le(data, off + 12)?,
                    });
                }
                LC_DYLD_EXPORTS_TRIE => {
                    macho.exports_trie = Some(LinkeditData {
                        dataoff: u32le(data, off + 8)?,
                        datasize: u32le(data, off + 12)?,
                    });
                }
                LC_FUNCTION_STARTS => {
                    macho.function_starts = Some(LinkeditData {
                        dataoff: u32le(data, off + 8)?,
                        datasize: u32le(data, off + 12)?,
                    });
                }
                LC_CODE_SIGNATURE => {
                    macho.code_signature = Some(LinkeditData {
                        dataoff: u32le(data, off + 8)?,
                        datasize: u32le(data, off + 12)?,
                    });
                }
                LC_MAIN => {
                    let entryoff = u64le(data, off + 8)?;
                    macho.entry_point = Some(entryoff);
                    macho.entry_is_unixthread = false;
                }
                LC_UNIXTHREAD => {
                    // arm64 thread state: x[29], fp, lr, sp, pc, ...
                    // pc is the 33rd u64 (index 32).
                    let pc = u64le(data, off + 16 + 32 * 8).unwrap_or(0);
                    macho.entry_point = Some(pc);
                    macho.entry_is_unixthread = true;
                }
                LC_ENCRYPTION_INFO_64 => {
                    macho.encryption = EncryptionInfo {
                        cryptoff: u32le(data, off + 8)?,
                        cryptsize: u32le(data, off + 12)?,
                        cryptid: u32le(data, off + 16)?,
                    };
                }
                LC_VERSION_MIN_IPHONEOS => {
                    let v = u32le(data, off + 8)?;
                    macho.minos = Some(((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff));
                }
                LC_BUILD_VERSION => {
                    // platform u32, minos u32, sdk u32, ntools u32, ...
                    let v = u32le(data, off + 12)?;
                    if macho.minos.is_none() {
                        macho.minos = Some(((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff));
                    }
                }
                LC_UUID => {
                    let mut uuid = [0u8; 16];
                    if let Some(bytes) = data.get(off + 8..off + 24) {
                        uuid.copy_from_slice(bytes);
                    }
                    macho.uuid = Some(uuid);
                }
                LC_SYMTAB => {
                    macho.symtab = Some(Symtab {
                        symoff: u32le(data, off + 8)?,
                        nsyms: u32le(data, off + 12)?,
                        stroff: u32le(data, off + 16)?,
                        strsize: u32le(data, off + 20)?,
                    });
                }
                LC_DYSYMTAB => {
                    macho.dysymtab = Some(Dysymtab {
                        indirect_symoff: u32le(data, off + 80)?,
                        nindirectsyms: u32le(data, off + 84)?,
                        extdefsymoff: u32le(data, off + 24)?,
                        nextdefsyms: u32le(data, off + 28)?,
                        undefsymoff: u32le(data, off + 32)?,
                        nundefsyms: u32le(data, off + 36)?,
                    });
                }
                _ => {}
            }
            off += cmdsize;
        }
        Ok(macho)
    }

    /// Segments that actually get mapped (everything except the
    /// `__PAGEZERO` reservation, which is vmaddr 0 with a huge vmsize
    /// and must never be mapped).
    pub fn mappable_segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments
            .iter()
            .filter(|s| s.name != "__PAGEZERO" && s.vmsize > 0)
    }

    /// Preferred base address: the lowest vmaddr of any mappable segment.
    pub fn preferred_base(&self) -> u64 {
        self.mappable_segments()
            .map(|s| s.vmaddr)
            .min()
            .unwrap_or(0)
    }

    /// Total span to reserve for this image, in bytes (page-aligned
    /// by the caller), excluding `__PAGEZERO`.
    pub fn mapped_span(&self) -> u64 {
        let base = self.preferred_base();
        self.mappable_segments()
            .map(|s| s.vmaddr + s.vmsize)
            .max()
            .map(|end| end.saturating_sub(base))
            .unwrap_or(0)
    }

    pub fn segment_by_name(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|s| s.name == name)
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&Section> {
        self.segments
            .iter()
            .flat_map(|s| s.sections.iter())
            .find(|s| s.segment == segment && s.name == name)
    }

    pub fn all_sections(&self) -> impl Iterator<Item = &Section> {
        self.segments.iter().flat_map(|s| s.sections.iter())
    }

    /// All section names in `__DATA` style segments with a given type.
    pub fn sections_of_type(&self, sect_type: u32) -> Vec<&Section> {
        self.all_sections()
            .filter(|s| s.sect_type() == sect_type)
            .collect()
    }

    /// Raw bytes of a linkedit range, bounds-checked.
    pub fn linkedit_bytes<'a>(&self, data: &'a [u8], range: LinkeditData) -> &'a [u8] {
        let start = range.dataoff as usize;
        let end = start.saturating_add(range.datasize as usize);
        data.get(start..end).unwrap_or(&[])
    }

    /// Symbol name at string-table offset `index`.
    fn symbol_name(&self, data: &[u8], symtab: &Symtab, index: u32) -> Option<String> {
        // nlist_64: n_strx u32, n_type u8, n_sect u8, n_desc u16, n_value u64.
        let entry_off = symtab.symoff as usize + (index as usize) * 16;
        let strx = u32le(data, entry_off).ok()? as usize;
        let base = symtab.stroff as usize;
        cstr(data, base + strx).ok()
    }

    /// Library ordinal for a symbol-table index, from `n_desc` bits:
    /// `GET_LIBRARY_ORDINAL` = top 8 bits, sign-extended from bit 7 of
    /// the library ordinal field by dyld conventions (0 = self,
    /// -1 = flat namespace, -2 = executable).
    fn symbol_lib_ordinal(&self, data: &[u8], symtab: &Symtab, index: u32) -> i64 {
        let entry_off = symtab.symoff as usize + (index as usize) * 16;
        let n_desc = match data.get(entry_off + 6..entry_off + 8) {
            Some(b) => u16::from_le_bytes([b[0], b[1]]),
            None => return 0,
        };
        let ordinal = (n_desc >> 8) as u8 as i8;
        if ordinal < 0 {
            ordinal as i64
        } else {
            ordinal as i64
        }
    }

    /// Undefined symbols from the symbol table (imports). Used for
    /// Swift detection and by the inspector tool.
    pub fn undefined_symbols(&self, data: &[u8]) -> Vec<UndefinedSymbol> {
        let mut out = Vec::new();
        let Some(symtab) = self.symtab else {
            return out;
        };
        let (start, count) = match self.dysymtab {
            Some(d) if d.nundefsyms > 0 => (d.undefsymoff, d.nundefsyms),
            _ => (0, symtab.nsyms),
        };
        for i in 0..count {
            let index = start + i;
            let entry_off = symtab.symoff as usize + (index as usize) * 16;
            let Some(n_type) = data.get(entry_off + 4).copied() else {
                break;
            };
            // N_UNDF = 0x0 in the low nibble of n_type.
            if n_type & 0x0e != 0 {
                continue;
            }
            let Some(name) = self.symbol_name(data, &symtab, index) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            out.push(UndefinedSymbol {
                name,
                lib_ordinal: self.symbol_lib_ordinal(data, &symtab, index),
            });
        }
        out
    }

    /// Stub symbols: for every `S_SYMBOL_STUBS` section, the symbol each
    /// stub binds to, in stub order. Returns `(stub_vmaddr, name)` pairs.
    pub fn stub_symbols(&self, data: &[u8]) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        let (Some(symtab), Some(dysym)) = (self.symtab, self.dysymtab) else {
            return out;
        };
        for section in self.sections_of_type(S_SYMBOL_STUBS) {
            // reserved1 = first indirect symbol index; reserved2 = stub size.
            let stub_size = if section.reserved2 == 0 {
                12
            } else {
                section.reserved2 as u64
            };
            let count = section.size / stub_size.max(1);
            for i in 0..count {
                let indirect_index = section.reserved1 as u64 + i;
                let entry_off = dysym.indirect_symoff as usize + (indirect_index as usize) * 4;
                let Ok(sym_index) = u32le(data, entry_off) else {
                    break;
                };
                if let Some(name) = self.symbol_name(data, &symtab, sym_index) {
                    out.push((section.addr + i * stub_size, name));
                }
            }
        }
        out
    }

    /// True when this image looks like a Swift app: it links a Swift
    /// runtime library or imports Swift mangled symbols (`$s...`).
    pub fn looks_like_swift(&self, data: &[u8]) -> bool {
        if self
            .dylibs
            .iter()
            .any(|d| d.name.contains("libswift") || d.name.contains("Swift"))
        {
            return true;
        }
        self.undefined_symbols(data)
            .iter()
            .any(|s| s.name.starts_with("$s") || s.name.starts_with("_$s"))
    }

    /// Look up an indirect symbol table entry (`LC_DYSYMTAB` `indirect_symoff`)
    /// returning `(symbol_name, lib_ordinal, is_weak)`.
    pub fn indirect_symbol_entry(
        &self,
        data: &[u8],
        indirect_index: u32,
    ) -> Option<(String, i64, bool)> {
        let (symtab, dysym) = (self.symtab?, self.dysymtab?);
        if indirect_index >= dysym.nindirectsyms {
            return None;
        }
        let entry_off = dysym.indirect_symoff as usize + (indirect_index as usize) * 4;
        let sym_index = u32le(data, entry_off).ok()?;
        // INDIRECT_SYMBOL_LOCAL (0x80000000) or INDIRECT_SYMBOL_ABS (0x40000000)
        if sym_index & 0xc000_0000 != 0 || sym_index >= symtab.nsyms {
            return None;
        }
        let name = self.symbol_name(data, &symtab, sym_index)?;
        if name.is_empty() {
            return None;
        }
        let nlist_off = symtab.symoff as usize + (sym_index as usize) * 16;
        let n_desc = data
            .get(nlist_off + 6..nlist_off + 8)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(0);
        // N_WEAK_REF = 0x0040, N_WEAK_DEF = 0x0080
        let is_weak = (n_desc & 0x00c0) != 0;
        let lib_ordinal = self.symbol_lib_ordinal(data, &symtab, sym_index);
        Some((name, lib_ordinal, is_weak))
    }

    /// Parse either a 64-bit (`MH_MAGIC_64`) or 32-bit (`0xfeed_face`) Mach-O
    /// slice for inspection and pre-flight reporting (so 32-bit `arm32` apps
    /// still show full segment/dylib/encryption/minos details in the UI).
    pub fn parse_for_inspection(data: &[u8]) -> Result<MachO, MachOError> {
        let magic = u32le(data, 0)?;
        if magic == MH_MAGIC_64 {
            return Self::parse(data);
        }
        if magic != 0xfeed_face {
            return Err(MachOError::BadMagic(magic));
        }
        let cputype = u32le(data, 4)?;
        let cpusubtype = u32le(data, 8)?;
        let filetype = u32le(data, 12)?;
        let ncmds = u32le(data, 16)? as usize;
        let sizeofcmds = u32le(data, 20)? as usize;
        let flags = u32le(data, 24)?;

        let mut macho = MachO {
            cputype,
            cpusubtype,
            filetype,
            flags,
            segments: Vec::new(),
            id_name: None,
            dylibs: Vec::new(),
            rpaths: Vec::new(),
            dyld_info: None,
            chained_fixups: None,
            exports_trie: None,
            symtab: None,
            dysymtab: None,
            encryption: EncryptionInfo::default(),
            entry_point: None,
            entry_is_unixthread: false,
            minos: None,
            uuid: None,
            code_signature: None,
            function_starts: None,
        };

        let header_size = 28usize; // mach_header (32-bit) is 28 bytes
        let cmds_end = header_size
            .checked_add(sizeofcmds)
            .ok_or(MachOError::Truncated("load commands"))?;
        if cmds_end > data.len() {
            return Err(MachOError::Truncated("load commands"));
        }

        let mut off = header_size;
        for index in 0..ncmds {
            let cmd = u32le(data, off)?;
            let cmdsize = u32le(data, off + 4)? as usize;
            if cmdsize < 8 || off + cmdsize > cmds_end {
                return Err(MachOError::BadLoadCommand {
                    index,
                    cmd,
                    cmdsize: cmdsize as u32,
                });
            }
            match cmd {
                0x1 => {
                    // LC_SEGMENT (32-bit): cmd(4), cmdsize(4), segname(16),
                    // vmaddr(4), vmsize(4), fileoff(4), filesize(4),
                    // maxprot(4), initprot(4), nsects(4), flags(4) = 56 bytes
                    if cmdsize >= 56 {
                        let name = fixed_name(data, off + 8, 16);
                        let vmaddr = u32le(data, off + 24)? as u64;
                        let vmsize = u32le(data, off + 28)? as u64;
                        let fileoff = u32le(data, off + 32)? as u64;
                        let filesize = u32le(data, off + 36)? as u64;
                        let maxprot = u32le(data, off + 40)? as i32;
                        let initprot = u32le(data, off + 44)? as i32;
                        let nsects = u32le(data, off + 48)? as usize;
                        let seg_flags = u32le(data, off + 52)?;
                        let mut sections = Vec::new();
                        let mut soff = off + 56;
                        for _ in 0..nsects {
                            if soff + 68 > off + cmdsize {
                                break;
                            }
                            sections.push(Section {
                                name: fixed_name(data, soff, 16),
                                segment: fixed_name(data, soff + 16, 16),
                                addr: u32le(data, soff + 32)? as u64,
                                size: u32le(data, soff + 36)? as u64,
                                offset: u32le(data, soff + 40)?,
                                align: u32le(data, soff + 44)?,
                                flags: u32le(data, soff + 56)?,
                                reserved1: u32le(data, soff + 60)?,
                                reserved2: u32le(data, soff + 64)?,
                                reserved3: 0,
                            });
                            soff += 68;
                        }
                        macho.segments.push(Segment {
                            name,
                            vmaddr,
                            vmsize,
                            fileoff,
                            filesize,
                            maxprot,
                            initprot,
                            flags: seg_flags,
                            sections,
                        });
                    }
                }
                LC_ID_DYLIB => {
                    let name_off = u32le(data, off + 8)? as usize;
                    macho.id_name = Some(cstr(data, off + name_off)?);
                }
                LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB => {
                    let name_off = u32le(data, off + 8)? as usize;
                    let name = cstr(data, off + name_off)?;
                    let ordinal = macho.dylibs.len() as i64 + 1;
                    macho.dylibs.push(DylibRef {
                        ordinal,
                        name,
                        weak: cmd == LC_LOAD_WEAK_DYLIB,
                        reexport: cmd == LC_REEXPORT_DYLIB,
                    });
                }
                LC_RPATH => {
                    let name_off = u32le(data, off + 8)? as usize;
                    macho.rpaths.push(cstr(data, off + name_off)?);
                }
                LC_MAIN => {
                    let entryoff = u64le(data, off + 8)?;
                    macho.entry_point = Some(entryoff);
                    macho.entry_is_unixthread = false;
                }
                LC_UNIXTHREAD => {
                    // arm32 thread state: r0..r15; pc is r15 (index 15).
                    let pc = u32le(data, off + 16 + 15 * 4).unwrap_or(0) as u64;
                    macho.entry_point = Some(pc);
                    macho.entry_is_unixthread = true;
                }
                0x21 | LC_ENCRYPTION_INFO_64 => {
                    // LC_ENCRYPTION_INFO (0x21) or LC_ENCRYPTION_INFO_64 (0x2c)
                    macho.encryption = EncryptionInfo {
                        cryptoff: u32le(data, off + 8)?,
                        cryptsize: u32le(data, off + 12)?,
                        cryptid: u32le(data, off + 16)?,
                    };
                }
                LC_VERSION_MIN_IPHONEOS => {
                    let v = u32le(data, off + 8)?;
                    macho.minos = Some(((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff));
                }
                LC_BUILD_VERSION => {
                    let v = u32le(data, off + 12)?;
                    if macho.minos.is_none() {
                        macho.minos = Some(((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff));
                    }
                }
                LC_UUID => {
                    let mut uuid = [0u8; 16];
                    if let Some(bytes) = data.get(off + 8..off + 24) {
                        uuid.copy_from_slice(bytes);
                    }
                    macho.uuid = Some(uuid);
                }
                LC_SYMTAB => {
                    macho.symtab = Some(Symtab {
                        symoff: u32le(data, off + 8)?,
                        nsyms: u32le(data, off + 12)?,
                        stroff: u32le(data, off + 16)?,
                        strsize: u32le(data, off + 20)?,
                    });
                }
                _ => {}
            }
            off += cmdsize;
        }
        Ok(macho)
    }
}

/// Look up `name` in a dyld export trie. Returns the preferred
/// address (for regular exports) or the stub address (for
/// stub-and-resolver exports, which is what a bind wants).
pub fn export_trie_lookup(trie: &[u8], name: &str) -> Option<u64> {
    fn read_uleb(data: &[u8], pos: &mut usize) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = *data.get(*pos)?;
            *pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }
    let mut node = 0usize;
    let mut remaining = name;
    loop {
        let mut pos = node;
        let terminal_size = read_uleb(trie, &mut pos)? as usize;
        if terminal_size > 0 {
            if remaining.is_empty() {
                let _flags = read_uleb(trie, &mut pos)?;
                return read_uleb(trie, &mut pos);
            }
            pos += terminal_size;
        }
        let child_count = read_uleb(trie, &mut pos)? as usize;
        if remaining.is_empty() {
            return None;
        }
        let mut next: Option<(usize, usize)> = None;
        for _ in 0..child_count {
            let label_start = pos;
            let label_end = trie[label_start..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| label_start + p)?;
            let label = &trie[label_start..label_end];
            pos = label_end + 1;
            let child_offset = read_uleb(trie, &mut pos)? as usize;
            if remaining.as_bytes().starts_with(label) {
                next = Some((child_offset, label.len()));
            }
        }
        let (child_offset, label_len) = next?;
        node = child_offset;
        remaining = remaining.get(label_len..)?;
    }
}

fn parse_segment(data: &[u8], off: usize) -> Result<Segment, MachOError> {
    let name = fixed_name(data, off + 8, 16);
    let vmaddr = u64le(data, off + 24)?;
    let vmsize = u64le(data, off + 32)?;
    let fileoff = u64le(data, off + 40)?;
    let filesize = u64le(data, off + 48)?;
    let maxprot = u32le(data, off + 56)? as i32;
    let initprot = u32le(data, off + 60)? as i32;
    let nsects = u32le(data, off + 64)? as usize;
    let flags = u32le(data, off + 72)?;
    let mut sections = Vec::with_capacity(nsects);
    // Sections follow the 72-byte segment_command_64 header.
    let mut soff = off + 72;
    for _ in 0..nsects {
        // section_64: name16 segname16 addr8 size8 offset4 align4
        // reloff4 nreloc4 flags4 reserved1..3 (4 each) = 80 bytes.
        sections.push(Section {
            name: fixed_name(data, soff, 16),
            segment: fixed_name(data, soff + 16, 16),
            addr: u64le(data, soff + 32)?,
            size: u64le(data, soff + 40)?,
            offset: u32le(data, soff + 48)?,
            align: u32le(data, soff + 52)?,
            flags: u32le(data, soff + 64)?,
            reserved1: u32le(data, soff + 68)?,
            reserved2: u32le(data, soff + 72)?,
            reserved3: u32le(data, soff + 76)?,
        });
        soff += 80;
    }
    Ok(Segment {
        name,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        flags,
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal thin arm64 Mach-O in memory: header, one
    /// __TEXT segment with a __text section, LC_MAIN, LC_ENCRYPTION_INFO_64.
    fn build_minimal_macho(cryptid: u32) -> Vec<u8> {
        let mut data = vec![0u8; 0x4000];
        let put32 = |data: &mut [u8], off: usize, v: u32| {
            data[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let put64 = |data: &mut [u8], off: usize, v: u64| {
            data[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut data, 0, MH_MAGIC_64);
        put32(&mut data, 4, CPU_TYPE_ARM64);
        put32(&mut data, 8, CPU_SUBTYPE_ARM64_ALL);
        put32(&mut data, 12, MH_EXECUTE);
        // ncmds: SEGMENT_64 (72 + 80), LC_MAIN (24), LC_ENCRYPTION_INFO_64 (24)
        put32(&mut data, 16, 3);
        put32(&mut data, 20, 72 + 80 + 24 + 24);
        let mut off = 32;
        // LC_SEGMENT_64 __TEXT
        put32(&mut data, off, LC_SEGMENT_64);
        put32(&mut data, off + 4, 72 + 80);
        data[off + 8..off + 14].copy_from_slice(b"__TEXT");
        put64(&mut data, off + 24, 0x1000_0000);
        put64(&mut data, off + 32, 0x4000);
        put64(&mut data, off + 40, 0);
        put64(&mut data, off + 48, 0x4000);
        put32(&mut data, off + 56, 7);
        put32(&mut data, off + 60, 5);
        put32(&mut data, off + 64, 1);
        // section __text
        let soff = off + 72;
        data[soff..soff + 6].copy_from_slice(b"__text");
        data[soff + 16..soff + 22].copy_from_slice(b"__TEXT");
        put64(&mut data, soff + 32, 0x1000_1000);
        put64(&mut data, soff + 40, 16);
        put32(&mut data, soff + 48, 0x1000);
        off += 72 + 80;
        // LC_MAIN
        put32(&mut data, off, LC_MAIN);
        put32(&mut data, off + 4, 24);
        put64(&mut data, off + 8, 0x1000);
        off += 24;
        // LC_ENCRYPTION_INFO_64
        put32(&mut data, off, LC_ENCRYPTION_INFO_64);
        put32(&mut data, off + 4, 24);
        put32(&mut data, off + 8, 0x1000);
        put32(&mut data, off + 12, 0x1000);
        put32(&mut data, off + 16, cryptid);
        data
    }

    #[test]
    fn parses_minimal_macho() {
        let data = build_minimal_macho(0);
        let macho = MachO::parse(&data).unwrap();
        assert_eq!(macho.cputype, CPU_TYPE_ARM64);
        assert_eq!(macho.entry_point, Some(0x1000));
        assert!(!macho.entry_is_unixthread);
        assert_eq!(macho.preferred_base(), 0x1000_0000);
        assert_eq!(macho.segments.len(), 1);
        let section = macho.section("__TEXT", "__text").unwrap();
        assert_eq!(section.addr, 0x1000_1000);
        assert_eq!(section.file_bytes(&data).len(), 16);
        assert!(!macho.encryption.is_encrypted());
    }

    #[test]
    fn detects_encryption() {
        let data = build_minimal_macho(1);
        let macho = MachO::parse(&data).unwrap();
        assert!(macho.encryption.is_encrypted());
        assert_eq!(macho.encryption.cryptid, 1);
    }

    #[test]
    fn fat_arch_detection() {
        let mut fat = vec![0u8; 8 + 40];
        fat[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        // slice 0: armv7
        fat[8..12].copy_from_slice(&CPU_TYPE_ARM.to_be_bytes());
        fat[12..16].copy_from_slice(&9u32.to_be_bytes());
        fat[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
        fat[20..24].copy_from_slice(&0x2000u32.to_be_bytes());
        // slice 1: arm64
        let b = 28;
        fat[b..b + 4].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat[b + 4..b + 8].copy_from_slice(&0u32.to_be_bytes());
        fat[b + 8..b + 12].copy_from_slice(&0x3000u32.to_be_bytes());
        fat[b + 12..b + 16].copy_from_slice(&0x4000u32.to_be_bytes());
        let report = detect_archs(&fat).unwrap();
        assert!(report.has_arm64());
        assert!(report.has_arm32());
        assert_eq!(report.badge(), "arm64 + arm32");
        assert_eq!(report.preferred_slice().unwrap().offset, 0x3000);
    }

    #[test]
    fn thin_arch_badge() {
        let data = build_minimal_macho(0);
        let report = detect_archs(&data).unwrap();
        assert_eq!(report.badge(), "arm64");
    }

    #[test]
    fn truncated_is_error_not_panic() {
        assert!(MachO::parse(&[0xcf, 0xfa]).is_err());
        assert!(MachO::parse(&[]).is_err());
        assert!(detect_archs(&[1, 2, 3]).is_err());
    }

    #[test]
    fn arch_names() {
        assert_eq!(arch_name(CPU_TYPE_ARM64, 0), "arm64");
        assert_eq!(arch_name(CPU_TYPE_ARM64, 2), "arm64e");
        assert_eq!(arch_name(CPU_TYPE_ARM, 9), "armv7k");
    }
}
