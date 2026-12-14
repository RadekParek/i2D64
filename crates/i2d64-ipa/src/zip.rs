/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! ZIP and ZIP64 reader for `.ipa` files: central directory parsing and
//! entry extraction (stored + deflate), supporting both in-memory slices
//! ([ZipArchive]) and seekable on-disk files ([FileZipArchive]).

use crate::inflate::{inflate, inflate_prefix};
use flate2::read::DeflateDecoder;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    NotAZip,
    Truncated,
    UnsupportedMethod(u16),
    BadCrc {
        expected: u32,
        actual: u32,
    },
    EntryNotFound(String),
    /// Decompressed entry would exceed the caller's cap.
    TooLarge,
    BadUtf8,
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZipError::NotAZip => write!(f, "not a ZIP file"),
            ZipError::Truncated => write!(f, "ZIP file truncated"),
            ZipError::UnsupportedMethod(m) => {
                write!(f, "unsupported ZIP compression method {m}")
            }
            ZipError::BadCrc { expected, actual } => {
                write!(
                    f,
                    "ZIP CRC mismatch (expected {expected:#x}, got {actual:#x})"
                )
            }
            ZipError::EntryNotFound(name) => write!(f, "ZIP entry not found: {name}"),
            ZipError::TooLarge => write!(f, "ZIP entry too large"),
            ZipError::BadUtf8 => write!(f, "ZIP entry name is not UTF-8"),
        }
    }
}

impl std::error::Error for ZipError {}

/// CRC-32 (IEEE) table, generated at compile time const.
const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = make_crc_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub local_header_offset: u64,
}

fn rd16(data: &[u8], off: usize) -> Result<u16, ZipError> {
    let b = data.get(off..off + 2).ok_or(ZipError::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn rd32(data: &[u8], off: usize) -> Result<u32, ZipError> {
    let b = data.get(off..off + 4).ok_or(ZipError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd64(data: &[u8], off: usize) -> Result<u64, ZipError> {
    let b = data.get(off..off + 8).ok_or(ZipError::Truncated)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn normalize_zip_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut norm = s.replace('\\', "/");
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest.to_string();
    }
    while let Some(rest) = norm.strip_prefix('/') {
        norm = rest.to_string();
    }
    norm
}

/// Parse ZIP64 extended information extra field (`0x0001`) if any of the
/// 32-bit fields had the `0xFFFF_FFFF` sentinel.
fn apply_zip64_extra(
    extra: &[u8],
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    local_offset: &mut u64,
) {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + data_size > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            let mut fpos = pos;
            let end = pos + data_size;
            let need_u = *uncomp_size == 0xffff_ffff;
            let need_c = *comp_size == 0xffff_ffff;
            let need_o = *local_offset == 0xffff_ffff;
            let needed_bytes = (need_u as usize + need_c as usize + need_o as usize) * 8;
            if data_size >= 24 && needed_bytes < 24 {
                // Tool wrote all three 8-byte fields unconditionally.
                if need_u {
                    if let Ok(v) = rd64(extra, pos) {
                        *uncomp_size = v;
                    }
                }
                if need_c {
                    if let Ok(v) = rd64(extra, pos + 8) {
                        *comp_size = v;
                    }
                }
                if need_o {
                    if let Ok(v) = rd64(extra, pos + 16) {
                        *local_offset = v;
                    }
                }
            } else {
                if need_u && fpos + 8 <= end {
                    if let Ok(v) = rd64(extra, fpos) {
                        *uncomp_size = v;
                    }
                    fpos += 8;
                }
                if need_c && fpos + 8 <= end {
                    if let Ok(v) = rd64(extra, fpos) {
                        *comp_size = v;
                    }
                    fpos += 8;
                }
                if need_o && fpos + 8 <= end {
                    if let Ok(v) = rd64(extra, fpos) {
                        *local_offset = v;
                    }
                }
            }
            break;
        }
        pos += data_size;
    }
}

/// Parse a central directory buffer into a `Vec<ZipEntryInfo>`.
fn parse_central_directory(
    cd_data: &[u8],
    expected_total: usize,
) -> Result<Vec<ZipEntryInfo>, ZipError> {
    let mut entries = Vec::with_capacity(expected_total.min(65536));
    let mut pos = 0usize;
    while pos + 46 <= cd_data.len() {
        if rd32(cd_data, pos)? != 0x0201_4b50 {
            break;
        }
        let method = rd16(cd_data, pos + 10)?;
        let crc = rd32(cd_data, pos + 16)?;
        let mut comp_size = rd32(cd_data, pos + 20)? as u64;
        let mut uncomp_size = rd32(cd_data, pos + 24)? as u64;
        let name_len = rd16(cd_data, pos + 28)? as usize;
        let extra_len = rd16(cd_data, pos + 30)? as usize;
        let comment_len = rd16(cd_data, pos + 32)? as usize;
        let mut local_offset = rd32(cd_data, pos + 42)? as u64;
        let name_end = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .ok_or(ZipError::Truncated)?;
        let extra_end = name_end.checked_add(extra_len).ok_or(ZipError::Truncated)?;
        let next_pos = extra_end
            .checked_add(comment_len)
            .ok_or(ZipError::Truncated)?;
        let name_bytes = cd_data.get(pos + 46..name_end).ok_or(ZipError::Truncated)?;
        let extra_bytes = cd_data
            .get(name_end..extra_end)
            .ok_or(ZipError::Truncated)?;
        if uncomp_size == 0xffff_ffff || comp_size == 0xffff_ffff || local_offset == 0xffff_ffff {
            apply_zip64_extra(
                extra_bytes,
                &mut uncomp_size,
                &mut comp_size,
                &mut local_offset,
            );
        }
        let name = normalize_zip_name(name_bytes);
        entries.push(ZipEntryInfo {
            name,
            method,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            crc32: crc,
            local_header_offset: local_offset,
        });
        pos = next_pos;
        if expected_total > 0 && expected_total != 0xffff && entries.len() >= expected_total {
            break;
        }
    }
    if entries.is_empty() && expected_total > 0 {
        return Err(ZipError::NotAZip);
    }
    Ok(entries)
}

/// Find EOCD (and optional ZIP64 EOCD) within a tail buffer that ends at `file_len`.
/// Returns `(total_entries, cd_size, cd_offset)`.
fn locate_central_directory(
    tail: &[u8],
    tail_file_offset: u64,
) -> Result<(usize, u64, u64), ZipError> {
    if tail.len() < 22 {
        return Err(ZipError::NotAZip);
    }
    let mut eocd: Option<usize> = None;
    let mut i = tail.len() - 22;
    loop {
        if rd32(tail, i)? == 0x0605_4b50 {
            let comment_len = rd16(tail, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len <= tail.len() {
                eocd = Some(i);
                break;
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or(ZipError::NotAZip)?;
    let mut total = rd16(tail, eocd + 10)? as usize;
    let mut cd_size = rd32(tail, eocd + 12)? as u64;
    let mut cd_offset = rd32(tail, eocd + 16)? as u64;

    // Check for ZIP64 EOCD Locator (20 bytes right before EOCD: 0x0706_4b50).
    if eocd >= 20 && rd32(tail, eocd - 20).ok() == Some(0x0706_4b50) {
        if let Ok(zip64_eocd_abs) = rd64(tail, eocd - 20 + 8) {
            if zip64_eocd_abs >= tail_file_offset {
                let rel = (zip64_eocd_abs - tail_file_offset) as usize;
                if rel + 56 <= tail.len() && rd32(tail, rel).ok() == Some(0x0606_4b50) {
                    if let Ok(t64) = rd64(tail, rel + 32) {
                        total = t64 as usize;
                    }
                    if let Ok(s64) = rd64(tail, rel + 40) {
                        cd_size = s64;
                    }
                    if let Ok(o64) = rd64(tail, rel + 48) {
                        cd_offset = o64;
                    }
                }
            }
        }
    }
    Ok((total, cd_size, cd_offset))
}

/// A parsed ZIP archive over an in-memory byte slice.
pub struct ZipArchive<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryInfo>,
}

impl<'a> ZipArchive<'a> {
    pub fn new(data: &'a [u8]) -> Result<ZipArchive<'a>, ZipError> {
        let scan_len = data.len().min(22 + 65536 + 128);
        let tail_start = data.len() - scan_len;
        let (total, _cd_size, cd_offset) =
            locate_central_directory(&data[tail_start..], tail_start as u64)?;
        let cd_slice = data.get(cd_offset as usize..).ok_or(ZipError::Truncated)?;
        let entries = parse_central_directory(cd_slice, total)?;
        Ok(ZipArchive { data, entries })
    }

    pub fn entries(&self) -> &[ZipEntryInfo] {
        &self.entries
    }

    pub fn entry_names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }

    pub fn find(&self, name: &str) -> Option<&ZipEntryInfo> {
        let norm = normalize_zip_name(name.as_bytes());
        self.entries.iter().find(|e| e.name == norm).or_else(|| {
            self.entries
                .iter()
                .find(|e| e.name.eq_ignore_ascii_case(&norm))
        })
    }

    /// Extract one entry, refusing output beyond `max_output`.
    pub fn read_entry(&self, name: &str, max_output: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .find(name)
            .ok_or_else(|| ZipError::EntryNotFound(name.to_string()))?;
        self.read_entry_info(entry, max_output)
    }

    /// Extract at most the first `max_output` bytes of an entry without
    /// decompressing the remainder (ideal for Mach-O header inspection).
    pub fn read_entry_prefix(&self, name: &str, max_output: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .find(name)
            .ok_or_else(|| ZipError::EntryNotFound(name.to_string()))?;
        let pos = entry.local_header_offset as usize;
        if rd32(self.data, pos)? != 0x0403_4b50 {
            return Err(ZipError::NotAZip);
        }
        let name_len = rd16(self.data, pos + 26)? as usize;
        let extra_len = rd16(self.data, pos + 28)? as usize;
        let data_start = pos
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or(ZipError::Truncated)?;
        let data_end = data_start
            .checked_add(entry.compressed_size as usize)
            .ok_or(ZipError::Truncated)?
            .min(self.data.len());
        let compressed = self
            .data
            .get(data_start..data_end)
            .ok_or(ZipError::Truncated)?;
        match entry.method {
            0 => Ok(compressed[..compressed.len().min(max_output)].to_vec()),
            8 => inflate_prefix(compressed, max_output).map_err(|_| ZipError::Truncated),
            other => Err(ZipError::UnsupportedMethod(other)),
        }
    }

    pub fn read_entry_info(
        &self,
        entry: &ZipEntryInfo,
        max_output: usize,
    ) -> Result<Vec<u8>, ZipError> {
        if entry.uncompressed_size != 0xffff_ffff && entry.uncompressed_size > max_output as u64 {
            return Err(ZipError::TooLarge);
        }
        let pos = entry.local_header_offset as usize;
        if rd32(self.data, pos)? != 0x0403_4b50 {
            return Err(ZipError::NotAZip);
        }
        let name_len = rd16(self.data, pos + 26)? as usize;
        let extra_len = rd16(self.data, pos + 28)? as usize;
        let data_start = pos
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or(ZipError::Truncated)?;
        let data_end = data_start
            .checked_add(entry.compressed_size as usize)
            .ok_or(ZipError::Truncated)?;
        let compressed = self
            .data
            .get(data_start..data_end)
            .ok_or(ZipError::Truncated)?;
        let out = match entry.method {
            0 => compressed.to_vec(),
            8 => inflate(compressed, max_output).map_err(|_| ZipError::Truncated)?,
            other => return Err(ZipError::UnsupportedMethod(other)),
        };
        if entry.uncompressed_size != 0
            && entry.uncompressed_size != 0xffff_ffff
            && out.len() as u64 != entry.uncompressed_size
        {
            return Err(ZipError::Truncated);
        }
        if entry.crc32 != 0 {
            let actual = crc32(&out);
            if actual != entry.crc32 {
                return Err(ZipError::BadCrc {
                    expected: entry.crc32,
                    actual,
                });
            }
        }
        Ok(out)
    }
}

/// Seekable file-backed ZIP/ZIP64 reader. Reads only the central directory
/// on open so multi-hundred-MB `.ipa` files can be scanned and extracted
/// without loading the entire archive into heap memory.
pub struct FileZipArchive {
    file: File,
    file_len: u64,
    entries: Vec<ZipEntryInfo>,
}

impl FileZipArchive {
    pub fn open(path: &Path) -> Result<FileZipArchive, ZipError> {
        let mut file = File::open(path).map_err(|_| ZipError::NotAZip)?;
        let file_len = file.metadata().map_err(|_| ZipError::NotAZip)?.len();
        if file_len < 22 {
            return Err(ZipError::NotAZip);
        }
        let tail_len = file_len.min(22 + 65536 + 256) as usize;
        let tail_offset = file_len - tail_len as u64;
        file.seek(SeekFrom::Start(tail_offset))
            .map_err(|_| ZipError::Truncated)?;
        let mut tail = vec![0u8; tail_len];
        file.read_exact(&mut tail)
            .map_err(|_| ZipError::Truncated)?;

        let (total, cd_size, cd_offset) = locate_central_directory(&tail, tail_offset)?;
        if cd_offset >= file_len {
            return Err(ZipError::Truncated);
        }
        let max_cd = (file_len - cd_offset).min(if cd_size > 0 && cd_size != 0xffff_ffff {
            cd_size.saturating_add(4096)
        } else {
            64 * 1024 * 1024
        }) as usize;
        file.seek(SeekFrom::Start(cd_offset))
            .map_err(|_| ZipError::Truncated)?;
        let mut cd_buf = vec![0u8; max_cd];
        file.read_exact(&mut cd_buf)
            .map_err(|_| ZipError::Truncated)?;
        let entries = parse_central_directory(&cd_buf, total)?;
        Ok(FileZipArchive {
            file,
            file_len,
            entries,
        })
    }

    pub fn entries(&self) -> &[ZipEntryInfo] {
        &self.entries
    }

    pub fn entry_names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }

    pub fn find(&self, name: &str) -> Option<ZipEntryInfo> {
        let norm = normalize_zip_name(name.as_bytes());
        self.entries
            .iter()
            .find(|e| e.name == norm)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| e.name.eq_ignore_ascii_case(&norm))
            })
            .cloned()
    }

    fn seek_to_entry_data(&mut self, entry: &ZipEntryInfo) -> Result<u64, ZipError> {
        let pos = entry.local_header_offset;
        if pos + 30 > self.file_len {
            return Err(ZipError::Truncated);
        }
        self.file
            .seek(SeekFrom::Start(pos))
            .map_err(|_| ZipError::Truncated)?;
        let mut hdr = [0u8; 30];
        self.file
            .read_exact(&mut hdr)
            .map_err(|_| ZipError::Truncated)?;
        if rd32(&hdr, 0)? != 0x0403_4b50 {
            return Err(ZipError::NotAZip);
        }
        let name_len = rd16(&hdr, 26)? as u64;
        let extra_len = rd16(&hdr, 28)? as u64;
        let data_start = pos
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or(ZipError::Truncated)?;
        if data_start > self.file_len {
            return Err(ZipError::Truncated);
        }
        self.file
            .seek(SeekFrom::Start(data_start))
            .map_err(|_| ZipError::Truncated)?;
        Ok(data_start)
    }

    pub fn read_entry(&mut self, name: &str, max_output: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .find(name)
            .ok_or_else(|| ZipError::EntryNotFound(name.to_string()))?;
        self.read_entry_info(&entry, max_output)
    }

    pub fn read_entry_info(
        &mut self,
        entry: &ZipEntryInfo,
        max_output: usize,
    ) -> Result<Vec<u8>, ZipError> {
        if entry.uncompressed_size != 0xffff_ffff && entry.uncompressed_size > max_output as u64 {
            return Err(ZipError::TooLarge);
        }
        let data_start = self.seek_to_entry_data(entry)?;
        let avail = self.file_len.saturating_sub(data_start);
        let comp_len = entry.compressed_size.min(avail) as usize;
        let mut compressed = vec![0u8; comp_len];
        self.file
            .read_exact(&mut compressed)
            .map_err(|_| ZipError::Truncated)?;
        match entry.method {
            0 => Ok(compressed),
            8 => inflate(&compressed, max_output).map_err(|_| ZipError::Truncated),
            other => Err(ZipError::UnsupportedMethod(other)),
        }
    }

    /// Read and inflate only the first `max_output` bytes of an entry.
    pub fn read_entry_prefix(
        &mut self,
        name: &str,
        max_output: usize,
    ) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .find(name)
            .ok_or_else(|| ZipError::EntryNotFound(name.to_string()))?;
        let data_start = self.seek_to_entry_data(&entry)?;
        let avail = self.file_len.saturating_sub(data_start);
        // Read enough compressed bytes to produce `max_output` decompressed bytes.
        let read_cap = match entry.method {
            0 => (max_output as u64).min(entry.compressed_size).min(avail),
            _ => ((max_output as u64)
                .saturating_mul(2)
                .saturating_add(131_072))
            .min(entry.compressed_size)
            .min(avail),
        } as usize;
        let mut compressed = vec![0u8; read_cap];
        self.file
            .read_exact(&mut compressed)
            .map_err(|_| ZipError::Truncated)?;
        match entry.method {
            0 => Ok(compressed),
            8 => inflate_prefix(&compressed, max_output).map_err(|_| ZipError::Truncated),
            other => Err(ZipError::UnsupportedMethod(other)),
        }
    }

    /// Extract `entry` to `out_path`, streaming both stored and DEFLATE entries
    /// so large game bundles do not require contiguous RAM.
    pub fn extract_entry_to_file(
        &mut self,
        entry: &ZipEntryInfo,
        out_path: &Path,
        max_output: usize,
    ) -> Result<(), ZipError> {
        if entry.method == 0 {
            let data_start = self.seek_to_entry_data(entry)?;
            let avail = self.file_len.saturating_sub(data_start);
            let mut remaining = entry.compressed_size.min(avail);
            let mut out = File::create(out_path).map_err(|_| ZipError::Truncated)?;
            let buf_cap = (remaining as usize).clamp(1, 256 * 1024);
            let mut chunk = vec![0u8; buf_cap];
            while remaining > 0 {
                let to_read = (remaining as usize).min(chunk.len());
                self.file
                    .read_exact(&mut chunk[..to_read])
                    .map_err(|_| ZipError::Truncated)?;
                out.write_all(&chunk[..to_read])
                    .map_err(|_| ZipError::Truncated)?;
                remaining -= to_read as u64;
            }
            return Ok(());
        }
        if entry.method != 8 {
            return Err(ZipError::UnsupportedMethod(entry.method));
        }
        if entry.uncompressed_size != 0xffff_ffff && entry.uncompressed_size > max_output as u64 {
            return Err(ZipError::TooLarge);
        }

        let data_start = self.seek_to_entry_data(entry)?;
        let available = self.file_len.saturating_sub(data_start);
        if entry.compressed_size > available {
            return Err(ZipError::Truncated);
        }

        let mut out = File::create(out_path).map_err(|_| ZipError::Truncated)?;
        let result = (|| {
            let compressed = (&mut self.file).take(entry.compressed_size);
            let mut decoder = DeflateDecoder::new(compressed);
            let mut chunk = [0u8; 256 * 1024];
            let mut total = 0u64;
            let mut crc = 0xffff_ffffu32;

            loop {
                let count = decoder.read(&mut chunk).map_err(|_| ZipError::Truncated)?;
                if count == 0 {
                    break;
                }
                total = total.checked_add(count as u64).ok_or(ZipError::TooLarge)?;
                if total > max_output as u64
                    || (entry.uncompressed_size != 0
                        && entry.uncompressed_size != 0xffff_ffff
                        && total > entry.uncompressed_size)
                {
                    return Err(ZipError::TooLarge);
                }

                for &byte in &chunk[..count] {
                    crc = CRC_TABLE[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
                }
                out.write_all(&chunk[..count])
                    .map_err(|_| ZipError::Truncated)?;
            }

            if entry.uncompressed_size != 0
                && entry.uncompressed_size != 0xffff_ffff
                && total != entry.uncompressed_size
            {
                return Err(ZipError::Truncated);
            }
            let actual_crc = crc ^ 0xffff_ffff;
            if actual_crc != entry.crc32 {
                return Err(ZipError::BadCrc {
                    expected: entry.crc32,
                    actual: actual_crc,
                });
            }
            out.flush().map_err(|_| ZipError::Truncated)
        })();

        if result.is_err() {
            let _ = std::fs::remove_file(out_path);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("../tests/fixtures/zip.rs");

    #[test]
    fn lists_and_reads_entries() {
        let archive = ZipArchive::new(ZIP_FIXTURE).unwrap();
        assert_eq!(archive.entries().len(), 2);
        let stored = archive.read_entry("Test.app/Info.plist", 1024).unwrap();
        assert_eq!(stored, b"<plist>stored</plist>");
        let deflated = archive.read_entry("Test.app/data.bin", 4096).unwrap();
        assert_eq!(deflated, b"deflated-data-".repeat(20));
    }

    #[test]
    fn file_extraction_streams_deflate_and_checks_integrity() {
        let path = std::env::temp_dir().join(format!("i2d64-zip-{}.zip", std::process::id()));
        let out_path = std::env::temp_dir().join(format!("i2d64-zip-{}.out", std::process::id()));
        std::fs::write(&path, ZIP_FIXTURE).unwrap();
        let mut archive = FileZipArchive::open(&path).unwrap();
        let entry = archive.find("Test.app/data.bin").unwrap();
        archive
            .extract_entry_to_file(&entry, &out_path, 4096)
            .unwrap();
        assert_eq!(
            std::fs::read(&out_path).unwrap(),
            b"deflated-data-".repeat(20)
        );
        std::fs::remove_file(&out_path).unwrap();

        let mut bad_crc = entry.clone();
        bad_crc.crc32 ^= 1;
        assert!(matches!(
            archive.extract_entry_to_file(&bad_crc, &out_path, 4096),
            Err(ZipError::BadCrc { .. })
        ));
        assert!(!out_path.exists());

        assert!(matches!(
            archive.extract_entry_to_file(&entry, &out_path, 2),
            Err(ZipError::TooLarge)
        ));
        assert!(!out_path.exists());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn crc32_known_value() {
        // "123456789" has the canonical CRC-32 check value 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn rejects_garbage() {
        assert!(ZipArchive::new(b"not a zip at all, nope").is_err());
        let archive = ZipArchive::new(ZIP_FIXTURE).unwrap();
        assert!(archive.read_entry("missing.txt", 100).is_err());
    }
}
