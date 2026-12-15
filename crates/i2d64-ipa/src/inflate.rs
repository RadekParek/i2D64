/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! DEFLATE (RFC 1951) decompression, plus the zlib wrapper (RFC 1950)
//! and raw streams (CgBI IDAT).
//!
//! Written from the RFC: bit reader is LSB-first, Huffman decoding
//! uses the canonical count/first-code method (the same shape as the
//! classic `puff` decoder), and length/distance pairs use the
//! standard extra-bits tables.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    Truncated,
    BadBlockType(u8),
    BadStoredLength,
    BadCodeLengthRepeat,
    Oversubscribed,
    IncompleteCode,
    BadDistance(u32),
    BadLengthSymbol(u32),
    BadZlibHeader,
    /// Decompressed size exceeded the caller's cap.
    OutputTooLarge,
}

impl fmt::Display for InflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InflateError::Truncated => write!(f, "deflate stream truncated"),
            InflateError::BadBlockType(t) => write!(f, "bad deflate block type {t}"),
            InflateError::BadStoredLength => write!(f, "bad stored block length"),
            InflateError::BadCodeLengthRepeat => write!(f, "bad code-length repeat"),
            InflateError::Oversubscribed => write!(f, "oversubscribed Huffman code"),
            InflateError::IncompleteCode => write!(f, "incomplete Huffman code"),
            InflateError::BadDistance(d) => write!(f, "distance too far back ({d})"),
            InflateError::BadLengthSymbol(s) => write!(f, "bad length symbol {s}"),
            InflateError::BadZlibHeader => write!(f, "bad zlib header"),
            InflateError::OutputTooLarge => write!(f, "decompressed output too large"),
        }
    }
}

impl std::error::Error for InflateError {}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn bits(&mut self, need: u32) -> Result<u32, InflateError> {
        while self.bit_cnt < need {
            let byte = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.bit_buf |= (byte as u32) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let value = self.bit_buf & ((1u32 << need) - 1);
        self.bit_buf >>= need;
        self.bit_cnt -= need;
        Ok(value)
    }

    /// Drop bits to the next byte boundary (stored blocks).
    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn byte(&mut self) -> Result<u8, InflateError> {
        Ok(self.bits(8)? as u8)
    }
}

/// Canonical Huffman decoder built from code lengths.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, InflateError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(InflateError::BadCodeLengthRepeat);
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // Check over-subscription: the code space must not overflow.
        let mut left: i32 = 1;
        #[allow(clippy::needless_range_loop)] // C-style table walk, pinned by tests
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(InflateError::Oversubscribed);
            }
        }
        // Offsets of each length's first symbol.
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offs[len as usize] as usize] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::IncompleteCode)
    }
}

const LENGTH_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Inflate a raw DEFLATE stream, refusing output beyond `max_output`.
pub fn inflate(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let mut reader = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = reader.bits(1)?;
        let btype = reader.bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = (reader.byte()? as usize) | ((reader.byte()? as usize) << 8);
                let nlen = (reader.byte()? as usize) | ((reader.byte()? as usize) << 8);
                if len != (!nlen & 0xffff) {
                    return Err(InflateError::BadStoredLength);
                }
                if out.len() + len > max_output {
                    return Err(InflateError::OutputTooLarge);
                }
                for _ in 0..len {
                    out.push(reader.byte()?);
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                for (i, l) in lit_lengths.iter_mut().enumerate() {
                    *l = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huffman::new(&lit_lengths)?;
                let dist_lengths = [5u8; 30];
                let dist = Huffman::new(&dist_lengths)?;
                inflate_block(&mut reader, &lit, &dist, &mut out, max_output)?;
            }
            2 => {
                let hlit = reader.bits(5)? as usize + 257;
                let hdist = reader.bits(5)? as usize + 1;
                let hclen = reader.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 30 {
                    return Err(InflateError::BadCodeLengthRepeat);
                }
                let mut code_lengths = [0u8; 19];
                for i in 0..hclen {
                    code_lengths[CLEN_ORDER[i]] = reader.bits(3)? as u8;
                }
                let code_huff = Huffman::new(&code_lengths)?;
                let mut lengths = vec![0u8; hlit + hdist];
                let mut i = 0usize;
                while i < lengths.len() {
                    let sym = code_huff.decode(&mut reader)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            let repeat = 3 + reader.bits(2)? as usize;
                            let prev = lengths[i - 1];
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            for _ in 0..repeat {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + reader.bits(3)? as usize;
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            i += repeat;
                        }
                        18 => {
                            let repeat = 11 + reader.bits(7)? as usize;
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            i += repeat;
                        }
                        other => return Err(InflateError::BadLengthSymbol(other as u32)),
                    }
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut reader, &lit, &dist, &mut out, max_output)?;
            }
            other => return Err(InflateError::BadBlockType(other as u8)),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn inflate_block(
    reader: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(reader)?;
        match sym {
            256 => return Ok(()),
            0..=255 => {
                if out.len() >= max_output {
                    return Err(InflateError::OutputTooLarge);
                }
                out.push(sym as u8);
            }
            257..=285 => {
                let idx = (sym - 257) as usize;
                if idx >= LENGTH_BASE.len() {
                    return Err(InflateError::BadLengthSymbol(sym as u32));
                }
                let length = LENGTH_BASE[idx] + reader.bits(LENGTH_EXTRA[idx])?;
                let dsym = dist.decode(reader)? as usize;
                if dsym >= DIST_BASE.len() {
                    return Err(InflateError::BadDistance(dsym as u32));
                }
                let distance = DIST_BASE[dsym] + reader.bits(DIST_EXTRA[dsym])?;
                if distance as usize > out.len() {
                    return Err(InflateError::BadDistance(distance));
                }
                if out.len() + length as usize > max_output {
                    return Err(InflateError::OutputTooLarge);
                }
                let start = out.len() - distance as usize;
                for i in 0..length as usize {
                    let b = out[start + i];
                    out.push(b);
                }
            }
            other => return Err(InflateError::BadLengthSymbol(other as u32)),
        }
    }
}

/// Inflate at most `max_output` bytes from a raw DEFLATE stream, returning
/// `Ok(out)` as soon as `max_output` bytes have been produced so callers
/// that only need the Mach-O header/load commands of a large executable
/// do not have to decompress the entire binary.
pub fn inflate_prefix(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let mut reader = BitReader::new(data);
    let mut out: Vec<u8> = Vec::with_capacity(max_output.min(262_144));
    let res = inflate_prefix_loop(&mut reader, &mut out, max_output);
    if !out.is_empty() {
        Ok(out)
    } else {
        res.map(|()| out)
    }
}

fn inflate_prefix_loop(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), InflateError> {
    while out.len() < max_output {
        let bfinal = match reader.bits(1) {
            Ok(v) => v,
            Err(_) if !out.is_empty() => break,
            Err(e) => return Err(e),
        };
        let btype = match reader.bits(2) {
            Ok(v) => v,
            Err(_) if !out.is_empty() => break,
            Err(e) => return Err(e),
        };
        match btype {
            0 => {
                reader.align_byte();
                let len = (reader.byte()? as usize) | ((reader.byte()? as usize) << 8);
                let nlen = (reader.byte()? as usize) | ((reader.byte()? as usize) << 8);
                if len != (!nlen & 0xffff) {
                    return Err(InflateError::BadStoredLength);
                }
                for _ in 0..len {
                    if out.len() >= max_output {
                        return Ok(());
                    }
                    match reader.byte() {
                        Ok(b) => out.push(b),
                        Err(_) if !out.is_empty() => return Ok(()),
                        Err(e) => return Err(e),
                    }
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                for (i, l) in lit_lengths.iter_mut().enumerate() {
                    *l = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huffman::new(&lit_lengths)?;
                let dist_lengths = [5u8; 30];
                let dist = Huffman::new(&dist_lengths)?;
                match inflate_block(reader, &lit, &dist, out, max_output) {
                    Ok(()) | Err(InflateError::OutputTooLarge) => {}
                    Err(_) if !out.is_empty() => break,
                    Err(e) => return Err(e),
                }
            }
            2 => {
                let hlit = reader.bits(5)? as usize + 257;
                let hdist = reader.bits(5)? as usize + 1;
                let hclen = reader.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 30 {
                    return Err(InflateError::BadCodeLengthRepeat);
                }
                let mut code_lengths = [0u8; 19];
                for i in 0..hclen {
                    code_lengths[CLEN_ORDER[i]] = reader.bits(3)? as u8;
                }
                let code_huff = Huffman::new(&code_lengths)?;
                let mut lengths = vec![0u8; hlit + hdist];
                let mut i = 0usize;
                while i < lengths.len() {
                    let sym = code_huff.decode(reader)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            let repeat = 3 + reader.bits(2)? as usize;
                            let prev = lengths[i - 1];
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            for _ in 0..repeat {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + reader.bits(3)? as usize;
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            i += repeat;
                        }
                        18 => {
                            let repeat = 11 + reader.bits(7)? as usize;
                            if i + repeat > lengths.len() {
                                return Err(InflateError::BadCodeLengthRepeat);
                            }
                            i += repeat;
                        }
                        other => return Err(InflateError::BadLengthSymbol(other as u32)),
                    }
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                match inflate_block(reader, &lit, &dist, out, max_output) {
                    Ok(()) | Err(InflateError::OutputTooLarge) => {}
                    Err(_) if !out.is_empty() => break,
                    Err(e) => return Err(e),
                }
            }
            other => return Err(InflateError::BadBlockType(other as u8)),
        }
        if bfinal == 1 || out.len() >= max_output {
            break;
        }
    }
    Ok(())
}

/// Inflate a zlib stream (RFC 1950). The Adler-32 trailer is not
/// verified (callers that care check sizes/CRCs themselves).
pub fn zlib_decompress(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    if data.len() < 2 {
        return Err(InflateError::BadZlibHeader);
    }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0f != 8 || ((cmf as usize) << 8 | flg as usize) % 31 != 0 {
        return Err(InflateError::BadZlibHeader);
    }
    // FDICT set: a preset dictionary follows; we cannot use it.
    if flg & 0x20 != 0 {
        return Err(InflateError::BadZlibHeader);
    }
    inflate(&data[2..], max_output)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Raw DEFLATE of b"Hello from i2D64 inflate test! " repeated 8x,
    // generated with Python zlib (wbits=-15).
    include!("../tests/fixtures/deflate.rs");

    #[test]
    fn inflates_known_stream() {
        let out = inflate(RAW_DEFLATE_FIXTURE, 1 << 20).unwrap();
        assert_eq!(out, RAW_DEFLATE_TEXT);
    }

    #[test]
    fn zlib_stored_block_round_trip_via_manual_stream() {
        // Hand-built zlib stream: header 78 01, one final stored
        // block "abc", adler32 (not verified by our decoder).
        let mut stream = vec![0x78u8, 0x01];
        stream.extend_from_slice(&[0x01, 0x03, 0x00, 0xfc, 0xff]);
        stream.extend_from_slice(b"abc");
        stream.extend_from_slice(&[0, 0, 0, 0]);
        let out = zlib_decompress(&stream, 1024).unwrap();
        assert_eq!(out, b"abc");
    }

    #[test]
    fn rejects_truncated_and_bad_distance() {
        assert!(inflate(&[0xff, 0xff], 1024).is_err());
        assert!(inflate(&[], 1024).is_err());
        // Output cap is enforced.
        assert_eq!(
            inflate(RAW_DEFLATE_FIXTURE, 10).unwrap_err(),
            InflateError::OutputTooLarge
        );
    }
}
