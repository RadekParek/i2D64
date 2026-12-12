/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! PNG decoding, including Apple's CgBI variant.
//!
//! CgBI PNGs (what most iOS apps ship for icons and art) differ from
//! standard PNG in three ways, all handled here: IDAT is a raw
//! DEFLATE stream (no zlib wrapper), rows have no per-row filter
//! byte, and pixels are premultiplied BGRA. We un-premultiply on
//! decode (lossy for low alpha, exactly like real decoders).
//!
//! Standard PNG support: color types 0 (gray), 2 (RGB), 3 (palette),
//! 4 (gray+alpha), 6 (RGBA); bit depths 8 (and 16 -> 8), palette
//! transparency via tRNS; all five row filters; interlacing (Adam7)
//! is rejected — iOS app icons/art are essentially never interlaced.

use crate::inflate::{inflate, zlib_decompress};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PngError {
    NotPng,
    Truncated,
    BadChunk(String),
    Unsupported(&'static str),
    Inflate(String),
    BadCrc,
}

impl fmt::Display for PngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PngError::NotPng => write!(f, "not a PNG file"),
            PngError::Truncated => write!(f, "PNG file truncated"),
            PngError::BadChunk(m) => write!(f, "bad PNG chunk: {m}"),
            PngError::Unsupported(what) => write!(f, "unsupported PNG feature: {what}"),
            PngError::Inflate(m) => write!(f, "PNG inflate failed: {m}"),
            PngError::BadCrc => write!(f, "PNG chunk CRC mismatch"),
        }
    }
}

impl std::error::Error for PngError {}

/// Decoded image: 8-bit RGBA, row-major, top-left origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl Image {
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * self.width + x) * 4) as usize;
        [
            self.rgba[i],
            self.rgba[i + 1],
            self.rgba[i + 2],
            self.rgba[i + 3],
        ]
    }

    /// Nearest-neighbor scale (icon thumbnails don't need better).
    pub fn scaled(&self, max_dim: u32) -> Image {
        if self.width.max(self.height) <= max_dim || max_dim == 0 {
            return self.clone();
        }
        let scale = max_dim as f64 / self.width.max(self.height) as f64;
        let nw = ((self.width as f64 * scale).round() as u32).max(1);
        let nh = ((self.height as f64 * scale).round() as u32).max(1);
        let mut rgba = vec![0u8; (nw * nh * 4) as usize];
        for y in 0..nh {
            for x in 0..nw {
                let sx = ((x as u64 * self.width as u64) / nw as u64) as u32;
                let sy = ((y as u64 * self.height as u64) / nh as u64) as u32;
                let src = self.pixel(sx, sy);
                let dst = ((y * nw + x) * 4) as usize;
                rgba[dst..dst + 4].copy_from_slice(&src);
            }
        }
        Image {
            width: nw,
            height: nh,
            rgba,
        }
    }
}

fn be32(data: &[u8], off: usize) -> Result<u32, PngError> {
    let b = data.get(off..off + 4).ok_or(PngError::Truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn paeth(a: i32, b: i32, c: i32) -> u8 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Un-premultiply one channel: stored = straight * a / 255.
fn unpremultiply(stored: u8, alpha: u8) -> u8 {
    if alpha == 0 {
        0
    } else if alpha == 255 {
        stored
    } else {
        (((stored as u32) * 255 + (alpha as u32) / 2) / alpha as u32).min(255) as u8
    }
}

pub fn decode(data: &[u8]) -> Result<Image, PngError> {
    if data.len() < 8 || &data[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(PngError::NotPng);
    }
    let mut pos = 8usize;
    let mut is_cgbi = false;
    let mut ihdr: Option<(u32, u32, u8, u8, u8)> = None; // w,h,depth,color,interlace
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns_alpha: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();

    loop {
        if pos + 8 > data.len() {
            if ihdr.is_some() && !idat.is_empty() {
                break;
            }
            return Err(PngError::Truncated);
        }
        let len = be32(data, pos)? as usize;
        let ctype = &data[pos + 4..pos + 8];
        let chunk_data_start = pos + 8;
        let chunk_data_end = chunk_data_start.saturating_add(len);
        if chunk_data_end + 4 > data.len() {
            if ihdr.is_some() && !idat.is_empty() {
                break;
            }
            return Err(PngError::Truncated);
        }
        let chunk = &data[chunk_data_start..chunk_data_end];
        match ctype {
            b"CgBI" => is_cgbi = true,
            b"IHDR" => {
                if len < 13 {
                    return Err(PngError::BadChunk("short IHDR".to_string()));
                }
                let w = be32(chunk, 0)?;
                let h = be32(chunk, 4)?;
                ihdr = Some((w, h, chunk[8], chunk[9], chunk[12]));
            }
            b"PLTE" => {
                palette = chunk.chunks_exact(3).map(|c| [c[0], c[1], c[2]]).collect();
            }
            b"tRNS" => {
                trns_alpha = chunk.to_vec();
            }
            b"IDAT" => {
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = chunk_data_end + 4;
    }

    let (width, height, bit_depth, color_type, interlace) =
        ihdr.ok_or_else(|| PngError::BadChunk("missing IHDR".to_string()))?;
    if width == 0 || height == 0 {
        return Err(PngError::BadChunk("zero dimension".to_string()));
    }
    if interlace > 1 {
        return Err(PngError::Unsupported("unknown interlace method"));
    }
    let channels: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        other => return Err(PngError::BadChunk(format!("bad color type {other}"))),
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return Err(PngError::Unsupported("unsupported bit depth"));
    }
    let bits_per_pixel = channels * (bit_depth as usize);
    let filter_bpp = bits_per_pixel.div_ceil(8).max(1);
    // Sanity cap: refuse absurd dimensions before allocating.
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(PngError::BadChunk("dimension overflow".into()))?;
    if pixel_count > 64 * 1024 * 1024 {
        return Err(PngError::Unsupported("image too large"));
    }

    let row_bytes = (width as usize * bits_per_pixel).div_ceil(8);
    let filtered_len = (row_bytes + 1) * height as usize;
    let raw_row_len = row_bytes * height as usize;
    let max_decompress = (filtered_len + 4096).max(65536);
    let raw = if is_cgbi {
        inflate(&idat, max_decompress)
            .or_else(|_| zlib_decompress(&idat, max_decompress))
            .map_err(|e| PngError::Inflate(e.to_string()))?
    } else {
        zlib_decompress(&idat, max_decompress)
            .or_else(|_| inflate(&idat, max_decompress))
            .map_err(|e| PngError::Inflate(e.to_string()))?
    };

    let mut unfiltered = vec![0u8; (width as usize) * (height as usize) * filter_bpp];
    if interlace == 1 {
        // Adam7 7-pass deinterlacing into unpacked pixel-stride buffer.
        const X0: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
        const Y0: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
        const DX: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
        const DY: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];
        let mut rpos = 0usize;
        for pass in 0..7 {
            if X0[pass] >= width as usize || Y0[pass] >= height as usize {
                continue;
            }
            let pw = (width as usize - X0[pass] + DX[pass] - 1) / DX[pass];
            let ph = (height as usize - Y0[pass] + DY[pass] - 1) / DY[pass];
            let prow_bytes = (pw * bits_per_pixel).div_ceil(8);
            let mut prev_row = vec![0u8; prow_bytes];
            let mut cur_row = vec![0u8; prow_bytes];
            for py in 0..ph {
                if rpos + 1 + prow_bytes > raw.len() {
                    break;
                }
                let filter = raw[rpos];
                let src = &raw[rpos + 1..rpos + 1 + prow_bytes];
                rpos += 1 + prow_bytes;
                for x in 0..prow_bytes {
                    let a = if x >= filter_bpp {
                        cur_row[x - filter_bpp]
                    } else {
                        0
                    };
                    let b = prev_row[x];
                    let c = if x >= filter_bpp {
                        prev_row[x - filter_bpp]
                    } else {
                        0
                    };
                    let pred = match filter {
                        0 => 0,
                        1 => a,
                        2 => b,
                        3 => ((a as u16 + b as u16) / 2) as u8,
                        4 => paeth(a as i32, b as i32, c as i32),
                        _ => 0,
                    };
                    cur_row[x] = src[x].wrapping_add(pred);
                }
                let y = Y0[pass] + py * DY[pass];
                for px in 0..pw {
                    let x = X0[pass] + px * DX[pass];
                    let dst_pix = (y * width as usize + x) * filter_bpp;
                    if bit_depth >= 8 {
                        let s = px * filter_bpp;
                        unfiltered[dst_pix..dst_pix + filter_bpp]
                            .copy_from_slice(&cur_row[s..s + filter_bpp]);
                    } else {
                        let bit_off = px * (bit_depth as usize);
                        let byte = cur_row[bit_off / 8];
                        let shift = 8 - (bit_depth as usize) - (bit_off % 8);
                        let mask = (1u8 << bit_depth) - 1;
                        unfiltered[dst_pix] = (byte >> shift) & mask;
                    }
                }
                prev_row.copy_from_slice(&cur_row);
            }
        }
    } else if raw.len() >= filtered_len {
        let mut unpacked_rows = vec![0u8; raw_row_len];
        for y in 0..height as usize {
            let row_start = y * (row_bytes + 1);
            let filter = raw[row_start];
            let src = &raw[row_start + 1..row_start + 1 + row_bytes];
            let dst_start = y * row_bytes;
            for x in 0..row_bytes {
                let a = if x >= filter_bpp {
                    unpacked_rows[dst_start + x - filter_bpp]
                } else {
                    0
                };
                let b = if y > 0 {
                    unpacked_rows[(y - 1) * row_bytes + x]
                } else {
                    0
                };
                let c = if x >= filter_bpp && y > 0 {
                    unpacked_rows[(y - 1) * row_bytes + x - filter_bpp]
                } else {
                    0
                };
                let predictor = match filter {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => ((a as u16 + b as u16) / 2) as u8,
                    4 => paeth(a as i32, b as i32, c as i32),
                    other => return Err(PngError::BadChunk(format!("bad filter type {other}"))),
                };
                unpacked_rows[dst_start + x] = src[x].wrapping_add(predictor);
            }
        }
        if bit_depth >= 8 {
            unfiltered = unpacked_rows;
        } else {
            let mask = (1u8 << bit_depth) - 1;
            for y in 0..height as usize {
                let rstart = y * row_bytes;
                for x in 0..width as usize {
                    let bit_off = x * (bit_depth as usize);
                    let byte = unpacked_rows[rstart + bit_off / 8];
                    let shift = 8 - (bit_depth as usize) - (bit_off % 8);
                    unfiltered[y * width as usize + x] = (byte >> shift) & mask;
                }
            }
        }
    } else if is_cgbi && raw.len() >= raw_row_len {
        if bit_depth >= 8 {
            unfiltered.copy_from_slice(&raw[..raw_row_len]);
        } else {
            let mask = (1u8 << bit_depth) - 1;
            for y in 0..height as usize {
                let rstart = y * row_bytes;
                for x in 0..width as usize {
                    let bit_off = x * (bit_depth as usize);
                    let byte = raw[rstart + bit_off / 8];
                    let shift = 8 - (bit_depth as usize) - (bit_off % 8);
                    unfiltered[y * width as usize + x] = (byte >> shift) & mask;
                }
            }
        }
    } else {
        return Err(PngError::Truncated);
    }

    // Expand to RGBA.
    let mut rgba = vec![0u8; pixel_count * 4];
    for i in 0..pixel_count {
        let dst = i * 4;
        let pixel: [u8; 4] = if is_cgbi && bit_depth == 8 && color_type == 6 {
            // CgBI 32-bit: premultiplied BGRA.
            let s = i * 4;
            let (pb, pg, pr, a) = (
                unfiltered[s],
                unfiltered[s + 1],
                unfiltered[s + 2],
                unfiltered[s + 3],
            );
            [
                unpremultiply(pr, a),
                unpremultiply(pg, a),
                unpremultiply(pb, a),
                a,
            ]
        } else if is_cgbi && bit_depth == 8 && color_type == 2 {
            // CgBI 24-bit (opaque App Store icon): BGR -> RGBA.
            let s = i * 3;
            [unfiltered[s + 2], unfiltered[s + 1], unfiltered[s], 255]
        } else if bit_depth == 16 {
            let s = i * channels * 2;
            let hi = |ch: usize| unfiltered[s + ch * 2];
            match color_type {
                0 => {
                    let g = hi(0);
                    [g, g, g, 255]
                }
                2 => [hi(0), hi(1), hi(2), 255],
                4 => {
                    let g = hi(0);
                    [g, g, g, hi(1)]
                }
                6 => [hi(0), hi(1), hi(2), hi(3)],
                _ => unreachable!(),
            }
        } else {
            let s = i * channels;
            match color_type {
                0 => {
                    let raw_g = unfiltered[s];
                    let g = match bit_depth {
                        1 => {
                            if raw_g != 0 {
                                255
                            } else {
                                0
                            }
                        }
                        2 => raw_g * 85,
                        4 => raw_g * 17,
                        _ => raw_g,
                    };
                    [g, g, g, 255]
                }
                2 => [unfiltered[s], unfiltered[s + 1], unfiltered[s + 2], 255],
                3 => {
                    let idx = unfiltered[s] as usize;
                    let rgb = palette.get(idx).copied().unwrap_or([0, 0, 0]);
                    let a = trns_alpha.get(idx).copied().unwrap_or(255);
                    [rgb[0], rgb[1], rgb[2], a]
                }
                4 => {
                    let g = unfiltered[s];
                    [g, g, g, unfiltered[s + 1]]
                }
                6 => [
                    unfiltered[s],
                    unfiltered[s + 1],
                    unfiltered[s + 2],
                    unfiltered[s + 3],
                ],
                _ => unreachable!(),
            }
        };
        rgba[dst..dst + 4].copy_from_slice(&pixel);
    }

    Ok(Image {
        width,
        height,
        rgba,
    })
}

/// Encode RGBA as a standard PNG (used for converted CgBI icons and
/// for the inspector's PNG output). Filter type 0 rows, zlib via
/// stored DEFLATE blocks (correct, if not small).
pub fn encode_png(image: &Image) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, name: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        let mut crc_data = Vec::with_capacity(4 + data.len());
        crc_data.extend_from_slice(name);
        crc_data.extend_from_slice(data);
        out.extend_from_slice(&crate::zip::crc32(&crc_data).to_be_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&image.width.to_be_bytes());
    ihdr.extend_from_slice(&image.height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);

    // zlib stream with stored blocks (max 65535 bytes each).
    let mut raw = Vec::new();
    for y in 0..image.height {
        raw.push(0u8);
        let start = (y * image.width * 4) as usize;
        raw.extend_from_slice(&image.rgba[start..start + (image.width * 4) as usize]);
    }
    let mut zlib = vec![0x78u8, 0x01];
    let mut offset = 0usize;
    loop {
        let end = (offset + 65535).min(raw.len());
        let piece = &raw[offset..end];
        let is_last = end == raw.len();
        zlib.push(if is_last { 1 } else { 0 });
        let len = piece.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(piece);
        offset = end;
        if is_last {
            break;
        }
    }
    let adler = adler32(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());
    chunk(&mut out, b"IDAT", &zlib);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("../tests/fixtures/png.rs");
    include!("../tests/fixtures/cgbi.rs");

    #[test]
    fn decodes_standard_png() {
        let image = decode(PNG_FIXTURE).unwrap();
        assert_eq!((image.width, image.height), (8, 8));
        // Fixture gradient: pixel(x,y) = (x*32, y*32, 128, 255).
        assert_eq!(image.pixel(0, 0), [0, 0, 128, 255]);
        assert_eq!(image.pixel(3, 2), [96, 64, 128, 255]);
        assert_eq!(image.pixel(7, 7), [224, 224, 128, 255]);
    }

    #[test]
    fn decodes_cgbi_and_unpremultiplies() {
        let image = decode(CGBI_FIXTURE).unwrap();
        assert_eq!((image.width, image.height), (4, 2));
        // Opaque red stored premultiplied -> straight red.
        assert_eq!(image.pixel(0, 0), [255, 0, 0, 255]);
        // Half-transparent green: premultiplied 128 -> 255.
        let p = image.pixel(1, 0);
        assert_eq!(p, [0, 255, 0, 128]);
        // Half-transparent grey at (3, 1): premultiplied 64 -> ~128.
        let p31 = image.pixel(3, 1);
        assert_eq!(p31[3], 128);
        assert!((p31[1] as i32 - 128).abs() <= 2, "channel {p31:?}");
        // Fully transparent white -> alpha 0 (channels zeroed).
        assert_eq!(image.pixel(3, 0), [0, 0, 0, 0]);
        // (200,100,50,200) premultiplied in fixture.
        let p = image.pixel(1, 1);
        assert_eq!(p[3], 200);
        assert!((p[0] as i32 - 200).abs() <= 2, "red channel {p:?}");
    }

    #[test]
    fn encode_round_trip() {
        let image = Image {
            width: 3,
            height: 2,
            rgba: (0..24).map(|i| (i * 7) as u8).collect(),
        };
        let encoded = encode_png(&image);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded, image);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode(b"hello").unwrap_err(), PngError::NotPng);
        assert_eq!(decode(&PNG_FIXTURE[..20]).unwrap_err(), PngError::Truncated);
    }
}
