/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Baseline JPEG decoder (ITU T.81): sequential DCT, Huffman-coded,
//! 8-bit samples, 1x1/2x1/1x2/2x2 chroma subsampling, restart
//! markers. Progressive JPEGs are rejected with a clear error
//! (iOS app assets are baseline; progressive files would need the
//! spectral-selection machinery this decoder deliberately omits).
//!
//! This exists so `UIImage` can load JPEG art and the inspector can
//! preview it; it is not a general-purpose image library.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JpegError {
    NotJpeg,
    Truncated,
    Unsupported(&'static str),
    BadMarker(u8),
    BadHuffman,
    BadDimensions,
}

impl fmt::Display for JpegError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JpegError::NotJpeg => write!(f, "not a JPEG file"),
            JpegError::Truncated => write!(f, "JPEG file truncated"),
            JpegError::Unsupported(what) => write!(f, "unsupported JPEG feature: {what}"),
            JpegError::BadMarker(m) => write!(f, "unexpected JPEG marker {m:#04x}"),
            JpegError::BadHuffman => write!(f, "bad Huffman table"),
            JpegError::BadDimensions => write!(f, "bad JPEG dimensions"),
        }
    }
}

impl std::error::Error for JpegError {}

use crate::png::Image;

// Standard luminance/chrominance quantization tables (zigzag order).
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Clone)]
struct HuffTable {
    symbols: Vec<u8>,
    mincode: [i32; 17],
    maxcode: [i32; 17],
    valptr: [i32; 17],
    // Fast lookup for codes up to 9 bits: index -> (symbol, code_len) or (-1, 0).
    fast: Vec<(i16, u8)>,
}

impl HuffTable {
    fn build(counts_in: [u8; 16], symbols: Vec<u8>) -> HuffTable {
        let mut counts = [0u16; 17];
        for i in 0..16 {
            counts[i + 1] = counts_in[i] as u16;
        }
        // mincode/maxcode/valptr per length (JPEG Annex C).
        let mut mincode = [0i32; 17];
        let mut maxcode = [-1i32; 17];
        let mut valptr = [0i32; 17];
        let mut code = 0i32;
        let mut k = 0i32;
        for l in 1..17 {
            if counts[l] > 0 {
                valptr[l] = k;
                mincode[l] = code;
                code += counts[l] as i32;
                maxcode[l] = code - 1;
                k += counts[l] as i32;
            }
            code <<= 1;
        }
        let mut fast = vec![(-1i16, 0u8); 512];
        // Fill entries for codes of length <= 9.
        let mut code_val = 0i32;
        let mut idx = 0usize;
        #[allow(clippy::needless_range_loop)] // C-style table walk, pinned by tests
        for l in 1..=9usize {
            for _ in 0..counts[l] {
                let sym = symbols[idx] as i16;
                let start = (code_val as usize) << (9 - l);
                let span = 1usize << (9 - l);
                #[allow(clippy::needless_range_loop)] // fast-table fill
                for slot in start..start + span {
                    fast[slot] = (sym, l as u8);
                }
                code_val += 1;
                idx += 1;
            }
            code_val <<= 1;
        }
        HuffTable {
            symbols,
            mincode,
            maxcode,
            valptr,
            fast,
        }
    }
    fn decode(&self, reader: &mut BitReader) -> Result<u8, JpegError> {
        // Fast path: peek 9 bits.
        let peek = reader.peek_bits(9)?;
        let (sym, len) = self.fast[peek as usize];
        if sym >= 0 {
            reader.drop_bits(len as u32);
            return Ok(sym as u8);
        }
        // Slow path.
        let mut code = reader.next_bit()? as i32;
        for l in 1..17usize {
            if self.maxcode[l] >= 0 && code <= self.maxcode[l] {
                let idx = (self.valptr[l] + (code - self.mincode[l])) as usize;
                return self.symbols.get(idx).copied().ok_or(JpegError::BadHuffman);
            }
            code = (code << 1) | reader.next_bit()? as i32;
        }
        Err(JpegError::BadHuffman)
    }
}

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

    fn fill(&mut self) -> Result<(), JpegError> {
        while self.bit_cnt <= 24 {
            if self.pos >= self.data.len() {
                // Pad with 1-bits (JPEG convention at end of scan).
                self.bit_buf = (self.bit_buf << 8) | 0xff;
                self.bit_cnt += 8;
                continue;
            }
            let byte = self.data[self.pos];
            self.pos += 1;
            if byte == 0xff {
                // Stuffed 0xff00 -> 0xff; a real marker ends the scan.
                match self.data.get(self.pos) {
                    Some(0x00) => {
                        self.pos += 1;
                        self.bit_buf = (self.bit_buf << 8) | 0xff;
                    }
                    _ => {
                        self.pos -= 1;
                        self.bit_buf = (self.bit_buf << 8) | 0xff;
                    }
                }
            } else {
                self.bit_buf = (self.bit_buf << 8) | byte as u32;
            }
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn peek_bits(&mut self, n: u32) -> Result<u32, JpegError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.fill()?;
        }
        Ok((self.bit_buf >> (self.bit_cnt - n)) & (((1u64 << n) - 1) as u32))
    }

    fn drop_bits(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.bit_cnt = self.bit_cnt.saturating_sub(n);
        self.bit_buf &= ((1u64 << self.bit_cnt) - 1) as u32;
        if self.bit_cnt == 0 {
            self.bit_buf = 0;
        }
    }

    fn next_bit(&mut self) -> Result<u32, JpegError> {
        let b = self.peek_bits(1)?;
        self.drop_bits(1);
        Ok(b)
    }

    fn bits(&mut self, n: u32) -> Result<u32, JpegError> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek_bits(n)?;
        self.drop_bits(n);
        Ok(v)
    }

    /// Skip to just past the next restart marker (or end of scan).
    fn align_to_marker(&mut self) {
        // Discard partial byte bits.
        self.bit_cnt %= 8;
        self.bit_buf &= ((1u64 << self.bit_cnt) - 1) as u32;
        // Rewind the byte we may have peeked past.
        self.pos = self.pos.saturating_sub(self.bit_cnt.div_ceil(8) as usize);
        self.bit_cnt = 0;
        self.bit_buf = 0;
        // Now scan for 0xff followed by a restart marker.
        while self.pos + 1 < self.data.len() {
            if self.data[self.pos] == 0xff {
                let m = self.data[self.pos + 1];
                if (0xd0..=0xd7).contains(&m) {
                    self.pos += 2;
                    return;
                }
            }
            self.pos += 1;
        }
    }
}

fn extend(value: u32, size: u32) -> i32 {
    if size == 0 {
        return 0;
    }
    let v = value as i32;
    if value < (1 << (size - 1)) {
        v - ((1 << size) - 1)
    } else {
        v
    }
}

pub fn decode(data: &[u8]) -> Result<Image, JpegError> {
    if data.len() < 2 || data[0] != 0xff || data[1] != 0xd8 {
        return Err(JpegError::NotJpeg);
    }
    let mut pos = 2usize;
    let mut quant_tables: [[u16; 64]; 4] = [[0; 64]; 4];
    let mut dc_tables: [Option<HuffTable>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<HuffTable>; 4] = [None, None, None, None];
    let mut width = 0usize;
    let mut height = 0usize;
    let mut components: Vec<CompSpec> = Vec::new();
    let mut restart_interval = 0usize;

    loop {
        // Find next marker.
        if pos >= data.len() {
            return Err(JpegError::Truncated);
        }
        if data[pos] != 0xff {
            return Err(JpegError::BadMarker(data[pos]));
        }
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            return Err(JpegError::Truncated);
        }
        let marker = data[pos];
        pos += 1;
        match marker {
            0xd9 => return Err(JpegError::Truncated), // EOI before SOS
            0x01 | 0xd0..=0xd8 => continue,           // standalone markers
            _ => {}
        }
        if pos + 2 > data.len() {
            return Err(JpegError::Truncated);
        }
        let seg_len = ((data[pos] as usize) << 8) | data[pos + 1] as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(JpegError::Truncated);
        }
        let seg = &data[pos + 2..pos + seg_len];
        match marker {
            0xdb => {
                // DQT: possibly several tables.
                let mut i = 0;
                while i < seg.len() {
                    let pq = seg[i] >> 4;
                    let tq = (seg[i] & 0x0f) as usize;
                    i += 1;
                    if tq >= 4 {
                        return Err(JpegError::BadHuffman);
                    }
                    if pq == 0 {
                        if i + 64 > seg.len() {
                            return Err(JpegError::Truncated);
                        }
                        for k in 0..64 {
                            quant_tables[tq][ZIGZAG[k]] = seg[i + k] as u16;
                        }
                        i += 64;
                    } else {
                        if i + 128 > seg.len() {
                            return Err(JpegError::Truncated);
                        }
                        for k in 0..64 {
                            quant_tables[tq][ZIGZAG[k]] =
                                ((seg[i + 2 * k] as u16) << 8) | seg[i + 2 * k + 1] as u16;
                        }
                        i += 128;
                    }
                }
            }
            0xc0 => {
                // SOF0 baseline.
                if seg.len() < 6 {
                    return Err(JpegError::Truncated);
                }
                let precision = seg[0];
                if precision != 8 {
                    return Err(JpegError::Unsupported("sample precision other than 8"));
                }
                height = ((seg[1] as usize) << 8) | seg[2] as usize;
                width = ((seg[3] as usize) << 8) | seg[4] as usize;
                let ncomp = seg[5] as usize;
                if width == 0 || height == 0 || ncomp == 0 || ncomp > 4 || seg.len() < 6 + ncomp * 3
                {
                    return Err(JpegError::BadDimensions);
                }
                components.clear();
                for c in 0..ncomp {
                    let base = 6 + c * 3;
                    components.push(CompSpec {
                        id: seg[base],
                        h: (seg[base + 1] >> 4) as usize,
                        v: (seg[base + 1] & 0x0f) as usize,
                        quant: seg[base + 2] as usize,
                        dc_table: 0,
                        ac_table: 0,
                    });
                }
            }
            0xc2 => return Err(JpegError::Unsupported("progressive JPEG")),
            0xc4 => {
                // DHT.
                let mut i = 0;
                while i < seg.len() {
                    let class = seg[i] >> 4;
                    let id = (seg[i] & 0x0f) as usize;
                    i += 1;
                    if id >= 4 || i + 16 > seg.len() {
                        return Err(JpegError::BadHuffman);
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[i..i + 16]);
                    i += 16;
                    let total: usize = counts.iter().map(|&c| c as usize).sum();
                    if i + total > seg.len() {
                        return Err(JpegError::Truncated);
                    }
                    let symbols = seg[i..i + total].to_vec();
                    i += total;
                    let table = HuffTable::build(counts, symbols);
                    if class == 0 {
                        dc_tables[id] = Some(table);
                    } else {
                        ac_tables[id] = Some(table);
                    }
                }
            }
            0xdd => {
                if seg.len() >= 2 {
                    restart_interval = ((seg[0] as usize) << 8) | seg[1] as usize;
                }
            }
            0xda => {
                // SOS.
                if seg.is_empty() {
                    return Err(JpegError::Truncated);
                }
                let ns = seg[0] as usize;
                if seg.len() < 1 + ns * 2 + 3 {
                    return Err(JpegError::Truncated);
                }
                for c in 0..ns {
                    let id = seg[1 + c * 2];
                    let tables = seg[2 + c * 2];
                    if let Some(comp) = components.iter_mut().find(|k| k.id == id) {
                        comp.dc_table = (tables >> 4) as usize;
                        comp.ac_table = (tables & 0x0f) as usize;
                    }
                }
                let scan_data = &data[pos + seg_len..];
                return decode_scan(
                    scan_data,
                    width,
                    height,
                    &components,
                    &quant_tables,
                    &dc_tables,
                    &ac_tables,
                    restart_interval,
                );
            }
            _ => {}
        }
        pos += seg_len;
    }
}

#[derive(Clone)]
struct CompSpec {
    id: u8,
    h: usize,
    v: usize,
    quant: usize,
    dc_table: usize,
    ac_table: usize,
}

#[allow(clippy::too_many_arguments)] // decoder signature, pinned by tests
fn decode_scan(
    data: &[u8],
    width: usize,
    height: usize,
    components: &[CompSpec],
    quant_tables: &[[u16; 64]; 4],
    dc_tables: &[Option<HuffTable>; 4],
    ac_tables: &[Option<HuffTable>; 4],
    restart_interval: usize,
) -> Result<Image, JpegError> {
    if components.len() != 1 && components.len() != 3 && components.len() != 4 {
        return Err(JpegError::Unsupported("component count other than 1/3/4"));
    }
    let h_max = components.iter().map(|c| c.h).max().unwrap_or(1);
    let v_max = components.iter().map(|c| c.v).max().unwrap_or(1);
    if h_max == 0 || v_max == 0 || h_max > 4 || v_max > 4 {
        return Err(JpegError::Unsupported("sampling factors out of range"));
    }
    if components.iter().any(|c| c.h == 0 || c.v == 0) {
        return Err(JpegError::Unsupported("zero sampling factor"));
    }
    let mcu_cols = width.div_ceil(8 * h_max);
    let mcu_rows = height.div_ceil(8 * v_max);

    // Per-component coefficient planes (in blocks).
    struct Plane {
        blocks_w: usize,
        blocks_h: usize,
        samples: Vec<u8>, // upsampled to full-res later; here block samples
    }
    let mut planes: Vec<Plane> = Vec::new();
    for comp in components {
        let bw = mcu_cols * comp.h;
        let bh = mcu_rows * comp.v;
        planes.push(Plane {
            blocks_w: bw,
            blocks_h: bh,
            samples: vec![128u8; bw * bh * 64],
        });
    }

    let mut reader = BitReader::new(data);
    let mut dc_preds = vec![0i32; components.len()];
    let mut mcu_count = 0usize;

    let decode_block = |comp_idx: usize,
                        bx: usize,
                        by: usize,
                        reader: &mut BitReader,
                        dc_pred: &mut i32,
                        planes: &mut Vec<Plane>|
     -> Result<(), JpegError> {
        let comp = &components[comp_idx];
        if comp.dc_table >= 4 || comp.ac_table >= 4 || comp.quant >= 4 {
            return Err(JpegError::BadHuffman);
        }
        let dc_table = dc_tables[comp.dc_table]
            .as_ref()
            .ok_or(JpegError::BadHuffman)?;
        let ac_table = ac_tables[comp.ac_table]
            .as_ref()
            .ok_or(JpegError::BadHuffman)?;
        let mut coeffs = [0i32; 64];
        // DC.
        let size = dc_table.decode(reader)? as u32;
        let diff = extend(reader.bits(size)?, size);
        *dc_pred += diff;
        coeffs[0] = *dc_pred * quant_tables[comp.quant][0] as i32;
        // AC.
        let mut k = 1usize;
        while k < 64 {
            let rs = ac_table.decode(reader)?;
            let run = (rs >> 4) as usize;
            let size = (rs & 0x0f) as u32;
            if size == 0 {
                if run != 15 {
                    break; // EOB
                }
                k += 16;
                continue;
            }
            k += run;
            if k >= 64 {
                return Err(JpegError::BadHuffman);
            }
            let value = extend(reader.bits(size)?, size);
            coeffs[ZIGZAG[k]] = value * quant_tables[comp.quant][ZIGZAG[k]] as i32;
            k += 1;
        }
        // IDCT into the plane.
        let plane = &mut planes[comp_idx];
        let base = (by * plane.blocks_w + bx) * 64;
        idct_block(&coeffs, &mut plane.samples[base..base + 64]);
        Ok(())
    };

    for my in 0..mcu_rows {
        for mx in 0..mcu_cols {
            for (ci, comp) in components.iter().enumerate() {
                for vy in 0..comp.v {
                    for hx in 0..comp.h {
                        let bx = mx * comp.h + hx;
                        let by = my * comp.v + vy;
                        decode_block(ci, bx, by, &mut reader, &mut dc_preds[ci], &mut planes)?;
                    }
                }
            }
            mcu_count += 1;
            if restart_interval > 0 && mcu_count % restart_interval == 0 {
                reader.align_to_marker();
                for p in dc_preds.iter_mut() {
                    *p = 0;
                }
            }
        }
    }

    // Upsample to full resolution and convert color.
    let mut rgba = vec![0u8; width * height * 4];
    let sample_at = |plane: &Plane, comp: &CompSpec, x: usize, y: usize| -> u8 {
        // Nearest-neighbor: map full-res coords into this component plane
        // using the JPEG horizontal/vertical sampling factors (h / h_max, v / v_max).
        let pw = plane.blocks_w * 8;
        let ph = plane.blocks_h * 8;
        let sx = ((x * comp.h) / h_max.max(1)).min(pw - 1);
        let sy = ((y * comp.v) / v_max.max(1)).min(ph - 1);
        let bx = sx / 8;
        let by = sy / 8;
        plane.samples[(by * plane.blocks_w + bx) * 64 + (sy % 8) * 8 + (sx % 8)]
    };

    for y in 0..height {
        for x in 0..width {
            let px: [u8; 4] = match components.len() {
                1 => {
                    let g = sample_at(&planes[0], &components[0], x, y);
                    [g, g, g, 255]
                }
                3 => {
                    let yy = sample_at(&planes[0], &components[0], x, y) as f32;
                    let cb = sample_at(&planes[1], &components[1], x, y) as f32 - 128.0;
                    let cr = sample_at(&planes[2], &components[2], x, y) as f32 - 128.0;
                    let r = yy + 1.402 * cr;
                    let g = yy - 0.34414 * cb - 0.71414 * cr;
                    let b = yy + 1.772 * cb;
                    [clamp_u8(r), clamp_u8(g), clamp_u8(b), 255]
                }
                _ => {
                    // Adobe CMYK/YCCK: treat as inverted CMYK.
                    let c = 255 - sample_at(&planes[0], &components[0], x, y) as u32;
                    let m = 255 - sample_at(&planes[1], &components[1], x, y) as u32;
                    let yv = 255 - sample_at(&planes[2], &components[2], x, y) as u32;
                    let k = 255 - sample_at(&planes[3], &components[3], x, y) as u32;
                    [
                        ((255 - c) * (255 - k) / 255) as u8,
                        ((255 - m) * (255 - k) / 255) as u8,
                        ((255 - yv) * (255 - k) / 255) as u8,
                        255,
                    ]
                }
            };
            let dst = (y * width + x) * 4;
            rgba[dst..dst + 4].copy_from_slice(&px);
        }
    }

    Ok(Image {
        width: width as u32,
        height: height as u32,
        rgba,
    })
}

fn clamp_u8(v: f32) -> u8 {
    if v <= 0.0 {
        0
    } else if v >= 255.0 {
        255
    } else {
        v.round() as u8
    }
}

/// Integer-ish float IDCT for one 8x8 block (dequantized coeffs in,
/// level-shifted samples out). Straightforward O(n^4) is fine at
/// icon sizes and keeps the math obviously correct.
fn idct_block(coeffs: &[i32; 64], out: &mut [u8]) {
    let mut tmp = [0f32; 64];
    // Rows.
    for y in 0..8 {
        for x in 0..8 {
            let mut sum = 0f32;
            for u in 0..8 {
                let cu = if u == 0 { std::f32::consts::FRAC_1_SQRT_2 } else { 1.0 };
                sum += cu
                    * coeffs[y * 8 + u] as f32
                    * (((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI) / 16.0).cos();
            }
            tmp[y * 8 + x] = sum * 0.5;
        }
    }
    // Columns.
    for x in 0..8 {
        for y in 0..8 {
            let mut sum = 0f32;
            for v in 0..8 {
                let cv = if v == 0 { std::f32::consts::FRAC_1_SQRT_2 } else { 1.0 };
                sum += cv
                    * tmp[v * 8 + x]
                    * (((2 * y + 1) as f32 * v as f32 * std::f32::consts::PI) / 16.0).cos();
            }
            let value = sum * 0.5 + 128.0;
            out[y * 8 + x] = clamp_u8(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("../tests/fixtures/jpeg.rs");

    #[test]
    fn decodes_baseline_jpeg() {
        let image = decode(JPEG_FIXTURE).unwrap();
        assert_eq!((image.width, image.height), (8, 8));
        // Gradient (x*32, y*32, 128) survives a quality-92 round trip
        // approximately; JPEG is lossy, so allow slack.
        let near = |a: i32, b: i32| (a - b).abs() <= 16;
        let p00 = image.pixel(0, 0);
        assert!(near(p00[0] as i32, 0) && near(p00[1] as i32, 0), "{p00:?}");
        let p77 = image.pixel(7, 7);
        assert!(
            near(p77[0] as i32, 224) && near(p77[1] as i32, 224),
            "{p77:?}"
        );
        let p33 = image.pixel(3, 3);
        assert!(near(p33[2] as i32, 128), "{p33:?}");
        assert_eq!(p33[3], 255);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode(b"nope").unwrap_err(), JpegError::NotJpeg);
        assert!(decode(&JPEG_FIXTURE[..40]).is_err());
    }
}
