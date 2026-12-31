/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! AudioFile / AudioConverter / AudioServices: the AudioToolbox file API
//! older iOS engines use to load and play sounds (CocosDenshion-era games,
//! Minecraft PE 0.x). Android's MediaPlayer cannot play Apple's CAF/AIFF
//! containers or IMA4 ADPCM, so everything is decoded to interleaved s16
//! PCM here and pushed through the shared audio ring.
//!
//! Strategy (learned from HyperHLE-Reborn's audio_toolbox stack): decode
//! whole files up front and report the file as `lpcm` s16 in
//! `kAudioFilePropertyDataFormat`, so engines that then build an
//! AudioConverter get a plain PCM-to-PCM copy instead of needing a codec
//! matrix in the converter.

use crate::metal_vk::{push_audio_samples, resample_stereo_s16};
use i2d64_core::abi::Regs;
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::guest_malloc;
use i2d64_log::log_once;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// Decoded PCM: interleaved samples, frame-major (c0, c1, c0, c1, ...).
#[derive(Clone)]
pub struct DecodedPcm {
    pub rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

impl DecodedPcm {
    fn frames(&self) -> usize {
        if self.channels == 0 {
            0
        } else {
            self.samples.len() / self.channels as usize
        }
    }
}

// ---------------------------------------------------------------------------
// IMA4 / A-law / mu-law primitives
// ---------------------------------------------------------------------------

const IMA_STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

const IMA_INDEX_TABLE: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

/// Apple IMA4 ADPCM packet decoder state (one per channel).
#[derive(Clone, Copy)]
struct ImaState {
    pred: i32,
    step_index: i32,
}

impl ImaState {
    fn from_preamble(preamble: u16) -> Self {
        // High 9 bits: signed predictor; low 7 bits: step index.
        let pred = ((preamble as i32) >> 7) << 7;
        let pred = (pred as i16) as i32; // sign-extend 9-bit
        let step_index = (preamble & 0x7f) as i32;
        Self {
            pred: pred.clamp(-32768, 32767),
            step_index: step_index.min(88),
        }
    }

    fn decode_nibble(&mut self, nibble: u8) -> i16 {
        let step = IMA_STEP_TABLE[self.step_index as usize];
        let mut diff = step >> 3;
        if nibble & 1 != 0 {
            diff += step >> 2;
        }
        if nibble & 2 != 0 {
            diff += step >> 1;
        }
        if nibble & 4 != 0 {
            diff += step;
        }
        let pred = if nibble & 8 != 0 {
            self.pred - diff
        } else {
            self.pred + diff
        };
        self.pred = pred.clamp(-32768, 32767);
        self.step_index = (self.step_index + IMA_INDEX_TABLE[(nibble & 0xf) as usize]).clamp(0, 88);
        self.pred as i16
    }
}

/// Decode Apple IMA4 packets (34 bytes per channel per 64-frame packet,
/// channels interleaved packet-by-packet inside each 34-byte group) to
/// interleaved s16.
fn decode_ima4_packets(data: &[u8], channels: usize) -> Vec<i16> {
    let mut out = Vec::with_capacity(data.len() / 34 * 64 * channels.max(1));
    let mut states: Vec<ImaState> = vec![
        ImaState {
            pred: 0,
            step_index: 0
        };
        channels.max(1)
    ];
    let mut pos = 0usize;
    let packet = 34 * channels.max(1);
    while pos + packet <= data.len() {
        let mut frame = vec![0i16; 64 * channels.max(1)];
        for ch in 0..channels.max(1) {
            let p = &data[pos + ch * 34..pos + ch * 34 + 34];
            states[ch] = ImaState::from_preamble(u16::from_be_bytes([p[0], p[1]]));
            let cc = channels.max(1);
            for (i, &byte) in p[2..].iter().enumerate() {
                frame[i * 2 * cc + ch] = states[ch].decode_nibble(byte & 0xf);
                frame[i * 2 * cc + cc + ch] = states[ch].decode_nibble(byte >> 4);
            }
        }
        out.extend_from_slice(&frame);
        pos += packet;
    }
    out
}

fn decode_alaw(data: &[u8]) -> Vec<i16> {
    data.iter()
        .map(|&a| {
            let a = (a ^ 0x55) as i32;
            let mut t = (a & 0xf) << 4;
            let seg = (a & 0x70) >> 4;
            t += if seg == 0 { 8 } else { 0x108 };
            if seg > 1 {
                t <<= seg - 1;
            }
            if a & 0x80 != 0 {
                t as i16
            } else {
                (-t) as i16
            }
        })
        .collect()
}

fn decode_ulaw(data: &[u8]) -> Vec<i16> {
    data.iter()
        .map(|&b| {
            let u = !b as i32;
            let t = ((u & 0xf) << 3) + 0x84;
            let t = t << ((u & 0x70) >> 4);
            if u & 0x80 != 0 {
                (0x84 - t) as i16
            } else {
                (t - 0x84) as i16
            }
        })
        .collect()
}

/// Raw PCM bytes to interleaved s16 (little- or big-endian, 8/16/24/32-bit
/// int or 32-bit float).
fn decode_pcm(data: &[u8], bits: u16, big_endian: bool, is_float: bool, channels: usize) -> Vec<i16> {
    let ch = channels.max(1);
    match (bits, is_float) {
        (8, _) => data
            .iter()
            .map(|&b| ((b as i16) - 128) << 8)
            .collect(),
        (16, false) => data
            .chunks_exact(2)
            .map(|c| {
                
                if big_endian {
                    i16::from_be_bytes([c[0], c[1]])
                } else {
                    i16::from_le_bytes([c[0], c[1]])
                }
            })
            .collect(),
        (24, false) => data
            .chunks_exact(3)
            .map(|c| {
                let v = if big_endian {
                    i32::from_be_bytes([0, c[0], c[1], c[2]])
                } else {
                    i32::from_le_bytes([c[2], c[1], c[0], 0])
                };
                (v >> 8) as i16
            })
            .collect(),
        (32, false) => data
            .chunks_exact(4)
            .map(|c| {
                let v = if big_endian {
                    i32::from_be_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    i32::from_le_bytes([c[0], c[1], c[2], c[3]])
                };
                (v >> 16) as i16
            })
            .collect(),
        (32, true) => data
            .chunks_exact(4)
            .map(|c| {
                let bits = if big_endian {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                };
                (f32::from_bits(bits).clamp(-1.0, 1.0) * 32767.0) as i16
            })
            .collect(),
        _ => {
            let _ = ch;
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------------------
// Container parsers
// ---------------------------------------------------------------------------

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(o)?,
        *b.get(o + 1)?,
        *b.get(o + 2)?,
        *b.get(o + 3)?,
    ]))
}
fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(o)?,
        *b.get(o + 1)?,
        *b.get(o + 2)?,
        *b.get(o + 3)?,
    ]))
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    let mut a = [0u8; 8];
    for i in 0..8 {
        a[i] = *b.get(o + i)?;
    }
    Some(u64::from_be_bytes(a))
}

/// AIFF 80-bit IEEE 754 extended float to f64.
fn extended80(b: &[u8], o: usize) -> f64 {
    let exp = be16(b, o).unwrap_or(0) as i32;
    let hi = be64(b, o + 2).unwrap_or(0);
    let sign = if exp & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = exp & 0x7fff;
    if exp == 0 && hi == 0 {
        return 0.0;
    }
    sign * (hi as f64) * 2f64.powi(exp - 16383 - 63)
}

/// WAV `fmt `/`data` decode (PCM, IEEE float, A-law, mu-law, IMA ADPCM).
fn decode_wav(b: &[u8]) -> Option<DecodedPcm> {
    if b.len() < 12 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return None;
    }
    let mut fmt_tag = 0u16;
    let mut channels = 1u16;
    let mut rate = 44_100u32;
    let mut bits = 16u16;
    let mut data: &[u8] = &[];
    let mut pos = 12usize;
    while pos + 8 <= b.len() {
        let id = &b[pos..pos + 4];
        let size = le32(b, pos + 4).unwrap_or(0) as usize;
        let body = b
            .get(pos + 8..(pos + 8 + size).min(b.len()))
            .unwrap_or(&[]);
        match id {
            b"fmt " => {
                fmt_tag = le16(body, 0).unwrap_or(1);
                channels = le16(body, 2).unwrap_or(1).max(1);
                rate = le32(body, 4).unwrap_or(44_100).max(1);
                bits = le16(body, 14).unwrap_or(16);
                if fmt_tag == 0xfffe && body.len() >= 26 {
                    // WAVE_FORMAT_EXTENSIBLE: real tag in the sub-format GUID.
                    fmt_tag = le16(body, 24).unwrap_or(fmt_tag);
                }
            }
            b"data" => data = body,
            _ => {}
        }
        pos += 8 + size + (size & 1);
    }
    if data.is_empty() {
        return None;
    }
    let samples = match fmt_tag {
        1 => decode_pcm(data, bits, false, false, channels as usize),
        3 => decode_pcm(data, 32, false, true, channels as usize),
        6 => decode_alaw(data),
        7 => decode_ulaw(data),
        0x11 => {
            // IMA ADPCM in WAV blocks: 4-byte per-channel headers + nibbles.
            let mut out = Vec::new();
            let ch = channels as usize;
            let mut pos = 0usize;
            while pos + 4 * ch <= data.len() {
                let mut states = Vec::with_capacity(ch);
                for c in 0..ch {
                    let p = pos + c * 4;
                    let pred = le16(data, p).unwrap_or(0) as i16 as i32;
                    states.push(ImaState {
                        pred,
                        step_index: (le16(data, p + 2).unwrap_or(0) as i32).min(88),
                    });
                }
                // Sample the block by frames: 4 header bytes/channel, then
                // interleaved bytes (one byte per channel per 2 frames).
                let block = 512usize.min(data.len() - pos);
                let usable = block.saturating_sub(4 * ch);
                let mut frame = vec![0i16; usable * 2];
                for i in 0..usable {
                    let c = i % ch;
                    let pair = i / ch;
                    let byte = data[pos + 4 * ch + i];
                    frame[pair * 2 * ch + c] = states[c].decode_nibble(byte & 0xf);
                    frame[pair * 2 * ch + ch + c] = states[c].decode_nibble(byte >> 4);
                }
                out.extend_from_slice(&frame);
                pos += block;
            }
            out
        }
        _ => return None,
    };
    Some(DecodedPcm {
        rate,
        channels,
        samples,
    })
}

/// AIFF / AIFC (`FORM....AIFF|AIFC`) decode: PCM (`NONE`/`twos`/`sowt`),
/// `ima4` ADPCM, `alaw`/`ulaw`.
fn decode_aiff(b: &[u8]) -> Option<DecodedPcm> {
    if b.len() < 12 || &b[0..4] != b"FORM" {
        return None;
    }
    let form = &b[8..12];
    if form != b"AIFF" && form != b"AIFC" {
        return None;
    }
    let mut channels = 1u16;
    let mut frames = 0usize;
    let mut bits = 16u16;
    let mut rate = 44_100u32;
    let mut compression = *b"NONE";
    let mut ssnd: &[u8] = &[];
    let mut pos = 12usize;
    while pos + 8 <= b.len() {
        let id = &b[pos..pos + 4];
        let size = be32(b, pos + 4).unwrap_or(0) as usize;
        let body = b
            .get(pos + 8..(pos + 8 + size).min(b.len()))
            .unwrap_or(&[]);
        match id {
            b"COMM" => {
                channels = be16(body, 0).unwrap_or(1).max(1);
                frames = be32(body, 2).unwrap_or(0) as usize;
                bits = be16(body, 6).unwrap_or(16);
                rate = extended80(body, 8).round() as u32;
                if form == b"AIFC" && body.len() >= 12 {
                    compression = body[8 + 10..8 + 14]
                        .try_into()
                        .unwrap_or(*b"NONE");
                }
            }
            b"SSND" => {
                let offset = be32(body, 0).unwrap_or(0) as usize;
                ssnd = body.get(8 + offset..).unwrap_or(&[]);
            }
            _ => {}
        }
        pos += 8 + size + (size & 1);
    }
    let rate = rate.max(1);
    if ssnd.is_empty() {
        return None;
    }
    let samples = match &compression {
        b"ima4" => decode_ima4_packets(ssnd, channels as usize),
        b"alaw" => decode_alaw(ssnd),
        b"ulaw" => decode_ulaw(ssnd),
        b"sowt" => decode_pcm(ssnd, bits, false, false, channels as usize),
        _ => decode_pcm(ssnd, bits, true, false, channels as usize),
    };
    let _ = frames;
    Some(DecodedPcm {
        rate,
        channels,
        samples,
    })
}

/// CAF (`caff`) decode: `desc` + `data` chunks, `lpcm` and `ima4`.
fn decode_caf(b: &[u8]) -> Option<DecodedPcm> {
    if b.len() < 8 || &b[0..4] != b"caff" {
        return None;
    }
    let mut rate = 44_100u32;
    let mut fmt = *b"lpcm";
    let mut flags = 0u32;
    let mut channels = 2u16;
    let mut bits = 16u16;
    let mut data: &[u8] = &[];
    // Chunks start at 8 (file header: 'caff', u16 version, u16 flags).
    let mut pos = 8usize;
    while pos + 12 <= b.len() {
        let id = &b[pos..pos + 4];
        let size = be64(b, pos + 4).unwrap_or(0);
        let body_start = pos + 12;
        let size = if size > (b.len() as u64) {
            b.len() - body_start
        } else {
            size as usize
        };
        let body = b
            .get(body_start..(body_start + size).min(b.len()))
            .unwrap_or(&[]);
        match id {
            b"desc" => {
                // AudioDescription (32 bytes): f64 rate, formatID,
                // formatFlags, bytesPerPacket, framesPerPacket,
                // channelsPerFrame, bitsPerChannel.
                if body.len() >= 32 {
                    rate = f64::from_bits(be64(body, 0).unwrap_or(0)) as u32;
                    fmt = body[8..12].try_into().unwrap_or(*b"lpcm");
                    flags = be32(body, 12).unwrap_or(0);
                    channels = be32(body, 24).unwrap_or(2).max(1) as u16;
                    bits = be32(body, 28).unwrap_or(16) as u16;
                }
            }
            b"data" => {
                // First 4 bytes of the data chunk are the edit count.
                data = body.get(4..).unwrap_or(body);
            }
            _ => {}
        }
        pos = body_start + size + (size & 1);
    }
    let rate = rate.max(1);
    if data.is_empty() {
        return None;
    }
    let samples = match &fmt {
        b"ima4" => decode_ima4_packets(data, channels as usize),
        b"alaw" => decode_alaw(data),
        b"ulaw" => decode_ulaw(data),
        b"lpcm" => {
            // Flags: bit0 float, bit1 big-endian, bit2 signed integer.
            let is_float = flags & 1 != 0;
            let big = flags & 2 != 0;
            decode_pcm(data, bits, big, is_float, channels as usize)
        }
        _ => return None,
    };
    Some(DecodedPcm {
        rate,
        channels,
        samples,
    })
}

// Decode a whole audio file by magic: CAF, AIFF/AIFC, WAVE
// (`pub fn s_*` entry points follow).
// ---------------------------------------------------------------------------
// Compressed-format hook (AAC/MP3/M4A/OGG): platform decode provided by the
// Android frontend through MediaCodec/MediaExtractor - real hardware decode,
// no emulation cost. Registered once at startup via [set_compressed_decoder].
// ---------------------------------------------------------------------------

/// Compressed-audio decoder: raw file/container bytes in, interleaved s16
/// PCM out as `(sample_rate, channels, samples)`.
pub type CompressedDecoder = fn(&[u8]) -> Option<(u32, u16, Vec<i16>)>;

static COMPRESSED_DECODER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn set_compressed_decoder(f: CompressedDecoder) {
    COMPRESSED_DECODER.store(f as usize, std::sync::atomic::Ordering::Relaxed);
}

/// Try the platform decoder for container/codec bytes our own parsers do
/// not cover.
pub fn decode_compressed(b: &[u8]) -> Option<DecodedPcm> {
    if b.len() < 2 {
        return None;
    }
    let f = COMPRESSED_DECODER.load(std::sync::atomic::Ordering::Relaxed);
    if f == 0 {
        return None;
    }
    let f: CompressedDecoder = unsafe { std::mem::transmute(f) };
    let (rate, channels, samples) = f(b)?;
    if samples.is_empty() {
        return None;
    }
    Some(DecodedPcm {
        rate: rate.max(1),
        channels: channels.max(1),
        samples,
    })
}

pub fn decode_bytes(b: &[u8]) -> Option<DecodedPcm> {
    if b.len() < 12 {
        return None;
    }
    match &b[0..4] {
        b"caff" => decode_caf(b).or_else(|| decode_compressed(b)),
        b"FORM" => decode_aiff(b).or_else(|| decode_compressed(b)),
        b"RIFF" => decode_wav(b).or_else(|| decode_compressed(b)),
        // m4a (ftyp), mp3 (ID3 / frame sync), ADTS (fff1/fff9), OggS.
        _ => decode_compressed(b),
    }
}

/// Decode a host path; returns `None` for formats we cannot serve (mp3,
/// m4a, ... keep going through Android's MediaPlayer).
pub fn decode_file(path: &Path) -> Option<DecodedPcm> {
    let bytes = std::fs::read(path).ok()?;
    let pcm = decode_bytes(&bytes)?;
    // Cap decode at ~64 MiB of samples so a runaway file cannot eat RAM.
    if pcm.samples.len() > 32 * 1024 * 1024 {
        let mut trimmed = pcm;
        trimmed.samples.truncate(32 * 1024 * 1024);
        return Some(trimmed);
    }
    Some(pcm)
}

// ---------------------------------------------------------------------------
// File player store: one-shot / looped playback of decoded PCM through the
// shared ring, driven by the audio tick (no new threads).
// ---------------------------------------------------------------------------

struct FilePlayer {
    pcm: DecodedPcm,
    cursor_frames: usize,
    playing: bool,
    looped: bool,
    volume: f32,
}

struct PlayerStore {
    players: HashMap<u64, FilePlayer>,
}

fn players() -> &'static Mutex<PlayerStore> {
    static PLAYERS: OnceLock<Mutex<PlayerStore>> = OnceLock::new();
    PLAYERS.get_or_init(|| {
        Mutex::new(PlayerStore {
            players: HashMap::new(),
        })
    })
}

/// Begin (or restart) playback of decoded PCM under `id`.
pub fn start_player(id: u64, pcm: DecodedPcm, looped: bool, volume: f32) {
    if let Ok(mut store) = players().lock() {
        store.players.insert(
            id,
            FilePlayer {
                pcm,
                cursor_frames: 0,
                playing: true,
                looped,
                volume: volume.clamp(0.0, 4.0),
            },
        );
    }
}

pub fn stop_player(id: u64) {
    if let Ok(mut store) = players().lock() {
        if let Some(p) = store.players.get_mut(&id) {
            p.playing = false;
            p.cursor_frames = 0;
        }
    }
}

pub fn pause_player(id: u64) {
    if let Ok(mut store) = players().lock() {
        if let Some(p) = store.players.get_mut(&id) {
            p.playing = false;
        }
    }
}

/// Drain the active players into the ring: one batch per audio tick, sized
/// like `mix_al_sources` (735 frames @ 60 Hz); the ring cap keeps latency
/// bounded.
pub fn tick_file_players() {
    const FRAMES: usize = 735;
    let Ok(mut store) = players().lock() else {
        return;
    };
    for player in store.players.values_mut() {
        if !player.playing {
            continue;
        }
        let ch = player.pcm.channels.max(1) as usize;
        let total = player.pcm.frames();
        if total == 0 {
            player.playing = false;
            continue;
        }
        let mut mixed: Vec<i16> = Vec::with_capacity(FRAMES * 2);
        for _ in 0..FRAMES {
            if player.cursor_frames >= total {
                if player.looped {
                    player.cursor_frames = 0;
                } else {
                    player.playing = false;
                    break;
                }
            }
            let base = player.cursor_frames * ch;
            let s0 = player.pcm.samples[base] as f32 * player.volume;
            let s1 = if ch > 1 {
                player.pcm.samples[base + 1] as f32 * player.volume
            } else {
                s0
            };
            mixed.push(s0.clamp(-32768.0, 32767.0) as i16);
            mixed.push(s1.clamp(-32768.0, 32767.0) as i16);
            player.cursor_frames += 1;
        }
        if !mixed.is_empty() {
            let out = resample_stereo_s16(&mixed, player.pcm.rate as f64);
            push_audio_samples(&out);
        }
    }
    // Drop finished one-shots so the map cannot grow forever.
    store.players.retain(|_, p| p.playing || p.looped);
}

// ---------------------------------------------------------------------------
// AudioFile C API
// ---------------------------------------------------------------------------

struct AudioFileHost {
    pcm: DecodedPcm,
    /// Byte cursor for AudioFileReadBytes / ReadPacketData (s16 PCM bytes).
    pos: usize,
}

fn files() -> &'static Mutex<HashMap<u64, AudioFileHost>> {
    static FILES: OnceLock<Mutex<HashMap<u64, AudioFileHost>>> = OnceLock::new();
    FILES.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_FILE_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0x6100_0001);

fn read_url_path(env: &mut Environment, url: GuestUSize) -> String {
    if url < 0x1000 {
        return String::new();
    }
    let path = crate::state(env).objc.objects.get(&url)
        .and_then(|object| object.props.get("path").copied())
        .unwrap_or(url);
    let s = crate::state(env).objc.read_nsstring(path).unwrap_or_default();
    if s.is_empty() {
        return String::new();
    }
    let sandbox = env.sandbox_root.clone();
    let r = crate::state(env).libc.resolve_path(&sandbox, &s);
    if r.exists() {
        r.to_string_lossy().to_string()
    } else {
        let bundle = crate::state(env).foundation.bundle_path.clone();
        let cand = format!("{bundle}/{}", s.trim_start_matches('/'));
        if std::path::Path::new(&cand).exists() {
            cand
        } else {
            s
        }
    }
}

fn asbd_write(b: &mut [u8], rate: f64, channels: u32) {
    // lpcm s16 interleaved description for property queries.
    // mSampleRate f64, 'lpcm', flags=IsSignedInteger|IsPacked(4|8)=12,
    // bytesPerPacket=2*ch, framesPerPacket=1, bytesPerFrame=2*ch,
    // channelsPerFrame=ch, bitsPerChannel=16, reserved=0.
    if b.len() < 40 {
        return;
    }
    b[0..8].copy_from_slice(&rate.to_le_bytes());
    b[8..12].copy_from_slice(&u32::from_be_bytes(*b"lpcm").to_le_bytes());
    b[12..16].copy_from_slice(&12u32.to_le_bytes());
    b[16..20].copy_from_slice(&(2 * channels).to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..28].copy_from_slice(&(2 * channels).to_le_bytes());
    b[28..32].copy_from_slice(&channels.to_le_bytes());
    b[32..36].copy_from_slice(&16u32.to_le_bytes());
    b[36..40].copy_from_slice(&0u32.to_le_bytes());
}

/// `AudioFileOpenURL(inURL, inPermissions, inFileTypeHint, outAudioFile)`
pub fn s_AudioFileOpenURL(env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(3);
    if out < 0x1000 {
        regs.set_ret_i32(-50);
        return;
    }
    unsafe { crate::guest_write_u64(out, 0) };
    let path = read_url_path(env, regs.arg_int(0));
    let pcm = if path.is_empty() {
        None
    } else {
        decode_file(std::path::Path::new(&path))
    };
    match pcm {
        Some(pcm) => {
            let id = NEXT_FILE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut f) = files().lock() {
                f.insert(
                    id,
                    AudioFileHost {
                        pcm,
                        pos: 0,
                    },
                );
            }
            log_once!("audio: AudioFile open (decoded to lpcm) {}", path);
            if out >= 0x1000 {
                unsafe { crate::guest_write_u64(out, id) };
            }
            regs.set_ret_int(0); // noErr
        }
        None => {
            log_once!("audio: AudioFile open FAILED for {}", path);
            regs.set_ret_i32(-50); // paramErr-ish
        }
    }
}

/// `ExtAudioFileOpenURL(inURL, outExtAudioFile)` uses a two-argument ABI.
pub fn s_ExtAudioFileOpenURL(env: &mut Environment, regs: &mut Regs) {
    // Reuse decoding and handle ownership after adapting the output argument.
    regs.x[3] = regs.arg_int(1);
    s_AudioFileOpenURL(env, regs);
}

/// `AudioFileClose(inAudioFile)`
pub fn s_AudioFileClose(_env: &mut Environment, regs: &mut Regs) {
    if let Ok(mut f) = files().lock() {
        f.remove(&regs.arg_int(0));
    }
    regs.set_ret_int(0);
}

/// `AudioFileGetPropertyInfo(inFile, inID, outSize, outWritable)`
pub fn s_AudioFileGetPropertyInfo(_env: &mut Environment, regs: &mut Regs) {
    let id = regs.arg_int(1);
    let out_size = regs.arg_int(2);
    let out_writable = regs.arg_int(3);
    let size: u32 = match id as u32 {
        0x6466_6d74 => 40,        // kAudioFilePropertyDataFormat (ASBD)
        0x7063_6e74 => 4,         // kAudioFilePropertyAudioDataPacketCount
        0x6263_6e74 => 4,         // kAudioFilePropertyAudioDataByteCount
        0x646f_6666 => 4,         // kAudioFilePropertyDataOffset
        0x7073_7a62 => 4,         // kAudioFilePropertyPacketSizeUpperBound
        _ => 4,
    };
    if out_size >= 0x1000 {
        unsafe { crate::guest_write_u32(out_size, size) };
    }
    if out_writable >= 0x1000 {
        unsafe { crate::guest_write_u32(out_writable, 0) };
    }
    regs.set_ret_int(0);
}

/// `AudioFileGetProperty(inFile, inID, ioSize, outPropertyData)`
pub fn s_AudioFileGetProperty(_env: &mut Environment, regs: &mut Regs) {
    let file_id = regs.arg_int(0);
    let prop = regs.arg_int(1) as u32;
    let out = regs.arg_int(3);
    let Ok(f) = files().lock() else {
        regs.set_ret_i32(-50);
        return;
    };
    let Some(host) = f.get(&file_id) else {
        regs.set_ret_i32(-50);
        return;
    };
    if out < 0x1000 {
        regs.set_ret_i32(-50);
        return;
    }
    let ch = host.pcm.channels.max(1) as u32;
    let frames = host.pcm.frames() as u64;
    let bytes = host.pcm.samples.len() as u64 * 2;
    match prop {
        0x6466_6d74 => {
            let mut buf = [0u8; 40];
            asbd_write(&mut buf, host.pcm.rate as f64, ch);
            unsafe { crate::guest_write(out, &buf) };
        }
        0x7063_6e74 => unsafe { crate::guest_write_u64(out, frames) },
        0x6263_6e74 => unsafe { crate::guest_write_u64(out, bytes) },
        0x646f_6666 => unsafe { crate::guest_write_u32(out, 0) },
        0x7073_7a62 => unsafe { crate::guest_write_u32(out, 2 * ch) },
        0x6666_6d74 => unsafe {
            // kAudioFilePropertyFileFormat
            crate::guest_write_u32(out, u32::from_be_bytes(*b"caff"))
        },
        0x636d_6d74 => unsafe {
            // kAudioFilePropertyChannelLayout (size query handled above)
            crate::guest_write_u32(out, 0)
        },
        _ => {
            regs.set_ret_i32(-4); // kAudioFileUnsupportedPropertyError
            return;
        }
    }
    regs.set_ret_int(0);
}

/// `AudioFileReadBytes(inFile, inUseCache, inStartingByte, ioNumBytes, outBuffer)`
pub fn s_AudioFileReadBytes(_env: &mut Environment, regs: &mut Regs) {
    let file_id = regs.arg_int(0);
    let start = regs.arg_int(2) as usize;
    let num_ptr = regs.arg_int(3);
    let out = regs.arg_int(4);
    let want = if num_ptr >= 0x1000 {
        unsafe { crate::guest_read_u32(num_ptr) as usize }
    } else {
        0
    };
    let Ok(mut f) = files().lock() else {
        regs.set_ret_i32(-50);
        return;
    };
    let Some(host) = f.get_mut(&file_id) else {
        regs.set_ret_i32(-50);
        return;
    };
    let all: &[u8] = unsafe {
        std::slice::from_raw_parts(host.pcm.samples.as_ptr() as *const u8, host.pcm.samples.len() * 2)
    };
    let take = want.min(all.len().saturating_sub(start));
    if take > 0 && out >= 0x1000 {
        unsafe { crate::guest_write(out, &all[start..start + take]) };
    }
    if num_ptr >= 0x1000 {
        unsafe { crate::guest_write_u32(num_ptr, take as u32) };
    }
    host.pos = start + take;
    regs.set_ret_int(0);
}

/// `AudioFileReadPacketData(inFile, inUseCache, ioNumBytes, outPacketDescs,
/// inStartingPacket, ioNumPackets, outBuffer)`
pub fn s_AudioFileReadPacketData(_env: &mut Environment, regs: &mut Regs) {
    let file_id = regs.arg_int(0);
    let num_bytes_ptr = regs.arg_int(2);
    let start_packet = regs.arg_int(4) as usize;
    let num_packets_ptr = regs.arg_int(5);
    let out = regs.arg_int(6);
    let want_packets = if num_packets_ptr >= 0x1000 {
        unsafe { crate::guest_read_u32(num_packets_ptr) as usize }
    } else {
        0
    };
    let Ok(mut f) = files().lock() else {
        regs.set_ret_i32(-50);
        return;
    };
    let Some(host) = f.get_mut(&file_id) else {
        regs.set_ret_i32(-50);
        return;
    };
    let ch = host.pcm.channels.max(1) as usize;
    let total_frames = host.pcm.frames();
    // lpcm s16: one packet == one frame.
    let avail = total_frames.saturating_sub(start_packet);
    let take = want_packets.min(avail);
    let byte_take = take * ch * 2;
    if byte_take > 0 && out >= 0x1000 {
        let all: &[u8] = unsafe {
            std::slice::from_raw_parts(
                host.pcm.samples.as_ptr() as *const u8,
                host.pcm.samples.len() * 2,
            )
        };
        let start = start_packet * ch * 2;
        unsafe { crate::guest_write(out, &all[start..start + byte_take]) };
    }
    if num_bytes_ptr >= 0x1000 {
        unsafe { crate::guest_write_u32(num_bytes_ptr, byte_take as u32) };
    }
    if num_packets_ptr >= 0x1000 {
        unsafe { crate::guest_write_u32(num_packets_ptr, take as u32) };
    }
    host.pos = (start_packet + take) * ch * 2;
    regs.set_ret_int(0);
}

/// `AudioFileCreateWithURL` — we do not write audio files.
pub fn s_AudioFileCreateWithURL(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(3);
    if out >= 0x1000 {
        unsafe { crate::guest_write_u64(out, 0) };
    }
    regs.set_ret_i32(-4);
}

/// `AudioFileWritePackets` / `AudioFileWriteBytes` — accept and discard
/// (some engines "write" cached state); report success so they proceed.
pub fn s_AudioFileWriteNoop(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// `ExtAudioFileCreateWithURL(..., outExtAudioFile)` — writing audio files
/// is unsupported; fail cleanly with a zeroed handle instead of garbage.
pub fn s_ExtAudioFileCreateWithURL(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(5);
    if out >= 0x1000 {
        unsafe { crate::guest_write_u64(out, 0) };
    }
    regs.set_ret_i32(-4);
}

// ---------------------------------------------------------------------------
// ExtAudioFile: the "extended" wrapper old engines prefer over raw AudioFile.
// Same decoded-PCM host objects; argument positions of the shared calls match
// AudioFile's, so those handlers are aliased in `register`.
// ---------------------------------------------------------------------------

/// `ExtAudioFileWrapAudioFileID(inAudioFileID, inForWriting, outExtAudioFile)`
pub fn s_ExtAudioFileWrapAudioFileID(_env: &mut Environment, regs: &mut Regs) {
    let id = regs.arg_int(0);
    let out = regs.arg_int(2);
    if out >= 0x1000 {
        unsafe { crate::guest_write_u64(out, id) };
    }
    regs.set_ret_int(0);
}

/// `ExtAudioFileRead(inExtAudioFile, ioNumberFrames, ioData)`
/// Fills the AudioBufferList (interleaved or per-plane) with decoded PCM.
pub fn s_ExtAudioFileRead(_env: &mut Environment, regs: &mut Regs) {
    let file_id = regs.arg_int(0);
    let io_frames = regs.arg_int(1);
    let abl = regs.arg_int(2);
    if io_frames < 0x1000 || abl < 0x1000 {
        regs.set_ret_i32(-50);
        return;
    }
    let want_frames = unsafe { crate::guest_read_u32(io_frames) as usize };
    let Ok(mut f) = files().lock() else {
        regs.set_ret_i32(-50);
        return;
    };
    let Some(host) = f.get_mut(&file_id) else {
        regs.set_ret_i32(-50);
        return;
    };
    let ch = host.pcm.channels.max(1) as usize;
    let total_frames = host.pcm.frames();
    let start_frame = (host.pos / (ch * 2)).min(total_frames);
    let take = want_frames.min(total_frames - start_frame);
    let buffers = unsafe { crate::guest_read_u32(abl) as usize };
    if buffers == ch && ch > 1 {
        // Per-plane (non-interleaved): one buffer per channel.
        for c in 0..ch {
            let byte_size = unsafe { crate::guest_read_u32(abl + 12 + (c as u64) * 16) as usize };
            let data = unsafe { crate::guest_read_u64(abl + 16 + (c as u64) * 16) };
            let frames = take.min(byte_size / 2);
            let mut bytes = Vec::with_capacity(frames * 2);
            for fr in 0..frames {
                let v = host.pcm.samples[(start_frame + fr) * ch + c];
                bytes.extend_from_slice(&v.to_le_bytes());
            }
            if data >= 0x1000 {
                unsafe { crate::guest_write(data, &bytes) };
            }
            unsafe {
                crate::guest_write_u32(abl + 12 + (c as u64) * 16, (frames * 2) as u32)
            };
        }
    } else if buffers >= 1 {
        // Interleaved single buffer.
        let byte_size = unsafe { crate::guest_read_u32(abl + 12) as usize };
        let data = unsafe { crate::guest_read_u64(abl + 16) };
        let frames = take.min(byte_size / (ch * 2));
        let mut bytes = Vec::with_capacity(frames * ch * 2);
        for fr in 0..frames {
            for c in 0..ch {
                let v = host.pcm.samples[(start_frame + fr) * ch + c];
                bytes.extend_from_slice(&v.to_le_bytes());
            }
        }
        if data >= 0x1000 {
            unsafe { crate::guest_write(data, &bytes) };
        }
        unsafe { crate::guest_write_u32(abl + 12, (frames * ch * 2) as u32) };
    } else {
        regs.set_ret_i32(-50);
        return;
    }
    host.pos = (start_frame + take) * ch * 2;
    unsafe { crate::guest_write_u32(io_frames, take as u32) };
    regs.set_ret_int(0);
}

/// `AudioFileReadPackets(inFile, inUseCache, outNumBytes, inStartingPacket,
/// ioNumPackets, outBuffer, outPacketDescs)` — the pre-10.5 API with the
/// argument order shuffled against ReadPacketData.
pub fn s_AudioFileReadPackets(env: &mut Environment, regs: &mut Regs) {
    let mut r = Regs::new();
    r.x[0] = regs.x[0];
    r.x[1] = regs.x[1];
    r.x[2] = regs.x[2]; // outNumBytes
    r.x[3] = regs.x[6]; // outPacketDescs
    r.x[4] = regs.x[3]; // inStartingPacket
    r.x[5] = regs.x[4]; // ioNumPackets
    r.x[6] = regs.x[5]; // outBuffer
    s_AudioFileReadPacketData(env, &mut r);
    regs.set_ret_int(r.x[0]);
}

// ---------------------------------------------------------------------------
// AudioConverter: real PCM / IMA4 / A-law / mu-law conversion.
// ---------------------------------------------------------------------------

/// `AudioConverterFillComplexBuffer(inConverter, inInputDataProc, inInputDataProcUserData,
/// ioOutputDataPacketSize, outOutputData, outPacketDescription)`
///
/// The input callback provides source packets; we convert them into the
/// output AudioBufferList. Source/destination ASBDs come from
/// `AudioConverterNew` (registered in metal_vk to route here through the
/// converter table below).
pub fn s_AudioConverterFillComplexBuffer(env: &mut Environment, regs: &mut Regs) {
    use crate::metal_vk::converter_formats;
    let conv = regs.arg_int(0);
    let input_proc = regs.arg_int(1);
    let user_data = regs.arg_int(2);
    let io_packets = regs.arg_int(3);
    let out_abl = regs.arg_int(4);
    if io_packets < 0x1000 || out_abl < 0x1000 || input_proc < 0x1000 {
        regs.set_ret_i32(-50);
        return;
    }
    let want_frames = unsafe { crate::guest_read_u32(io_packets) as usize };
    let out_bufs = unsafe { crate::guest_read_u32(out_abl) as usize };
    let out_data = if out_bufs >= 1 {
        unsafe { crate::guest_read_u64(out_abl + 16) }
    } else {
        0
    };
    let out_size = if out_bufs >= 1 {
        unsafe { crate::guest_read_u32(out_abl + 12) as usize }
    } else {
        0
    };
    if out_data < 0x1000 || want_frames == 0 {
        regs.set_ret_i32(-50);
        return;
    }
    let (src_fmt, dst_fmt) = converter_formats(conv);
    let src_rate = src_fmt.0.max(1.0);
    let src_ch = src_fmt.1.max(1) as usize;
    let src_tag = src_fmt.2;
    let dst_ch = dst_fmt.1.max(1) as usize;
    let dst_bpf = (dst_ch * 2).max(2);

    // Ask the input proc for source packets into a scratch buffer.
    // Input ABL scratch lives in host memory through a guest allocation:
    // 2 MiB is enough for any sane packet fetch.
    const SCRATCH: usize = 2 * 1024 * 1024;
    let scratch = guest_malloc((SCRATCH + 64) as u64).to_bits();
    let mut total_out: Vec<i16> = Vec::new();
    for _ in 0..4 {
        if total_out.len() / dst_ch.max(1) >= want_frames {
            break;
        }
        // ABL: count@0, buffer: channels@8, bytes@12, data@16
        let in_abl_addr = scratch; // ABL header at scratch, data at scratch+64
        unsafe {
            crate::guest_write_u32(in_abl_addr, 1);
            crate::guest_write_u32(in_abl_addr + 8, src_ch as u32);
            crate::guest_write_u64(in_abl_addr + 16, scratch + 64);
        }
        let want_packets = ((want_frames - total_out.len() / dst_ch.max(1)) * src_ch)
            .max(64)
            .min(SCRATCH / 4);
        let mut pkts = want_packets as u32;
        unsafe { crate::guest_write_u32(in_abl_addr + 12, (want_packets * 8) as u32) };
        let pkts_addr = scratch + 32;
        unsafe { crate::guest_write_u32(pkts_addr, pkts) };
        let mut r = Regs::new();
        r.x[0] = conv;
        r.x[1] = pkts_addr;
        r.x[2] = in_abl_addr;
        r.x[3] = 0; // outDataPacketDescription = NULL
        r.x[4] = user_data;
        let stack_top = env.threads.current_stack_top();
        let _ =
            i2d64_core::abi::call_guest_function(env, input_proc, &mut r, &[], stack_top);
        let status = r.x[0] as i32;
        pkts = unsafe { crate::guest_read_u32(pkts_addr) } as u32;
        let filled = unsafe { crate::guest_read_u32(in_abl_addr + 12) as usize };
        if status != 0 && filled == 0 {
            break;
        }
        if filled == 0 {
            break;
        }
        let src_bytes = unsafe {
            std::slice::from_raw_parts((scratch + 64) as *const u8, filled.min(SCRATCH))
        };
        let mut decoded: Vec<i16> = match src_tag {
            0x696d_6134 => decode_ima4_packets(src_bytes, src_ch), // 'ima4'
            0x616c_6177 => decode_alaw(src_bytes),                 // 'alaw'
            0x756c_6177 => decode_ulaw(src_bytes),                 // 'ulaw'
            0x6c70_636d => decode_pcm(src_bytes, 16, false, false, src_ch), // lpcm s16
            // Compressed packet streams (aac / mp3 / alac ...): run the
            // batch through the real decoders before falling back to a
            // raw-pcm guess (which is silence for compressed data).
            _ => decode_compressed(src_bytes)
                .map(|d| d.samples)
                .unwrap_or_else(|| decode_pcm(src_bytes, 16, false, false, src_ch)),
        };
        if src_tag == 0x6c70_636d {
            // lpcm: honor 8-bit too when the fill size implies it.
            if filled == pkts as usize * src_ch {
                decoded = decode_pcm(src_bytes, 8, false, false, src_ch);
            }
        }
        total_out.extend_from_slice(&decoded);
        if pkts == 0 {
            break;
        }
    }
    // Channel adapt + rate convert + interleave into the output buffer.
    let mut stereo: Vec<i16> = Vec::with_capacity(total_out.len());
    let ch = src_ch;
    for frame in total_out.chunks_exact(ch.max(1)) {
        let s0 = frame[0];
        let s1 = if ch > 1 { frame[1] } else { frame[0] };
        stereo.push(s0);
        stereo.push(s1);
    }
    let out = resample_stereo_s16(&stereo, src_rate);
    let take = out.len().min(out_size / 2);
    let mut bytes = Vec::with_capacity(take * 2);
    for &s in &out[..take] {
        bytes.extend_from_slice(&s.to_le_bytes());
    }
    unsafe { crate::guest_write(out_data, &bytes) };
    if out_bufs >= 1 {
        unsafe {
            crate::guest_write_u32(out_abl + 12, (take * 2) as u32);
        }
    }
    unsafe {
        crate::guest_write_u32(
            io_packets,
            if dst_bpf > 0 {
                (take / dst_ch.max(1)) as u32
            } else {
                0
            },
        );
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// AudioServices system sounds (UI blips): decode + one-shot through the ring.
// ---------------------------------------------------------------------------

fn system_sounds() -> &'static Mutex<HashMap<u64, String>> {
    static SS: OnceLock<Mutex<HashMap<u64, String>>> = OnceLock::new();
    SS.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_SSID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// `AudioServicesCreateSystemSoundID(inFileURL, outSystemSoundID)`
pub fn s_AudioServicesCreateSystemSoundID(env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(1);
    let path = read_url_path(env, regs.arg_int(0));
    if path.is_empty() {
        regs.set_ret_i32(-50);
        return;
    }
    let id = NEXT_SSID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut ss) = system_sounds().lock() {
        ss.insert(id, path);
    }
    if out >= 0x1000 {
        unsafe { crate::guest_write_u32(out, id as u32) };
    }
    regs.set_ret_int(0);
}

/// `AudioServicesPlaySystemSound(inSystemSoundID)` / `PlayAlertSound`.
pub fn s_AudioServicesPlaySystemSound(_env: &mut Environment, regs: &mut Regs) {
    let id = regs.arg_int(0);
    let path = system_sounds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned();
    if let Some(path) = path {
        if let Some(pcm) = decode_file(std::path::Path::new(&path)) {
            let pid = NEXT_SSID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            start_player(pid, pcm, false, 1.0);
            log_once!("audio: system sound playback {}", path);
        }
    }
    regs.set_ret_int(0);
}

/// `AudioServicesDisposeSystemSoundID`
pub fn s_AudioServicesDisposeSystemSoundID(_env: &mut Environment, regs: &mut Regs) {
    if let Ok(mut ss) = system_sounds().lock() {
        ss.remove(&regs.arg_int(0));
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

pub fn register(tables: &mut Vec<(&'static str, i2d64_core::abi::HostFn)>) {
    tables.extend([
        ("AudioFileOpenURL", s_AudioFileOpenURL as i2d64_core::abi::HostFn),
        ("AudioFileClose", s_AudioFileClose as i2d64_core::abi::HostFn),
        ("AudioFileGetPropertyInfo", s_AudioFileGetPropertyInfo as i2d64_core::abi::HostFn),
        ("AudioFileGetProperty", s_AudioFileGetProperty as i2d64_core::abi::HostFn),
        ("AudioFileReadBytes", s_AudioFileReadBytes as i2d64_core::abi::HostFn),
        ("AudioFileReadPacketData", s_AudioFileReadPacketData as i2d64_core::abi::HostFn),
        ("AudioFileCreateWithURL", s_AudioFileCreateWithURL as i2d64_core::abi::HostFn),
        ("AudioFileWritePackets", s_AudioFileWriteNoop as i2d64_core::abi::HostFn),
        ("AudioFileWriteBytes", s_AudioFileWriteNoop as i2d64_core::abi::HostFn),
        ("AudioFileSetProperty", s_AudioFileWriteNoop as i2d64_core::abi::HostFn),
        ("AudioFileOptimize", s_AudioFileWriteNoop as i2d64_core::abi::HostFn),
        (
            "AudioConverterFillComplexBuffer",
            s_AudioConverterFillComplexBuffer as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileOpenURL",
            s_ExtAudioFileOpenURL as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileWrapAudioFileID",
            s_ExtAudioFileWrapAudioFileID as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileRead",
            s_ExtAudioFileRead as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileGetPropertyInfo",
            s_AudioFileGetPropertyInfo as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileGetProperty",
            s_AudioFileGetProperty as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileSetProperty",
            s_AudioFileWriteNoop as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileCreateWithURL",
            s_ExtAudioFileCreateWithURL as i2d64_core::abi::HostFn,
        ),
        (
            "ExtAudioFileDispose",
            s_AudioFileClose as i2d64_core::abi::HostFn,
        ),
        (
            "AudioFileReadPackets",
            s_AudioFileReadPackets as i2d64_core::abi::HostFn,
        ),
        (
            "AudioServicesCreateSystemSoundID",
            s_AudioServicesCreateSystemSoundID as i2d64_core::abi::HostFn,
        ),
        (
            "AudioServicesPlaySystemSound",
            s_AudioServicesPlaySystemSound as i2d64_core::abi::HostFn,
        ),
        (
            "AudioServicesPlayAlertSound",
            s_AudioServicesPlaySystemSound as i2d64_core::abi::HostFn,
        ),
        (
            "AudioServicesDisposeSystemSoundID",
            s_AudioServicesDisposeSystemSoundID as i2d64_core::abi::HostFn,
        ),
    ]);
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asbd_matches_arm64_memory_layout() {
        let mut bytes = [0u8; 40];
        asbd_write(&mut bytes, 44100.0, 2);
        assert_eq!(f64::from_le_bytes(bytes[0..8].try_into().unwrap()), 44100.0);
        assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), u32::from_be_bytes(*b"lpcm"));
        assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 12);
        assert_eq!(u32::from_le_bytes(bytes[28..32].try_into().unwrap()), 2);
    }

    #[test]
    fn ext_open_writes_its_second_argument() {
        let mut env = Environment::new(Default::default());
        let path = std::env::temp_dir().join(format!("i2d64-audio-{}.wav", std::process::id()));
        std::fs::write(&path, tiny_wav()).unwrap();
        let string = crate::state(&mut env).objc.alloc_nsstring(path.to_str().unwrap());
        let url = crate::state(&mut env).objc.alloc_object("NSURL");
        crate::state(&mut env).objc.objects.get_mut(&url).unwrap().props.insert("path".into(), string);
        let mut output = 0u64;
        let mut unrelated = 0x1234u64;
        let mut regs = Regs::new();
        regs.x[0] = url;
        regs.x[1] = &mut output as *mut u64 as u64;
        regs.x[3] = &mut unrelated as *mut u64 as u64;
        s_ExtAudioFileOpenURL(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_ne!(output, 0);
        assert_eq!(unrelated, 0x1234);
        regs.x[0] = output;
        s_AudioFileClose(&mut env, &mut regs);
        std::fs::remove_file(path).unwrap();
    }

    /// Minimal 16-bit mono WAV with 4 samples.
    fn tiny_wav() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"RIFF");
        b.extend_from_slice(&36u32.to_le_bytes());
        b.extend_from_slice(b"WAVE");
        b.extend_from_slice(b"fmt ");
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes()); // PCM
        b.extend_from_slice(&1u16.to_le_bytes()); // mono
        b.extend_from_slice(&8000u32.to_le_bytes());
        b.extend_from_slice(&16000u32.to_le_bytes());
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(b"data");
        b.extend_from_slice(&8u32.to_le_bytes());
        for s in [0i16, 1000, -1000, 32767] {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    #[test]
    fn wav_pcm_decodes() {
        let pcm = decode_bytes(&tiny_wav()).expect("wav decodes");
        assert_eq!(pcm.rate, 8000);
        assert_eq!(pcm.channels, 1);
        assert_eq!(pcm.samples, vec![0, 1000, -1000, 32767]);
    }

    #[test]
    fn unknown_magic_rejected() {
        assert!(decode_bytes(b"NOTAFILENOTAFILE").is_none());
        assert!(decode_bytes(b"ID3\x03mp3 garbage data here").is_none());
    }

    #[test]
    fn ima4_roundtrip_shape() {
        // One 34-byte packet (mono): preamble + 32 bytes -> 64 frames.
        let mut pkt = vec![0u8; 34];
        pkt[0] = 0;
        pkt[1] = 0;
        pkt[2..].fill(0x88); // mid nibbles
        let pcm = decode_ima4_packets(&pkt, 1);
        assert_eq!(pcm.len(), 64);
    }

    #[test]
    fn alaw_ulaw_nonzero() {
        assert!(!decode_alaw(&[0x55, 0xd5]).is_empty());
        assert!(!decode_ulaw(&[0xff, 0x7f]).is_empty());
    }

    #[test]
    fn caf_lpcm_decodes() {
        let mut b = Vec::new();
        b.extend_from_slice(b"caff");
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes());
        // desc chunk
        b.extend_from_slice(b"desc");
        b.extend_from_slice(&32u64.to_be_bytes());
        b.extend_from_slice(&8000f64.to_be_bytes());
        b.extend_from_slice(b"lpcm");
        b.extend_from_slice(&6u32.to_be_bytes()); // signed int + big-endian
        b.extend_from_slice(&2u32.to_be_bytes()); // bytes per packet
        b.extend_from_slice(&1u32.to_be_bytes()); // frames per packet
        b.extend_from_slice(&1u32.to_be_bytes()); // channels
        b.extend_from_slice(&16u32.to_be_bytes()); // bits
        // data chunk (4-byte edit count + 4 samples)
        b.extend_from_slice(b"data");
        b.extend_from_slice(&12u64.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        for s in [0i16, 2000, -2000, 1234] {
            b.extend_from_slice(&s.to_be_bytes());
        }
        let pcm = decode_bytes(&b).expect("caf decodes");
        assert_eq!(pcm.rate, 8000);
        assert_eq!(pcm.channels, 1);
        assert_eq!(pcm.samples, vec![0, 2000, -2000, 1234]);
    }

    #[test]
    fn players_tick_pushes_to_ring() {
        let pcm = DecodedPcm {
            rate: 44_100,
            channels: 1,
            samples: vec![100i16; 2000],
        };
        start_player(0x7777_0001, pcm, true, 0.5);
        tick_file_players();
        stop_player(0x7777_0001);
    }
}
