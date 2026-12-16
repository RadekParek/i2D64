/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Metal-to-Vulkan Bridge (`Metal.framework`, `MetalKit.framework`),
//! QuartzCore (`CAMetalLayer`, `CAEAGLLayer`, `CALayer`, `CADisplayLink`),
//! CoreGraphics (`CoreGraphics.framework`), OpenGL ES (`OpenGLES.framework`),
//! UIKit (`UIKit.framework`), AudioToolbox / OpenAL, and the shared
//! thread-safe RGBA `DisplayBuffer` presented by Android's `GLSurfaceView`.

use crate::dispatch_pthread::{drain_main_queue, invoke_objc_block};
use crate::foundation::tick_timers;
use crate::objc::{msg_send_0, msg_send_1, msg_send_2, MethodImp};
use crate::{guest_read_u32, guest_read_u64, guest_string, guest_write_u32, guest_write_u64};
use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::guest_malloc;
use i2d64_log::{log_info, log_once};
#[cfg(target_os = "android")]
use i2d64_log::log_warn;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Shared Display Framebuffer & Touch Input Queue (JNI <-> HLE)
// ---------------------------------------------------------------------------

pub static SESSION_RUNNING: AtomicBool = AtomicBool::new(false);
pub static SESSION_PAUSED: AtomicBool = AtomicBool::new(false);
pub static SESSION_FRAME_PROGRESS: AtomicU64 = AtomicU64::new(0);
pub static SESSION_GUEST_PRESENTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug)]
pub struct TouchInput {
    /// 0 = Began, 1 = Moved, 2 = Ended, 3 = Cancelled
    pub phase: u32,
    pub x: f32,
    pub y: f32,
    pub pointer_id: u32,
}

pub struct DisplayBuffer {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub frame_number: u64,
    pub fps: f32,
    pub draw_calls: u64,
    pending_draw_calls: u64,
    explicit_present: bool,
    pub hle_calls: u64,
    pub backend_name: String,
    pub vk_device_name: String,
    pub status_line: String,
    pub touches: VecDeque<TouchInput>,
    pub audio_commands: VecDeque<String>,
    /// Soft-keyboard show/hide commands for the Android UI.
    pub keyboard_commands: VecDeque<String>,
    /// Characters typed on the soft keyboard ('\u{08}' = backspace),
    /// delivered to the guest first responder on the next frame.
    pub keyboard_text: VecDeque<char>,
}

/// Rewrite one row of four-byte pixels into RGBA byte order.
///
/// iOS games upload texture pixels as BGRA (`GL_BGRA`, 0x80e1) with
/// `GL_UNSIGNED_BYTE` or `GL_UNSIGNED_INT_8_8_8_8_REV` — both store
/// B,G,R,A bytes on a little-endian device (`packed_argb = false`).
/// `GL_UNSIGNED_INT_8_8_8_8` with BGRA stores A,R,G,B bytes
/// (`packed_argb = true`). GLES drivers expect RGBA for `GL_RGBA`, so the
/// bytes are swapped before upload — anything else renders with red and
/// blue exchanged (purple/blue-wrong colors).
#[allow(dead_code)]
pub(crate) fn swizzle_row_to_rgba(dst: &mut [u8], src: &[u8], packed_argb: bool) {
    assert_eq!(dst.len(), src.len());
    for (d, s) in dst.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
        if packed_argb {
            // A,R,G,B -> R,G,B,A
            d[0] = s[1];
            d[1] = s[2];
            d[2] = s[3];
            d[3] = s[0];
        } else {
            // B,G,R,A -> R,G,B,A
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = s[3];
        }
    }
}

/// PCM output format declared by the guest engine via
/// `AudioUnitSetProperty(kAudioUnitProperty_StreamFormat)` or
/// `AudioQueueNewOutput(inFormat)`. Engines render into this format; the
/// AudioTrack ring always stores interleaved stereo s16 at 44.1 kHz, so
/// ticks convert through [`decode_pcm_frames`] + [`resample_stereo_s16`].
/// Ignoring this is how FMOD-style float32 output turns into silence or
/// noise instead of music.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GuestAudioFormat {
    pub rate: f64,
    pub float: bool,
    pub signed: bool,
    pub bits: u32,
    pub channels: u32,
    pub noninterleaved: bool,
}

impl Default for GuestAudioFormat {
    fn default() -> Self {
        GuestAudioFormat {
            rate: 44_100.0,
            float: false,
            signed: true,
            bits: 16,
            channels: 2,
            noninterleaved: false,
        }
    }
}

impl GuestAudioFormat {
    pub fn bytes_per_sample(&self) -> usize {
        (self.bits.max(8).div_ceil(8)) as usize
    }

    pub fn bytes_per_frame(&self) -> usize {
        self.bytes_per_sample() * self.channels.max(1) as usize
    }

    /// Parse a 40-byte `AudioStreamBasicDescription` (already read out of
    /// guest memory). Only uncompressed LPCM is understood; anything else
    /// returns `None` and callers keep the previous format.
    pub fn from_asbd(rate_bits: u64, format_id: u32, flags: u32, bytes_per_frame: u32, channels: u32, bits: u32) -> Option<Self> {
        if format_id != 0x6c70_636d {
            return None; // 'lpcm'
        }
        let rate = f64::from_bits(rate_bits);
        if !(8_000.0..=192_000.0).contains(&rate) {
            return None;
        }
        let bits = if bits == 0 || bits > 64 {
            bytes_per_frame.saturating_mul(8).clamp(8, 64)
        } else {
            bits
        };
        Some(GuestAudioFormat {
            rate,
            float: flags & 0x1 != 0,
            signed: flags & 0x4 != 0 || flags & 0x1 != 0,
            bits,
            channels: channels.clamp(1, 8),
            noninterleaved: flags & 0x20 != 0,
        })
    }
}

/// Decode `frames` frames of guest PCM into interleaved stereo s16 at the
/// source rate. `src1` carries the second channel when the engine renders
/// non-interleaved. Unknown layouts decode as silence rather than garbage.
pub(crate) fn decode_pcm_frames(
    src0: &[u8],
    src1: Option<&[u8]>,
    frames: usize,
    fmt: &GuestAudioFormat,
) -> Vec<i16> {
    let mut out = vec![0i16; frames * 2];
    let ch = fmt.channels.max(1) as usize;
    let bps = fmt.bytes_per_sample();
    let interleaved = !fmt.noninterleaved;
    for f in 0..frames {
        for c in 0..2usize {
            let sample = if interleaved {
                let idx = (f * ch + c.min(ch - 1)) * bps;
                read_sample(src0, idx, fmt)
            } else {
                let buf = if c == 0 { src0 } else { src1.unwrap_or(src0) };
                read_sample(buf, f * bps, fmt)
            };
            out[f * 2 + c] = sample;
        }
    }
    out
}

fn read_sample(buf: &[u8], byte: usize, fmt: &GuestAudioFormat) -> i16 {
    let bps = fmt.bytes_per_sample();
    if byte + bps > buf.len() {
        return 0;
    }
    let raw = &buf[byte..byte + bps];
    if fmt.float {
        let v = match bps {
            4 => f32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as f64,
            8 => f64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]),
            _ => 0.0,
        };
        (v.clamp(-1.0, 1.0) * 32767.0) as i16
    } else {
        match (bps, fmt.signed) {
            (2, true) => i16::from_le_bytes([raw[0], raw[1]]),
            (2, false) => u16::from_le_bytes([raw[0], raw[1]]) as i16,
            (4, true) => (i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) >> 16) as i16,
            (1, true) => ((raw[0] as i8 as i32) << 8) as i16,
            (1, false) => ((raw[0] as i32) << 8) as i16,
            _ => 0,
        }
    }
}

/// Linear-resample interleaved stereo s16 from `src_rate` to 44.1 kHz.
/// A no-op copy at the target rate; one frame in stays >= one frame out.
pub(crate) fn resample_stereo_s16(input: &[i16], src_rate: f64) -> Vec<i16> {
    const OUT_RATE: f64 = 44_100.0;
    let frames_in = input.len() / 2;
    if frames_in == 0 {
        return Vec::new();
    }
    if (src_rate - OUT_RATE).abs() < 1.0 || src_rate <= 0.0 {
        return input.to_vec();
    }
    let ratio = src_rate / OUT_RATE;
    let frames_out = ((frames_in as f64 / ratio).floor() as usize).max(1);
    let mut out = vec![0i16; frames_out * 2];
    for of in 0..frames_out {
        let pos = of as f64 * ratio;
        let i0 = (pos.floor() as usize).min(frames_in - 1);
        let i1 = (i0 + 1).min(frames_in - 1);
        let t = (pos - i0 as f64) as f32;
        for c in 0..2 {
            let a = input[i0 * 2 + c] as f32;
            let b = input[i1 * 2 + c] as f32;
            out[of * 2 + c] = (a + (b - a) * t) as i16;
        }
    }
    out
}

/// Column-major perspective matrix for `gluPerspective`.
#[allow(dead_code)]
pub(crate) fn perspective_matrix(fovy_deg: f32, aspect: f32, near: f32, far: f32) -> [f32; 16] {
    let f = 1.0 / (fovy_deg.to_radians() / 2.0).tan();
    let mut m = [0.0f32; 16];
    m[0] = f / aspect;
    m[5] = f;
    m[10] = (far + near) / (near - far);
    m[11] = -1.0;
    m[14] = (2.0 * far * near) / (near - far);
    m
}

/// Column-major orthographic matrix for `gluOrtho2D` / `glOrthof`.
#[allow(dead_code)]
pub(crate) fn ortho_matrix(l: f32, r: f32, b: f32, t: f32, n: f32, f: f32) -> [f32; 16] {
    let mut m = [0.0f32; 16];
    m[0] = 2.0 / (r - l);
    m[5] = 2.0 / (t - b);
    m[10] = -2.0 / (f - n);
    m[12] = -(r + l) / (r - l);
    m[13] = -(t + b) / (t - b);
    m[14] = -(f + n) / (f - n);
    m[15] = 1.0;
    m
}

/// Column-major view matrix for `gluLookAt`.
#[allow(dead_code)]
pub(crate) fn look_at_matrix(eye: [f32; 3], center: [f32; 3], up: [f32; 3]) -> [f32; 16] {
    let sub = |a: [f32; 3], b: [f32; 3]| [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
    let norm = |a: [f32; 3]| {
        let l = (a[0] * a[0] + a[1] * a[1] + a[2] * a[2]).sqrt();
        if l > 0.0 {
            [a[0] / l, a[1] / l, a[2] / l]
        } else {
            a
        }
    };
    let cross = |a: [f32; 3], b: [f32; 3]| {
        [
            a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0],
        ]
    };
    let f = norm(sub(center, eye));
    let s = norm(cross(f, up));
    let u = cross(s, f);
    let mut m = [0.0f32; 16];
    m[0] = s[0];
    m[4] = s[1];
    m[8] = s[2];
    m[1] = u[0];
    m[5] = u[1];
    m[9] = u[2];
    m[2] = -f[0];
    m[6] = -f[1];
    m[10] = -f[2];
    m[12] = -(s[0] * eye[0] + s[1] * eye[1] + s[2] * eye[2]);
    m[13] = -(u[0] * eye[0] + u[1] * eye[1] + u[2] * eye[2]);
    m[14] = f[0] * eye[0] + f[1] * eye[1] + f[2] * eye[2];
    m[15] = 1.0;
    m
}

impl DisplayBuffer {
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width * height * 4) as usize;
        Self {
            width,
            height,
            rgba: vec![0u8; len],
            frame_number: 0,
            fps: 0.0,
            draw_calls: 0,
            pending_draw_calls: 0,
            explicit_present: false,
            hle_calls: 0,
            backend_name: "Metal -> Vulkan 1.1".to_string(),
            vk_device_name: "Vulkan Hardware Bridge".to_string(),
            status_line: "Initializing...".to_string(),
            touches: VecDeque::new(),
            audio_commands: VecDeque::new(),
            keyboard_commands: VecDeque::new(),
            keyboard_text: VecDeque::new(),
        }
    }

    pub fn reset_frame_stats(&mut self) {
        self.frame_number = 1;
        self.fps = 0.0;
        self.draw_calls = 0;
        self.pending_draw_calls = 0;
        self.explicit_present = false;
    }

    fn record_draw(&mut self) {
        self.pending_draw_calls += 1;
    }

    fn finish_frame(&mut self) {
        self.frame_number += 1;
        self.draw_calls = std::mem::take(&mut self.pending_draw_calls);
    }

    fn present_frame(&mut self) {
        self.explicit_present = true;
        self.finish_frame();
    }

    #[cfg(target_os = "android")]
    pub(super) fn publish_gles(
        &mut self,
        width: u32,
        height: u32,
        pixels: &mut Vec<u8>,
        draws: u64,
    ) {
        self.width = width;
        self.height = height;
        std::mem::swap(&mut self.rgba, pixels);
        self.pending_draw_calls = draws;
        self.present_frame();
        if self.backend_name != "OpenGL ES (Android)" {
            self.backend_name = "OpenGL ES (Android)".to_owned();
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        // 4096: tall modern panels exceed 2048 (iPhone 18 Pro Max = 2868px
        // native height) and used to be silently clamped.
        let w = width.clamp(64, 4096);
        let h = height.clamp(64, 4096);
        if self.width != w || self.height != h || self.rgba.len() != (w * h * 4) as usize {
            self.width = w;
            self.height = h;
            self.rgba.resize((w * h * 4) as usize, 0);
        }
    }

    pub fn clear(&mut self, r: u8, g: u8, b: u8, a: u8) {
        for px in self.rgba.chunks_exact_mut(4) {
            px[0] = r;
            px[1] = g;
            px[2] = b;
            px[3] = a;
        }
    }

    /// Native (ARM NEON where available) fill of one contiguous span.
    /// Falls back to the scalar loop when the optional C helper did not
    /// build (no C compiler in the toolchain).
    #[inline]
    fn native_span(dst: &mut [u8], count: usize, px: u32) {
        #[cfg(i2d64_fastmem_c)]
        unsafe {
            crate::fastmem::i2d64_fill_rgba_span(dst.as_mut_ptr(), count, px);
        }
        #[cfg(not(i2d64_fastmem_c))]
        for i in 0..count {
            dst[i * 4..i * 4 + 4].copy_from_slice(&px.to_le_bytes());
        }
    }

    pub fn fill_rect(&mut self, x0: i32, y0: i32, rw: i32, rh: i32, color: [u8; 4]) {
        let w = self.width as i32;
        let h = self.height as i32;
        let sx = x0.clamp(0, w);
        let sy = y0.clamp(0, h);
        let ex = (x0 + rw).clamp(0, w);
        let ey = (y0 + rh).clamp(0, h);
        let alpha = color[3] as u32;
        if alpha == 0 {
            return;
        }
        if alpha == 255 {
            let px = u32::from_le_bytes(color);
            for y in sy..ey {
                let idx = ((y * w + sx) as usize) * 4;
                let count = (ex - sx) as usize;
                Self::native_span(&mut self.rgba[idx..], count, px);
            }
            return;
        }
        for y in sy..ey {
            let row = (y * w) as usize;
            for x in sx..ex {
                let idx = (row + x as usize) * 4;
                if alpha == 255 {
                    self.rgba[idx..idx + 4].copy_from_slice(&color);
                } else {
                    let inv = 255 - alpha;
                    self.rgba[idx] =
                        ((color[0] as u32 * alpha + self.rgba[idx] as u32 * inv) / 255) as u8;
                    self.rgba[idx + 1] =
                        ((color[1] as u32 * alpha + self.rgba[idx + 1] as u32 * inv) / 255) as u8;
                    self.rgba[idx + 2] =
                        ((color[2] as u32 * alpha + self.rgba[idx + 2] as u32 * inv) / 255) as u8;
                    self.rgba[idx + 3] = 255;
                }
            }
        }
    }

    /// Blit an RGBA image onto the framebuffer at `(dst_x, dst_y)` with size `(dst_w, dst_h)`.
    pub fn blit_rgba(
        &mut self,
        src: &[u8],
        src_w: u32,
        src_h: u32,
        dst_x: i32,
        dst_y: i32,
        dst_w: i32,
        dst_h: i32,
    ) {
        if src_w == 0 || src_h == 0 || dst_w <= 0 || dst_h <= 0 {
            return;
        }
        if src.len() < (src_w * src_h * 4) as usize {
            return;
        }
        let fb_w = self.width as i32;
        let fb_h = self.height as i32;
        for dy in 0..dst_h {
            let py = dst_y + dy;
            if py < 0 || py >= fb_h {
                continue;
            }
            let sy = ((dy as u64 * src_h as u64) / dst_h as u64) as u32;
            for dx in 0..dst_w {
                let px = dst_x + dx;
                if px < 0 || px >= fb_w {
                    continue;
                }
                let sx = ((dx as u64 * src_w as u64) / dst_w as u64) as u32;
                let s_idx = ((sy * src_w + sx) * 4) as usize;
                let d_idx = ((py * fb_w + px) * 4) as usize;
                let sa = src[s_idx + 3] as u32;
                if sa == 255 {
                    self.rgba[d_idx..d_idx + 4].copy_from_slice(&src[s_idx..s_idx + 4]);
                } else if sa > 0 {
                    let inv = 255 - sa;
                    self.rgba[d_idx] =
                        ((src[s_idx] as u32 * sa + self.rgba[d_idx] as u32 * inv) / 255) as u8;
                    self.rgba[d_idx + 1] = ((src[s_idx + 1] as u32 * sa
                        + self.rgba[d_idx + 1] as u32 * inv)
                        / 255) as u8;
                    self.rgba[d_idx + 2] = ((src[s_idx + 2] as u32 * sa
                        + self.rgba[d_idx + 2] as u32 * inv)
                        / 255) as u8;
                    self.rgba[d_idx + 3] = 255;
                }
            }
        }
    }

    /// Tiny built-in 5x7 bitmap font renderer so UILabels, UIButtons, and HUD
    /// overlays render sharp text directly into the guest framebuffer.
    pub fn draw_text(&mut self, mut x: i32, y: i32, text: &str, scale: i32, color: [u8; 4]) {
        let s = scale.max(1);
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 != 0 {
                        self.fill_rect(x + col * s, y + (row as i32) * s, s, s, color);
                    }
                }
            }
            x += 6 * s;
        }
    }

    /// Rasterize a 2D/3D triangle where each vertex is `[px, py, u, v, r, g, b, a]`.
    pub fn draw_textured_triangle(
        &mut self,
        v0: [f32; 8],
        v1: [f32; 8],
        v2: [f32; 8],
        tex: Option<&GuestTexture>,
    ) {
        let fb_w = self.width as i32;
        let fb_h = self.height as i32;
        if fb_w <= 0 || fb_h <= 0 {
            return;
        }
        if !v0[0].is_finite()
            || !v0[1].is_finite()
            || !v1[0].is_finite()
            || !v1[1].is_finite()
            || !v2[0].is_finite()
            || !v2[1].is_finite()
        {
            return;
        }
        let min_x = (v0[0].min(v1[0]).min(v2[0]).floor() as i32).clamp(0, fb_w - 1);
        let max_x = (v0[0].max(v1[0]).max(v2[0]).ceil() as i32).clamp(0, fb_w - 1);
        let min_y = (v0[1].min(v1[1]).min(v2[1]).floor() as i32).clamp(0, fb_h - 1);
        let max_y = (v0[1].max(v1[1]).max(v2[1]).ceil() as i32).clamp(0, fb_h - 1);
        if min_x > max_x || min_y > max_y {
            return;
        }
        let denom = (v1[1] - v2[1]) * (v0[0] - v2[0]) + (v2[0] - v1[0]) * (v0[1] - v2[1]);
        if denom.abs() < 1e-4 {
            return;
        }
        let inv_denom = 1.0 / denom;
        for py in min_y..=max_y {
            let fy = py as f32 + 0.5;
            let row_off = (py * fb_w) as usize;
            for px in min_x..=max_x {
                let fx = px as f32 + 0.5;
                let w0 =
                    ((v1[1] - v2[1]) * (fx - v2[0]) + (v2[0] - v1[0]) * (fy - v2[1])) * inv_denom;
                let w1 =
                    ((v2[1] - v0[1]) * (fx - v2[0]) + (v0[0] - v2[0]) * (fy - v2[1])) * inv_denom;
                let w2 = 1.0 - w0 - w1;
                if w0 < -0.001 || w1 < -0.001 || w2 < -0.001 {
                    continue;
                }
                let mut r = (w0 * v0[4] + w1 * v1[4] + w2 * v2[4]).clamp(0.0, 255.0) as u32;
                let mut g = (w0 * v0[5] + w1 * v1[5] + w2 * v2[5]).clamp(0.0, 255.0) as u32;
                let mut b = (w0 * v0[6] + w1 * v1[6] + w2 * v2[6]).clamp(0.0, 255.0) as u32;
                let mut a = (w0 * v0[7] + w1 * v1[7] + w2 * v2[7]).clamp(0.0, 255.0) as u32;
                if let Some(t) = tex {
                    if t.width > 0
                        && t.height > 0
                        && t.rgba.len() >= (t.width * t.height * 4) as usize
                    {
                        let u = (w0 * v0[2] + w1 * v1[2] + w2 * v2[2]).rem_euclid(1.0);
                        let v = (w0 * v0[3] + w1 * v1[3] + w2 * v2[3]).rem_euclid(1.0);
                        let tx = ((u * t.width as f32) as u32).min(t.width - 1);
                        let ty = ((v * t.height as f32) as u32).min(t.height - 1);
                        let s_idx = ((ty * t.width + tx) * 4) as usize;
                        r = (r * (t.rgba[s_idx] as u32)) / 255;
                        g = (g * (t.rgba[s_idx + 1] as u32)) / 255;
                        b = (b * (t.rgba[s_idx + 2] as u32)) / 255;
                        a = (a * (t.rgba[s_idx + 3] as u32)) / 255;
                    }
                }
                if a == 0 {
                    continue;
                }
                let d_idx = (row_off + px as usize) * 4;
                if a >= 255 {
                    self.rgba[d_idx] = r as u8;
                    self.rgba[d_idx + 1] = g as u8;
                    self.rgba[d_idx + 2] = b as u8;
                    self.rgba[d_idx + 3] = 255;
                } else {
                    let inv = 255 - a;
                    self.rgba[d_idx] = ((r * a + (self.rgba[d_idx] as u32) * inv) / 255) as u8;
                    self.rgba[d_idx + 1] =
                        ((g * a + (self.rgba[d_idx + 1] as u32) * inv) / 255) as u8;
                    self.rgba[d_idx + 2] =
                        ((b * a + (self.rgba[d_idx + 2] as u32) * inv) / 255) as u8;
                    self.rgba[d_idx + 3] = 255;
                }
            }
        }
    }
}

static DISPLAY_BUFFER: OnceLock<Mutex<DisplayBuffer>> = OnceLock::new();

pub fn display_buffer() -> &'static Mutex<DisplayBuffer> {
    DISPLAY_BUFFER.get_or_init(|| Mutex::new(DisplayBuffer::new(393, 852)))
}

/// Guest-rendered PCM ring (interleaved stereo s16 @ 44.1 kHz), drained by
/// the Android AudioTrack thread. Deliberately a SEPARATE mutex from the
/// display buffer: sharing that lock made every audio push a `try_lock`
/// that silently dropped whole batches whenever frame compositing held the
/// lock - the "no game ever makes a sound" bug. Audio now never competes
/// with frames and never drops samples (cap still bounds latency).
static AUDIO_RING: OnceLock<Mutex<VecDeque<i16>>> = OnceLock::new();

pub(crate) fn audio_ring() -> &'static Mutex<VecDeque<i16>> {
    AUDIO_RING.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Push mixed PCM into the delivery ring, honoring the 0.5 s cap (44100
/// samples/s * 2 ch / 2 = ~22k frames; 44100 samples matches the historic
/// cap). Blocking lock - a contended frame lock must never drop audio.
pub(crate) fn push_audio_samples(samples: &[i16]) {
    const RING_CAP: usize = 44_100;
    let Ok(mut ring) = audio_ring().lock() else {
        return;
    };
    for &s in samples {
        if ring.len() + 1 > RING_CAP {
            break;
        }
        ring.push_back(s);
    }
}

// ---------------------------------------------------------------------------
// Dynamic Vulkan Bridge (`libvulkan.so`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VulkanBridgeInfo {
    pub available: bool,
    pub gpu_name: String,
    pub api_version: u32,
}

static VK_PROBE_CACHE: OnceLock<VulkanBridgeInfo> = OnceLock::new();

impl VulkanBridgeInfo {
    /// Safely probe the Android/Linux Vulkan loader (`libvulkan.so` / `libvulkan.so.1`)
    /// and verify entry-point availability without creating/destroying a transient
    /// VkInstance on the UI thread (which can conflict with Android HWUI skiavk
    /// or vendor implicit Vulkan layers).
    pub fn probe() -> Self {
        VK_PROBE_CACHE
            .get_or_init(|| unsafe {
                let mut handle =
                    libc::dlopen(b"libvulkan.so\0".as_ptr() as *const _, libc::RTLD_NOW);
                if handle.is_null() {
                    handle = libc::dlopen(b"libvulkan.so.1\0".as_ptr() as *const _, libc::RTLD_NOW);
                }
                if handle.is_null() {
                    return Self {
                        available: false,
                        gpu_name: "Software Metal Rasterizer".to_string(),
                        api_version: 0,
                    };
                }

                let create_sym = libc::dlsym(handle, b"vkCreateInstance\0".as_ptr() as *const _);
                let enum_sym =
                    libc::dlsym(handle, b"vkEnumeratePhysicalDevices\0".as_ptr() as *const _);
                let dev_sym = libc::dlsym(handle, b"vkCreateDevice\0".as_ptr() as *const _);
                let queue_sym = libc::dlsym(handle, b"vkQueueSubmit\0".as_ptr() as *const _);

                if create_sym.is_null()
                    || enum_sym.is_null()
                    || dev_sym.is_null()
                    || queue_sym.is_null()
                {
                    return Self {
                        available: true,
                        gpu_name: "Android Vulkan Loader".to_string(),
                        api_version: 0x0040_1000,
                    };
                }

                let ver_sym =
                    libc::dlsym(handle, b"vkEnumerateInstanceVersion\0".as_ptr() as *const _);
                let api_ver: u32 = if !ver_sym.is_null() {
                    0x0040_1000
                } else {
                    0x0040_0000
                };
                Self {
                    available: true,
                    gpu_name: "Android Vulkan 1.1 Hardware Driver".to_string(),
                    api_version: api_ver,
                }
            })
            .clone()
    }
}

// ---------------------------------------------------------------------------
// Graphics / Metal / OpenGL ES / UIKit State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct GuestTexture {
    pub width: u32,
    pub height: u32,
    pub pixel_format: u64,
    pub rgba: Vec<u8>,
}

#[derive(Clone)]
pub struct DisplayLinkEntry {
    pub link_obj: GuestUSize,
    pub target: GuestUSize,
    pub selector: String,
    pub paused: bool,
}

#[derive(Clone)]
pub struct ViewNode {
    pub obj: GuestUSize,
    pub class_name: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub bg_color: [u8; 4],
    pub text: String,
    pub text_color: [u8; 4],
    pub image_tex: Option<GuestUSize>,
    pub subviews: Vec<GuestUSize>,
    pub hidden: bool,
    pub button_target: GuestUSize,
    pub button_action: String,
}

#[derive(Clone, Copy, Default)]
pub struct GlVertexAttrib {
    pub enabled: bool,
    pub size: i32,
    pub ty: u32,
    pub normalized: bool,
    pub stride: i32,
    pub ptr: GuestUSize,
    pub buffer: u32,
}

/// One AudioQueue output queue created by `AudioQueueNewOutput`.
#[derive(Clone)]
pub struct AudioQueueState {
    pub callback: GuestUSize,
    pub user_data: GuestUSize,
    /// Buffers currently enqueued by the guest, in order.
    pub enqueued: VecDeque<GuestUSize>,
    pub started: bool,
    /// PCM format declared at `AudioQueueNewOutput(inFormat, ...)`.
    pub format: GuestAudioFormat,
}

/// PCM uploaded to an OpenAL buffer with `alBufferData`.
#[derive(Clone)]
pub struct AlBufferData {
    pub rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

/// OpenAL source: attached / queued buffers plus play state and the
/// playback cursor the mixer advances each tick.
#[derive(Clone, Default)]
pub struct AlSourceState {
    pub buffer: u32,
    pub queue: Vec<u32>,
    pub playing: bool,
    pub looping: bool,
    /// Playback position in source frames of the current buffer.
    pub offset_frames: usize,
    /// AL_GAIN (0 is treated as 1.0 for sources that never set it).
    pub gain: f32,
    /// AL_PITCH (rate multiplier; 0 is treated as 1.0).
    pub pitch: f32,
}

pub struct GraphicsState {
    pub vk_info: VulkanBridgeInfo,
    pub mtl_device: GuestUSize,
    pub mtl_queue: GuestUSize,
    pub main_screen: GuestUSize,
    pub current_device: GuestUSize,
    pub shared_app: GuestUSize,
    pub key_window: GuestUSize,
    pub app_delegate: GuestUSize,
    pub clear_color: [u8; 4],
    pub has_custom_clear: bool,
    pub draw_calls: u64,
    pub present_count: u64,
    pub textures: HashMap<GuestUSize, GuestTexture>,
    pub mtl_buffers: HashMap<GuestUSize, (GuestUSize, usize)>,
    pub display_links: Vec<DisplayLinkEntry>,
    /// Active `UIGraphicsBeginImageContext` target (0 = none).
    pub current_cg_context: GuestUSize,
    pub views: HashMap<GuestUSize, ViewNode>,
    pub mtk_views: Vec<GuestUSize>,
    pub gl_textures: HashMap<u32, GuestTexture>,
    pub next_gl_tex_id: u32,
    pub bound_gl_tex: u32,
    pub bound_mtl_tex: GuestUSize,
    pub bound_mtl_vbuf: GuestUSize,
    pub bound_mtl_vcount: usize,
    /// Per-index encoder bindings for the GPU shader path.
    pub bound_mtl_pso: GuestUSize,
    pub mtl_vbufs: Vec<(GuestUSize, u64)>,
    pub mtl_bytes_v: Vec<Vec<u8>>,
    pub mtl_bytes_f: Vec<Vec<u8>>,
    pub mtl_texs: Vec<GuestUSize>,
    /// Hidden GLES context backing Metal draws (key into android_gles).
    pub metal_ctx: GuestUSize,
    pub metal_fb: u32,
    pub metal_rb: u32,
    pub metal_frame_gpu: bool,
    gl_error: u32,
    pub splash_screens: Vec<GuestTexture>,
    pub splash_frames_elapsed: u32,
    pub gl_buffers: HashMap<u32, Vec<u8>>,
    pub gl_mapped_buffers: HashMap<u32, (GuestUSize, usize)>,
    pub bound_array_buffer: u32,
    pub bound_element_buffer: u32,
    pub gl_attribs: [GlVertexAttrib; 8],
    pub gl_pos_attrib: usize,
    pub gl_color_attrib: usize,
    pub gl_uv_attrib: usize,
    pub gl_mvp: [f32; 16],
    pub has_gl_mvp: bool,
    pub gl_uniform_color: [u8; 4],
    pub gl_attrib_names: HashMap<(u32, String), u32>,
    pub gl_next_uniform_loc: i32,
    pub current_eagl_ctx: GuestUSize,
    #[cfg(target_os = "android")]
    pub(super) android_gles: HashMap<GuestUSize, crate::android_gles::Context>,
    pub active_touches: HashMap<u32, GuestUSize>,
    pub audio_render_callbacks: Vec<(GuestUSize, GuestUSize)>,
    pub audio_io_buf: GuestUSize,
    /// AudioQueue output queues (pull-model: we call the guest callback to
    /// fill a buffer, then ship the PCM to the Android AudioTrack ring).
    pub audio_queues: HashMap<GuestUSize, AudioQueueState>,
    /// OpenAL buffer objects: raw PCM uploaded with `alBufferData`.
    pub al_buffers: HashMap<u32, AlBufferData>,
    /// OpenAL source objects.
    pub al_sources: HashMap<u32, AlSourceState>,
    /// Monotonic sample counter fed into `AudioTimeStamp`s.
    pub audio_sample_time: u64,
    /// Format the guest declared for AudioUnit render callbacks
    /// (`AudioUnitSetProperty` `kAudioUnitProperty_StreamFormat`).
    pub audio_out_format: GuestAudioFormat,
    /// Frames driven through `tick_audio_callbacks` (telemetry).
    pub audio_ticks: u64,
    /// Object that currently owns the soft keyboard (`becomeFirstResponder`).
    pub first_responder: GuestUSize,
    /// Text stored by emulated `UITextField`/`UITextView` instances.
    pub uitext_fields: HashMap<GuestUSize, String>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphicsState {
    pub fn new() -> Self {
        let vk_info = VulkanBridgeInfo::probe();
        if let Ok(mut fb) = display_buffer().lock() {
            fb.vk_device_name = vk_info.gpu_name.clone();
            fb.backend_name = if vk_info.available {
                format!("Metal -> Vulkan ({})", vk_info.gpu_name)
            } else {
                "Metal -> Software Framebuffer".to_string()
            };
        }
        Self {
            vk_info,
            mtl_device: 0,
            mtl_queue: 0,
            main_screen: 0,
            current_device: 0,
            shared_app: 0,
            key_window: 0,
            app_delegate: 0,
            clear_color: [0, 0, 0, 255],
            has_custom_clear: false,
            draw_calls: 0,
            present_count: 0,
            textures: HashMap::new(),
            mtl_buffers: HashMap::new(),
            display_links: Vec::new(),
            current_cg_context: 0,
            views: HashMap::new(),
            mtk_views: Vec::new(),
            gl_textures: HashMap::new(),
            next_gl_tex_id: 1,
            bound_gl_tex: 0,
            bound_mtl_tex: 0,
            bound_mtl_vbuf: 0,
            bound_mtl_vcount: 0,
            bound_mtl_pso: 0,
            mtl_vbufs: vec![(0, 0); 8],
            mtl_bytes_v: vec![Vec::new(); 8],
            mtl_bytes_f: vec![Vec::new(); 8],
            mtl_texs: vec![0; 8],
            metal_ctx: 0,
            metal_fb: 0,
            metal_rb: 0,
            metal_frame_gpu: false,
            gl_error: 0,
            splash_screens: Vec::new(),
            splash_frames_elapsed: 0,
            gl_buffers: HashMap::new(),
            gl_mapped_buffers: HashMap::new(),
            bound_array_buffer: 0,
            bound_element_buffer: 0,
            gl_attribs: [GlVertexAttrib::default(); 8],
            gl_pos_attrib: 0,
            gl_color_attrib: 1,
            gl_uv_attrib: 2,
            gl_mvp: [
                1.0, 0.0, 0.0, 0.0, // col 0
                0.0, 1.0, 0.0, 0.0, // col 1
                0.0, 0.0, 1.0, 0.0, // col 2
                0.0, 0.0, 0.0, 1.0, // col 3
            ],
            has_gl_mvp: false,
            gl_uniform_color: [255, 255, 255, 255],
            gl_attrib_names: HashMap::new(),
            gl_next_uniform_loc: 1,
            current_eagl_ctx: 0,
            #[cfg(target_os = "android")]
            android_gles: HashMap::new(),
            active_touches: HashMap::new(),
            audio_render_callbacks: Vec::new(),
            audio_io_buf: 0,
            audio_queues: HashMap::new(),
            al_buffers: HashMap::new(),
            al_sources: HashMap::new(),
            audio_sample_time: 0,
            audio_out_format: GuestAudioFormat::default(),
            audio_ticks: 0,
            first_responder: 0,
            uitext_fields: HashMap::new(),
        }
    }
}

static LAST_SPLASH_TEXTURE: OnceLock<Mutex<Option<GuestTexture>>> = OnceLock::new();
static BUNDLE_PREFERS_LANDSCAPE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn last_splash_texture() -> &'static Mutex<Option<GuestTexture>> {
    LAST_SPLASH_TEXTURE.get_or_init(|| Mutex::new(None))
}

/// Inspect `Info.plist` in `app_dir` to determine whether the app/game
/// is a landscape-oriented iOS game (`UIInterfaceOrientation` or
/// `UISupportedInterfaceOrientations`).
pub fn detect_bundle_landscape(app_dir: &std::path::Path) -> bool {
    let plist_path = app_dir.join("Info.plist");
    if let Ok(bytes) = std::fs::read(&plist_path) {
        if let Ok(plist) = i2d64_ipa::plist::parse(&bytes) {
            if let Some(orient) = plist.get("UIInterfaceOrientation").and_then(|v| v.as_str()) {
                if orient.contains("Landscape") {
                    return true;
                }
            }
            for key in [
                "UISupportedInterfaceOrientations",
                "UISupportedInterfaceOrientations~iphone",
                "UISupportedInterfaceOrientations~ipad",
            ] {
                if let Some(arr) = plist.get(key).and_then(|v| v.as_array()) {
                    let mut has_landscape = false;
                    let mut has_portrait = false;
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            if s.contains("Landscape") {
                                has_landscape = true;
                            }
                            if s == "UIInterfaceOrientationPortrait"
                                || s == "UIInterfaceOrientationPortraitUpsideDown"
                            {
                                has_portrait = true;
                            }
                        }
                    }
                    if has_landscape && !has_portrait {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn rotate_rgba_90_cw(rgba: &[u8], w: u32, h: u32) -> (u32, u32, Vec<u8>) {
    let nw = h;
    let nh = w;
    let mut out = vec![0u8; (nw * nh * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let src_idx = ((y * w + x) * 4) as usize;
            let dst_x = h - 1 - y;
            let dst_y = x;
            let dst_idx = ((dst_y * nw + dst_x) * 4) as usize;
            if src_idx + 4 <= rgba.len() && dst_idx + 4 <= out.len() {
                out[dst_idx..dst_idx + 4].copy_from_slice(&rgba[src_idx..src_idx + 4]);
            }
        }
    }
    (nw, nh, out)
}

/// Blit a splash texture onto `fb`, rotating 90 degrees or aspect-fitting
/// when the splash image orientation differs from the current framebuffer orientation.
pub fn blit_splash_to_fb(fb: &mut DisplayBuffer, splash: &GuestTexture) {
    let fw = fb.width as i32;
    let fh = fb.height as i32;
    fb.clear(0, 0, 0, 255);
    if splash.width == 0 || splash.height == 0 || fw <= 0 || fh <= 0 {
        return;
    }
    // Icon-only launch screen (pixel_format == 71): center the square icon on the canvas.
    if splash.pixel_format == 71 {
        let icon_size = (fw.min(fh) / 3).clamp(96, 180);
        let dx = (fw - icon_size) / 2;
        let dy = (fh - icon_size) / 2;
        fb.blit_rgba(
            &splash.rgba,
            splash.width,
            splash.height,
            dx,
            dy,
            icon_size,
            icon_size,
        );
        return;
    }
    let fb_landscape = fw > fh;
    let splash_landscape = splash.width > splash.height;
    if fb_landscape == splash_landscape {
        fb.blit_rgba(&splash.rgba, splash.width, splash.height, 0, 0, fw, fh);
    } else {
        // Aspect-fit centered on the rotated screen so the splash rotates cleanly with the user's device.
        let scale_x = fw as f32 / splash.width as f32;
        let scale_y = fh as f32 / splash.height as f32;
        let scale = scale_x.min(scale_y);
        let dw = ((splash.width as f32 * scale).round() as i32).max(1);
        let dh = ((splash.height as f32 * scale).round() as i32).max(1);
        let dx = (fw - dw) / 2;
        let dy = (fh - dh) / 2;
        fb.blit_rgba(&splash.rgba, splash.width, splash.height, dx, dy, dw, dh);
    }
}

/// Synchronize the shared `DisplayBuffer` orientation with the host surface
/// (`host_w x host_h`), and re-blit the splashscreen if it is currently displayed.
pub fn sync_host_orientation(host_w: u32, host_h: u32) {
    if host_w == 0 || host_h == 0 {
        return;
    }
    let prefers_landscape = BUNDLE_PREFERS_LANDSCAPE.load(Ordering::Relaxed);
    let target_landscape = if prefers_landscape {
        true
    } else {
        host_w > host_h
    };
    if let Ok(mut fb) = display_buffer().lock() {
        let fb_landscape = fb.width > fb.height;
        if target_landscape != fb_landscape {
            let (new_w, new_h) = (fb.height, fb.width);
            fb.resize(new_w, new_h);
            if let Ok(guard) = last_splash_texture().lock() {
                if let Some(ref splash) = *guard {
                    blit_splash_to_fb(&mut fb, splash);
                }
            }
            fb.frame_number = fb.frame_number.wrapping_add(1).max(1);
        }
    }
}

/// Discover up to 2 splash screens from the `.app` bundle (`Default*.png`,
/// `LaunchImage*.png`, `Splash*.png`, or centered app icon fallback) and
/// immediately blit the first splash screen to `display_buffer()`.
pub fn preload_bundle_splash_screens(app_dir: &std::path::Path) -> Vec<GuestTexture> {
    let is_landscape_app = detect_bundle_landscape(app_dir);
    BUNDLE_PREFERS_LANDSCAPE.store(is_landscape_app, Ordering::SeqCst);
    if is_landscape_app {
        if let Ok(mut fb) = display_buffer().lock() {
            let w = fb.width.max(fb.height);
            let h = fb.width.min(fb.height);
            if fb.width != w || fb.height != h {
                fb.resize(w, h);
            }
        }
    }

    let mut splash_candidates: Vec<std::path::PathBuf> = Vec::new();
    let mut icon_candidates: Vec<std::path::PathBuf> = Vec::new();

    if let Ok(rd) = std::fs::read_dir(app_dir) {
        let mut entries: Vec<std::path::PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        entries.sort_by(|a, b| {
            let an = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let bn = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let a_hi = an.contains("@3x") || an.contains("@2x") || an.contains("568h");
            let b_hi = bn.contains("@3x") || bn.contains("@2x") || bn.contains("568h");
            b_hi.cmp(&a_hi).then_with(|| an.cmp(bn))
        });

        for path in entries {
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            let is_img =
                lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".jpeg");
            if !is_img {
                continue;
            }
            if lower.starts_with("default")
                || lower.starts_with("launchimage")
                || lower.starts_with("launchscreen")
                || lower.starts_with("splash")
                || lower.contains("launch")
                || lower.contains("splash")
            {
                splash_candidates.push(path);
            } else if lower.contains("icon") {
                icon_candidates.push(path);
            }
        }
    }

    let mut splashes: Vec<GuestTexture> = Vec::new();
    let mut seen_signatures: Vec<(u32, u32, u8, u8)> = Vec::new();

    for path in splash_candidates {
        if splashes.len() >= 2 {
            break;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let decoded = i2d64_ipa::png::decode(&bytes).or_else(|_| {
            i2d64_ipa::jpeg::decode(&bytes).map_err(|_| i2d64_ipa::png::PngError::NotPng)
        });
        if let Ok(img) = decoded {
            if img.width < 64 || img.height < 64 || img.rgba.len() < 16 {
                continue;
            }
            let mid = (img.rgba.len() / 2) & !3;
            let sig = (
                img.width,
                img.height,
                img.rgba[0],
                img.rgba.get(mid).copied().unwrap_or(0),
            );
            if seen_signatures.contains(&sig) {
                continue;
            }
            seen_signatures.push(sig);
            let (w, h, rgba) = if is_landscape_app && img.width < img.height {
                rotate_rgba_90_cw(&img.rgba, img.width, img.height)
            } else {
                (img.width, img.height, img.rgba)
            };
            splashes.push(GuestTexture {
                width: w,
                height: h,
                pixel_format: 70,
                rgba,
            });
        }
    }

    // If the bundle had no explicit Default/LaunchImage/Splash files, store the raw
    // app icon texture (pixel_format = 71) so `blit_splash_to_fb` centers it cleanly
    // in both portrait and landscape orientations.
    if splashes.is_empty() {
        for path in icon_candidates {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let decoded = i2d64_ipa::png::decode(&bytes).or_else(|_| {
                i2d64_ipa::jpeg::decode(&bytes).map_err(|_| i2d64_ipa::png::PngError::NotPng)
            });
            if let Ok(icon) = decoded {
                splashes.push(GuestTexture {
                    width: icon.width,
                    height: icon.height,
                    pixel_format: 71,
                    rgba: icon.rgba,
                });
                break;
            }
        }
    }

    if let Some(first) = splashes.first() {
        if let Ok(mut guard) = last_splash_texture().lock() {
            *guard = Some(first.clone());
        }
        if let Ok(mut fb) = display_buffer().lock() {
            blit_splash_to_fb(&mut fb, first);
            fb.frame_number = fb.frame_number.wrapping_add(1).max(1);
        }
    }

    splashes
}

// ---------------------------------------------------------------------------
// Metal -> Vulkan Bridge HLE (`Metal.framework` & `MetalKit.framework`)
// ---------------------------------------------------------------------------

pub fn s_MTLCreateSystemDefaultDevice(env: &mut Environment, regs: &mut Regs) {
    let dev = crate::state(env).graphics.mtl_device;
    log_info!(
        "MTLCreateSystemDefaultDevice -> {:#x} (Vulkan bridge: {})",
        dev,
        crate::state(env).graphics.vk_info.gpu_name
    );
    regs.set_ret_int(dev);
}

pub fn s_MTLCopyAllDevices(env: &mut Environment, regs: &mut Regs) {
    let dev = crate::state(env).graphics.mtl_device;
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val.push(dev);
    }
    regs.set_ret_int(arr);
}

fn hm_mtldevice_name(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let name = format!(
        "Apple A17 Pro GPU (Vulkan: {})",
        crate::state(env).graphics.vk_info.gpu_name
    );
    let ns = crate::state(env).objc.alloc_nsstring(&name);
    regs.set_ret_int(ns);
}

fn hm_mtldevice_true(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(1);
}

/// `...error:`-family setters: return YES AND clear the `NSError **`
/// out-param. An engine that leaves the error slot as stack garbage and
/// checks `if (error)` concludes audio setup failed and goes silent.
fn hm_true_err_x3(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let err_out = regs.x[3];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    regs.set_ret_int(1);
}

fn hm_true_err_x4(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let err_out = regs.x[4];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    regs.set_ret_int(1);
}

/// `AudioUnitRender(inUnit, ioActionFlags, inTimeStamp, inBusNumber,
/// inNumberFrames, ioData)` - the PULL topology: engines driving the unit
/// from their own thread read mixed PCM out of `ioData`. Previously a
/// no-op, so every pull-style engine saw empty buffers and went silent.
/// Fill with silence first, then let registered render callbacks write.
pub fn s_AudioUnitRender(env: &mut Environment, regs: &mut Regs) {
    log_once!("audio: AudioUnitRender pull mode");
    let flags_ptr = regs.arg_int(1);
    let ts_ptr = regs.arg_int(2);
    let bus = regs.arg_int(3);
    let frames = regs.arg_int(4);
    let io_data = regs.arg_int(5);
    if frames == 0 || frames > 8192 || io_data < 0x1000 {
        regs.set_ret_int(0);
        return;
    }
    // AudioBufferList: u32 mNumberBuffers @0 (pad 4), then AudioBuffer
    // {u32 channels, u32 bytes, u8* data} at 8 + i*16.
    unsafe {
        let num = guest_read_u32(io_data).min(8) as u64;
        for i in 0..num {
            let base = io_data + 8 + i * 16;
            let bytes = guest_read_u32(base + 4) as usize;
            let data = guest_read_u64(base + 8);
            if data >= 0x10000 && bytes > 0 {
                crate::guest_zero(data, bytes.min(1 << 20));
            }
        }
    }
    let callbacks = crate::state(env).graphics.audio_render_callbacks.clone();
    for (proc_ptr, ref_con) in callbacks {
        if proc_ptr >= 0x10000 {
            let mut r = Regs::new();
            r.x[0] = ref_con;
            r.x[1] = flags_ptr;
            r.x[2] = ts_ptr;
            r.x[3] = bus;
            r.x[4] = frames;
            r.x[5] = io_data;
            let stack_top = env.threads.current_stack_top();
            let _ = i2d64_core::abi::call_guest_function(env, proc_ptr, &mut r, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

/// First-use probe so device logs show the guest's audio session setup.
fn s_AudioSessionSetProperty(_env: &mut Environment, regs: &mut Regs) {
    log_once!(
        "audio: AudioSessionSetProperty id {:#x}",
        regs.arg_int(0) as u32
    );
    regs.set_ret_int(0);
}

fn hm_mtldevice_false(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

fn hm_mtldevice_max_threads(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // MTLSize { width=1024, height=1024, depth=64 } in x0, x1, x2
    regs.x[0] = 1024;
    regs.x[1] = 1024;
    regs.x[2] = 64;
}

fn hm_mtldevice_working_set(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_int(4 * 1024 * 1024 * 1024);
}

fn hm_mtldevice_new_queue(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let q = crate::state(env).graphics.mtl_queue;
    regs.set_ret_int(q);
}

fn hm_mtldevice_new_buffer_len(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let len = (regs.x[2] as usize).clamp(16, 256 * 1024 * 1024);
    let buf_obj = crate::state(env).objc.alloc_object("MTLBuffer");
    let raw_mem = guest_malloc(len as GuestUSize).to_bits();
    if raw_mem != 0 {
        unsafe { crate::guest_zero(raw_mem, len) };
    }
    crate::state(env)
        .graphics
        .mtl_buffers
        .insert(buf_obj, (raw_mem, len));
    regs.set_ret_int(buf_obj);
}

fn hm_mtldevice_new_buffer_bytes(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let src_ptr = regs.x[2];
    let len = (regs.x[3] as usize).clamp(16, 256 * 1024 * 1024);
    let buf_obj = crate::state(env).objc.alloc_object("MTLBuffer");
    let raw_mem = guest_malloc(len as GuestUSize).to_bits();
    if raw_mem != 0 && src_ptr != 0 {
        unsafe {
            let data = crate::guest_read(src_ptr, len);
            crate::guest_write(raw_mem, &data);
        }
    }
    crate::state(env)
        .graphics
        .mtl_buffers
        .insert(buf_obj, (raw_mem, len));
    regs.set_ret_int(buf_obj);
}

fn hm_mtlbuffer_contents(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let ptr = crate::state(env)
        .graphics
        .mtl_buffers
        .get(&recv)
        .map(|&(p, _)| p)
        .unwrap_or(0);
    regs.set_ret_int(ptr);
}

fn hm_mtlbuffer_length(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let len = crate::state(env)
        .graphics
        .mtl_buffers
        .get(&recv)
        .map(|&(_, l)| l as u64)
        .unwrap_or(0);
    regs.set_ret_int(len);
}

fn hm_mtltexdesc_2d(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let fmt = regs.x[2];
    let w = regs.x[3].clamp(1, 4096);
    let h = regs.x[4].clamp(1, 4096);
    let desc = crate::state(env).objc.alloc_object("MTLTextureDescriptor");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&desc) {
        o.props.insert("pixelFormat".to_string(), fmt);
        o.props.insert("width".to_string(), w);
        o.props.insert("height".to_string(), h);
    }
    regs.set_ret_int(desc);
}

fn hm_mtldevice_new_texture(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let desc = regs.x[2];
    let (w, h, fmt) = crate::state(env)
        .objc
        .objects
        .get(&desc)
        .map(|o| {
            let w = o.props.get("width").copied().unwrap_or(256) as u32;
            let h = o.props.get("height").copied().unwrap_or(256) as u32;
            let fmt = o.props.get("pixelFormat").copied().unwrap_or(80); // BGRA8Unorm = 80
            (w.clamp(1, 2048), h.clamp(1, 2048), fmt)
        })
        .unwrap_or((256, 256, 80));
    let tex = crate::state(env).objc.alloc_object("MTLTexture");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&tex) {
        o.props.insert("width".to_string(), w as u64);
        o.props.insert("height".to_string(), h as u64);
        o.props.insert("pixelFormat".to_string(), fmt);
    }
    crate::state(env).graphics.textures.insert(
        tex,
        GuestTexture {
            width: w,
            height: h,
            pixel_format: fmt,
            rgba: vec![0u8; (w * h * 4) as usize],
        },
    );
    regs.set_ret_int(tex);
}

fn hm_mtltexture_replace(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    // replaceRegion:mipmapLevel:withBytes:bytesPerRow:
    // On ARM64, MTLRegion (6 * u64 = 48 bytes) is passed indirectly via pointer or stack/regs;
    // detect the `withBytes:` pointer and `bytesPerRow:` stride from x2..x7.
    let (bytes_ptr, stride) = if sel.contains("slice:") {
        (regs.x[5], regs.x[6] as usize)
    } else {
        let candidate_ptr = if regs.x[4] >= 0x10000 {
            regs.x[4]
        } else {
            regs.x[3]
        };
        let candidate_stride = if regs.x[4] >= 0x10000 {
            regs.x[5] as usize
        } else {
            regs.x[4] as usize
        };
        (candidate_ptr, candidate_stride)
    };
    let Some(tex) = crate::state(env).graphics.textures.get_mut(&recv) else {
        return;
    };
    let w = tex.width as usize;
    let h = tex.height as usize;
    let row_bytes = if stride >= w * 4 { stride } else { w * 4 };
    let total_src = row_bytes * h;
    if bytes_ptr >= 0x10000 && total_src <= 64 * 1024 * 1024 {
        let raw = unsafe { crate::guest_read(bytes_ptr, total_src) };
        let is_bgra = tex.pixel_format == 80 || tex.pixel_format == 81;
        for y in 0..h {
            for x in 0..w {
                let s = y * row_bytes + x * 4;
                let d = (y * w + x) * 4;
                if s + 4 <= raw.len() && d + 4 <= tex.rgba.len() {
                    if is_bgra {
                        tex.rgba[d] = raw[s + 2];
                        tex.rgba[d + 1] = raw[s + 1];
                        tex.rgba[d + 2] = raw[s];
                        tex.rgba[d + 3] = raw[s + 3];
                    } else {
                        tex.rgba[d..d + 4].copy_from_slice(&raw[s..s + 4]);
                    }
                }
            }
        }
    }
}


fn hm_mtldevice_new_depth(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let ds = crate::state(env).objc.alloc_object("MTLDepthStencilState");
    regs.set_ret_int(ds);
}

fn hm_mtldevice_new_sampler(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let s = crate::state(env).objc.alloc_object("MTLSamplerState");
    regs.set_ret_int(s);
}

fn hm_mtlqueue_cmdbuf(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let cb = crate::state(env).objc.alloc_object("MTLCommandBuffer");
    regs.set_ret_int(cb);
}

fn hm_mtlpassdesc_new(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let desc = crate::state(env)
        .objc
        .alloc_object("MTLRenderPassDescriptor");
    let color_arr = crate::state(env)
        .objc
        .alloc_object("MTLRenderPassColorAttachmentDescriptorArray");
    let att0 = crate::state(env)
        .objc
        .alloc_object("MTLRenderPassColorAttachmentDescriptor");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&color_arr) {
        o.props.insert("att0".to_string(), att0);
    }
    if let Some(o) = crate::state(env).objc.objects.get_mut(&desc) {
        o.props.insert("colorAttachments".to_string(), color_arr);
    }
    regs.set_ret_int(desc);
}

fn hm_mtlcolorarr_at(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let att = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("att0").copied())
        .unwrap_or_else(|| {
            crate::state(env)
                .objc
                .alloc_object("MTLRenderPassColorAttachmentDescriptor")
        });
    regs.set_ret_int(att);
}

fn hm_mtlatt_set_clear_color(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // MTLClearColor { double red, green, blue, alpha } in d0..d3
    let r = (f64::from_bits(regs.v[0][0]).clamp(0.0, 1.0) * 255.0) as u8;
    let g = (f64::from_bits(regs.v[1][0]).clamp(0.0, 1.0) * 255.0) as u8;
    let b = (f64::from_bits(regs.v[2][0]).clamp(0.0, 1.0) * 255.0) as u8;
    let _a = (f64::from_bits(regs.v[3][0]).clamp(0.0, 1.0) * 255.0) as u8;
    let gfx = &mut crate::state(env).graphics;
    gfx.clear_color = [r, g, b, 255];
    gfx.has_custom_clear = true;
    regs.set_ret_int(0);
}

fn hm_mtlcmdbuf_render_encoder(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let enc = crate::state(env)
        .objc
        .alloc_object("MTLRenderCommandEncoder");
    let cc = crate::state(env).graphics.clear_color;
    if crate::state(env).graphics.has_custom_clear {
        if let Ok(mut fb) = display_buffer().lock() {
            fb.clear(cc[0], cc[1], cc[2], cc[3]);
        }
    }
    regs.set_ret_int(enc);
}

fn hm_mtlcmdbuf_other_encoder(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let enc = crate::state(env)
        .objc
        .alloc_object("MTLRenderCommandEncoder");
    regs.set_ret_int(enc);
}

// ---- GPU shader path: run translated MSL on the device GPU ---------------

#[cfg(target_os = "android")]
use crate::android_gles::driver as gldrv;

#[allow(dead_code)]
const METAL_CTX_KEY: GuestUSize = 0x4d54_4c47_5f43_5458; // "MTL_CTX"
#[allow(dead_code)]
const GL_VERTEX_SHADER: u32 = 0x8b31;
#[allow(dead_code)]
const GL_FRAGMENT_SHADER: u32 = 0x8b30;
#[allow(dead_code)]
const GL_COMPILE_STATUS: u32 = 0x8b81;
#[allow(dead_code)]
const GL_LINK_STATUS: u32 = 0x8b82;
#[allow(dead_code)]
const GL_TEXTURE_2D: u32 = 0x0de1;
#[allow(dead_code)]
const GL_TEXTURE0: u32 = 0x84c0;
#[allow(dead_code)]
const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
#[allow(dead_code)]
const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
#[allow(dead_code)]
const GL_LINEAR: i32 = 0x2601;
#[allow(dead_code)]
const GL_FRAMEBUFFER: u32 = 0x8d40;
#[allow(dead_code)]
const GL_COLOR_ATTACHMENT0: u32 = 0x8ce0;
#[allow(dead_code)]
const GL_RENDERBUFFER: u32 = 0x8d41;
#[allow(dead_code)]
const GL_RGBA8: u32 = 0x8058;
#[allow(dead_code)]
const GL_TRIANGLES: u32 = 0x0004;
#[allow(dead_code)]
const GL_TRIANGLE_STRIP: u32 = 0x0005;
#[allow(dead_code)]
const GL_LINES: u32 = 0x0001;
#[allow(dead_code)]
const GL_LINE_STRIP: u32 = 0x0003;
#[allow(dead_code)]
const GL_POINTS: u32 = 0x0000;
#[allow(dead_code)]
const GL_FLOAT: u32 = 0x1406;

#[cfg(not(target_os = "android"))]
fn metal_gpu_draw(_env: &mut Environment, _regs: &mut Regs, _sel: &str) -> bool {
    // Host builds have no GLES bridge: keep the historical blit path.
    false
}

#[allow(dead_code)]
fn glsl_attrib_size(ty: &str) -> i32 {
    match ty {
        "float" | "int" | "uint" | "bool" => 1,
        "vec2" | "ivec2" | "uvec2" | "bvec2" => 2,
        "vec3" | "ivec3" | "uvec3" | "bvec3" => 3,
        _ => 4,
    }
}

#[allow(dead_code)]
fn metal_primitive_mode(kind: u64) -> u32 {
    match kind {
        0 => GL_POINTS,
        1 => GL_LINES,
        2 => GL_LINE_STRIP,
        4 => GL_TRIANGLE_STRIP,
        _ => GL_TRIANGLES,
    }
}

/// Create (once) the hidden GLES context that backs Metal draws.
#[cfg(target_os = "android")]
fn ensure_metal_context(env: &mut Environment) -> bool {
    if crate::state(env).graphics.metal_ctx != 0 {
        return true;
    }
    let backend = env.settings.graphics_backend.clone();
    let Some(ctx) = crate::android_gles::Context::new(&backend) else {
        i2d64_log::log_info!("Metal GPU: no GLES context available - falling back");
        return false;
    };
    if !ctx.make_current() {
        i2d64_log::log_info!("Metal GPU: make_current failed - falling back");
        return false;
    }
    let gfx = &mut crate::state(env).graphics;
    gfx.android_gles.insert(METAL_CTX_KEY, ctx);
    gfx.metal_ctx = METAL_CTX_KEY;
    i2d64_log::log_info!("Metal GPU: hidden GLES context ready ({backend})");
    true
}

/// Ensure the offscreen color target covers the display buffer.
#[cfg(target_os = "android")]
fn ensure_metal_target(env: &mut Environment) -> bool {
    let (w, h) = display_buffer()
        .lock()
        .map(|fb| (fb.width, fb.height))
        .unwrap_or((0, 0));
    if w == 0 || h == 0 {
        return false;
    }
    let gfx = &mut crate::state(env).graphics;
    if gfx.metal_rb == 0 {
        let (mut rb, mut fb) = (0u32, 0u32);
        unsafe {
            gldrv::glGenRenderbuffers(1, &mut rb);
            gldrv::glGenFramebuffers(1, &mut fb);
        }
        if rb == 0 || fb == 0 {
            return false;
        }
        gfx.metal_rb = rb;
        gfx.metal_fb = fb;
        unsafe {
            gldrv::glBindRenderbuffer(GL_RENDERBUFFER, rb);
            gldrv::glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, w as i32, h as i32);
            gldrv::glBindFramebuffer(GL_FRAMEBUFFER, fb);
            gldrv::glFramebufferRenderbuffer(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_RENDERBUFFER,
                rb,
            );
        }
    }
    unsafe {
        gldrv::glBindFramebuffer(GL_FRAMEBUFFER, crate::state(env).graphics.metal_fb);
        gldrv::glViewport(0, 0, w as i32, h as i32);
    }
    true
}

#[cfg(target_os = "android")]
fn compile_metal_program(vs: &str, fs: &str) -> Option<u32> {
    unsafe fn compile(kind: u32, src: &str) -> Option<u32> {
        let sh = gldrv::glCreateShader(kind);
        if sh == 0 {
            return None;
        }
        let bytes = src.as_bytes();
        let ptr = bytes.as_ptr();
        let len = bytes.len() as i32;
        gldrv::glShaderSource(sh, 1, &ptr, &len);
        gldrv::glCompileShader(sh);
        let mut status = 0i32;
        gldrv::glGetShaderiv(sh, GL_COMPILE_STATUS, &mut status);
        if status == 0 {
            i2d64_log::log_info!("Metal GPU: shader compile failed (kind {kind:#x})");
            return None;
        }
        Some(sh)
    }
    unsafe {
        let v = compile(GL_VERTEX_SHADER, vs)?;
        let f = compile(GL_FRAGMENT_SHADER, fs)?;
        let prog = gldrv::glCreateProgram();
        if prog == 0 {
            return None;
        }
        gldrv::glAttachShader(prog, v);
        gldrv::glAttachShader(prog, f);
        gldrv::glLinkProgram(prog);
        let mut status = 0i32;
        gldrv::glGetProgramiv(prog, GL_LINK_STATUS, &mut status);
        if status == 0 {
            i2d64_log::log_info!("Metal GPU: program link failed");
            return None;
        }
        Some(prog)
    }
}

/// Copy the bytes bound at a [[buffer(N)]] slot for one stage.
#[cfg(target_os = "android")]
fn mtl_slot_bytes(env: &mut Environment, stage_vertex: bool, idx: u32) -> Vec<u8> {
    let idx = idx as usize;
    let gfx = &crate::state(env).graphics;
    let bytes = if stage_vertex {
        gfx.mtl_bytes_v.get(idx).cloned().unwrap_or_default()
    } else {
        gfx.mtl_bytes_f.get(idx).cloned().unwrap_or_default()
    };
    if !bytes.is_empty() {
        return bytes;
    }
    let Some((buf, off)) = gfx.mtl_vbufs.get(idx).copied() else {
        return Vec::new();
    };
    if buf == 0 {
        return Vec::new();
    }
    let Some((ptr, len)) = gfx.mtl_buffers.get(&buf).copied() else {
        return Vec::new();
    };
    if ptr == 0 {
        return Vec::new();
    }
    let take = len.min(4096).saturating_sub(off as usize);
    unsafe { crate::guest_read(ptr + off, take) }
}

#[cfg(target_os = "android")]
fn upload_metal_uniforms(
    env: &mut Environment,
    program: u32,
    bindings: &crate::msl::GlslBindingInfo,
    stage_vertex: bool,
) {
    for (name, buf_idx, ty) in &bindings.uniforms {
        let cname = std::ffi::CString::new(name.as_str()).unwrap_or_default();
        let loc = unsafe { gldrv::glGetUniformLocation(program, cname.as_ptr()) };
        if loc < 0 {
            continue;
        }
        let data = mtl_slot_bytes(env, stage_vertex, *buf_idx);
        let f = |n: usize| -> *const f32 {
            if data.len() >= n * 4 {
                data.as_ptr() as *const f32
            } else {
                std::ptr::null()
            }
        };
        let i = |n: usize| -> *const i32 {
            if data.len() >= n * 4 {
                data.as_ptr() as *const i32
            } else {
                std::ptr::null()
            }
        };
        unsafe {
            match ty.as_str() {
                "float" if !f(1).is_null() => gldrv::glUniform1fv(loc, 1, f(1)),
                "vec2" if !f(2).is_null() => gldrv::glUniform2fv(loc, 1, f(2)),
                "vec3" if !f(3).is_null() => gldrv::glUniform3fv(loc, 1, f(3)),
                "vec4" if !f(4).is_null() => gldrv::glUniform4fv(loc, 1, f(4)),
                "int" | "uint" | "bool" if !i(1).is_null() => gldrv::glUniform1iv(loc, 1, i(1)),
                "ivec2" | "uvec2" | "bvec2" if !i(2).is_null() => {
                    gldrv::glUniform2iv(loc, 1, i(2))
                }
                "ivec3" | "uvec3" | "bvec3" if !i(3).is_null() => {
                    gldrv::glUniform3iv(loc, 1, i(3))
                }
                "ivec4" | "uvec4" | "bvec4" if !i(4).is_null() => {
                    gldrv::glUniform4iv(loc, 1, i(4))
                }
                "mat2" if !f(4).is_null() => gldrv::glUniformMatrix2fv(loc, 1, 0, f(4)),
                "mat3" if !f(9).is_null() => gldrv::glUniformMatrix3fv(loc, 1, 0, f(9)),
                "mat4" if !f(16).is_null() => gldrv::glUniformMatrix4fv(loc, 1, 0, f(16)),
                _ => {}
            }
        }
    }
}

/// Run one Metal draw on the GPU. Returns false when anything is missing,
/// in which case the caller keeps the historical texture-blit behaviour.
#[cfg(target_os = "android")]
fn metal_gpu_draw(env: &mut Environment, regs: &mut Regs, sel: &str) -> bool {
    let pso_obj = crate::state(env).graphics.bound_mtl_pso;
    // Translated pair + program.
    let ready = {
        let mut rt = metal_rt();
        let Some(rt) = rt.as_mut() else {
            return false;
        };
        let Some(pso) = rt.psos.get_mut(&pso_obj) else {
            return false;
        };
        if pso.vs.is_none() || pso.fs.is_none() {
            return false;
        }
        if pso.program == 0 {
            let (vs, fs) = (
                pso.vs.as_ref().unwrap().source.clone(),
                pso.fs.as_ref().unwrap().source.clone(),
            );
            let Some(prog) = compile_metal_program(&vs, &fs) else {
                return false;
            };
            pso.program = prog;
            i2d64_log::log_info!("Metal GPU: program {prog} linked");
        }
        pso.program != 0
    };
    if !ready {
        return false;
    }
    if !ensure_metal_context(env) || !ensure_metal_target(env) {
        return false;
    }
    let program = {
        let rt = metal_rt();
        rt.as_ref().unwrap().psos.get(&pso_obj).unwrap().program
    };
    let (vs_bind, fs_bind) = {
        let rt = metal_rt();
        let rt = rt.as_ref().unwrap();
        let pso = rt.psos.get(&pso_obj).unwrap();
        (
            pso.vs.as_ref().unwrap().bindings.clone(),
            pso.fs.as_ref().unwrap().bindings.clone(),
        )
    };
    unsafe {
        gldrv::glUseProgram(program);
    }
    // Fresh frame: clear the target once per commit.
    if !crate::state(env).graphics.metal_frame_gpu {
        unsafe {
            gldrv::glClearColor(0.0, 0.0, 0.0, 1.0);
            gldrv::glClear(0x0000_4000); // GL_COLOR_BUFFER_BIT
        }
    }
    upload_metal_uniforms(env, program, &vs_bind, true);
    upload_metal_uniforms(env, program, &fs_bind, false);
    // Samplers -> texture units.
    for (sname, unit) in &fs_bind.samplers {
        let tex_obj = crate::state(env)
            .graphics
            .mtl_texs
            .get(*unit as usize)
            .copied()
            .unwrap_or(0);
        let Some(tex) = crate::state(env).graphics.textures.get(&tex_obj).cloned() else {
            continue;
        };
        let mut gltex = 0u32;
        unsafe {
            gldrv::glGenTextures(1, &mut gltex);
            gldrv::glActiveTexture(GL_TEXTURE0 + *unit);
            gldrv::glBindTexture(GL_TEXTURE_2D, gltex);
            gldrv::glTexImage2D(
                GL_TEXTURE_2D,
                0,
                GL_RGBA8 as i32,
                tex.width as i32,
                tex.height as i32,
                0,
                0x1908, // GL_RGBA
                0x1401, // GL_UNSIGNED_BYTE
                tex.rgba.as_ptr() as *const _,
            );
            gldrv::glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            gldrv::glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        }
        let cname = std::ffi::CString::new(sname.as_str()).unwrap_or_default();
        let loc = unsafe { gldrv::glGetUniformLocation(program, cname.as_ptr()) };
        if loc >= 0 {
            unsafe { gldrv::glUniform1i(loc, *unit as i32) };
        }
    }
    // Vertex attributes from the bound buffers.
    let mut strides: std::collections::HashMap<u32, i32> = std::collections::HashMap::new();
    for (loc, ty, buf_idx, off, _name) in &vs_bind.attributes {
        let sz = glsl_attrib_size(ty);
        let end = *off as i32 + sz * 4;
        let e = strides.entry(*buf_idx).or_insert(0);
        if end > *e {
            *e = end;
        }
        let _ = loc;
    }
    for (loc, ty, buf_idx, off, _name) in &vs_bind.attributes {
        let (buf, buf_off) = crate::state(env)
            .graphics
            .mtl_vbufs
            .get(*buf_idx as usize)
            .copied()
            .unwrap_or((0, 0));
        let Some((ptr, _len)) = crate::state(env).graphics.mtl_buffers.get(&buf).copied() else {
            return false;
        };
        if ptr == 0 {
            return false;
        }
        let addr = (ptr + buf_off + *off as u64) as *const _;
        let stride = strides.get(buf_idx).copied().unwrap_or(0);
        unsafe {
            gldrv::glEnableVertexAttribArray(*loc);
            gldrv::glVertexAttribPointer(
                *loc,
                glsl_attrib_size(ty),
                GL_FLOAT,
                0,
                stride,
                addr,
            );
        }
    }
    // Draw.
    let mode = metal_primitive_mode(regs.x[2]);
    unsafe {
        if sel.contains("drawIndexed") {
            let count = regs.x[3] as i32;
            let index_type = if regs.x[4] == 0 { 0x1403u32 } else { 0x1405u32 };
            let (ibuf, ioff) = (regs.x[5], regs.x[6]);
            let Some((ptr, _)) = crate::state(env).graphics.mtl_buffers.get(&ibuf).copied() else {
                return false;
            };
            gldrv::glDrawElements(mode, count, index_type, (ptr + ioff) as *const _);
        } else {
            let start = regs.x[3] as i32;
            let count = regs.x[4] as i32;
            gldrv::glDrawArrays(mode, start, count);
        }
    }
    crate::state(env).graphics.metal_frame_gpu = true;
    crate::state(env).graphics.draw_calls += 1;
    true
}

fn hm_mtlenc_set_vbuf(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let buf = regs.x[2];
    let off = regs.x[3];
    let idx = (regs.x[4] as usize).min(7);
    let gfx = &mut crate::state(env).graphics;
    gfx.bound_mtl_vbuf = buf;
    gfx.mtl_vbufs[idx] = (buf, off);
    regs.set_ret_int(0);
}

#[allow(dead_code)]
fn hm_mtlenc_set_ftex(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let tex = regs.x[2];
    crate::state(env).graphics.bound_mtl_tex = tex;
    regs.set_ret_int(0);
}

fn hm_mtlenc_draw(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    // Real path: run the translated shaders on the GPU. Any gap falls back
    // to the historical full-texture blit so nothing regresses.
    if metal_gpu_draw(env, regs, sel) {
        regs.set_ret_int(0);
        return;
    }
    let vcount = if sel.contains("drawIndexed") {
        regs.x[3] as usize
    } else {
        regs.x[4] as usize
    };
    let gfx = &mut crate::state(env).graphics;
    gfx.bound_mtl_vcount = vcount;
    let bound_tex = gfx.bound_mtl_tex;
    if let Ok(mut fb) = display_buffer().lock() {
        fb.record_draw();
        if let Some(tex) = gfx.textures.get(&bound_tex) {
            let fw = fb.width as i32;
            let fh = fb.height as i32;
            fb.blit_rgba(&tex.rgba, tex.width, tex.height, 0, 0, fw, fh);
        }
    }
    regs.set_ret_int(0);
}

fn hm_mtlenc_set_pso(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    crate::state(env).graphics.bound_mtl_pso = regs.x[2];
    regs.set_ret_int(0);
}

fn hm_mtlenc_set_bytes(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    let src = regs.x[2];
    let len = (regs.x[3] as usize).min(64 * 1024);
    let idx = (regs.x[4] as usize).min(7);
    if src != 0 && len > 0 {
        let bytes = unsafe { crate::guest_read(src, len) };
        let gfx = &mut crate::state(env).graphics;
        let slot = if sel.starts_with("setVertex") {
            &mut gfx.mtl_bytes_v
        } else {
            &mut gfx.mtl_bytes_f
        };
        slot[idx] = bytes;
    }
    regs.set_ret_int(0);
}

fn hm_mtlenc_set_tex_idx(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    let tex = regs.x[2];
    let idx = if sel.ends_with("atIndex:") {
        (regs.x[3] as usize).min(7)
    } else {
        0
    };
    let gfx = &mut crate::state(env).graphics;
    gfx.mtl_texs[idx] = tex;
    gfx.bound_mtl_tex = tex;
    regs.set_ret_int(0);
}

fn hm_mtlenc_end(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

fn hm_mtlcmdbuf_present(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let state = crate::state(env);
    state.graphics.draw_calls += 1;
    if let Some(command_buffer) = state.objc.objects.get_mut(&recv) {
        command_buffer
            .props
            .insert("scheduledPresent".to_string(), 1);
    }
    regs.set_ret_int(0);
}

fn hm_mtlcmdbuf_commit(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let presented = crate::state(env)
        .objc
        .objects
        .get_mut(&recv)
        .and_then(|command_buffer| command_buffer.props.remove("scheduledPresent"))
        .is_some();
    let gpu_frame = crate::state(env).graphics.metal_frame_gpu;
    if gpu_frame {
        // The GPU path rendered into the hidden context's renderbuffer:
        // read it back through the normal publication path.
        crate::state(env).graphics.metal_frame_gpu = false;
        #[cfg(target_os = "android")]
        if presented {
            let key = crate::state(env).graphics.metal_ctx;
            if let Some(ctx) = crate::state(env).graphics.android_gles.get_mut(&key) {
                let _ = ctx.publish(0x8d41 /* GL_RENDERBUFFER */);
            }
        }
        if let Ok(mut fb) = display_buffer().lock() {
            fb.record_draw();
        }
    } else if let Ok(mut fb) = display_buffer().lock() {
        if presented {
            fb.present_frame();
        } else {
            fb.frame_number += 1;
        }
    }
    if presented {
        SESSION_GUEST_PRESENTED.store(true, Ordering::Release);
        SESSION_FRAME_PROGRESS.fetch_add(1, Ordering::Relaxed);
    }
    regs.set_ret_int(0);
}

fn hm_mtlcmdbuf_add_handler(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let block = regs.x[2];
    invoke_objc_block(env, block);
    regs.set_ret_int(0);
}

fn hm_cametallayer_next_drawable(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let drawable = crate::state(env).objc.alloc_object("CAMetalDrawable");
    let (w, h) = display_buffer()
        .lock()
        .map(|fb| (fb.width, fb.height))
        .unwrap_or((393, 852));
    let tex = crate::state(env).objc.alloc_object("MTLTexture");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&drawable) {
        o.props.insert("texture".to_string(), tex);
    }
    crate::state(env)
        .graphics
        .textures
        .entry(tex)
        .or_insert_with(|| GuestTexture {
            width: w,
            height: h,
            pixel_format: 80,
            rgba: vec![0u8; (w * h * 4) as usize],
        });
    regs.set_ret_int(drawable);
}

fn hm_cametaldrawable_texture(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let tex = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("texture").copied())
        .unwrap_or(0);
    regs.set_ret_int(tex);
}

// ---------------------------------------------------------------------------
// OpenGL ES (`OpenGLES.framework` / `libGLESv2.dylib`)
// ---------------------------------------------------------------------------

fn hm_eaglcontext_init(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let backend = env.settings.graphics_backend.clone();
    #[cfg(target_os = "android")]
    {
        crate::android_gles::set_software_rendering(env.settings.software_rendering);
        // The ANGLE program cache lives beside the game's data so every
        // game keeps its own compiled-pipeline history.
        crate::android_gles::set_program_cache_dir(std::path::Path::new(&env.sandbox_root));
    }
    #[cfg(not(target_os = "android"))]
    let _ = &backend;
    let graphics = &mut crate::state(env).graphics;
    #[cfg(target_os = "android")]
    {
        // ES1 (fixed-function), ES2, and ES3 all run on the GPU through the
        // native GLES bridge (ANGLE Vulkan implements every ES version);
        // the software rasterizer remains the fallback when the bridge
        // cannot open a context, and the Software Rendering setting forces
        // the CPU backend.
        let api = regs.x[2];
        if (1..=3).contains(&api) && (_sel == "initWithAPI:" || regs.x[3] == 0) {
            let context = if api == 1 {
                crate::android_gles::Context::new_es1(&backend)
            } else {
                crate::android_gles::Context::new(&backend)
            };
            if let Some(context) = context {
                graphics.android_gles.insert(recv, context);
                log_info!("Android GLES: created an EAGL ES {api} context ({backend} backend)");
                regs.set_ret_int(recv);
                return;
            }
            crate::android_gles::Context::log_egl_failure("context creation");
        }
        if graphics
            .android_gles
            .contains_key(&graphics.current_eagl_ctx)
        {
            regs.set_ret_int(recv);
            return;
        }
        log_info!(
            "EAGLContext initWithAPI:{api} -> software rasterizer (ES1/ES2/ES3 use the native GLES bridge)",
            api = regs.x[2]
        );
    }
    graphics.current_eagl_ctx = recv;
    regs.set_ret_int(recv);
}

fn hm_eaglcontext_set_current(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let ctx = regs.x[2];
    let graphics = &mut crate::state(env).graphics;
    #[cfg(target_os = "android")]
    {
        if let Some(native) = graphics.android_gles.get(&ctx) {
            let activated = native.make_current();
            if activated {
                graphics.current_eagl_ctx = ctx;
                // Validate + warm the persistent shader cache before the
                // guest draws (once per session; the launch overlay shows
                // the progress).
                crate::shader_cache::prewarm();
            } else {
                crate::android_gles::Context::log_egl_failure("setCurrentContext");
            }
            regs.set_ret_int(u64::from(activated));
            return;
        }
        if let Some(previous) = graphics.android_gles.get(&graphics.current_eagl_ctx) {
            if !previous.clear_current() {
                crate::android_gles::Context::log_egl_failure("clearing current context");
                regs.set_ret_int(0);
                return;
            }
            graphics.current_eagl_ctx = 0;
        }
    }
    if ctx != 0 {
        graphics.current_eagl_ctx = ctx;
    }
    regs.set_ret_int(1);
}

fn hm_eaglcontext_current(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let graphics = &crate::state(env).graphics;
    let cur = graphics.current_eagl_ctx;
    #[cfg(target_os = "android")]
    if !graphics.android_gles.is_empty() {
        regs.set_ret_int(cur);
        return;
    }
    let ctx = if cur != 0 {
        cur
    } else {
        let c = crate::state(env).objc.alloc_object("EAGLContext");
        crate::state(env).graphics.current_eagl_ctx = c;
        c
    };
    regs.set_ret_int(ctx);
}

fn hm_eaglcontext_storage(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    #[cfg(target_os = "android")]
    {
        let picked_scale = _env.settings.render_scale;
        let custom =
            _env.settings.render_width >= 160 && _env.settings.render_height >= 160;
        // TouchHLE-style scale hack: when the user picked a scale, that
        // absolute value drives the drawable (and matches the reported
        // UIScreen.scale); on Auto keep the game's contentScaleFactor
        // (falling back to the device scale) exactly as before.
        let scale = if custom || picked_scale > 0.0 {
            screen_scale(_env)
        } else {
            crate::state(_env)
                .objc
                .objects
                .get(&regs.x[3])
                .and_then(|layer| layer.props.get("contentScaleFactor"))
                .map(|&bits| f64::from_bits(bits))
                .filter(|scale| scale.is_finite() && *scale > 0.0)
                .unwrap_or_else(|| screen_scale(_env))
        };
        let (pw, ph) = guest_screen_points(_env);
        let state = crate::state(_env);
        let graphics = &mut state.graphics;
        if let Some(context) = graphics.android_gles.get_mut(&_recv) {
            let stored = graphics.current_eagl_ctx == _recv
                && context.allocate_drawable_points(regs.x[2] as u32, pw, ph, scale);
            log_info!(
                "renderbufferStorage:fromDrawable: layer={:#x} scale={scale} -> {stored}",
                regs.x[2]
            );
            regs.set_ret_int(u64::from(stored));
            return;
        }
        if regs.x[2] == 0 {
            log_warn!(
                "renderbufferStorage:fromDrawable: got a null drawable, so the software rasterizer keeps its fixed size"
            );
        } else {
            log_info!(
                "renderbufferStorage:fromDrawable: EAGLContext {:#x} has no native context; ignoring (drawable {:#x})",
                _recv, regs.x[2]
            );
        }
    }
    regs.set_ret_int(1);
}

fn hm_eaglcontext_present(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let graphics = &mut crate::state(env).graphics;
    // Native (ANGLE) present when the game renders into the native GL
    // pipeline. When it doesn't - or the native drawable cannot be read
    // (the game's GL calls go through the software rasterizer, whose
    // pixels live in the display buffer) - fall through to the software
    // present instead of returning failure and freezing the screen.
    #[cfg(target_os = "android")]
    let native_frame = if let Some(context) = graphics.android_gles.get_mut(&_recv) {
        graphics.current_eagl_ctx == _recv && context.publish(regs.x[2] as u32)
    } else {
        false
    };
    #[cfg(not(target_os = "android"))]
    let native_frame = false;

    graphics.draw_calls += 1;
    if !native_frame {
        if let Ok(mut fb) = display_buffer().lock() {
            fb.present_frame();
        }
    }
    let frame = SESSION_FRAME_PROGRESS.fetch_add(1, Ordering::Relaxed) + 1;
    SESSION_GUEST_PRESENTED.store(true, Ordering::Release);
    // Dedicated present counter: SESSION_FRAME_PROGRESS is shared with the
    // compositor, so its stride skipped this log entirely (present logs
    // stopped after frame 1 even while presents ran).
    let present_no = crate::state(env).graphics.present_count.wrapping_add(1);
    crate::state(env).graphics.present_count = present_no;
    if present_no == 1 || present_no % 300 == 0 {
        let (drawn, size) = {
            let gfx = &crate::state(env).graphics;
            (
                gfx.draw_calls,
                display_buffer()
                    .lock()
                    .map(|fb| (fb.width, fb.height))
                    .unwrap_or((0, 0)),
            )
        };
        log_info!(
            "presentRenderbuffer: present {present_no} (frame {frame}, {} draw calls so far, framebuffer {}x{})",
            drawn,
            size.0,
            size.1
        );
    }
    regs.set_ret_int(1);
}

pub fn s_glClearColor(env: &mut Environment, regs: &mut Regs) {
    let r = (f32::from_bits(regs.v[0][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let g = (f32::from_bits(regs.v[1][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let b = (f32::from_bits(regs.v[2][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let _a = (f32::from_bits(regs.v[3][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let gfx = &mut crate::state(env).graphics;
    gfx.clear_color = [r, g, b, 255];
    gfx.has_custom_clear = true;
}

pub fn s_glClear(env: &mut Environment, _regs: &mut Regs) {
    let cc = {
        let gfx = &mut crate::state(env).graphics;
        gfx.has_custom_clear = true;
        gfx.clear_color
    };
    if let Ok(mut fb) = display_buffer().lock() {
        fb.clear(cc[0], cc[1], cc[2], cc[3]);
    }
}

pub fn s_glGenObjects(env: &mut Environment, regs: &mut Regs) {
    let n = (regs.arg_int(0) as usize).min(1024);
    let out_ptr = regs.arg_int(1);
    if out_ptr != 0 {
        for i in 0..n {
            let id = crate::state(env).graphics.next_gl_tex_id;
            crate::state(env).graphics.next_gl_tex_id += 1;
            unsafe { guest_write_u32(out_ptr + (i as GuestUSize) * 4, id) };
        }
    }
}

pub fn s_glBindTexture(env: &mut Environment, regs: &mut Regs) {
    let tex = regs.arg_int(1) as u32;
    crate::state(env).graphics.bound_gl_tex = tex;
}

fn decode_gl_pixels(
    env: &Environment,
    pixels_ptr: GuestUSize,
    w: u32,
    h: u32,
    format: u32,
    ty: u32,
) -> Option<Vec<u8>> {
    if pixels_ptr < 0x10000 {
        return None;
    }
    let count = (w as usize).saturating_mul(h as usize);
    let bpp = match (format, ty) {
        (_, 0x8363 | 0x8033 | 0x8034) => 2usize, // RGB565 / RGBA4444 / RGBA5551
        (0x1907, 0x1401) => 3,                   // GL_RGB + GL_UNSIGNED_BYTE
        (0x1906 | 0x1909, 0x1401) => 1,          // GL_ALPHA / GL_LUMINANCE
        (0x190a, 0x1401) => 2,                   // GL_LUMINANCE_ALPHA
        _ => 4,                                  // GL_RGBA / GL_BGRA
    };
    let byte_len = count.saturating_mul(bpp);
    if !env.memory.is_mapped(pixels_ptr, byte_len as GuestUSize) {
        return None;
    }
    let raw = unsafe { crate::guest_read(pixels_ptr, byte_len) };
    let mut out = vec![0u8; count * 4];
    match (format, ty) {
        (_, 0x8363) => {
            // GL_UNSIGNED_SHORT_5_6_5
            for i in 0..count {
                let p = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                let r = (((p >> 11) & 0x1f) * 255 / 31) as u8;
                let g = (((p >> 5) & 0x3f) * 255 / 63) as u8;
                let b = ((p & 0x1f) * 255 / 31) as u8;
                out[i * 4..i * 4 + 4].copy_from_slice(&[r, g, b, 255]);
            }
        }
        (_, 0x8033) => {
            // GL_UNSIGNED_SHORT_4_4_4_4
            for i in 0..count {
                let p = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                let r = (((p >> 12) & 0xf) * 17) as u8;
                let g = (((p >> 8) & 0xf) * 17) as u8;
                let b = (((p >> 4) & 0xf) * 17) as u8;
                let a = ((p & 0xf) * 17) as u8;
                out[i * 4..i * 4 + 4].copy_from_slice(&[r, g, b, a]);
            }
        }
        (_, 0x8034) => {
            // GL_UNSIGNED_SHORT_5_5_5_1
            for i in 0..count {
                let p = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                let r = (((p >> 11) & 0x1f) * 255 / 31) as u8;
                let g = (((p >> 6) & 0x1f) * 255 / 31) as u8;
                let b = (((p >> 1) & 0x1f) * 255 / 31) as u8;
                let a = if (p & 1) != 0 { 255 } else { 0 };
                out[i * 4..i * 4 + 4].copy_from_slice(&[r, g, b, a]);
            }
        }
        (0x1907, _) => {
            // GL_RGB
            for i in 0..count {
                out[i * 4] = raw[i * 3];
                out[i * 4 + 1] = raw[i * 3 + 1];
                out[i * 4 + 2] = raw[i * 3 + 2];
                out[i * 4 + 3] = 255;
            }
        }
        (0x80e1, _) => {
            // GL_BGRA_EXT
            for i in 0..count {
                out[i * 4] = raw[i * 4 + 2];
                out[i * 4 + 1] = raw[i * 4 + 1];
                out[i * 4 + 2] = raw[i * 4];
                out[i * 4 + 3] = raw[i * 4 + 3];
            }
        }
        (0x1909, _) => {
            // GL_LUMINANCE
            for i in 0..count {
                let l = raw[i];
                out[i * 4..i * 4 + 4].copy_from_slice(&[l, l, l, 255]);
            }
        }
        (0x1906, _) => {
            // GL_ALPHA
            for i in 0..count {
                let a = raw[i];
                out[i * 4..i * 4 + 4].copy_from_slice(&[255, 255, 255, a]);
            }
        }
        (0x190a, _) => {
            // GL_LUMINANCE_ALPHA
            for i in 0..count {
                let l = raw[i * 2];
                let a = raw[i * 2 + 1];
                out[i * 4..i * 4 + 4].copy_from_slice(&[l, l, l, a]);
            }
        }
        _ => {
            out.copy_from_slice(&raw);
        }
    }
    Some(out)
}

pub fn s_glTexImage2D(env: &mut Environment, regs: &mut Regs) {
    let w = (regs.arg_int(3) as u32).clamp(1, 2048);
    let h = (regs.arg_int(4) as u32).clamp(1, 2048);
    let format = regs.arg_int(6) as u32;
    let ty = regs.arg_int(7) as u32;
    let pixels_ptr = regs.arg_int(8);
    let bound = crate::state(env).graphics.bound_gl_tex;
    if bound != 0 {
        let len = (w * h * 4) as usize;
        let rgba =
            decode_gl_pixels(env, pixels_ptr, w, h, format, ty).unwrap_or_else(|| vec![0u8; len]);
        crate::state(env).graphics.gl_textures.insert(
            bound,
            GuestTexture {
                width: w,
                height: h,
                pixel_format: 70,
                rgba,
            },
        );
    }
}

pub fn s_glTexSubImage2D(env: &mut Environment, regs: &mut Regs) {
    let xoff = regs.arg_int(2) as u32;
    let yoff = regs.arg_int(3) as u32;
    let w = (regs.arg_int(4) as u32).clamp(1, 2048);
    let h = (regs.arg_int(5) as u32).clamp(1, 2048);
    let format = regs.arg_int(6) as u32;
    let ty = regs.arg_int(7) as u32;
    let pixels_ptr = regs.arg_int(8);
    let bound = crate::state(env).graphics.bound_gl_tex;
    if bound == 0 || pixels_ptr < 0x10000 {
        return;
    }
    let Some(sub_rgba) = decode_gl_pixels(env, pixels_ptr, w, h, format, ty) else {
        return;
    };
    let gfx = &mut crate::state(env).graphics;
    if let Some(tex) = gfx.gl_textures.get_mut(&bound) {
        for sy in 0..h {
            let dy = yoff + sy;
            if dy >= tex.height {
                break;
            }
            for sx in 0..w {
                let dx = xoff + sx;
                if dx >= tex.width {
                    break;
                }
                let s = ((sy * w + sx) * 4) as usize;
                let d = ((dy * tex.width + dx) * 4) as usize;
                if s + 4 <= sub_rgba.len() && d + 4 <= tex.rgba.len() {
                    tex.rgba[d..d + 4].copy_from_slice(&sub_rgba[s..s + 4]);
                }
            }
        }
    } else {
        gfx.gl_textures.insert(
            bound,
            GuestTexture {
                width: w,
                height: h,
                pixel_format: 70,
                rgba: sub_rgba,
            },
        );
    }
}

pub fn s_glBindBuffer(env: &mut Environment, regs: &mut Regs) {
    let target = regs.arg_int(0) as u32;
    let buf = regs.arg_int(1) as u32;
    let gfx = &mut crate::state(env).graphics;
    if target == 0x8893 {
        // GL_ELEMENT_ARRAY_BUFFER
        gfx.bound_element_buffer = buf;
    } else {
        // GL_ARRAY_BUFFER (0x8892) or other buffer target
        gfx.bound_array_buffer = buf;
    }
}

pub fn s_glBufferData(env: &mut Environment, regs: &mut Regs) {
    let target = regs.arg_int(0) as u32;
    let size = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let data_ptr = regs.arg_int(2);
    let buf = {
        let gfx = &crate::state(env).graphics;
        if target == 0x8893 {
            gfx.bound_element_buffer
        } else {
            gfx.bound_array_buffer
        }
    };
    if buf == 0 {
        return;
    }
    let bytes =
        if data_ptr >= 0x10000 && size > 0 && env.memory.is_mapped(data_ptr, size as GuestUSize) {
            unsafe { crate::guest_read(data_ptr, size) }
        } else {
            vec![0u8; size]
        };
    crate::state(env).graphics.gl_buffers.insert(buf, bytes);
}

pub fn s_glBufferSubData(env: &mut Environment, regs: &mut Regs) {
    let target = regs.arg_int(0) as u32;
    let offset = regs.arg_int(1) as usize;
    let size = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let data_ptr = regs.arg_int(3);
    if data_ptr < 0x10000 || size == 0 || !env.memory.is_mapped(data_ptr, size as GuestUSize) {
        return;
    }
    let sub = unsafe { crate::guest_read(data_ptr, size) };
    let gfx = &mut crate::state(env).graphics;
    let buf = if target == 0x8893 {
        gfx.bound_element_buffer
    } else {
        gfx.bound_array_buffer
    };
    if buf == 0 {
        return;
    }
    let entry = gfx.gl_buffers.entry(buf).or_default();
    if entry.len() < offset.saturating_add(size) {
        entry.resize(offset.saturating_add(size), 0);
    }
    entry[offset..offset + size].copy_from_slice(&sub);
}

pub fn s_glMapBufferOES(env: &mut Environment, regs: &mut Regs) {
    let target = regs.arg_int(0) as u32;
    let buf = {
        let gfx = &crate::state(env).graphics;
        if target == 0x8893 {
            gfx.bound_element_buffer
        } else {
            gfx.bound_array_buffer
        }
    };
    let len = crate::state(env)
        .graphics
        .gl_buffers
        .get(&buf)
        .map(|b| b.len())
        .unwrap_or(65536)
        .max(4096);
    if let Some(&(ptr, old_len)) = crate::state(env).graphics.gl_mapped_buffers.get(&buf) {
        if old_len >= len {
            regs.set_ret_int(ptr);
            return;
        }
    }
    let ptr = guest_malloc(len as GuestUSize).to_bits();
    if ptr != 0 {
        if let Some(existing) = crate::state(env).graphics.gl_buffers.get(&buf) {
            let copy_len = existing.len().min(len);
            if copy_len > 0 {
                unsafe { crate::guest_write(ptr, &existing[..copy_len]) };
            }
        }
        crate::state(env)
            .graphics
            .gl_mapped_buffers
            .insert(buf, (ptr, len));
    }
    regs.set_ret_int(ptr);
}

pub fn s_glUnmapBufferOES(env: &mut Environment, regs: &mut Regs) {
    let target = regs.arg_int(0) as u32;
    let buf = {
        let gfx = &crate::state(env).graphics;
        if target == 0x8893 {
            gfx.bound_element_buffer
        } else {
            gfx.bound_array_buffer
        }
    };
    if let Some(&(ptr, len)) = crate::state(env).graphics.gl_mapped_buffers.get(&buf) {
        if ptr >= 0x10000 && len > 0 && env.memory.is_mapped(ptr, len as GuestUSize) {
            let data = unsafe { crate::guest_read(ptr, len) };
            crate::state(env).graphics.gl_buffers.insert(buf, data);
        }
    }
    regs.set_ret_int(1); // GL_TRUE
}

pub fn s_glBindAttribLocation(env: &mut Environment, regs: &mut Regs) {
    let prog = regs.arg_int(0) as u32;
    let idx = (regs.arg_int(1) as u32).min(7);
    let name_ptr = regs.arg_int(2);
    let name = unsafe { guest_string(name_ptr) }
        .unwrap_or_default()
        .to_ascii_lowercase();
    let gfx = &mut crate::state(env).graphics;
    if !name.is_empty() {
        gfx.gl_attrib_names.insert((prog, name.clone()), idx);
        if name.contains("pos") || name.contains("vert") {
            gfx.gl_pos_attrib = idx as usize;
        } else if name.contains("col") {
            gfx.gl_color_attrib = idx as usize;
        } else if name.contains("tex") || name.contains("uv") || name.contains("coord") {
            gfx.gl_uv_attrib = idx as usize;
        }
    }
}

pub fn s_glGetAttribLocation(env: &mut Environment, regs: &mut Regs) {
    let prog = regs.arg_int(0) as u32;
    let name_ptr = regs.arg_int(1);
    let name = unsafe { guest_string(name_ptr) }
        .unwrap_or_default()
        .to_ascii_lowercase();
    let gfx = &mut crate::state(env).graphics;
    if let Some(&loc) = gfx.gl_attrib_names.get(&(prog, name.clone())) {
        regs.set_ret_int(loc as u64);
        return;
    }
    let loc = if name.contains("pos") || name.contains("vert") {
        gfx.gl_pos_attrib = 0;
        0u32
    } else if name.contains("col") {
        gfx.gl_color_attrib = 1;
        1u32
    } else if name.contains("tex") || name.contains("uv") || name.contains("coord") {
        gfx.gl_uv_attrib = 2;
        2u32
    } else {
        3u32
    };
    gfx.gl_attrib_names.insert((prog, name), loc);
    regs.set_ret_int(loc as u64);
}

pub fn s_glGetUniformLocation(env: &mut Environment, regs: &mut Regs) {
    let gfx = &mut crate::state(env).graphics;
    let loc = gfx.gl_next_uniform_loc;
    gfx.gl_next_uniform_loc = gfx.gl_next_uniform_loc.wrapping_add(1).max(1);
    regs.set_ret_int(loc as u64);
}

pub fn s_glEnableVertexAttribArray(env: &mut Environment, regs: &mut Regs) {
    let idx = (regs.arg_int(0) as usize).min(7);
    crate::state(env).graphics.gl_attribs[idx].enabled = true;
}

pub fn s_glDisableVertexAttribArray(env: &mut Environment, regs: &mut Regs) {
    let idx = (regs.arg_int(0) as usize).min(7);
    crate::state(env).graphics.gl_attribs[idx].enabled = false;
}

pub fn s_glVertexAttribPointer(env: &mut Environment, regs: &mut Regs) {
    let idx = (regs.arg_int(0) as usize).min(7);
    let size = (regs.arg_int(1) as i32).clamp(1, 4);
    let ty = regs.arg_int(2) as u32;
    let normalized = regs.arg_int(3) != 0;
    let stride = (regs.arg_int(4) as i32).max(0);
    let ptr = regs.arg_int(5);
    let gfx = &mut crate::state(env).graphics;
    let buf = gfx.bound_array_buffer;
    gfx.gl_attribs[idx] = GlVertexAttrib {
        enabled: true,
        size,
        ty,
        normalized,
        stride,
        ptr,
        buffer: buf,
    };
    if ty == 0x1401 && size == 4 {
        // GL_UNSIGNED_BYTE x 4 is a vertex color attribute (e.g. Color4B)
        gfx.gl_color_attrib = idx;
    } else if idx == 1 && size == 2 && ty == 0x1406 && !gfx.gl_attribs[2].enabled {
        gfx.gl_uv_attrib = 1;
    }
}

pub fn s_glVertexPointer(env: &mut Environment, regs: &mut Regs) {
    let size = (regs.arg_int(0) as i32).clamp(2, 4);
    let ty = regs.arg_int(1) as u32;
    let stride = (regs.arg_int(2) as i32).max(0);
    let ptr = regs.arg_int(3);
    let gfx = &mut crate::state(env).graphics;
    let buf = gfx.bound_array_buffer;
    gfx.gl_pos_attrib = 0;
    gfx.gl_attribs[0] = GlVertexAttrib {
        enabled: true,
        size,
        ty,
        normalized: false,
        stride,
        ptr,
        buffer: buf,
    };
}

pub fn s_glColorPointer(env: &mut Environment, regs: &mut Regs) {
    let size = (regs.arg_int(0) as i32).clamp(3, 4);
    let ty = regs.arg_int(1) as u32;
    let stride = (regs.arg_int(2) as i32).max(0);
    let ptr = regs.arg_int(3);
    let gfx = &mut crate::state(env).graphics;
    let buf = gfx.bound_array_buffer;
    gfx.gl_color_attrib = 1;
    gfx.gl_attribs[1] = GlVertexAttrib {
        enabled: true,
        size,
        ty,
        normalized: true,
        stride,
        ptr,
        buffer: buf,
    };
}

pub fn s_glTexCoordPointer(env: &mut Environment, regs: &mut Regs) {
    let size = (regs.arg_int(0) as i32).clamp(2, 4);
    let ty = regs.arg_int(1) as u32;
    let stride = (regs.arg_int(2) as i32).max(0);
    let ptr = regs.arg_int(3);
    let gfx = &mut crate::state(env).graphics;
    let buf = gfx.bound_array_buffer;
    gfx.gl_uv_attrib = 2;
    gfx.gl_attribs[2] = GlVertexAttrib {
        enabled: true,
        size,
        ty,
        normalized: false,
        stride,
        ptr,
        buffer: buf,
    };
}

pub fn s_glUniformMatrix4fv(env: &mut Environment, regs: &mut Regs) {
    // void glUniformMatrix4fv(GLint location, GLsizei count, GLboolean transpose, const GLfloat *value)
    let val_ptr = regs.arg_int(3);
    if val_ptr >= 0x10000 && env.memory.is_mapped(val_ptr, 64) {
        let mut m = [0.0f32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let bits = unsafe { guest_read_u32(val_ptr + (i as u64) * 4) };
            *slot = f32::from_bits(bits);
        }
        let gfx = &mut crate::state(env).graphics;
        gfx.gl_mvp = m;
        gfx.has_gl_mvp = true;
    }
}

pub fn s_glUniform4f(env: &mut Environment, regs: &mut Regs) {
    let r = (f32::from_bits(regs.v[0][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let g = (f32::from_bits(regs.v[1][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let b = (f32::from_bits(regs.v[2][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    let a = (f32::from_bits(regs.v[3][0] as u32).clamp(0.0, 1.0) * 255.0) as u8;
    crate::state(env).graphics.gl_uniform_color = [r, g, b, a];
}

pub fn s_glOrthof(env: &mut Environment, regs: &mut Regs) {
    let l = f32::from_bits(regs.v[0][0] as u32);
    let r = f32::from_bits(regs.v[1][0] as u32);
    let b = f32::from_bits(regs.v[2][0] as u32);
    let t = f32::from_bits(regs.v[3][0] as u32);
    let rl = (r - l).abs().max(1.0) * (r - l).signum();
    let tb = (t - b).abs().max(1.0) * (t - b).signum();
    let gfx = &mut crate::state(env).graphics;
    gfx.gl_mvp = [
        2.0 / rl,
        0.0,
        0.0,
        0.0,
        0.0,
        2.0 / tb,
        0.0,
        0.0,
        0.0,
        0.0,
        -1.0,
        0.0,
        -(r + l) / rl,
        -(t + b) / tb,
        0.0,
        1.0,
    ];
    gfx.has_gl_mvp = true;
}

fn read_gl_attrib_f32(
    env: &mut Environment,
    attr: GlVertexAttrib,
    vert_idx: usize,
) -> Option<[f32; 4]> {
    if !attr.enabled {
        return None;
    }
    let elem_bytes = match attr.ty {
        0x1400 | 0x1401 => 1usize, // GL_BYTE / GL_UNSIGNED_BYTE
        0x1402 | 0x1403 => 2usize, // GL_SHORT / GL_UNSIGNED_SHORT
        _ => 4usize,               // GL_FLOAT / GL_FIXED
    };
    let count = (attr.size as usize).clamp(1, 4);
    let stride = if attr.stride > 0 {
        attr.stride as usize
    } else {
        count * elem_bytes
    };
    let byte_off = vert_idx.saturating_mul(stride);
    let total_need = count * elem_bytes;

    let mut raw = [0u8; 16];
    if attr.buffer != 0 && attr.ptr < 0x100000 {
        let gfx = &crate::state(env).graphics;
        let buf = gfx.gl_buffers.get(&attr.buffer)?;
        let start = (attr.ptr as usize).saturating_add(byte_off);
        if start.saturating_add(total_need) > buf.len() {
            return None;
        }
        raw[..total_need].copy_from_slice(&buf[start..start + total_need]);
    } else {
        let addr = attr.ptr.saturating_add(byte_off as u64);
        if addr < 0x10000 || !env.memory.is_mapped(addr, total_need as GuestUSize) {
            return None;
        }
        let slice = unsafe { crate::guest_read(addr, total_need) };
        raw[..total_need].copy_from_slice(&slice);
    }

    let mut out = [0.0f32, 0.0f32, 0.0f32, 1.0f32];
    for c in 0..count {
        let off = c * elem_bytes;
        out[c] = match attr.ty {
            0x1401 => {
                // GL_UNSIGNED_BYTE
                let v = raw[off] as f32;
                if attr.normalized {
                    v / 255.0
                } else {
                    v
                }
            }
            0x1400 => {
                let v = (raw[off] as i8) as f32;
                if attr.normalized {
                    (v / 127.0).clamp(-1.0, 1.0)
                } else {
                    v
                }
            }
            0x1403 => {
                let v = u16::from_le_bytes([raw[off], raw[off + 1]]) as f32;
                if attr.normalized {
                    v / 65535.0
                } else {
                    v
                }
            }
            0x1402 => {
                let v = i16::from_le_bytes([raw[off], raw[off + 1]]) as f32;
                if attr.normalized {
                    (v / 32767.0).clamp(-1.0, 1.0)
                } else {
                    v
                }
            }
            0x140c => {
                // GL_FIXED (16.16)
                let v = i32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                (v as f32) / 65536.0
            }
            _ => f32::from_bits(u32::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
            ])),
        };
    }
    Some(out)
}

fn fetch_gl_vertex(
    env: &mut Environment,
    vert_idx: usize,
    fb_w: u32,
    fb_h: u32,
) -> Option<[f32; 8]> {
    let (pos_attr, uv_attr, col_attr, pos_idx, uv_idx, col_idx, has_mvp, m, uc) = {
        let gfx = &crate::state(env).graphics;
        let p_idx = gfx.gl_pos_attrib.min(7);
        let u_idx = gfx.gl_uv_attrib.min(7);
        let c_idx = gfx.gl_color_attrib.min(7);
        (
            gfx.gl_attribs[p_idx],
            gfx.gl_attribs[u_idx],
            gfx.gl_attribs[c_idx],
            p_idx,
            u_idx,
            c_idx,
            gfx.has_gl_mvp,
            gfx.gl_mvp,
            gfx.gl_uniform_color,
        )
    };
    let _ = pos_idx;
    let pos = read_gl_attrib_f32(env, pos_attr, vert_idx)?;
    let (vx, vy, vz) = (pos[0], pos[1], pos[2]);
    let (px, py) = if has_mvp {
        let cx = m[0] * vx + m[4] * vy + m[8] * vz + m[12];
        let cy = m[1] * vx + m[5] * vy + m[9] * vz + m[13];
        let cw = (m[3] * vx + m[7] * vy + m[11] * vz + m[15]).abs().max(1e-5);
        let ndc_x = cx / cw;
        let ndc_y = cy / cw;
        (
            (ndc_x + 1.0) * 0.5 * (fb_w as f32),
            (1.0 - (ndc_y + 1.0) * 0.5) * (fb_h as f32),
        )
    } else if vx.abs() <= 2.0 && vy.abs() <= 2.0 {
        (
            (vx + 1.0) * 0.5 * (fb_w as f32),
            (1.0 - (vy + 1.0) * 0.5) * (fb_h as f32),
        )
    } else {
        (vx, (fb_h as f32) - vy)
    };

    let (u, v) = if let Some(uv) = read_gl_attrib_f32(env, uv_attr, vert_idx) {
        (uv[0], uv[1])
    } else {
        (0.0, 0.0)
    };

    let (r, g, b, a) = if col_attr.enabled && col_idx != uv_idx {
        if let Some(c) = read_gl_attrib_f32(env, col_attr, vert_idx) {
            let scale = if col_attr.ty == 0x1401 && !col_attr.normalized {
                1.0
            } else {
                255.0
            };
            (
                (c[0] * scale).clamp(0.0, 255.0),
                (c[1] * scale).clamp(0.0, 255.0),
                (c[2] * scale).clamp(0.0, 255.0),
                (c[3] * scale).clamp(0.0, 255.0),
            )
        } else {
            (255.0, 255.0, 255.0, 255.0)
        }
    } else {
        (uc[0] as f32, uc[1] as f32, uc[2] as f32, uc[3] as f32)
    };

    Some([px, py, u, v, r, g, b, a])
}

fn rasterize_gl_indices(env: &mut Environment, mode: u32, indices: &[usize]) {
    let (fb_w, fb_h) = display_buffer()
        .lock()
        .map(|fb| (fb.width, fb.height))
        .unwrap_or((393, 852));

    let tex_opt = {
        let gfx = &crate::state(env).graphics;
        gfx.gl_textures.get(&gfx.bound_gl_tex).cloned()
    };
    let mut tris: Vec<([f32; 8], [f32; 8], [f32; 8])> = Vec::new();
    let max_tris = 1024usize;
    match mode {
        0x0004 => {
            // GL_TRIANGLES
            for chunk in indices.chunks_exact(3).take(max_tris) {
                let v0 = fetch_gl_vertex(env, chunk[0], fb_w, fb_h);
                let v1 = fetch_gl_vertex(env, chunk[1], fb_w, fb_h);
                let v2 = fetch_gl_vertex(env, chunk[2], fb_w, fb_h);
                if let (Some(v0), Some(v1), Some(v2)) = (v0, v1, v2) {
                    tris.push((v0, v1, v2));
                }
            }
        }
        0x0005 => {
            // GL_TRIANGLE_STRIP
            if indices.len() >= 3 {
                for i in 0..(indices.len() - 2).min(max_tris) {
                    let v0 = fetch_gl_vertex(env, indices[i], fb_w, fb_h);
                    let v1 = fetch_gl_vertex(env, indices[i + 1], fb_w, fb_h);
                    let v2 = fetch_gl_vertex(env, indices[i + 2], fb_w, fb_h);
                    if let (Some(v0), Some(v1), Some(v2)) = (v0, v1, v2) {
                        tris.push((v0, v1, v2));
                    }
                }
            }
        }
        0x0006
            // GL_TRIANGLE_FAN
            if indices.len() >= 3 => {
                if let Some(v0) = fetch_gl_vertex(env, indices[0], fb_w, fb_h) {
                    for i in 1..(indices.len() - 1).min(max_tris) {
                        let v1 = fetch_gl_vertex(env, indices[i], fb_w, fb_h);
                        let v2 = fetch_gl_vertex(env, indices[i + 1], fb_w, fb_h);
                        if let (Some(v1), Some(v2)) = (v1, v2) {
                            tris.push((v0, v1, v2));
                        }
                    }
                }
            }
        _ => {}
    }

    let gfx = &mut crate::state(env).graphics;
    gfx.draw_calls += 1;

    if let Ok(mut fb) = display_buffer().lock() {
        fb.record_draw();
        if !tris.is_empty() {
            for (v0, v1, v2) in &tris {
                fb.draw_textured_triangle(*v0, *v1, *v2, tex_opt.as_ref());
            }
        } else if let Some(tex) = tex_opt {
            let fw = fb.width as i32;
            let fh = fb.height as i32;
            fb.blit_rgba(&tex.rgba, tex.width, tex.height, 0, 0, fw, fh);
        }
    }
}

pub fn s_glDrawArrays(env: &mut Environment, regs: &mut Regs) {
    let mode = regs.arg_int(0) as u32;
    let first = regs.arg_int(1) as usize;
    let count = (regs.arg_int(2) as usize).min(4096);
    let indices: Vec<usize> = (first..first.saturating_add(count)).collect();
    rasterize_gl_indices(env, mode, &indices);
}

pub fn s_glDrawElements(env: &mut Environment, regs: &mut Regs) {
    let mode = regs.arg_int(0) as u32;
    let count = (regs.arg_int(1) as usize).min(4096);
    let ty = regs.arg_int(2) as u32;
    let ptr = regs.arg_int(3);
    let elem_sz = match ty {
        0x1401 => 1usize, // GL_UNSIGNED_BYTE
        0x1405 => 4usize, // GL_UNSIGNED_INT
        _ => 2usize,      // GL_UNSIGNED_SHORT (0x1403)
    };
    let byte_len = count.saturating_mul(elem_sz);
    let mut indices = Vec::with_capacity(count);
    let ibo = crate::state(env).graphics.bound_element_buffer;
    if ibo != 0 && ptr < 0x100000 {
        if let Some(buf) = crate::state(env).graphics.gl_buffers.get(&ibo) {
            let off = ptr as usize;
            for i in 0..count {
                let p = off + i * elem_sz;
                if p + elem_sz > buf.len() {
                    break;
                }
                let idx = match elem_sz {
                    1 => buf[p] as usize,
                    4 => u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]) as usize,
                    _ => u16::from_le_bytes([buf[p], buf[p + 1]]) as usize,
                };
                indices.push(idx);
            }
        }
    } else if ptr >= 0x10000 && byte_len > 0 && env.memory.is_mapped(ptr, byte_len as GuestUSize) {
        let raw = unsafe { crate::guest_read(ptr, byte_len) };
        for i in 0..count {
            let p = i * elem_sz;
            let idx = match elem_sz {
                1 => raw[p] as usize,
                4 => u32::from_le_bytes([raw[p], raw[p + 1], raw[p + 2], raw[p + 3]]) as usize,
                _ => u16::from_le_bytes([raw[p], raw[p + 1]]) as usize,
            };
            indices.push(idx);
        }
    }
    if indices.is_empty() && count > 0 {
        indices.extend(0..count);
    }
    rasterize_gl_indices(env, mode, &indices);
}

pub fn s_glDraw(env: &mut Environment, regs: &mut Regs) {
    s_glDrawArrays(env, regs);
}

pub fn s_glCreateShaderOrProgram(env: &mut Environment, regs: &mut Regs) {
    let id = crate::state(env).graphics.next_gl_tex_id;
    crate::state(env).graphics.next_gl_tex_id += 1;
    regs.set_ret_int(id as u64);
}

pub fn s_glGetShaderOrProgramiv(_env: &mut Environment, regs: &mut Regs) {
    let pname = regs.arg_int(1) as u32;
    let out_ptr = regs.arg_int(2);
    if out_ptr >= 0x1000 {
        let val = match pname {
            // GL_INFO_LOG_LENGTH (0x8B84), GL_ACTIVE_UNIFORMS (0x8B86),
            // GL_ACTIVE_UNIFORM_MAX_LENGTH (0x8B87), GL_ACTIVE_ATTRIBUTES (0x8B89)
            0x8b84 | 0x8b86 | 0x8b87 | 0x8b89 | 0x8b8a => 0u32,
            _ => 1u32, // GL_COMPILE_STATUS / GL_LINK_STATUS / GL_VALIDATE_STATUS -> GL_TRUE
        };
        unsafe { guest_write_u32(out_ptr, val) };
    }
}

const GL_INVALID_ENUM: u32 = 0x0500;
const GL_INVALID_VALUE: u32 = 0x0501;

fn set_gl_error(env: &mut Environment, error: u32) {
    let current = &mut crate::state(env).graphics.gl_error;
    if *current == 0 {
        *current = error;
    }
}

pub fn s_glGetError(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_u32(std::mem::take(&mut crate::state(env).graphics.gl_error));
}

pub fn s_glGetActiveAttribOrUniform(env: &mut Environment, _regs: &mut Regs) {
    // The software bridge reports zero active entries in glGetProgramiv.
    // Every index is therefore out of range. Clients can enumerate by
    // checking glGetError until it returns GL_INVALID_VALUE.
    set_gl_error(env, GL_INVALID_VALUE);
}

pub fn s_glGetRenderbufferParameteriv(_env: &mut Environment, regs: &mut Regs) {
    // void glGetRenderbufferParameteriv(GLenum target [x0], GLenum pname [x1], GLint *params [x2])
    let pname = regs.arg_int(1) as u32;
    let out_ptr = regs.arg_int(2);
    if out_ptr >= 0x1000 {
        let (w, h) = display_buffer()
            .lock()
            .map(|fb| (fb.width, fb.height))
            .unwrap_or((393, 852));
        let val = match pname {
            0x8d42 => w,      // GL_RENDERBUFFER_WIDTH
            0x8d43 => h,      // GL_RENDERBUFFER_HEIGHT
            0x8d44 => 0x8058, // GL_RENDERBUFFER_INTERNAL_FORMAT = GL_RGBA8_OES
            _ => 8,           // GL_RENDERBUFFER_RED_SIZE..ALPHA_SIZE
        };
        unsafe { guest_write_u32(out_ptr, val) };
    }
}

pub fn s_glCheckFramebufferStatus(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0x8cd5); // GL_FRAMEBUFFER_COMPLETE
}

pub fn s_glGetShaderPrecisionFormat(env: &mut Environment, regs: &mut Regs) {
    let shader = regs.arg_u32(0);
    if !matches!(shader, 0x8B30 | 0x8B31) {
        // fragment or vertex shader
        set_gl_error(env, GL_INVALID_ENUM);
        return;
    }
    let (low, high, precision) = match regs.arg_u32(1) {
        // The software backend stores all float precisions as IEEE f32.
        0x8DF0..=0x8DF2 => (127, 127, 23),
        0x8DF3..=0x8DF5 => (31, 30, 0),
        _ => {
            set_gl_error(env, GL_INVALID_ENUM);
            return;
        }
    };
    let (range, out_precision) = (regs.x[2], regs.x[3]);
    unsafe {
        if range != 0 {
            guest_write_u32(range, low);
            guest_write_u32(range + 4, high);
        }
        if out_precision != 0 {
            guest_write_u32(out_precision, precision);
        }
    }
}

pub fn s_glGetString(env: &mut Environment, regs: &mut Regs) {
    let name = regs.arg_int(0) as u32;
    let s = match name {
        0x1f00 => "Apple Inc.",
        0x1f01 => "Apple A17 Pro GPU (i2D64 Bridge)",
        0x1f02 => "OpenGL ES 3.0 Metal-Vulkan Bridge",
        0x1f03 => "GL_OES_vertex_array_object GL_OES_rgb8_rgba8 GL_EXT_texture_format_BGRA8888",
        _ => "OpenGL ES 3.0",
    };
    let ptr = crate::state(env).foundation.intern_cstr(s);
    regs.set_ret_int(ptr);
}

pub fn s_glGetIntegerv(_env: &mut Environment, regs: &mut Regs) {
    let pname = regs.arg_int(0) as u32;
    let out = regs.arg_int(1);
    if out != 0 {
        match pname {
            0x0ba2 | 0x0c10 => {
                // GL_VIEWPORT / GL_SCISSOR_BOX -> 4 ints: [x, y, width, height]
                let (w, h) = display_buffer()
                    .lock()
                    .map(|fb| (fb.width, fb.height))
                    .unwrap_or((393, 852));
                unsafe {
                    guest_write_u32(out, 0);
                    guest_write_u32(out + 4, 0);
                    guest_write_u32(out + 8, w);
                    guest_write_u32(out + 12, h);
                }
            }
            0x0d33 | 0x851c | 0x84e8 => {
                // GL_MAX_TEXTURE_SIZE / GL_MAX_CUBE_MAP_TEXTURE_SIZE / GL_MAX_RENDERBUFFER_SIZE
                unsafe { guest_write_u32(out, 4096) };
            }
            0x8869 | 0x8872 | 0x8b4d => {
                // GL_MAX_VERTEX_ATTRIBS / GL_MAX_TEXTURE_IMAGE_UNITS / GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS
                unsafe { guest_write_u32(out, 16) };
            }
            0x8dfa => {
                // GL_SHADER_COMPILER
                unsafe { guest_write_u32(out, 1) };
            }
            0x8ca6 | 0x8ca7 => {
                // GL_FRAMEBUFFER_BINDING / GL_RENDERBUFFER_BINDING
                unsafe { guest_write_u32(out, 1) };
            }
            _ => {
                unsafe { guest_write_u32(out, 4) };
            }
        }
    }
}

pub fn s_glNoop(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// QuartzCore (`CALayer`, `CADisplayLink`, `CACurrentMediaTime`)
// ---------------------------------------------------------------------------

pub fn s_CACurrentMediaTime(_env: &mut Environment, regs: &mut Regs) {
    crate::foundation::s_CFAbsoluteTimeGetCurrent(_env, regs);
}

fn hm_cadisplaylink_create(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let target = regs.x[2];
    let sel_ptr = regs.x[3];
    let sel_name = crate::state(env).objc.sel_name(sel_ptr);
    let dl = crate::state(env).objc.alloc_object("CADisplayLink");
    crate::state(env)
        .graphics
        .display_links
        .push(DisplayLinkEntry {
            link_obj: dl,
            target,
            selector: sel_name,
            paused: false,
        });
    regs.set_ret_int(dl);
}

fn hm_cadisplaylink_duration(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let hz = env.settings.target_refresh_rate.clamp(30, 240) as f64;
    regs.set_ret_f64(1.0 / hz);
}

fn hm_cadisplaylink_timestamp(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    s_CACurrentMediaTime(env, regs);
}

fn hm_cadisplaylink_invalidate(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    crate::state(env)
        .graphics
        .display_links
        .retain(|l| l.link_obj != recv);
    regs.set_ret_int(0);
}

fn hm_cadisplaylink_set_paused(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let paused = regs.x[2] != 0;
    for l in &mut crate::state(env).graphics.display_links {
        if l.link_obj == recv {
            l.paused = paused;
        }
    }
    regs.set_ret_int(0);
}

fn hm_cadisplaylink_is_paused(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let paused = crate::state(env)
        .graphics
        .display_links
        .iter()
        .find(|l| l.link_obj == recv)
        .map(|l| l.paused)
        .unwrap_or(false);
    regs.set_ret_int(paused as u64);
}

fn hm_uiscreen_max_fps(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let hz = env.settings.target_refresh_rate.clamp(30, 240) as u64;
    regs.set_ret_int(hz);
}

fn hm_unity_framework_instance(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let uf = crate::state(env).objc.alloc_object("UnityFramework");
    regs.set_ret_int(uf);
}

fn hm_unity_framework_run(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let argc = regs.x[2];
    let argv = regs.x[3];
    let delegate_ns = crate::state(env).objc.alloc_nsstring("UnityAppController");
    regs.x[0] = argc;
    regs.x[1] = argv;
    regs.x[2] = 0;
    regs.x[3] = delegate_ns;
    s_UIApplicationMain(env, regs);
}

fn hm_unity_framework_app_controller(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let del = crate::state(env).graphics.app_delegate;
    if del != 0 {
        regs.set_ret_int(del);
    } else {
        let ac = crate::state(env).objc.alloc_object("UnityAppController");
        regs.set_ret_int(ac);
    }
}

// ---------------------------------------------------------------------------
// UIKit (`UIApplicationMain`, `UIScreen`, `UIWindow`, `UIView`, `UIImage`, ...)
// ---------------------------------------------------------------------------

fn hm_uiscreen_main(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let s = crate::state(env).graphics.main_screen;
    regs.set_ret_int(s);
}

/// Guest-facing points, orientation-resolved (landscape swaps the pair
/// when the current framebuffer is wider than tall). Custom resolutions
/// divide their typed pixel size by the screen scale so `points * scale`
/// lands exactly on the typed size (TouchHLE-style consistency).
fn guest_screen_points(env: &Environment) -> (f64, f64) {
    let (w, h) = env.settings.screen_points();
    let fb_landscape = display_buffer()
        .lock()
        .map(|fb| fb.width > fb.height)
        .unwrap_or(false);
    if fb_landscape {
        (w.max(h), w.min(h))
    } else {
        (w, h)
    }
}

fn hm_uiscreen_bounds(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let (w, h) = guest_screen_points(env);
    // CGRect { CGFloat x, y, w, h } in d0..d3
    regs.v[0] = [0.0f64.to_bits(), 0];
    regs.v[1] = [0.0f64.to_bits(), 0];
    regs.v[2] = [w.to_bits(), 0];
    regs.v[3] = [h.to_bits(), 0];
}

/// The screen scale the GAME sees (TouchHLE-style scale hack): the user's
/// picked absolute scale, or the device's real scale on Auto. Games that
/// size their framebuffers as `bounds * scale` therefore follow the
/// setting, and the EAGL/Metal drawables match it.
fn screen_scale(env: &Environment) -> f64 {
    env.settings.screen_scale_value()
}

fn hm_uiscreen_scale(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_f64(screen_scale(env));
}


// ---------------------------------------------------------------------------
// Compatibility: startup/lifecycle shims seen missing in device logs
// ---------------------------------------------------------------------------

/// `-[UIDevice batteryState]` (UIDeviceBatteryStateUnplugged = 1).
fn hm_uidevice_battery_state(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(1);
}

/// `-[UIDevice batteryLevel]` - full battery.
fn hm_uidevice_battery_level(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_f32(1.0);
}

/// `-[UIDevice beginGeneratingDeviceOrientationNotifications]` / `end...` -
/// orientation delivery already flows through the view controller path.
fn hm_uidevice_noop(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

/// UIViewController lifecycle forwards: base implementations are no-ops
/// (guest subclasses override them and call super).
fn hm_uiviewcontroller_noop(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

/// `+[GCController controllers]` - empty list (discovery is not emulated).
fn hm_gccontroller_controllers(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    regs.set_ret_int(arr);
}

/// `+[GCController startWirelessControllerDiscoveryWithCompletionHandler:]` -
/// nothing to discover; the completion handler is simply not invoked.
fn hm_gccontroller_discovery(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

/// `+[GCController stopWirelessControllerDiscovery]`.
fn hm_gccontroller_stop(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

/// `+[SLComposeViewController isAvailableForServiceType:]` - social
/// compose is not available.
fn hm_slcompose_available(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

/// `-[CTTelephonyNetworkInfo subscriberCellularProvider]` /
/// `currentRadioAccessTechnology` - nil, registered so startup does not
/// log them as missing.
fn hm_cttelephony_nil(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0);
}

fn hm_uidevice_current(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let d = crate::state(env).graphics.current_device;
    regs.set_ret_int(d);
}

fn hm_uidevice_sysver(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // Same source of truth as `_availability_version_check`: an app that
    // gates code on `systemVersion` and on `#available` must not see two
    // different answers.
    let version = crate::availability::emulated_ios_version_string(env);
    let ns = crate::state(env).objc.alloc_nsstring(&version);
    regs.set_ret_int(ns);
}

fn hm_uiapp_shared(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let a = crate::state(env).graphics.shared_app;
    regs.set_ret_int(a);
}

fn hm_uiapp_status_bar_orientation(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let is_landscape = display_buffer()
        .lock()
        .map(|fb| fb.width > fb.height)
        .unwrap_or_else(|_| BUNDLE_PREFERS_LANDSCAPE.load(Ordering::Relaxed));
    // UIInterfaceOrientationLandscapeRight = 4, UIInterfaceOrientationPortrait = 1
    regs.set_ret_int(if is_landscape { 4 } else { 1 });
}

fn hm_uiapp_set_status_bar_orientation(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let orient = regs.x[2];
    if orient == 3 || orient == 4 {
        BUNDLE_PREFERS_LANDSCAPE.store(true, Ordering::SeqCst);
        if let Ok(mut fb) = display_buffer().lock() {
            let w = fb.width.max(fb.height);
            let h = fb.width.min(fb.height);
            if fb.width != w || fb.height != h {
                fb.resize(w, h);
                if let Ok(guard) = last_splash_texture().lock() {
                    if let Some(ref splash) = *guard {
                        blit_splash_to_fb(&mut fb, splash);
                    }
                }
                fb.frame_number = fb.frame_number.wrapping_add(1).max(1);
            }
        }
    }
    regs.set_ret_int(0);
}

fn hm_uiview_init_coder(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    if let Some(coder) = crate::state(env).objc.objects.get(&regs.x[2]) {
        for (i, key) in crate::legacy_nib::FRAME_KEYS.into_iter().enumerate() {
            regs.v[i][0] = coder.props.get(key).copied().unwrap_or(0);
        }
    }
    hm_uiview_init_frame(env, regs, recv, sel);
}

fn hm_uiview_init_frame(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let x = f64::from_bits(regs.v[0][0]) as f32;
    let y = f64::from_bits(regs.v[1][0]) as f32;
    let w = f64::from_bits(regs.v[2][0]) as f32;
    let h = f64::from_bits(regs.v[3][0]) as f32;
    let cls = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.class_name.clone())
        .unwrap_or_else(|| "UIView".to_string());
    if cls == "UIWindow" {
        crate::state(env).graphics.key_window = recv;
    }
    crate::state(env).graphics.views.insert(
        recv,
        ViewNode {
            obj: recv,
            class_name: cls,
            x,
            y,
            w: if w > 0.0 { w } else { 393.0 },
            h: if h > 0.0 { h } else { 852.0 },
            bg_color: [0, 0, 0, 0],
            text: String::new(),
            text_color: [240, 244, 255, 255],
            image_tex: None,
            subviews: Vec::new(),
            hidden: false,
            button_target: 0,
            button_action: String::new(),
        },
    );
    regs.set_ret_int(recv);
}

fn hm_uiview_frame(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(v) = crate::state(env).graphics.views.get(&recv) {
        regs.v[0] = [(v.x as f64).to_bits(), 0];
        regs.v[1] = [(v.y as f64).to_bits(), 0];
        regs.v[2] = [(v.w as f64).to_bits(), 0];
        regs.v[3] = [(v.h as f64).to_bits(), 0];
    } else {
        hm_uiscreen_bounds(env, regs, recv, _sel);
    }
}

fn hm_uiview_bounds(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(v) = crate::state(env).graphics.views.get(&recv) {
        regs.v[0] = [0.0f64.to_bits(), 0];
        regs.v[1] = [0.0f64.to_bits(), 0];
        regs.v[2] = [(v.w as f64).to_bits(), 0];
        regs.v[3] = [(v.h as f64).to_bits(), 0];
    } else {
        hm_uiscreen_bounds(env, regs, recv, _sel);
    }
}

fn hm_uiview_center(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let (cx, cy) = crate::state(env)
        .graphics
        .views
        .get(&recv)
        .map(|v| ((v.x + v.w * 0.5) as f64, (v.y + v.h * 0.5) as f64))
        .unwrap_or((196.5, 426.0));
    regs.v[0] = [cx.to_bits(), 0];
    regs.v[1] = [cy.to_bits(), 0];
}

fn hm_uiview_scale(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let bits = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("contentScaleFactor").copied());
    let s = bits
        .map(f64::from_bits)
        .unwrap_or_else(|| screen_scale(env));
    regs.set_ret_f64(s);
}

fn hm_uiview_set_scale(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let s = regs.v[0][0];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("contentScaleFactor".to_string(), s);
    }
    regs.set_ret_int(0);
}

fn hm_calayer_drawable_props(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(d) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("drawableProperties").copied())
    {
        if d != 0 {
            regs.set_ret_int(d);
            return;
        }
    }
    let d = crate::state(env).objc.alloc_object("NSMutableDictionary");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("drawableProperties".to_string(), d);
    }
    regs.set_ret_int(d);
}

fn hm_calayer_set_drawable_props(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let d = regs.x[2];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("drawableProperties".to_string(), d);
    }
    regs.set_ret_int(0);
}

fn hm_uiview_layer(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(existing) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("layer").copied())
    {
        regs.set_ret_int(existing);
        return;
    }
    let layer = crate::state(env).objc.alloc_object("CAMetalLayer");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("layer".to_string(), layer);
    }
    if let Some(v) = crate::state(env).graphics.views.get(&recv).cloned() {
        crate::state(env).graphics.views.insert(
            layer,
            ViewNode {
                obj: layer,
                class_name: "CAMetalLayer".to_string(),
                ..v
            },
        );
    }
    regs.set_ret_int(layer);
}

fn hm_uiview_add_subview(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let child = regs.x[2];
    if child != 0 {
        let gfx = &mut crate::state(env).graphics;
        let entry = gfx.views.entry(recv).or_insert_with(|| ViewNode {
            obj: recv,
            class_name: "UIView".to_string(),
            x: 0.0,
            y: 0.0,
            w: 393.0,
            h: 852.0,
            bg_color: [0, 0, 0, 0],
            text: String::new(),
            text_color: [255, 255, 255, 255],
            image_tex: None,
            subviews: Vec::new(),
            hidden: false,
            button_target: 0,
            button_action: String::new(),
        });
        if !entry.subviews.contains(&child) {
            entry.subviews.push(child);
        }
    }
    regs.set_ret_int(0);
}

fn hm_uiview_set_bg(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let color_obj = regs.x[2];
    let rgba = crate::state(env)
        .objc
        .objects
        .get(&color_obj)
        .and_then(|o| o.props.get("rgba").copied())
        .unwrap_or(0);
    let c = [
        ((rgba >> 24) & 0xff) as u8,
        ((rgba >> 16) & 0xff) as u8,
        ((rgba >> 8) & 0xff) as u8,
        (rgba & 0xff) as u8,
    ];
    if let Some(v) = crate::state(env).graphics.views.get_mut(&recv) {
        v.bg_color = c;
    }
    regs.set_ret_int(0);
}

fn hm_uiview_set_frame(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let x = f64::from_bits(regs.v[0][0]) as f32;
    let y = f64::from_bits(regs.v[1][0]) as f32;
    let w = f64::from_bits(regs.v[2][0]) as f32;
    let h = f64::from_bits(regs.v[3][0]) as f32;
    let cls = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.class_name.clone())
        .unwrap_or_else(|| "UIView".to_string());
    let entry = crate::state(env)
        .graphics
        .views
        .entry(recv)
        .or_insert_with(|| ViewNode {
            obj: recv,
            class_name: cls,
            x: 0.0,
            y: 0.0,
            w: 393.0,
            h: 852.0,
            bg_color: [0, 0, 0, 0],
            text: String::new(),
            text_color: [240, 244, 255, 255],
            image_tex: None,
            subviews: Vec::new(),
            hidden: false,
            button_target: 0,
            button_action: String::new(),
        });
    entry.x = x;
    entry.y = y;
    if w > 0.0 {
        entry.w = w;
    }
    if h > 0.0 {
        entry.h = h;
    }
    regs.set_ret_int(0);
}

fn hm_uiview_set_hidden(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let hidden = regs.x[2] != 0;
    if let Some(v) = crate::state(env).graphics.views.get_mut(&recv) {
        v.hidden = hidden;
    }
    regs.set_ret_int(0);
}

fn hm_uiimageview_set_image(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let img_obj = regs.x[2];
    let target_view = if sel.starts_with("init") && recv != 0 {
        recv
    } else if sel.starts_with("init") {
        crate::state(env).objc.alloc_object("UIImageView")
    } else {
        recv
    };
    let (tw, th) = crate::state(env)
        .graphics
        .textures
        .get(&img_obj)
        .map(|t| (t.width as f32, t.height as f32))
        .unwrap_or((393.0, 852.0));
    let entry = crate::state(env)
        .graphics
        .views
        .entry(target_view)
        .or_insert_with(|| ViewNode {
            obj: target_view,
            class_name: "UIImageView".to_string(),
            x: 0.0,
            y: 0.0,
            w: tw,
            h: th,
            bg_color: [0, 0, 0, 0],
            text: String::new(),
            text_color: [255, 255, 255, 255],
            image_tex: None,
            subviews: Vec::new(),
            hidden: false,
            button_target: 0,
            button_action: String::new(),
        });
    entry.image_tex = if img_obj != 0 { Some(img_obj) } else { None };
    regs.set_ret_int(if sel.starts_with("init") {
        target_view
    } else {
        0
    });
}

fn hm_uilabel_set_text(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text_ns = regs.x[2];
    let text = crate::state(env)
        .objc
        .read_nsstring(text_ns)
        .unwrap_or_default();
    let gfx = &mut crate::state(env).graphics;
    let v = gfx.views.entry(recv).or_insert_with(|| ViewNode {
        obj: recv,
        class_name: "UILabel".to_string(),
        x: 24.0,
        y: 80.0,
        w: 320.0,
        h: 40.0,
        bg_color: [0, 0, 0, 0],
        text: String::new(),
        text_color: [240, 244, 255, 255],
        image_tex: None,
        subviews: Vec::new(),
        hidden: false,
        button_target: 0,
        button_action: String::new(),
    });
    v.text = text;
    regs.set_ret_int(0);
}

fn hm_uibutton_set_title(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    hm_uilabel_set_text(env, regs, recv, sel);
}

fn hm_uibutton_add_target(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let target = regs.x[2];
    let action_sel = regs.x[3];
    let action = crate::state(env).objc.sel_name(action_sel);
    if let Some(v) = crate::state(env).graphics.views.get_mut(&recv) {
        v.button_target = target;
        v.button_action = action;
    }
    regs.set_ret_int(0);
}

fn hm_uiwindow_set_root_vc(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let vc = regs.x[2];
    crate::state(env).graphics.key_window = recv;
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("rootViewController".to_string(), vc);
    }
    if vc != 0 {
        let v = msg_send_0(env, vc, "view");
        if v != 0 {
            let gfx = &mut crate::state(env).graphics;
            let entry = gfx.views.entry(recv).or_insert_with(|| ViewNode {
                obj: recv,
                class_name: "UIWindow".to_string(),
                x: 0.0,
                y: 0.0,
                w: 393.0,
                h: 852.0,
                bg_color: [0, 0, 0, 0],
                text: String::new(),
                text_color: [255, 255, 255, 255],
                image_tex: None,
                subviews: Vec::new(),
                hidden: false,
                button_target: 0,
                button_action: String::new(),
            });
            if !entry.subviews.contains(&v) {
                entry.subviews.push(v);
            }
        }
    }
    regs.set_ret_int(0);
}

fn hm_uiwindow_root_vc(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let vc = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("rootViewController").copied())
        .unwrap_or(0);
    regs.set_ret_int(vc);
}

fn hm_uiwindow_make_key(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    crate::state(env).graphics.key_window = recv;
    if let Some(vc) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("rootViewController").copied())
    {
        if vc != 0 {
            let _ = msg_send_0(env, vc, "view");
            let already_appeared = crate::state(env)
                .objc
                .objects
                .get(&vc)
                .and_then(|o| o.props.get("appeared").copied())
                .unwrap_or(0)
                != 0;
            if !already_appeared {
                if let Some(o) = crate::state(env).objc.objects.get_mut(&vc) {
                    o.props.insert("appeared".to_string(), 1);
                }
                let _ = msg_send_1(env, vc, "viewWillAppear:", 0);
                let _ = msg_send_1(env, vc, "viewDidAppear:", 0);
            }
        }
    }
    regs.set_ret_int(0);
}

fn hm_uivc_set_view(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let v = regs.x[2];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("view".to_string(), v);
        o.props
            .insert("viewLoaded".to_string(), if v != 0 { 1 } else { 0 });
    }
    regs.set_ret_int(0);
}

fn hm_uivc_is_view_loaded(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let loaded = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("view").copied())
        .unwrap_or(0)
        != 0;
    regs.set_ret_int(loaded as u64);
}

fn hm_uivc_view(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(v) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("view").copied())
    {
        if v != 0 {
            regs.set_ret_int(v);
            return;
        }
    }
    let default_v = crate::state(env).objc.alloc_object("UIView");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("view".to_string(), default_v);
    }
    let nib_name = {
        let objc = &crate::state(env).objc;
        objc.objects
            .get(&recv)
            .and_then(|object| object.props.get("nibName"))
            .and_then(|&name| objc.read_nsstring(name))
    };
    if let Some(name) = nib_name {
        crate::legacy_nib::load_nib(env, &name, recv);
        if let Some(object) = crate::state(env).objc.objects.get_mut(&recv) {
            object.props.remove("viewLoaded");
        }
    }
    let has_guest_load_view = {
        let objc = &crate::state(env).objc;
        objc.objects
            .get(&recv)
            .and_then(|o| objc.classes.get(&o.class_name))
            .and_then(|cls| cls.instance_methods.get("loadView"))
            .map(|imp| matches!(imp, crate::objc::MethodImp::Guest(_)))
            .unwrap_or(false)
    };
    if has_guest_load_view {
        let _ = msg_send_0(env, recv, "loadView");
    }
    let final_v = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("view").copied())
        .filter(|&v| v != 0)
        .unwrap_or(default_v);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("view".to_string(), final_v);
    }
    let already_loaded = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("viewLoaded").copied())
        .unwrap_or(0)
        != 0;
    if !already_loaded {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.props.insert("viewLoaded".to_string(), 1);
        }
        let _ = msg_send_0(env, recv, "viewDidLoad");
    }
    regs.set_ret_int(final_v);
}

fn hm_uicolor_rgba(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let r = (f64::from_bits(regs.v[0][0]).clamp(0.0, 1.0) * 255.0) as u32;
    let g = (f64::from_bits(regs.v[1][0]).clamp(0.0, 1.0) * 255.0) as u32;
    let b = (f64::from_bits(regs.v[2][0]).clamp(0.0, 1.0) * 255.0) as u32;
    let a = (f64::from_bits(regs.v[3][0]).clamp(0.0, 1.0) * 255.0) as u32;
    let packed = ((r << 24) | (g << 16) | (b << 8) | a) as u64;
    let c = crate::state(env).objc.alloc_object("UIColor");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&c) {
        o.props.insert("rgba".to_string(), packed);
    }
    regs.set_ret_int(c);
}

fn hm_uicolor_preset(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    let packed: u64 = match sel {
        "whiteColor" => 0xffff_ffff,
        "blackColor" => 0x0000_00ff,
        "redColor" => 0xef44_44ff,
        "greenColor" => 0x10b9_81ff,
        "blueColor" => 0x3b82_f6ff,
        "yellowColor" => 0xf59e_0bff,
        "orangeColor" => 0xff55_00ff,
        "grayColor" | "lightGrayColor" | "darkGrayColor" => 0x6474_8bff,
        "clearColor" => 0x0000_0000,
        _ => 0x1e29_3bff,
    };
    let c = crate::state(env).objc.alloc_object("UIColor");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&c) {
        o.props.insert("rgba".to_string(), packed);
    }
    regs.set_ret_int(c);
}

fn decode_and_store_texture(env: &mut Environment, img_obj: GuestUSize, bytes: &[u8]) -> bool {
    if let Ok(decoded) = i2d64_ipa::png::decode(bytes)
        .or_else(|_| i2d64_ipa::jpeg::decode(bytes).map_err(|_| i2d64_ipa::png::PngError::NotPng))
    {
        crate::state(env).graphics.textures.insert(
            img_obj,
            GuestTexture {
                width: decoded.width,
                height: decoded.height,
                pixel_format: 70,
                rgba: decoded.rgba,
            },
        );
        return true;
    }
    false
}

fn load_image_into_obj(env: &mut Environment, img_obj: GuestUSize, name: &str) {
    let bundle = crate::state(env).foundation.bundle_path.clone();
    let direct_candidates = [
        name.to_string(),
        format!("{bundle}/{name}"),
        format!("{bundle}/{name}.png"),
        format!("{bundle}/{name}@2x.png"),
        format!("{bundle}/{name}@3x.png"),
        format!("{bundle}/{name}.jpg"),
        format!("{bundle}/{name}.jpeg"),
    ];
    for cand in &direct_candidates {
        if let Ok(bytes) = std::fs::read(cand) {
            if decode_and_store_texture(env, img_obj, &bytes) {
                return;
            }
        }
    }
    let sandbox_root = env.sandbox_root.clone();
    let resolved = crate::state(env).libc.resolve_path(&sandbox_root, name);
    if let Ok(bytes) = std::fs::read(&resolved) {
        if decode_and_store_texture(env, img_obj, &bytes) {
        }
    }
}

fn hm_uiimage_named(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let name_ns = regs.x[2];
    let name = crate::state(env)
        .objc
        .read_nsstring(name_ns)
        .unwrap_or_default();
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    load_image_into_obj(env, img_obj, &name);
    regs.set_ret_int(img_obj);
}

fn hm_uiimage_init_file(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let name_ns = regs.x[2];
    let name = crate::state(env)
        .objc
        .read_nsstring(name_ns)
        .unwrap_or_default();
    let img_obj = if recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("UIImage")
    };
    load_image_into_obj(env, img_obj, &name);
    regs.set_ret_int(img_obj);
}

fn hm_uiimage_with_data(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let data_obj = regs.x[2];
    let img_obj = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("UIImage")
    };
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&data_obj)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    if !bytes.is_empty() {
        decode_and_store_texture(env, img_obj, &bytes);
    }
    regs.set_ret_int(img_obj);
}

fn hm_uiimage_cgimage(_env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(recv);
}

fn hm_uiimage_size(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let (w, h) = crate::state(env)
        .graphics
        .textures
        .get(&recv)
        .map(|t| (t.width as f64, t.height as f64))
        .unwrap_or((128.0, 128.0));
    regs.v[0] = [w.to_bits(), 0];
    regs.v[1] = [h.to_bits(), 0];
}

fn hm_uiimage_scale(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_f64(1.0);
}

/// `UIApplicationMain(argc, argv, principalClassName, delegateClassName)`
fn hm_uiapp_delegate(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(crate::state(env).graphics.app_delegate);
}

fn hm_uiapp_set_delegate(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    crate::state(env).graphics.app_delegate = regs.x[2];
}

pub fn s_UIApplicationMain(env: &mut Environment, regs: &mut Regs) {
    let _argc = regs.arg_int(0);
    let _argv = regs.arg_int(1);
    let principal_ns = regs.arg_int(2);
    let delegate_ns = regs.arg_int(3);

    if crate::state(env).graphics.splash_screens.is_empty() {
        if let Some(bundle_dir) = env.app_bundle.clone() {
            let splashes = preload_bundle_splash_screens(&bundle_dir);
            crate::state(env).graphics.splash_screens = splashes;
        }
    }

    let principal_cls_name = crate::state(env)
        .objc
        .read_nsstring(principal_ns)
        .unwrap_or_default();
    if !principal_cls_name.is_empty() && principal_cls_name != "UIApplication" {
        let custom_app = crate::state(env).objc.alloc_object(&principal_cls_name);
        crate::state(env).graphics.shared_app = custom_app;
        let _ = msg_send_0(env, custom_app, "init");
    }

    let mut delegate_cls_name = crate::state(env)
        .objc
        .read_nsstring(delegate_ns)
        .unwrap_or_default();

    let app = crate::state(env).graphics.shared_app;
    if delegate_cls_name.is_empty() {
        crate::legacy_nib::load_main_nib(env, app);
    }
    let nib_delegate = crate::state(env).graphics.app_delegate;
    if nib_delegate != 0 {
        if let Some(object) = crate::state(env).objc.objects.get(&nib_delegate) {
            delegate_cls_name = object.class_name.clone();
        }
    }

    // Legacy nib-based apps may pass nil. Prefer a class with guest lifecycle
    // methods over placeholder HLE classes that happen to have delegate names.
    if delegate_cls_name.is_empty() {
        let objc = &crate::state(env).objc;
        delegate_cls_name = objc
            .classes
            .values()
            .filter(|class| {
                [
                    "application:didFinishLaunchingWithOptions:",
                    "applicationDidFinishLaunching:",
                ]
                .iter()
                .any(|selector| {
                    matches!(
                        class.instance_methods.get(*selector),
                        Some(MethodImp::Guest(_))
                    )
                })
            })
            .min_by(|a, b| a.name.cmp(&b.name))
            .map(|class| class.name.clone())
            .unwrap_or_else(|| "NSObject".to_string());
    }

    log_info!(
        "UIApplicationMain starting with delegate class {}",
        delegate_cls_name
    );
    let delegate = if nib_delegate != 0 {
        nib_delegate
    } else {
        let delegate = crate::state(env).objc.alloc_object(&delegate_cls_name);
        crate::state(env).graphics.app_delegate = delegate;
        let _ = msg_send_0(env, delegate, "init");
        delegate
    };

    if crate::state(env).graphics.key_window == 0 {
        let default_win = crate::state(env).objc.alloc_object("UIWindow");
        crate::state(env).graphics.key_window = default_win;
        let _ = msg_send_1(env, delegate, "setWindow:", default_win);
    }

    // If there is a guest UIViewController subclass (from Storyboard/NIB), remember it
    // as a fallback ONLY if `didFinishLaunching` does not set up its own rootViewController/views.
    let guest_vc_cls = crate::state(env)
        .objc
        .classes
        .values()
        .find(|c| {
            c.name != "UIViewController"
                && c.name != "UINavigationController"
                && (c.superclass.as_deref() == Some("UIViewController")
                    || c.superclass.as_deref() == Some("GLKViewController")
                    || c.instance_methods.contains_key("viewDidLoad"))
        })
        .map(|c| c.name.clone());

    let opts_dict = crate::state(env).objc.alloc_object("NSMutableDictionary");
    let _ = msg_send_2(
        env,
        delegate,
        "application:willFinishLaunchingWithOptions:",
        app,
        opts_dict,
    );

    let has_launch_with_opts = crate::state(env)
        .objc
        .classes
        .get(&delegate_cls_name)
        .and_then(|c| {
            c.instance_methods
                .get("application:didFinishLaunchingWithOptions:")
        })
        .map(|imp| matches!(imp, crate::objc::MethodImp::Guest(_)))
        .unwrap_or(false);
    if has_launch_with_opts {
        let _ = msg_send_2(
            env,
            delegate,
            "application:didFinishLaunchingWithOptions:",
            app,
            opts_dict,
        );
    } else {
        let _ = msg_send_2(
            env,
            delegate,
            "application:didFinishLaunchingWithOptions:",
            app,
            opts_dict,
        );
        let _ = msg_send_1(env, delegate, "applicationDidFinishLaunching:", app);
    }
    // Lifecycle *notifications* (engines/SDKs commonly gate boot on these
    // observers rather than the delegate callbacks).
    crate::objc::post_local_notification(
        env,
        "UIApplicationDidFinishLaunchingNotification",
        app,
        0,
    );

    let key_win = crate::state(env).graphics.key_window;
    let existing_root_vc = crate::state(env)
        .objc
        .objects
        .get(&key_win)
        .and_then(|o| o.props.get("rootViewController").copied())
        .unwrap_or(0);
    let has_display_links = !crate::state(env).graphics.display_links.is_empty();
    let has_views = !crate::state(env).graphics.views.is_empty();

    if existing_root_vc != 0 {
        let _ = msg_send_0(env, existing_root_vc, "view");
        let already_appeared = crate::state(env)
            .objc
            .objects
            .get(&existing_root_vc)
            .and_then(|o| o.props.get("appeared").copied())
            .unwrap_or(0)
            != 0;
        if !already_appeared {
            if let Some(o) = crate::state(env).objc.objects.get_mut(&existing_root_vc) {
                o.props.insert("appeared".to_string(), 1);
            }
            let _ = msg_send_1(env, existing_root_vc, "viewWillAppear:", 0);
            let _ = msg_send_1(env, existing_root_vc, "viewDidAppear:", 0);
        }
    } else if !has_display_links && !has_views {
        if let Some(vc_name) = guest_vc_cls {
            let vc = crate::state(env).objc.alloc_object(&vc_name);
            let _ = msg_send_0(env, vc, "init");
            let _ = msg_send_0(env, vc, "view");
            let _ = msg_send_1(env, vc, "viewWillAppear:", 0);
            let _ = msg_send_1(env, vc, "viewDidAppear:", 0);
        }
    }

    crate::objc::post_local_notification(
        env,
        "UIApplicationWillEnterForegroundNotification",
        app,
        0,
    );
    let _ = msg_send_1(env, delegate, "applicationDidBecomeActive:", app);
    crate::objc::post_local_notification(env, "UIApplicationDidBecomeActiveNotification", app, 0);

    run_interactive_loop(env);
    regs.set_ret_int(0);
}

/// Interactive 60 FPS display/event loop driven until the user closes
/// the Emulation screen (`SESSION_RUNNING == false`).
fn wait_for_frame(env: &mut Environment, duration: Duration) {
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let perf_t0 = Instant::now();
    std::thread::sleep(duration);
    env.perf.stage_ns[i2d64_core::env::STAGE_PACE_SLEEP] += perf_t0.elapsed().as_nanos() as u64;
    let perf_t1 = Instant::now();
    lock.reacquire(depth);
    env.perf.stage_ns[i2d64_core::env::STAGE_PACE_REACQ] += perf_t1.elapsed().as_nanos() as u64;
}

pub fn run_interactive_loop(env: &mut Environment) {
    let mut last_fps_tick = Instant::now();
    let mut frames_in_sec = 0u32;

    while SESSION_RUNNING.load(Ordering::Relaxed) {
        if SESSION_PAUSED.load(Ordering::Relaxed) {
            wait_for_frame(env, Duration::from_millis(16));
            continue;
        }
        let frame_start = Instant::now();
        let perf_t = Instant::now();

        // 1. Process touch events from Android screen.
        let touches: Vec<TouchInput> = display_buffer()
            .lock()
            .map(|mut fb| fb.touches.drain(..).collect())
            .unwrap_or_default();
        for t in touches {
            deliver_touch(env, t);
        }
        env.perf.stage_ns[i2d64_core::env::STAGE_TOUCHES] += perf_t.elapsed().as_nanos() as u64;

        // 2. Drain main-queue GCD blocks & NSTimers.
        let perf_t = Instant::now();
        drain_main_queue(env);
        tick_timers(env);
        env.perf.stage_ns[i2d64_core::env::STAGE_QUEUE] += perf_t.elapsed().as_nanos() as u64;

        let perf_t = Instant::now();

        // 3. Fire registered CADisplayLink callbacks.
        let links: Vec<DisplayLinkEntry> = crate::state(env)
            .graphics
            .display_links
            .iter()
            .filter(|l| !l.paused)
            .cloned()
            .collect();
        for link in &links {
            if link.target != 0 && !link.selector.is_empty() {
                let _ = msg_send_1(env, link.target, &link.selector, link.link_obj);
            }
        }

        // 3b. If no CADisplayLink is active, tick GLKViewController / custom view `update` / `drawView`
        if links.is_empty() {
            let key_win = crate::state(env).graphics.key_window;
            let root_vc = crate::state(env)
                .objc
                .objects
                .get(&key_win)
                .and_then(|o| o.props.get("rootViewController").copied())
                .unwrap_or(0);
            if root_vc != 0 {
                let has_update = {
                    let objc = &crate::state(env).objc;
                    objc.objects
                        .get(&root_vc)
                        .and_then(|o| objc.classes.get(&o.class_name))
                        .and_then(|c| c.instance_methods.get("update"))
                        .map(|imp| matches!(imp, crate::objc::MethodImp::Guest(_)))
                        .unwrap_or(false)
                };
                if has_update {
                    let _ = msg_send_0(env, root_vc, "update");
                }
            }
        }

        env.perf.stage_ns[i2d64_core::env::STAGE_LINKS] += perf_t.elapsed().as_nanos() as u64;

        // 3c. Drive registered AudioUnit / AUGraph render callbacks so audio engines
        //     don't stall waiting for output buffer consumption.
        let perf_t = Instant::now();
        tick_audio_callbacks(env);
        env.perf.stage_ns[i2d64_core::env::STAGE_AUDIO] += perf_t.elapsed().as_nanos() as u64;

        // 3d. Deliver soft-keyboard input to the guest first responder.
        let perf_t = Instant::now();
        dispatch_keyboard_input(env);
        env.perf.stage_ns[i2d64_core::env::STAGE_KEYBOARD] += perf_t.elapsed().as_nanos() as u64;

        // 4. Composite UIWindow / UIView hierarchy + telemetry HUD into DisplayBuffer.
        let perf_t = Instant::now();
        composite_frame(env);
        SESSION_FRAME_PROGRESS.fetch_add(1, Ordering::Relaxed);
        env.perf.stage_ns[i2d64_core::env::STAGE_COMPOSITE] += perf_t.elapsed().as_nanos() as u64;
        env.perf.frames += 1;
        env.report_perf_if_due();

        frames_in_sec += 1;
        let elapsed_sec = last_fps_tick.elapsed().as_secs_f32();
        if elapsed_sec >= 0.5 {
            let fps = frames_in_sec as f32 / elapsed_sec;
            if let Ok(mut fb) = display_buffer().lock() {
                fb.fps = fps;
            }
            frames_in_sec = 0;
            last_fps_tick = Instant::now();
        }

        let spent = frame_start.elapsed();
        // Uncapped FPS (settings toggle or live JNI override): no frame
        // budget at all - the guest runs as fast as it can render.
        if env.settings.uncapped_fps || LIVE_UNCAPPED_FPS.load(std::sync::atomic::Ordering::Relaxed)
        {
            // no wait
        } else if env.settings.vsync {
            let hz = env.settings.target_refresh_rate.clamp(30, 240) as u64;
            let frame_budget = Duration::from_nanos(1_000_000_000 / hz);
            if spent < frame_budget {
                wait_for_frame(env, frame_budget - spent);
            }
        } else if spent < Duration::from_micros(500) {
            wait_for_frame(env, Duration::from_micros(500) - spent);
        }
    }
}

/// Live uncapped-FPS override (JNI `setUncappedFps`); ORed with
/// `Settings::uncapped_fps` so the toggle applies mid-session.
pub static LIVE_UNCAPPED_FPS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn tick_audio_callbacks(env: &mut Environment) {
    // Self-clocking production. The Android AudioTrack drains the ring at
    // wall-clock 44.1 kHz; producing one 512-frame batch per display
    // frame under-feeds it at any refresh rate (60 Hz -> 30.7k frames/s
    // against 44.1k needed = chronic underrun: the thin, broken sound).
    // Pull in a bounded loop until the ring holds ~100 ms of stereo s16.
    for _ in 0..6 {
        let buffered = audio_ring()
            .lock()
            .map(|ring| ring.len())
            .unwrap_or(0);
        if buffered > 8_820 {
            // ~100 ms buffered (44100 samples/s * 2 ch * 0.1 s).
            break;
        }
        tick_audio_queues(env);
        mix_al_sources(env);
        crate::audio_file::tick_file_players();
        let callbacks = crate::state(env).graphics.audio_render_callbacks.clone();
        if callbacks.is_empty() {
            continue;
        }
        // Layout of the shared io block (allocated once):
        //   0..64    AudioTimeStamp
        //   64..80   AudioUnitRenderActionFlags
        //   80..128  AudioBufferList (2 AudioBuffer slots)
        //   128..32896     plane 0 (32 KiB)
        //   32896..65664   plane 1 (32 KiB, non-interleaved formats)
        const PLANE: u64 = 32_768;
        const IO_TOTAL: u64 = 128 + PLANE * 2;
        let mut io_buf = crate::state(env).graphics.audio_io_buf;
        if io_buf == 0 {
            io_buf = guest_malloc(IO_TOTAL).to_bits();
            if io_buf != 0 {
                unsafe { crate::guest_zero(io_buf, IO_TOTAL as usize) };
                crate::state(env).graphics.audio_io_buf = io_buf;
            }
        }
        if io_buf == 0 {
            return;
        }
        let fmt = crate::state(env).graphics.audio_out_format;
        let frames: u64 = 512;
        let bpf = fmt.bytes_per_frame() as u64;
        let bps = fmt.bytes_per_sample() as u64;
        for (proc_ptr, ref_con) in callbacks {
            if proc_ptr >= 0x10000 {
                // OSStatus (*AURenderCallback)(void *inRefCon [x0],
                //   AudioUnitRenderActionFlags *ioActionFlags [x1],
                //   const AudioTimeStamp *inTimeStamp [x2], UInt32 inBusNumber [x3],
                //   UInt32 inNumberFrames [x4], AudioBufferList *ioData [x5])
                unsafe {
                    if fmt.noninterleaved {
                        // Two single-channel buffers (deinterleaved stereo).
                        guest_write_u32(io_buf + 80, 2);
                        guest_write_u32(io_buf + 88, 1);
                        guest_write_u32(io_buf + 92, (frames * bps).min(PLANE) as u32);
                        guest_write_u64(io_buf + 96, io_buf + 128);
                        guest_write_u32(io_buf + 104, 1);
                        guest_write_u32(io_buf + 108, (frames * bps).min(PLANE) as u32);
                        guest_write_u64(io_buf + 112, io_buf + 128 + PLANE);
                    } else {
                        guest_write_u32(io_buf + 80, 1);
                        guest_write_u32(io_buf + 88, fmt.channels.max(1));
                        guest_write_u32(io_buf + 92, (frames * bpf).min(PLANE) as u32);
                        guest_write_u64(io_buf + 96, io_buf + 128);
                    }
                    // AudioTimeStamp: mSampleTime, mHostTime,
                    // mFlags = kAudioTimeStampSampleTime|HostTime
                    let sample_time = crate::state(env).graphics.audio_sample_time;
                    let host_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    guest_write_u64(io_buf, (sample_time as f64).to_bits());
                    guest_write_u64(io_buf + 8, host_ns);
                    guest_write_u32(io_buf + 56, 3);
                }
                let mut regs = Regs::new();
                regs.x[0] = ref_con;
                regs.x[1] = io_buf + 64;
                regs.x[2] = io_buf;
                regs.x[3] = 0;
                regs.x[4] = frames;
                regs.x[5] = io_buf + 80;
                log_once!(
                    "audio: render callback invoked ({} frames @{}Hz)",
                    frames,
                    fmt.rate
                );
                let stack_top = env.threads.current_stack_top();
                let _ =
                    i2d64_core::abi::call_guest_function(env, proc_ptr, &mut regs, &[], stack_top);
                crate::state(env).graphics.audio_ticks =
                    crate::state(env).graphics.audio_ticks.wrapping_add(1);
            }
        }
        crate::state(env).graphics.audio_sample_time = crate::state(env)
            .graphics
            .audio_sample_time
            .wrapping_add(frames);
        // Convert the rendered PCM to interleaved stereo s16 @ 44.1 kHz
        // (honoring the format the guest declared) and ship it to the ring.
        // The ring is capped at 0.5 s so stale audio never builds up latency.
        let samples = unsafe {
            let p0len = if fmt.noninterleaved { frames * bps } else { frames * bpf };
            let plane0 = std::slice::from_raw_parts(
                (io_buf + 128) as *const u8,
                p0len.min(PLANE) as usize,
            );
            let plane1 = if fmt.noninterleaved {
                Some(std::slice::from_raw_parts(
                    (io_buf + 128 + PLANE) as *const u8,
                    (frames * bps).min(PLANE) as usize,
                ))
            } else {
                None
            };
            decode_pcm_frames(plane0, plane1, frames as usize, &fmt)
        };
        let out = resample_stereo_s16(&samples, fmt.rate);
        push_audio_samples(&out);
        // Telemetry: one line every ~5 s of driven callbacks so a silent
        // device still tells us whether rendering happens at all and in
        // which format.
        let ticks = crate::state(env).graphics.audio_ticks;
        if ticks % 300 == 1 {
            let ring = audio_ring()
                .lock()
                .map(|ring| ring.len())
                .unwrap_or(0);
            let peak = out.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
            log_info!(
                "audio: callbacks={ticks} fmt={rate:.0}Hz {ch}ch {bits}bit{ni} ring={ring} samples peak={peak}",
                rate = fmt.rate,
                ch = fmt.channels,
                bits = fmt.bits,
                ni = if fmt.noninterleaved { " noninterleaved" } else { if fmt.float { " float" } else { "" } },
            );
        }
    }
}

fn tick_audio_queues(env: &mut Environment) {
    let mut jobs: Vec<(u64, u64, u64, u64, GuestAudioFormat)> = Vec::new();
    {
        let graphics = &mut crate::state(env).graphics;
        for (&aq, queue) in graphics.audio_queues.iter_mut() {
            if !queue.started {
                continue;
            }
            if let Some(buffer) = queue.enqueued.pop_front() {
                jobs.push((queue.callback, queue.user_data, aq, buffer, queue.format));
            }
        }
    }
    for (callback, user_data, aq, buffer, fmt) in jobs {
        if callback >= 0x10000 {
            let mut regs = Regs::new();
            regs.x[0] = user_data;
            regs.x[1] = aq;
            regs.x[2] = buffer;
            let stack_top = env.threads.current_stack_top();
            let _ = i2d64_core::abi::call_guest_function(env, callback, &mut regs, &[], stack_top);
        }
        // AudioQueueBuffer: mAudioDataBytesCapacity@0, mAudioData@8, mAudioDataByteSize@16
        let (data, filled) = unsafe {
            (
                guest_read_u64(buffer + 8),
                guest_read_u32(buffer + 16) as usize,
            )
        };
        if data >= 0x10000 && filled >= 2 {
            let filled = filled.min(1 << 18);
            let bpf = fmt.bytes_per_frame().max(2);
            let frames = filled / bpf;
            let samples = unsafe {
                decode_pcm_frames(
                    std::slice::from_raw_parts(data as *const u8, frames * bpf),
                    None,
                    frames,
                    &fmt,
                )
            };
            let out = resample_stereo_s16(&samples, fmt.rate);
            push_audio_samples(&out);
        }
        unsafe { guest_write_u32(buffer + 16, 0) }; // consumed
    }
}

/// PCM push for OpenAL buffer playback (delegates to the shared ring).
fn push_pcm_samples(samples: &[i16]) {
    push_audio_samples(samples);
}

/// Drain up to `out.len()` interleaved s16 samples of rendered guest audio
/// into `out`; returns how many samples were written (the rest stays
/// untouched for the caller to zero-fill).
pub fn pull_audio_pcm(out: &mut [i16]) -> usize {
    // Blocking lock on the dedicated audio ring (never shared with frames).
    let Ok(mut ring) = audio_ring().lock() else {
        return 0;
    };
    let n = out.len().min(ring.len());
    for sample in out.iter_mut().take(n) {
        *sample = ring.pop_front().unwrap_or(0);
    }
    n
}

/// Characters typed on the Android soft keyboard. `'\u{08}'` requests one
/// backspace on the guest first responder.
pub fn keyboard_input(text: &str) {
    // Blocking lock: dropped chars are dropped input.
    if let Ok(mut fb) = display_buffer().lock() {
        for ch in text.chars() {
            if fb.keyboard_text.len() < 512 {
                fb.keyboard_text.push_back(ch);
            }
        }
    }
}

pub fn keyboard_backspace(count: u32) {
    if let Ok(mut fb) = display_buffer().lock() {
        for _ in 0..count.min(64) {
            if fb.keyboard_text.len() < 512 {
                fb.keyboard_text.push_back('\u{08}');
            }
        }
    }
}

/// Deliver queued soft-keyboard input to the guest first responder
/// (`UIKeyInput`: `insertText:` / `deleteBackward`).
fn dispatch_keyboard_input(env: &mut Environment) {
    let events: Vec<char> = {
        let Ok(mut fb) = display_buffer().lock() else {
            return;
        };
        fb.keyboard_text.drain(..).collect()
    };
    if events.is_empty() {
        return;
    }
    let target = crate::state(env).graphics.first_responder;
    if target < 0x10000 {
        return;
    }
    for ch in events {
        if ch == '\u{08}' {
            crate::objc::msg_send_0(env, target, "deleteBackward");
        } else {
            let mut text = String::new();
            text.push(ch);
            let ns = crate::state(env).objc.alloc_nsstring(&text);
            crate::objc::msg_send_1(env, target, "insertText:", ns);
        }
    }
}

fn hm_uitouch_location(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let (x, y) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| {
            (
                o.props.get("x").copied().unwrap_or(0),
                o.props.get("y").copied().unwrap_or(0),
            )
        })
        .unwrap_or((0, 0));
    regs.v[0] = [x, 0];
    regs.v[1] = [y, 0];
}

fn hm_uitouch_prev_location(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let (x, y) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| {
            let px = o
                .props
                .get("prev_x")
                .copied()
                .or_else(|| o.props.get("x").copied())
                .unwrap_or(0);
            let py = o
                .props
                .get("prev_y")
                .copied()
                .or_else(|| o.props.get("y").copied())
                .unwrap_or(0);
            (px, py)
        })
        .unwrap_or((0, 0));
    regs.v[0] = [x, 0];
    regs.v[1] = [y, 0];
}

fn hm_uitouch_view(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let v = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("view").copied())
        .filter(|&v| v != 0)
        .unwrap_or_else(|| crate::state(env).graphics.key_window);
    regs.set_ret_int(v);
}

fn hm_uitouch_window(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let w = crate::state(env).graphics.key_window;
    regs.set_ret_int(w);
}

fn hm_uitouch_phase(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let p = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("phase").copied())
        .unwrap_or(0);
    regs.set_ret_int(p);
}

fn hm_uitouch_tap_count(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(1);
}

fn hm_uitouch_timestamp(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    s_CACurrentMediaTime(env, regs);
}

fn hm_uievent_touches(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let set = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("touches").copied())
        .unwrap_or(0);
    regs.set_ret_int(set);
}

fn deliver_touch(env: &mut Environment, t: TouchInput) {
    // Check if a UIButton or interactive view was tapped on Ended phase (2 or 3).
    if t.phase == 2 || t.phase == 3 {
        let buttons: Vec<(GuestUSize, GuestUSize, String)> = crate::state(env)
            .graphics
            .views
            .values()
            .filter(|v| {
                !v.hidden
                    && v.button_target != 0
                    && !v.button_action.is_empty()
                    && t.x >= v.x
                    && t.x <= v.x + v.w
                    && t.y >= v.y
                    && t.y <= v.y + v.h
            })
            .map(|v| (v.obj, v.button_target, v.button_action.clone()))
            .collect();
        for (btn, target, action) in buttons {
            let _ = msg_send_1(env, target, &action, btn);
        }
    }

    // Reuse the same UITouch object across Began -> Moved -> Ended for a pointer_id
    // because Cocos2d-x (`CCEAGLView`) keys active touches by the `UITouch*` address!
    let touch_obj =
        if let Some(&existing) = crate::state(env).graphics.active_touches.get(&t.pointer_id) {
            existing
        } else {
            let obj = crate::state(env).objc.alloc_object("UITouch");
            crate::state(env)
                .graphics
                .active_touches
                .insert(t.pointer_id, obj);
            obj
        };
    if t.phase >= 2 {
        crate::state(env)
            .graphics
            .active_touches
            .remove(&t.pointer_id);
    }

    let key_win = crate::state(env).graphics.key_window;
    // Find a responder view (e.g. EAGLView / CCEAGLView / GLKView / MTKView)
    let target_view = crate::state(env)
        .graphics
        .views
        .keys()
        .copied()
        .find(|&v| v != key_win)
        .unwrap_or(key_win);

    if let Some(o) = crate::state(env).objc.objects.get_mut(&touch_obj) {
        let prev_x = o
            .props
            .get("x")
            .copied()
            .unwrap_or_else(|| (t.x as f64).to_bits());
        let prev_y = o
            .props
            .get("y")
            .copied()
            .unwrap_or_else(|| (t.y as f64).to_bits());
        let ui_phase = match t.phase {
            0 => 0u64,     // UITouchPhaseBegan
            1 => 1u64,     // UITouchPhaseMoved
            2 | 3 => 3u64, // UITouchPhaseEnded
            _ => 4u64,     // UITouchPhaseCancelled
        };
        o.props.insert("prev_x".to_string(), prev_x);
        o.props.insert("prev_y".to_string(), prev_y);
        o.props.insert("x".to_string(), (t.x as f64).to_bits());
        o.props.insert("y".to_string(), (t.y as f64).to_bits());
        o.props.insert("phase".to_string(), ui_phase);
        o.props.insert("view".to_string(), target_view);
        o.props.insert("window".to_string(), key_win);
    }

    let set_obj = crate::state(env).objc.alloc_object("NSSet");
    if let Some(so) = crate::state(env).objc.objects.get_mut(&set_obj) {
        so.array_val.push(touch_obj);
    }
    let event_obj = crate::state(env).objc.alloc_object("UIEvent");
    if let Some(eo) = crate::state(env).objc.objects.get_mut(&event_obj) {
        eo.props.insert("touches".to_string(), set_obj);
    }

    let sel = match t.phase {
        0 => "touchesBegan:withEvent:",
        1 => "touchesMoved:withEvent:",
        2 | 3 => "touchesEnded:withEvent:",
        _ => "touchesCancelled:withEvent:",
    };

    // Deliver touch to all guest views/responders that implement `touchesBegan:withEvent:`
    let mut responders: Vec<GuestUSize> = Vec::new();
    for &v in crate::state(env).graphics.views.keys() {
        if v != 0 && !responders.contains(&v) {
            responders.push(v);
        }
    }
    if key_win != 0 {
        if let Some(vc) = crate::state(env)
            .objc
            .objects
            .get(&key_win)
            .and_then(|o| o.props.get("rootViewController").copied())
        {
            if vc != 0 && !responders.contains(&vc) {
                responders.push(vc);
            }
            if let Some(vc_view) = crate::state(env)
                .objc
                .objects
                .get(&vc)
                .and_then(|o| o.props.get("view").copied())
            {
                if vc_view != 0 && !responders.contains(&vc_view) {
                    responders.push(vc_view);
                }
            }
        }
        if !responders.contains(&key_win) {
            responders.push(key_win);
        }
    }
    // Also check any allocated guest object whose class implements `sel`
    let extra_responders: Vec<GuestUSize> = {
        let objc = &crate::state(env).objc;
        objc.objects
            .iter()
            .filter_map(|(&ptr, obj)| {
                let mut cur = Some(obj.class_name.as_str());
                while let Some(cn) = cur {
                    if let Some(c) = objc.classes.get(cn) {
                        if matches!(c.instance_methods.get(sel), Some(MethodImp::Guest(_))) {
                            return Some(ptr);
                        }
                        cur = c.superclass.as_deref();
                    } else {
                        break;
                    }
                }
                None
            })
            .collect()
    };
    for r in extra_responders {
        if !responders.contains(&r) {
            responders.push(r);
        }
    }

    for resp in responders {
        let _ = msg_send_2(env, resp, sel, set_obj, event_obj);
    }
}

pub fn composite_frame(env: &mut Environment) {
    // Read before the graphics borrow below (E0503).
    let force_composition = env.settings.force_composition;
    let splash_frames = {
        let gfx = &mut crate::state(env).graphics;
        gfx.splash_frames_elapsed = gfx.splash_frames_elapsed.saturating_add(1);
        gfx.splash_frames_elapsed
    };
    let gfx = &crate::state(env).graphics;
    let has_clear = gfx.has_custom_clear;
    let clear_col = gfx.clear_color;
    let draw_calls = gfx.draw_calls;
    let views = &gfx.views;
    let textures = &gfx.textures;
    let splash_count = gfx.splash_screens.len().min(2);
    let guest_has_rendered = draw_calls > 0;
    let active_splash = if splash_count > 0 && !guest_has_rendered {
        let frames_per_splash = 24u32;
        let idx = ((splash_frames.saturating_sub(1)) / frames_per_splash) as usize;
        if idx < splash_count {
            gfx.splash_screens.get(idx).cloned()
        } else {
            None
        }
    } else {
        None
    };

    if let Ok(mut fb) = display_buffer().lock() {
        if fb.explicit_present {
            // Metal and EAGL finalize their own counts at presentation.
            fb.frame_number += 1;
        } else {
            fb.finish_frame();
        }
        if let Some(splash) = active_splash {
            if let Ok(mut guard) = last_splash_texture().lock() {
                *guard = Some(splash.clone());
            }
            blit_splash_to_fb(&mut fb, &splash);
            return;
        }
        if let Ok(mut guard) = last_splash_texture().lock() {
            *guard = None;
        }
        if has_clear && draw_calls == 0 {
            fb.clear(clear_col[0], clear_col[1], clear_col[2], clear_col[3]);
        } else if !has_clear && draw_calls == 0 && views.is_empty() {
            fb.clear(0, 0, 0, 255);
        }

        // An empty view can exist throughout startup without painting over
        // the emulator's splash. Keep the boot timeout active in that case.
        if !SESSION_GUEST_PRESENTED.load(Ordering::Relaxed)
            && gfx.key_window != 0
            && views.iter().any(|(&id, view)| {
                id != gfx.key_window
                    && !view.hidden
                    && view.w > 0.0
                    && view.h > 0.0
                    && (view.bg_color[3] != 0
                        || (!view.text.is_empty() && view.text_color[3] != 0)
                        || view
                            .image_tex
                            .is_some_and(|image| textures.contains_key(&image)))
            })
        {
            SESSION_GUEST_PRESENTED.store(true, Ordering::Release);
        }

        // Composite UIKit views created by the guest.
        // IMPORTANT: When OpenGL ES / Metal draw calls are active (`draw_calls > 0`),
        // never paint opaque view `bg_color` (such as UIWindow's black background) over
        // the already-rendered 3D/2D framebuffer!
        for v in views.values() {
            if v.hidden {
                continue;
            }
            // Force Composition (settings): paint view backgrounds over the
            // GL frame too, like real UIKit layer composition — for games
            // whose HUD panels/dialogs vanish behind the GL layer. Off by
            // default (skipping the fills saves fill-rate).
            if v.bg_color[3] > 0 && (draw_calls == 0 || force_composition) {
                fb.fill_rect(v.x as i32, v.y as i32, v.w as i32, v.h as i32, v.bg_color);
            }
            if let Some(tex_id) = v.image_tex {
                if let Some(t) = textures.get(&tex_id) {
                    fb.blit_rgba(
                        &t.rgba, t.width, t.height, v.x as i32, v.y as i32, v.w as i32, v.h as i32,
                    );
                }
            }
            if !v.text.is_empty() {
                fb.draw_text(v.x as i32 + 6, v.y as i32 + 8, &v.text, 2, v.text_color);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CoreGraphics & AudioToolbox / OpenAL C functions
// ---------------------------------------------------------------------------

pub fn s_CGColorSpaceCreateDeviceRGB(env: &mut Environment, regs: &mut Regs) {
    let cs = crate::state(env).objc.alloc_object("CGColorSpace");
    regs.set_ret_int(cs);
}

pub fn s_CGBitmapContextCreate(env: &mut Environment, regs: &mut Regs) {
    let data_ptr = regs.arg_int(0);
    let w = regs.arg_int(1).clamp(1, 2048);
    let h = regs.arg_int(2).clamp(1, 2048);
    let bpr = regs.arg_int(4).max(w * 4);
    let ctx = crate::state(env).objc.alloc_object("CGContext");
    let buf = if data_ptr != 0 {
        data_ptr
    } else {
        guest_malloc((bpr * h) as GuestUSize).to_bits()
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&ctx) {
        o.props.insert("data".to_string(), buf);
        o.props.insert("width".to_string(), w);
        o.props.insert("height".to_string(), h);
        o.props.insert("bpr".to_string(), bpr);
    }
    regs.set_ret_int(ctx);
}

pub fn s_CGBitmapContextGetData(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let ptr = crate::state(env)
        .objc
        .objects
        .get(&ctx)
        .and_then(|o| o.props.get("data").copied())
        .unwrap_or(0);
    regs.set_ret_int(ptr);
}

pub fn s_CGBitmapContextGetWidth(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let w = crate::state(env)
        .objc
        .objects
        .get(&ctx)
        .and_then(|o| o.props.get("width").copied())
        .unwrap_or(256);
    regs.set_ret_int(w);
}

pub fn s_CGBitmapContextGetHeight(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let h = crate::state(env)
        .objc
        .objects
        .get(&ctx)
        .and_then(|o| o.props.get("height").copied())
        .unwrap_or(256);
    regs.set_ret_int(h);
}

pub fn s_CGBitmapContextGetBytesPerRow(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let bpr = crate::state(env)
        .objc
        .objects
        .get(&ctx)
        .and_then(|o| o.props.get("bpr").copied())
        .unwrap_or(1024);
    regs.set_ret_int(bpr);
}

pub fn s_CGBitmapContextCreateImage(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let (data_ptr, w, h) = crate::state(env)
        .objc
        .objects
        .get(&ctx)
        .map(|o| {
            (
                o.props.get("data").copied().unwrap_or(0),
                o.props.get("width").copied().unwrap_or(256) as u32,
                o.props.get("height").copied().unwrap_or(256) as u32,
            )
        })
        .unwrap_or((0, 256, 256));
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    let len = (w * h * 4) as usize;
    let rgba = if data_ptr >= 0x10000 && env.memory.is_mapped(data_ptr, len as GuestUSize) {
        unsafe { crate::guest_read(data_ptr, len) }
    } else {
        vec![0u8; len]
    };
    crate::state(env).graphics.textures.insert(
        img_obj,
        GuestTexture {
            width: w,
            height: h,
            pixel_format: 70,
            rgba,
        },
    );
    regs.set_ret_int(img_obj);
}

pub fn s_CGContextDrawImage(env: &mut Environment, regs: &mut Regs) {
    // x0 = CGContextRef, d0..d3 = CGRect, x1 = CGImageRef.
    let state = crate::state(env);
    let Some(context) = state.objc.objects.get(&regs.arg_int(0)) else {
        return;
    };
    let Some(texture) = state.graphics.textures.get(&regs.arg_int(1)) else {
        return;
    };
    let data = *context.props.get("data").unwrap_or(&0);
    let width = context.props.get("width").copied().unwrap_or(0) as usize;
    let height = context.props.get("height").copied().unwrap_or(0) as usize;
    let stride = context.props.get("bpr").copied().unwrap_or(0) as usize;
    let source_width = texture.width as usize;
    let source_height = texture.height as usize;
    let row_bytes = width * 4;
    let Some(size) = stride.checked_mul(height) else {
        return;
    };
    if data < 0x10000
        || row_bytes > stride
        || size > isize::MAX as usize
        || data.checked_add(size as u64).is_none()
        || source_width == 0
        || source_height == 0
    {
        return;
    }

    // A supplied CGBitmapContext buffer is valid for stride * height bytes.
    // The guest may allocate it on the native heap, outside the Mach-O maps.
    let mut scaled_row = Vec::new();
    for y in 0..height {
        let source_offset = y * source_height / height * source_width * 4;
        let Some(source) = texture
            .rgba
            .get(source_offset..source_offset + source_width * 4)
        else {
            return;
        };
        let target = data + (y * stride) as u64;
        let row = if width == source_width {
            source
        } else {
            scaled_row.resize(row_bytes, 0);
            for (x, pixel) in scaled_row.chunks_exact_mut(4).enumerate() {
                let sample = x * source_width / width * 4;
                pixel.copy_from_slice(&source[sample..sample + 4]);
            }
            &scaled_row
        };
        unsafe { crate::guest_write(target, row) };
    }
}

pub fn s_CGImageGetWidth(env: &mut Environment, regs: &mut Regs) {
    let img = regs.arg_int(0);
    let w = crate::state(env)
        .graphics
        .textures
        .get(&img)
        .map(|t| t.width as u64)
        .unwrap_or(256);
    regs.set_ret_int(w);
}

pub fn s_CGImageGetHeight(env: &mut Environment, regs: &mut Regs) {
    let img = regs.arg_int(0);
    let h = crate::state(env)
        .graphics
        .textures
        .get(&img)
        .map(|t| t.height as u64)
        .unwrap_or(256);
    regs.set_ret_int(h);
}

pub fn s_CGImageGetBitsPerComponent(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(8);
}

pub fn s_CGImageGetBitsPerPixel(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(32);
}

pub fn s_CGImageGetBytesPerRow(env: &mut Environment, regs: &mut Regs) {
    let img = regs.arg_int(0);
    let w = crate::state(env)
        .graphics
        .textures
        .get(&img)
        .map(|t| t.width as u64)
        .unwrap_or(256);
    regs.set_ret_int(w * 4);
}

pub fn s_CGImageGetAlphaInfo(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1); // kCGImageAlphaPremultipliedLast
}

pub fn s_CGImageGetDataProvider(_env: &mut Environment, regs: &mut Regs) {
    let img = regs.arg_int(0);
    regs.set_ret_int(img);
}

pub fn s_CGDataProviderCopyData(env: &mut Environment, regs: &mut Regs) {
    let img = regs.arg_int(0);
    let rgba = crate::state(env)
        .graphics
        .textures
        .get(&img)
        .map(|t| t.rgba.clone())
        .unwrap_or_else(|| vec![255u8; 64 * 64 * 4]);
    let data_obj = crate::state(env).objc.alloc_object("NSData");
    let guest_buf = guest_malloc(rgba.len().max(1) as GuestUSize).to_bits();
    if guest_buf != 0 && !rgba.is_empty() {
        unsafe { crate::guest_write(guest_buf, &rgba) };
    }
    if let Some(o) = crate::state(env).objc.objects.get_mut(&data_obj) {
        o.bytes_val = rgba;
        o.props.insert("bytes_ptr".to_string(), guest_buf);
    }
    regs.set_ret_int(data_obj);
}

pub fn s_CGDataProviderCreateWithFilename(env: &mut Environment, regs: &mut Regs) {
    let path_ptr = regs.arg_int(0);
    let path = unsafe { crate::guest_string(path_ptr) }.unwrap_or_default();
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    load_image_into_obj(env, img_obj, &path);
    regs.set_ret_int(img_obj);
}

pub fn s_CGDataProviderCreateWithURL(env: &mut Environment, regs: &mut Regs) {
    let url = regs.arg_int(0);
    let path = crate::state(env)
        .objc
        .read_nsstring(url)
        .unwrap_or_default();
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    load_image_into_obj(env, img_obj, &path);
    regs.set_ret_int(img_obj);
}

pub fn s_CGDataProviderCreateWithCFData(env: &mut Environment, regs: &mut Regs) {
    let cfdata = regs.arg_int(0);
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&cfdata)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    if !bytes.is_empty() {
        decode_and_store_texture(env, img_obj, &bytes);
    }
    regs.set_ret_int(img_obj);
}

pub fn s_CGDataProviderCreateWithData(env: &mut Environment, regs: &mut Regs) {
    let _info = regs.arg_int(0);
    let ptr = regs.arg_int(1);
    let size = (regs.arg_int(2) as usize).min(32 * 1024 * 1024);
    let img_obj = crate::state(env).objc.alloc_object("UIImage");
    if ptr >= 0x10000 && size > 0 && env.memory.is_mapped(ptr, size as GuestUSize) {
        let bytes = unsafe { crate::guest_read(ptr, size) };
        if !decode_and_store_texture(env, img_obj, &bytes) {
            if let Some(o) = crate::state(env).objc.objects.get_mut(&img_obj) {
                o.bytes_val = bytes;
            }
        }
    }
    regs.set_ret_int(img_obj);
}

pub fn s_CGImageCreateFromProvider(_env: &mut Environment, regs: &mut Regs) {
    let provider = regs.arg_int(0);
    regs.set_ret_int(provider);
}

pub fn s_CGImageSourceCreateImageAtIndex(_env: &mut Environment, regs: &mut Regs) {
    let src = regs.arg_int(0);
    regs.set_ret_int(src);
}

pub fn s_CGImageSourceGetCount(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1);
}

// ---------------------------------------------------------------------------
// Metal shader runtime: real libraries, functions and pipeline states.
//
// `newLibraryWithSource:` parses MSL for real (see `crate::msl`) and pipeline
// states carry translated GLSL that the draw path executes on the device GPU
// through the GLES driver - the metal2vulkan idea with GLSL as the first
// backend. Compiled metallibs (AIR bitcode) cannot execute yet; their
// objects still resolve by name and the draw path reports the gap instead of
// pretending.
// ---------------------------------------------------------------------------

struct MslFunctionObj {
    lib: Option<std::sync::Arc<crate::msl::Library>>,
    name: String,
#[allow(dead_code)]
    stage: Option<&'static str>,
}

struct MetalPso {
#[allow(dead_code)]
    vs: Option<crate::msl::GlslShader>,
    #[allow(dead_code)]
    fs: Option<crate::msl::GlslShader>,
    /// Compiled GL program (0 = compile lazily at first draw).
    #[allow(dead_code)]
    program: u32,
}

struct MetalRuntime {
    /// Source-compiled libraries.
    libs: HashMap<GuestUSize, std::sync::Arc<crate::msl::Library>>,
    /// Raw metallibs (AIR): resolvable by name, not executable yet.
    raw_libs: HashMap<GuestUSize, Vec<u8>>,
    funcs: HashMap<GuestUSize, MslFunctionObj>,
    psos: HashMap<GuestUSize, MetalPso>,
}

static METAL_RT: std::sync::Mutex<Option<MetalRuntime>> = std::sync::Mutex::new(None);

fn metal_rt() -> std::sync::MutexGuard<'static, Option<MetalRuntime>> {
    let mut g = METAL_RT.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(MetalRuntime {
            libs: HashMap::new(),
            raw_libs: HashMap::new(),
            funcs: HashMap::new(),
            psos: HashMap::new(),
        });
    }
    g
}

/// `+[MTLDevice newLibraryWithSource:options:error:]` and friends. The
/// source variant is a real MSL compile; data/file/URL variants load the
/// bytes and resolve function names from them.
fn hm_mtldevice_new_library(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    sel: &str,
) {
    let lib_obj = crate::state(env).objc.alloc_object("MTLLibrary");
    match sel {
        "newLibraryWithSource:options:error:" => {
            let source = crate::state(env)
                .objc
                .read_nsstring(regs.x[2])
                .unwrap_or_default();
            let err_out = regs.x[4];
            let parsed = crate::msl::parse_library(&source);
            let n = parsed.funcs.len();
            i2d64_log::log_info!(
                "MTLLibrary: compiled {} entries from MSL source ({} bytes)",
                n,
                source.len()
            );
            metal_rt()
                .as_mut()
                .unwrap()
                .libs
                .insert(lib_obj, std::sync::Arc::new(parsed));
            if err_out != 0 {
                unsafe { guest_write_u64(err_out, 0) };
            }
            regs.set_ret_int(lib_obj);
        }
        "newLibraryWithData:error:" => {
            let data_obj = regs.x[2];
            let err_out = regs.x[3];
            let bytes = crate::state(env)
                .objc
                .objects
                .get(&data_obj)
                .map(|o| o.bytes_val.clone())
                .unwrap_or_default();
            install_raw_or_text_lib(env, lib_obj, bytes);
            if err_out != 0 {
                unsafe { guest_write_u64(err_out, 0) };
            }
            regs.set_ret_int(lib_obj);
        }
        "newLibraryWithFile:error:" | "newLibraryWithURL:error:" => {
            let path_ptr = regs.x[2];
            let err_out = regs.x[3];
            let path = crate::state(env)
                .objc
                .read_nsstring(path_ptr)
                .unwrap_or_default();
            let sandbox = env.sandbox_root.clone();
            let host = {
                let st = crate::state(env);
                st.libc.resolve_path(&sandbox, &path)
            };
            let bytes = std::fs::read(&host).unwrap_or_default();
            i2d64_log::log_info!(
                "MTLLibrary: loaded {} bytes from {}",
                bytes.len(),
                host.display()
            );
            install_raw_or_text_lib(env, lib_obj, bytes);
            if err_out != 0 {
                unsafe { guest_write_u64(err_out, 0) };
            }
            regs.set_ret_int(lib_obj);
        }
        _ => {
            // newDefaultLibrary / newDefaultLibraryWithBundle:error: - try
            // the standard location inside the sandbox.
            let bytes = std::fs::read(
                env.sandbox_root
                    .join("Payload")
                    .join("default.metallib"),
            )
            .or_else(|_| std::fs::read(env.sandbox_root.join("default.metallib")))
            .unwrap_or_default();
            if bytes.is_empty() {
                i2d64_log::log_info!(
                    "MTLLibrary: no default.metallib in {} - empty library",
                    env.sandbox_root.display()
                );
            } else {
                install_raw_or_text_lib(env, lib_obj, bytes);
            }
            regs.set_ret_int(lib_obj);
        }
    }
}

/// Text passed as data is still MSL source; anything else keeps the raw
/// bytes for name lookup (metallib/AIR execution is a reported gap).
fn install_raw_or_text_lib(_env: &mut Environment, lib_obj: GuestUSize, bytes: Vec<u8>) {
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if text.contains("metal_stdlib") || text.contains("vertex ") || text.contains("fragment ") {
            let parsed = crate::msl::parse_library(text);
            if !parsed.funcs.is_empty() {
                metal_rt()
                    .as_mut()
                    .unwrap()
                    .libs
                    .insert(lib_obj, std::sync::Arc::new(parsed));
                return;
            }
        }
    }
    i2d64_log::log_info!(
        "MTLLibrary: {} bytes of compiled metallib (AIR) - function names resolve, shader execution is not implemented for AIR yet",
        bytes.len()
    );
    metal_rt()
        .as_mut()
        .unwrap()
        .raw_libs
        .insert(lib_obj, bytes);
}

/// `-[MTLLibrary newFunctionWithName:]`
fn hm_mtllibrary_new_fn(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let fn_name = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_else(|| "main0".to_string());
    let f = crate::state(env).objc.alloc_object("MTLFunction");
    let mut rt = metal_rt();
    let rt = rt.as_mut().unwrap();
    if let Some(lib) = rt.libs.get(&recv) {
        match crate::msl::entry_stage(lib, &fn_name) {
            Some(stage) => {
                rt.funcs.insert(
                    f,
                    MslFunctionObj {
                        lib: Some(lib.clone()),
                        name: fn_name.clone(),
                        stage: Some(stage),
                    },
                );
                i2d64_log::log_info!("MTLFunction: {fn_name} ({stage})");
            }
            None => {
                // Real semantics: a missing entry point is nil.
                i2d64_log::log_info!("MTLFunction: {fn_name} not found in library -> nil");
                regs.set_ret_int(0);
                return;
            }
        }
    } else {
        let present = rt
            .raw_libs
            .get(&recv)
            .map(|b| {
                let needle = fn_name.as_bytes();
                b.windows(needle.len()).any(|w| w == needle)
            })
            .unwrap_or(false);
        rt.funcs.insert(
            f,
            MslFunctionObj {
                lib: None,
                name: fn_name.clone(),
                stage: None,
            },
        );
        if !present {
            i2d64_log::log_info!("MTLFunction: {fn_name} not found in metallib (name scan)");
        }
    }
    regs.set_ret_int(f);
}

/// `-[MTLRenderPipelineDescriptor setVertexFunction:]` / `setFragmentFunction:`
fn hm_mtlpso_desc_set_fn(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let key = if _sel.starts_with("setVertex") {
        "vertexFunction"
    } else {
        "fragmentFunction"
    };
    let val = regs.x[2];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert(key.to_string(), val);
    }
    regs.set_ret_int(0);
}

/// `newRenderPipelineStateWithDescriptor:error:` - translate both stages
/// now so the draw path only compiles GL.
fn hm_mtldevice_new_pso(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let desc = regs.x[2];
    let err_out = regs.x[3];
    if err_out != 0 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let pso = crate::state(env)
        .objc
        .alloc_object("MTLRenderPipelineState");
    let (vs_obj, fs_obj) = {
        let objs = &crate::state(env).objc.objects;
        let get = |k: &str| {
            objs.get(&desc)
                .and_then(|o| o.props.get(k).copied())
                .unwrap_or(0)
        };
        (get("vertexFunction"), get("fragmentFunction"))
    };
    let (vs, fs) = {
        let rt = metal_rt();
        let rt = rt.as_ref().unwrap();
        let translate = |obj: GuestUSize| -> Option<crate::msl::GlslShader> {
            let f = rt.funcs.get(&obj)?;
            let lib = f.lib.as_ref()?;
            crate::msl::translate(lib, &f.name)
        };
        (translate(vs_obj), translate(fs_obj))
    };
    match (&vs, &fs) {
        (Some(v), Some(fx)) => {
            i2d64_log::log_info!(
                "MTLRenderPipelineState: vertex + fragment translated to GLSL ({} + {} bytes)",
                v.source.len(),
                fx.source.len()
            );
        }
        _ => {
            i2d64_log::log_info!(
                "MTLRenderPipelineState: no translatable MSL pair (vs={}, fs={}) - draws fall back to the texture path",
                vs.is_some(),
                fs.is_some()
            );
        }
    }
    metal_rt().as_mut().unwrap().psos.insert(
        pso,
        MetalPso {
            vs,
            fs,
            program: 0,
        },
    );
    regs.set_ret_int(pso);
}

/// `-[CADisplayLink addToRunLoop:forMode:]` / `removeFromRunLoop:` - display
/// links are live from creation here; attaching/detaching confirms the
/// registration only.
pub fn hm_cadisplaylink_add_to_runloop(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_int(0);
}

pub fn s_UIGraphicsBeginImageContext(env: &mut Environment, regs: &mut Regs) {
    let w = (f64::from_bits(regs.v[0][0]).max(1.0) as u64).min(2048);
    let h = (f64::from_bits(regs.v[1][0]).max(1.0) as u64).min(2048);
    let ctx = crate::state(env).objc.alloc_object("CGContext");
    let buf = guest_malloc((w * h * 4) as GuestUSize).to_bits();
    if let Some(o) = crate::state(env).objc.objects.get_mut(&ctx) {
        o.props.insert("data".to_string(), buf);
        o.props.insert("width".to_string(), w);
        o.props.insert("height".to_string(), h);
        o.props.insert("bpr".to_string(), w * 4);
    }
    crate::state(env).graphics.app_delegate = ctx;
    crate::state(env).graphics.current_cg_context = ctx;
    regs.set_ret_int(ctx);
}

pub fn s_UIGraphicsGetCurrentContext(env: &mut Environment, regs: &mut Regs) {
    let ctx = crate::state(env).graphics.current_cg_context;
    if ctx != 0 {
        regs.set_ret_int(ctx);
        return;
    }
    let ctx = crate::state(env).objc.alloc_object("CGContext");
    regs.set_ret_int(ctx);
}

pub fn s_UIGraphicsEndImageContext(env: &mut Environment, regs: &mut Regs) {
    crate::state(env).graphics.current_cg_context = 0;
    regs.set_ret_int(0);
}

pub fn s_UIGraphicsGetImageFromCurrentImageContext(env: &mut Environment, regs: &mut Regs) {
    let ctx = crate::state(env).graphics.current_cg_context;
    let img = crate::state(env).objc.alloc_object("UIImage");
    let (data, w, h) = {
        let objs = &crate::state(env).objc.objects;
        if let Some(o) = objs.get(&ctx) {
            (
                o.props.get("data").copied().unwrap_or(0),
                o.props.get("width").copied().unwrap_or(0),
                o.props.get("height").copied().unwrap_or(0),
            )
        } else {
            (0, 0, 0)
        }
    };
    if data != 0 && w > 0 && h > 0 {
        // Hand the context pixels to the image so later texture reads see
        // what was actually drawn (was: an empty image - blank labels).
        let len = (w * h * 4) as usize;
        let bytes: Vec<u8> = unsafe {
            std::slice::from_raw_parts(data as *const u8, len).to_vec()
        };
        let tex = GuestTexture {
            width: w as u32,
            height: h as u32,
            pixel_format: 70,
            rgba: bytes,
        };
        crate::state(env).graphics.textures.insert(img, tex);
    }
    regs.set_ret_int(img);
}

pub fn s_alcOpenDevice(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0x6000_0001);
}

pub fn s_alcCreateContext(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0x6000_0002);
}

pub fn s_alcMakeContextCurrent(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1);
}

pub fn s_NewAUGraph(_env: &mut Environment, regs: &mut Regs) {
    let out_graph = regs.arg_int(0);
    if out_graph >= 0x1000 {
        unsafe { guest_write_u64(out_graph, 0x6000_1000) };
    }
    regs.set_ret_int(0);
}

pub fn s_AUGraphAddNode(_env: &mut Environment, regs: &mut Regs) {
    let out_node = regs.arg_int(2);
    if out_node >= 0x1000 {
        unsafe { guest_write_u32(out_node, 1) };
    }
    regs.set_ret_int(0);
}

pub fn s_AUGraphNodeInfo(_env: &mut Environment, regs: &mut Regs) {
    let out_desc = regs.arg_int(2);
    let out_unit = regs.arg_int(3);
    if out_desc >= 0x1000 {
        unsafe { crate::guest_zero(out_desc, 20) };
    }
    if out_unit >= 0x1000 {
        unsafe { guest_write_u64(out_unit, 0x6000_2000) };
    }
    regs.set_ret_int(0);
}

pub fn s_AudioComponentInstanceNew(_env: &mut Environment, regs: &mut Regs) {
    let out_inst = regs.arg_int(1);
    if out_inst >= 0x1000 {
        unsafe { guest_write_u64(out_inst, 0x6000_2000) };
    }
    regs.set_ret_int(0);
}

pub fn s_AudioUnitGetProperty(_env: &mut Environment, regs: &mut Regs) {
    // OSStatus AudioUnitGetProperty(AudioUnit inUnit, AudioUnitPropertyID inID, AudioUnitScope inScope, AudioUnitElement inElement, void *outData, UInt32 *ioDataSize)
    let prop_id = regs.arg_int(1) as u32;
    let out_data = regs.arg_int(4);
    let io_size = regs.arg_int(5);
    let cap = if io_size >= 0x1000 {
        unsafe { guest_read_u32(io_size) as usize }.min(256)
    } else {
        40
    };
    if out_data >= 0x1000 && cap > 0 {
        unsafe { crate::guest_zero(out_data, cap) };
        if prop_id == 14 && cap >= 4 {
            // kAudioUnitProperty_MaximumFramesPerSlice: engines probe this
            // and treat 0 as "broken hardware" -> silent fallback.
            unsafe { guest_write_u32(out_data, 4096) };
        }
        if prop_id == 8 && cap >= 40 {
            // kAudioUnitProperty_StreamFormat -> AudioStreamBasicDescription (40 bytes):
            // 44100.0 Hz, 'lpcm' (0x6c70636d), flags=0xc (SignedInteger | Packed), 4 B/pkt, 1 frm/pkt, 4 B/frm, 2 ch, 16 bits/ch
            unsafe {
                guest_write_u64(out_data, 44100.0f64.to_bits());
                guest_write_u32(out_data + 8, 0x6c70_636d);
                guest_write_u32(out_data + 12, 0x0c);
                guest_write_u32(out_data + 16, 4);
                guest_write_u32(out_data + 20, 1);
                guest_write_u32(out_data + 24, 4);
                guest_write_u32(out_data + 28, 2);
                guest_write_u32(out_data + 32, 16);
            }
        }
    }
    regs.set_ret_int(0);
}

pub fn s_AudioUnitGetPropertyInfo(_env: &mut Environment, regs: &mut Regs) {
    // OSStatus AudioUnitGetPropertyInfo(AudioUnit inUnit, AudioUnitPropertyID inID, AudioUnitScope inScope, AudioUnitElement inElement, UInt32 *outDataSize, Boolean *outWritable)
    let out_size = regs.arg_int(4);
    let out_writable = regs.arg_int(5);
    if out_size >= 0x1000 {
        unsafe { guest_write_u32(out_size, 40) };
    }
    if out_writable >= 0x1000 {
        unsafe { *(out_writable as *mut u8) = 1 };
    }
    regs.set_ret_int(0);
}

/// AudioConverter registry: handle -> (source, destination) ASBD summary
/// `(sample_rate, channels, format_tag)`.
fn converter_store() -> &'static Mutex<HashMap<u64, ((f64, u32, u32), (f64, u32, u32))>> {
    static CONV: OnceLock<Mutex<HashMap<u64, ((f64, u32, u32), (f64, u32, u32))>>> =
        OnceLock::new();
    CONV.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Source/destination summary for a converter handle (unknown handles get
/// plain 44.1 kHz stereo lpcm so fill attempts degrade to PCM passthrough).
pub(crate) fn converter_formats(conv: GuestUSize) -> ((f64, u32, u32), (f64, u32, u32)) {
    converter_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&conv)
        .copied()
        .unwrap_or(((44_100.0, 2, 0x6c70_636d), (44_100.0, 2, 0x6c70_636d)))
}

fn read_asbd_summary(addr: GuestUSize) -> (f64, u32, u32) {
    if addr < 0x1000 {
        return (44_100.0, 2, 0x6c70_636d);
    }
    unsafe {
        let rate = f64::from_bits(guest_read_u64(addr));
        let tag = guest_read_u32(addr + 8);
        let ch = guest_read_u32(addr + 28);
        (if rate > 0.0 { rate } else { 44_100.0 }, ch.max(1), tag)
    }
}

static NEXT_CONVERTER: AtomicU64 = AtomicU64::new(0x6000_3001);

/// `AudioConverterNew(inSourceFormat, inDestinationFormat, outConverter)`
pub fn s_AudioConverterNew(_env: &mut Environment, regs: &mut Regs) {
    let out_conv = regs.arg_int(2);
    let src = read_asbd_summary(regs.arg_int(0));
    let dst = read_asbd_summary(regs.arg_int(1));
    let handle = NEXT_CONVERTER.fetch_add(1, Ordering::Relaxed);
    converter_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(handle, (src, dst));
    if out_conv >= 0x1000 {
        unsafe { guest_write_u64(out_conv, handle) };
    }
    regs.set_ret_int(0);
}

pub fn s_CMTimeMake(_env: &mut Environment, regs: &mut Regs) {
    // CMTime { int64_t value (+0); int32_t timescale (+8); uint32_t flags (+12=1); int64_t epoch (+16=0); } (24 bytes -> sret in x8)
    let value = regs.arg_int(0);
    let timescale = (regs.arg_int(1) as u32).max(1);
    let sret = regs.x[8];
    if sret >= 0x1000 {
        unsafe {
            guest_write_u64(sret, value);
            guest_write_u32(sret + 8, timescale);
            guest_write_u32(sret + 12, 1); // kCMTimeFlags_Valid
            guest_write_u64(sret + 16, 0);
        }
    }
    regs.set_ret_int(sret);
}

pub fn s_CMTimeMakeWithSeconds(_env: &mut Environment, regs: &mut Regs) {
    let secs = f64::from_bits(regs.v[0][0]);
    let timescale = (regs.arg_int(0) as u32).max(600);
    let value = (secs * (timescale as f64)) as i64 as u64;
    let sret = regs.x[8];
    if sret >= 0x1000 {
        unsafe {
            guest_write_u64(sret, value);
            guest_write_u32(sret + 8, timescale);
            guest_write_u32(sret + 12, 1);
            guest_write_u64(sret + 16, 0);
        }
    }
    regs.set_ret_int(sret);
}

pub fn s_CMTimeGetSeconds(_env: &mut Environment, regs: &mut Regs) {
    // CMTime passed indirectly or in x0..x2 depending on ABI; return 0.016s
    let ptr = regs.arg_int(0);
    if ptr >= 0x1000 && (ptr & 0x7) == 0 {
        let val = unsafe { guest_read_u64(ptr) as i64 };
        let scale = unsafe { guest_read_u32(ptr + 8) as i32 };
        if scale > 0 {
            regs.set_ret_f64((val as f64) / (scale as f64));
            return;
        }
    }
    regs.set_ret_f64(0.0);
}

pub fn s_CVOpenGLESTextureCacheCreate(env: &mut Environment, regs: &mut Regs) {
    let cache_out = regs.arg_int(4);
    let obj = crate::state(env).objc.alloc_object("NSObject");
    if cache_out >= 0x1000 {
        unsafe { guest_write_u64(cache_out, obj) };
    }
    regs.set_ret_int(0);
}

pub fn s_CVOpenGLESTextureCacheCreateTextureFromImage(env: &mut Environment, regs: &mut Regs) {
    let tex_out = regs.arg_int(8);
    let obj = crate::state(env).objc.alloc_object("NSObject");
    if tex_out >= 0x1000 {
        unsafe { guest_write_u64(tex_out, obj) };
    }
    regs.set_ret_int(0);
}

pub fn s_CVOpenGLESTextureGetTarget(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0x0de1); // GL_TEXTURE_2D
}

pub fn s_CVOpenGLESTextureGetName(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1);
}

pub fn s_CVPixelBufferCreate(env: &mut Environment, regs: &mut Regs) {
    let w = regs.arg_int(1).clamp(1, 2048);
    let h = regs.arg_int(2).clamp(1, 2048);
    let out_pb = regs.arg_int(5);
    let pb = crate::state(env).objc.alloc_object("CGContext");
    let buf = guest_malloc((w * h * 4) as GuestUSize).to_bits();
    if let Some(o) = crate::state(env).objc.objects.get_mut(&pb) {
        o.props.insert("data".to_string(), buf);
        o.props.insert("width".to_string(), w);
        o.props.insert("height".to_string(), h);
        o.props.insert("bpr".to_string(), w * 4);
    }
    if out_pb >= 0x1000 {
        unsafe { guest_write_u64(out_pb, pb) };
    }
    regs.set_ret_int(0);
}

pub fn s_AudioSessionGetProperty(_env: &mut Environment, regs: &mut Regs) {
    // OSStatus AudioSessionGetProperty(AudioSessionPropertyID inID [x0],
    //   UInt32 *ioDataSize [x1], void *outData [x2])
    let prop_id = regs.arg_int(0) as u32;
    let io_size = regs.arg_int(1);
    let out_data = regs.arg_int(2);
    let sz = if io_size >= 0x1000 {
        unsafe { guest_read_u32(io_size) as usize }.min(64)
    } else {
        4
    };
    if out_data < 0x1000 || sz == 0 {
        regs.set_ret_int(0);
        return;
    }
    // Legacy AudioSession property ids are fourcc constants. Engines query
    // the hardware rate/channels FIRST and run silently when they read 0 —
    // the old zero-fill here disabled audio for every AudioSession game.
    match prop_id {
        // 'chsr' kAudioSessionProperty_CurrentHardwareSampleRate -> Float64
        0x6368_7372 if sz >= 8 => unsafe {
            crate::guest_write_u64(out_data, 44_100.0f64.to_bits());
        },
        // 'phsr' kAudioSessionProperty_PreferredHardwareSampleRate -> Float64
        0x7068_7372 if sz >= 8 => unsafe {
            crate::guest_write_u64(out_data, 44_100.0f64.to_bits());
        },
        // 'choc' kAudioSessionProperty_CurrentHardwareOutputNumberChannels
        0x6368_6f63 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 2);
        },
        // 'chic' kAudioSessionProperty_CurrentHardwareInputNumberChannels
        0x6368_6963 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 0);
        },
        // 'init' kAudioSessionProperty_Initialized
        0x696e_6974 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 1);
        },
        // 'omix' kAudioSessionProperty_OtherMixableAudioWillPlay
        0x6f6d_6978 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 0);
        },
        // 'iobd' kAudioSessionProperty_PreferredIOBufferDuration -> Float32
        0x696f_6264 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 0.005f32.to_bits());
        },
        // 'acat' kAudioSessionProperty_AudioCategory (SoloAmbient = 0)
        0x6163_6174 if sz >= 4 => unsafe {
            crate::guest_write_u32(out_data, 0);
        },
        _ => {
            log_once!(
                "AudioSessionGetProperty id {:#x} (size {}); returning zeros",
                prop_id,
                sz
            );
            unsafe { crate::guest_zero(out_data, sz) };
        }
    }
    regs.set_ret_int(0);
}

pub fn s_AudioSessionGetPropertySize(_env: &mut Environment, regs: &mut Regs) {
    let out_size = regs.arg_int(1);
    if out_size >= 0x1000 {
        unsafe { guest_write_u32(out_size, 8) };
    }
    regs.set_ret_int(0);
}

pub fn s_alGetSourcei(_env: &mut Environment, regs: &mut Regs) {
    let (source, param, out_val) = (regs.x[0] as u32, regs.x[1] as u32, regs.arg_int(2));
    if out_val >= 0x1000 {
        let graphics = &crate::state(_env).graphics;
        let src = graphics.al_sources.get(&source);
        let value = match param {
            0x1010 => {
                // AL_SOURCE_STATE
                if src.map(|s| s.playing).unwrap_or(false) {
                    0x1012
                } else {
                    0x1014
                }
            }
            0x1015 => src.map(|s| s.queue.len() as u32).unwrap_or(0), // AL_BUFFERS_QUEUED
            0x1016 => 0,                                              // AL_BUFFERS_PROCESSED
            0x1007 => src.map(|s| s.looping as u32).unwrap_or(0),     // AL_LOOPING
            _ => 0,
        };
        unsafe { guest_write_u32(out_val, value) };
    }
    regs.set_ret_int(0);
}

// ---- AudioQueue (pull model) -------------------------------------------

fn audio_queue_create(
    env: &mut Environment,
    out_ptr: u64,
    callback: u64,
    user_data: u64,
    format: GuestAudioFormat,
) {
    let handle = guest_malloc(8).to_bits();
    if handle == 0 {
        return;
    }
    unsafe { guest_write_u64(handle, 0x51_4155_4555_4500) }; // magic-ish tag
    crate::state(env).graphics.audio_queues.insert(
        handle,
        AudioQueueState {
            callback,
            user_data,
            enqueued: VecDeque::new(),
            started: false,
            format,
        },
    );
    if out_ptr >= 0x1000 {
        unsafe { guest_write_u64(out_ptr, handle) };
    }
}

/// Read an `AudioStreamBasicDescription*` out of guest memory.
fn read_asbd(ptr: u64) -> Option<GuestAudioFormat> {
    if ptr < 0x1000 {
        return None;
    }
    unsafe {
        GuestAudioFormat::from_asbd(
            guest_read_u64(ptr),
            guest_read_u32(ptr + 8),
            guest_read_u32(ptr + 12),
            guest_read_u32(ptr + 24),
            guest_read_u32(ptr + 28),
            guest_read_u32(ptr + 32),
        )
    }
}

/// `AudioQueueNewOutput(inFormat, inCallbackProc, inUserData, inRunLoop,
/// inMode, inFlags, outAQ)`
pub fn s_AudioQueueNewOutput(env: &mut Environment, regs: &mut Regs) {
    let format = read_asbd(regs.x[0]).unwrap_or_default();
    audio_queue_create(env, regs.arg_int(6), regs.x[1], regs.x[2], format);
    regs.set_ret_int(0);
}

/// `AudioQueueNewOutputWithDispatchQueue(outAQ, inFormat, inCallbackProc,
/// inUserData, inCallbackQueue, inFlags)`
pub fn s_AudioQueueNewOutputDispatch(env: &mut Environment, regs: &mut Regs) {
    let format = read_asbd(regs.x[1]).unwrap_or_default();
    audio_queue_create(env, regs.x[0], regs.x[2], regs.x[3], format);
    regs.set_ret_int(0);
}

/// `AudioQueueNewInput(inFormat, inCallbackProc, inUserData, inRunLoop,
/// inMode, inFlags, outAQ)` — capture is unsupported; hand out a valid
/// handle so callers proceed.
pub fn s_AudioQueueNewInput(env: &mut Environment, regs: &mut Regs) {
    let format = read_asbd(regs.x[0]).unwrap_or_default();
    audio_queue_create(env, regs.arg_int(6), 0, 0, format);
    regs.set_ret_int(0);
}

/// `AudioQueueNewInputWithDispatchQueue(outAQ, ...)` variant.
pub fn s_AudioQueueNewInputDispatch(env: &mut Environment, regs: &mut Regs) {
    let format = read_asbd(regs.x[1]).unwrap_or_default();
    audio_queue_create(env, regs.x[0], 0, 0, format);
    regs.set_ret_int(0);
}

/// `AudioQueueAllocateBuffer(inAQ, inBufferByteSize, outBuffer)`
pub fn s_AudioQueueAllocateBuffer(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.x[1].clamp(16, 1 << 20);
    let buffer = guest_malloc(56).to_bits();
    if buffer == 0 {
        regs.set_ret_i32(-1);
        return;
    }
    unsafe {
        crate::guest_zero(buffer, 56);
        let data = guest_malloc(size).to_bits();
        guest_write_u32(buffer, size as u32); // mAudioDataBytesCapacity
        guest_write_u64(buffer + 8, data); // mAudioData
    }
    if regs.x[2] >= 0x1000 {
        unsafe { guest_write_u64(regs.x[2], buffer) };
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueueFreeBuffer(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// `AudioQueueEnqueueBuffer(inAQ, inBuffer, inNumPacketDescs, inPacketDescs)`
pub fn s_AudioQueueEnqueueBuffer(env: &mut Environment, regs: &mut Regs) {
    let (aq, buffer) = (regs.x[0], regs.x[1]);
    if let Some(queue) = crate::state(env).graphics.audio_queues.get_mut(&aq) {
        if !queue.enqueued.contains(&buffer) {
            queue.enqueued.push_back(buffer);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueueStart(env: &mut Environment, regs: &mut Regs) {
    log_once!("audio: AudioQueue started");
    if let Some(queue) = crate::state(env).graphics.audio_queues.get_mut(&regs.x[0]) {
        queue.started = true;
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueuePause(env: &mut Environment, regs: &mut Regs) {
    if let Some(queue) = crate::state(env).graphics.audio_queues.get_mut(&regs.x[0]) {
        queue.started = false;
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueueStop(env: &mut Environment, regs: &mut Regs) {
    if let Some(queue) = crate::state(env).graphics.audio_queues.get_mut(&regs.x[0]) {
        queue.started = false;
        queue.enqueued.clear();
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueueReset(env: &mut Environment, regs: &mut Regs) {
    if let Some(queue) = crate::state(env).graphics.audio_queues.get_mut(&regs.x[0]) {
        queue.enqueued.clear();
    }
    regs.set_ret_int(0);
}

pub fn s_AudioQueueDispose(env: &mut Environment, regs: &mut Regs) {
    crate::state(env).graphics.audio_queues.remove(&regs.x[0]);
    regs.set_ret_int(0);
}

/// `AudioQueueGetCurrentTime(inAQ, inTimeline, outTimeline, outTimelineDiscontinuity)`
pub fn s_AudioQueueGetCurrentTime(env: &mut Environment, regs: &mut Regs) {
    let out_ts = regs.x[2];
    if out_ts >= 0x1000 {
        let sample_time = crate::state(env).graphics.audio_sample_time;
        let host_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        unsafe {
            crate::guest_zero(out_ts, 64);
            guest_write_u64(out_ts, (sample_time as f64).to_bits());
            guest_write_u64(out_ts + 8, host_ns);
            guest_write_u32(out_ts + 56, 3);
        }
    }
    if regs.x[3] >= 0x1000 {
        unsafe { guest_write_u32(regs.x[3], 0) };
    }
    regs.set_ret_int(0);
}

// ---- OpenAL ------------------------------------------------------------

/// `alBufferData(buffer, format, data, size, freq)` — store PCM converted
/// to interleaved s16. (The OpenAL ABI order: format before data.)
pub fn s_alBufferData(_env: &mut Environment, regs: &mut Regs) {
    let (buffer, format, data, size, freq) = (
        regs.x[0] as u32,
        regs.x[1] as u32,
        regs.x[2],
        regs.x[3] as usize,
        regs.x[4] as u32,
    );
    if data < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    let (channels, bits) = match format {
        0x1100 => (1u16, 8u16), // AL_FORMAT_MONO8
        0x1101 => (1, 16),      // AL_FORMAT_MONO16
        0x1102 => (2, 8),       // AL_FORMAT_STEREO8
        0x1103 => (2, 16),      // AL_FORMAT_STEREO16
        _ => (2, 16),
    };
    let count = size.min(1 << 20) / (bits / 8) as usize;
    let mut samples = Vec::with_capacity(count);
    unsafe {
        if bits == 16 {
            for i in 0..count {
                samples.push(*((data as *const u16).add(i)) as i16);
            }
        } else {
            for i in 0..count {
                samples.push((*((data as *const u8).add(i)) as i8 as i16) << 8);
            }
        }
    }
    crate::state(_env).graphics.al_buffers.insert(
        buffer,
        AlBufferData {
            rate: freq,
            channels,
            samples,
        },
    );
    log_once!(
        "audio: OpenAL buffer upload ({}ch {}bit @{}Hz, {} bytes)",
        channels,
        bits,
        freq,
        size
    );
    regs.set_ret_int(0);
}

/// `alSourcei(source, param, value)` — AL_BUFFER attach + AL_LOOPING.
pub fn s_alSourcei(env: &mut Environment, regs: &mut Regs) {
    let (source_id, param, value) = (regs.x[0] as u32, regs.x[1] as u32, regs.x[2] as i64);
    let mut source = crate::state(env)
        .graphics
        .al_sources
        .get(&source_id)
        .cloned()
        .unwrap_or_default();
    match param {
        0x1009 => source.buffer = value as u32, // AL_BUFFER
        0x1007 => source.looping = value != 0,  // AL_LOOPING
        0x1010 if value == 0x1014 => source.playing = false, // AL_STOPPED
        0x1010 if value == 0x1013 => source.playing = true, // AL_PLAYING
        _ => {}
    }
    crate::state(env)
        .graphics
        .al_sources
        .insert(source_id, source);
    regs.set_ret_int(0);
}

pub fn s_alSourcef(env: &mut Environment, regs: &mut Regs) {
    let (source_id, param) = (regs.x[0] as u32, regs.x[1] as u32);
    let value = f32::from_bits(regs.x[2] as u32);
    let entry = crate::state(env)
        .graphics
        .al_sources
        .entry(source_id)
        .or_default();
    match param {
        0x100A => entry.gain = value,  // AL_GAIN
        0x1003 => entry.pitch = value, // AL_PITCH
        _ => {}
    }
    regs.set_ret_int(0);
}

/// `alSourceQueueBuffers(source, n, buffers)`
pub fn s_alSourceQueueBuffers(env: &mut Environment, regs: &mut Regs) {
    let (source, count, ptr) = (regs.x[0] as u32, regs.x[1].min(256) as usize, regs.x[2]);
    let mut ids = Vec::with_capacity(count);
    if ptr >= 0x1000 {
        for i in 0..count {
            ids.push(unsafe { *((ptr as *const u32).add(i)) });
        }
    }
    let entry = crate::state(env)
        .graphics
        .al_sources
        .entry(source)
        .or_default();
    entry.queue.extend(ids);
    regs.set_ret_int(0);
}

/// `alSourceUnqueueBuffers(source, n, buffers)`
pub fn s_alSourceUnqueueBuffers(env: &mut Environment, regs: &mut Regs) {
    let (source, count, ptr) = (regs.x[0] as u32, regs.x[1].min(256) as usize, regs.x[2]);
    let ids: Vec<u32> = {
        let entry = crate::state(env)
            .graphics
            .al_sources
            .entry(source)
            .or_default();
        entry.queue.drain(..count.min(entry.queue.len())).collect()
    };
    if ptr >= 0x1000 {
        for (i, id) in ids.iter().enumerate() {
            unsafe { *((ptr as *mut u32).add(i)) = *id };
        }
    }
    regs.set_ret_int(0);
}

/// `alSourcePlay(source)` — (re)start playback; `mix_al_sources` renders
/// it into the PCM ring a tick at a time. Dumping whole buffers into the
/// ring at play time drowned every OpenAL game in silence: the ring cap
/// dropped everything past ~0.5 s and nothing looped or mixed.
pub fn s_alSourcePlay(env: &mut Environment, regs: &mut Regs) {
    log_once!("audio: OpenAL source playback start");
    let source_id = regs.x[0] as u32;
    let entry = crate::state(env)
        .graphics
        .al_sources
        .entry(source_id)
        .or_default();
    entry.playing = true;
    entry.offset_frames = 0;
    regs.set_ret_int(0);
}

pub fn s_alSourceStop(env: &mut Environment, regs: &mut Regs) {
    if let Some(entry) = crate::state(env)
        .graphics
        .al_sources
        .get_mut(&(regs.x[0] as u32))
    {
        entry.playing = false;
        entry.offset_frames = 0;
    }
    regs.set_ret_int(0);
}

pub fn s_alSourcePause(env: &mut Environment, regs: &mut Regs) {
    // Pause keeps the cursor so Play resumes where it left off.
    if let Some(entry) = crate::state(env)
        .graphics
        .al_sources
        .get_mut(&(regs.x[0] as u32))
    {
        entry.playing = false;
    }
    regs.set_ret_int(0);
}

pub fn s_alSourceRewind(env: &mut Environment, regs: &mut Regs) {
    if let Some(entry) = crate::state(env)
        .graphics
        .al_sources
        .get_mut(&(regs.x[0] as u32))
    {
        entry.offset_frames = 0;
    }
    regs.set_ret_int(0);
}

/// Mix one 60 Hz tick (735 frames) of every playing OpenAL source into
/// the PCM ring: linear resampling for buffer rates, AL_GAIN/AL_PITCH,
/// AL_LOOPING, and queued-buffer streaming that returns finished buffers
/// to the unqueue pool.
fn mix_al_sources(env: &mut Environment) {
    const FRAMES: usize = 735; // 44100 / 60
    const OUT_RATE: f64 = 44_100.0;
    let mut mix = vec![0.0f32; FRAMES * 2];
    let mut any = false;
    let g = &mut crate::state(env).graphics;
    let (buffers, sources) = (&g.al_buffers, &mut g.al_sources);
    for entry in sources.values_mut() {
        if !entry.playing {
            continue;
        }
        any = true;
        let gain = if entry.gain > 0.0 { entry.gain } else { 1.0 };
        let pitch = if entry.pitch > 0.0 {
            entry.pitch as f64
        } else {
            1.0
        };
        let mut off = entry.offset_frames as f64;
        let mut cur_id = if entry.buffer != 0 {
            entry.buffer
        } else {
            entry.queue.first().copied().unwrap_or(0)
        };
        'frames: for f in 0..FRAMES {
            // Advance across buffer boundaries within the tick.
            loop {
                let Some(pcm) = buffers.get(&cur_id) else {
                    entry.playing = false;
                    break 'frames;
                };
                let ch = pcm.channels.max(1) as usize;
                let len_frames = pcm.samples.len() / ch;
                if len_frames == 0 {
                    entry.playing = false;
                    break 'frames;
                }
                if off < len_frames as f64 {
                    break;
                }
                // Current buffer finished.
                if entry.looping && entry.buffer != 0 {
                    off %= len_frames as f64;
                } else if !entry.queue.is_empty() {
                    if entry.buffer == 0 {
                        entry.queue.remove(0);
                    }
                    off = 0.0;
                    cur_id = entry.queue.first().copied().unwrap_or(0);
                    if cur_id == 0 {
                        entry.playing = false;
                        break 'frames;
                    }
                } else {
                    entry.playing = false;
                    entry.offset_frames = 0;
                    break 'frames;
                }
            }
            let pcm = buffers.get(&cur_id).unwrap();
            let ch = pcm.channels.max(1) as usize;
            let len_frames = pcm.samples.len() / ch;
            let i0 = off as usize;
            let i1 = (i0 + 1).min(len_frames - 1);
            let frac = (off - i0 as f64) as f32;
            let (l0, r0) = (
                pcm.samples[i0 * ch] as f32,
                if ch > 1 {
                    pcm.samples[i0 * ch + 1] as f32
                } else {
                    pcm.samples[i0 * ch] as f32
                },
            );
            let (l1, r1) = (
                pcm.samples[i1 * ch] as f32,
                if ch > 1 {
                    pcm.samples[i1 * ch + 1] as f32
                } else {
                    pcm.samples[i1 * ch] as f32
                },
            );
            mix[f * 2] += (l0 + (l1 - l0) * frac) * gain;
            mix[f * 2 + 1] += (r0 + (r1 - r0) * frac) * gain;
            off += (pcm.rate as f64) * pitch / OUT_RATE;
        }
        entry.offset_frames = off as usize;
    }
    if !any {
        return;
    }
    let out: Vec<i16> = mix
        .iter()
        .map(|s| s.clamp(i16::MIN as f32, i16::MAX as f32) as i16)
        .collect();
    push_pcm_samples(&out);
}

pub fn s_alDeleteBuffers(env: &mut Environment, regs: &mut Regs) {
    let (count, ptr) = (regs.x[0].min(256) as usize, regs.x[1]);
    if ptr >= 0x1000 {
        for i in 0..count {
            let id = unsafe { *((ptr as *const u32).add(i)) };
            crate::state(env).graphics.al_buffers.remove(&id);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_alDeleteSources(env: &mut Environment, regs: &mut Regs) {
    let (count, ptr) = (regs.x[0].min(256) as usize, regs.x[1]);
    if ptr >= 0x1000 {
        for i in 0..count {
            let id = unsafe { *((ptr as *const u32).add(i)) };
            crate::state(env).graphics.al_sources.remove(&id);
        }
    }
    regs.set_ret_int(0);
}

// ---- CoreGraphicsGeometry / CGAffineTransform / CoreText / UIKit helpers --------

/// Write an identity `CGAffineTransform` (`[1, 0, 0, 1, tx, ty]`, 48 bytes) to indirect return `x8` (`sret`).
pub fn s_CGAffineTransformIdentityRet(_env: &mut Environment, regs: &mut Regs) {
    let sret = regs.x[8];
    if sret >= 0x1000 {
        unsafe {
            crate::guest_zero(sret, 48);
            guest_write_u64(sret, 1.0f64.to_bits());
            guest_write_u64(sret + 24, 1.0f64.to_bits());
        }
    }
    regs.set_ret_int(sret);
}

pub fn s_CGRectGetWidth(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0] = regs.v[2];
}

pub fn s_CGRectGetHeight(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0] = regs.v[3];
}

pub fn s_CGRectGetMinX(_env: &mut Environment, _regs: &mut Regs) {}

pub fn s_CGRectGetMidX(_env: &mut Environment, regs: &mut Regs) {
    let x = f64::from_bits(regs.v[0][0]);
    let w = f64::from_bits(regs.v[2][0]);
    regs.set_ret_f64(x + w * 0.5);
}

pub fn s_CGRectGetMaxX(_env: &mut Environment, regs: &mut Regs) {
    let x = f64::from_bits(regs.v[0][0]);
    let w = f64::from_bits(regs.v[2][0]);
    regs.set_ret_f64(x + w);
}

pub fn s_CGRectGetMinY(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0] = regs.v[1];
}

pub fn s_CGRectGetMidY(_env: &mut Environment, regs: &mut Regs) {
    let y = f64::from_bits(regs.v[1][0]);
    let h = f64::from_bits(regs.v[3][0]);
    regs.set_ret_f64(y + h * 0.5);
}

pub fn s_CGRectGetMaxY(_env: &mut Environment, regs: &mut Regs) {
    let y = f64::from_bits(regs.v[1][0]);
    let h = f64::from_bits(regs.v[3][0]);
    regs.set_ret_f64(y + h);
}

pub fn s_CTFontCreate(env: &mut Environment, regs: &mut Regs) {
    let f = crate::state(env).objc.alloc_object("UIFont");
    regs.set_ret_int(f);
}

pub fn s_CTFontMetric(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_f64(14.0);
}

pub fn s_UIImagePNGRepresentation(env: &mut Environment, regs: &mut Regs) {
    let d = crate::state(env).objc.alloc_object("NSData");
    regs.set_ret_int(d);
}

fn hm_uidevice_model(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let s = crate::state(env).objc.alloc_nsstring("iPhone");
    regs.set_ret_int(s);
}

fn hm_uidevice_sysname(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let s = crate::state(env).objc.alloc_nsstring("iOS");
    regs.set_ret_int(s);
}

fn hm_uidevice_uuid(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let u = crate::state(env).objc.alloc_object("NSUUID");
    regs.set_ret_int(u);
}

fn hm_uidevice_battery(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_f32(1.0);
}

fn hm_shared_singleton(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let cls_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&recv)
        .map(|(name, _)| name.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let obj = crate::objc::alloc_constructed_object(env, &cls_name);
    regs.set_ret_int(obj);
}

fn hm_empty_array(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let arr = crate::state(env).objc.alloc_object("NSArray");
    regs.set_ret_int(arr);
}

fn hm_avaudiosession_rate(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_f64(44100.0);
}

/// Volume-ish float getters (`outputVolume`, latencies, buffer duration).
/// A phantom 0.0 here reads as "muted" and disables engine output.
fn hm_avaudiosession_volume(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    let v = match sel {
        "IOBufferDuration" | "preferredIOBufferDuration" => 0.005,
        "outputLatency" | "inputLatency" => 0.001,
        "promptStyle" => 0.0,
        _ => 1.0,
    };
    regs.set_ret_f64(v);
}

fn hm_avaudiosession_channels(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_int(2);
}

fn hm_avaudiosession_out_channels(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    sel: &str,
) {
    regs.set_ret_int(if sel.starts_with("input") { 0 } else { 2 });
}

pub fn s_AudioUnitSetProperty(env: &mut Environment, regs: &mut Regs) {
    // OSStatus AudioUnitSetProperty(AudioUnit inUnit [x0], AudioUnitPropertyID inID [x1], AudioUnitScope inScope [x2], AudioUnitElement inElement [x3], const void *inData [x4], UInt32 inDataSize [x5])
    let prop_id = regs.arg_int(1) as u32;
    let in_data = regs.arg_int(4);
    let in_size = regs.arg_int(5) as usize;
    // kAudioUnitProperty_StreamFormat = 8 -> AudioStreamBasicDescription.
    // Remember the PCM layout the engine will render in (FMOD-style engines
    // use float32); the tick converts it for the AudioTrack ring.
    if prop_id == 8 && in_data >= 0x1000 && in_size >= 36 {
        let fmt = unsafe {
            GuestAudioFormat::from_asbd(
                guest_read_u64(in_data),
                guest_read_u32(in_data + 8),
                guest_read_u32(in_data + 12),
                guest_read_u32(in_data + 24),
                guest_read_u32(in_data + 28),
                guest_read_u32(in_data + 32),
            )
        };
        if let Some(fmt) = fmt {
            crate::state(env).graphics.audio_out_format = fmt;
        }
    }
    log_once!("audio: AudioUnitSetProperty id {:#x}", prop_id);
    // kAudioUnitProperty_SetRenderCallback = 23 (0x17) -> AURenderCallbackStruct { AURenderCallback inputProc; void *inputProcRefCon; }
    if prop_id == 23 && in_data >= 0x1000 && in_size >= 16 {
        let proc_ptr = unsafe { guest_read_u64(in_data) };
        let ref_con = unsafe { guest_read_u64(in_data + 8) };
        let proc_clean = crate::objc::strip_pac_preserve_scudo(proc_ptr) & !3;
        if proc_clean >= 0x10000 {
            log_once!("audio: AudioUnit render callback registered");
            let list = &mut crate::state(env).graphics.audio_render_callbacks;
            if !list.contains(&(proc_clean, ref_con)) {
                list.push((proc_clean, ref_con));
            }
        }
    }
    regs.set_ret_int(0);
}

/// `AudioUnitAddRenderNotify(inUnit, inCallback, inRefCon)` — the notify
/// proc has the same signature as a render callback; engines that push
/// audio through render notifies are driven from the same tick.
pub fn s_AudioUnitAddRenderNotify(env: &mut Environment, regs: &mut Regs) {
    let proc_ptr = regs.arg_int(1);
    let ref_con = regs.arg_int(2);
    let proc_clean = crate::objc::strip_pac_preserve_scudo(proc_ptr) & !3;
    if proc_clean >= 0x10000 {
        let list = &mut crate::state(env).graphics.audio_render_callbacks;
        if !list.contains(&(proc_clean, ref_con)) {
            list.push((proc_clean, ref_con));
        }
    }
    regs.set_ret_int(0);
}

/// `AudioUnitRemoveRenderNotify(inUnit, inCallback, inRefCon)`.
pub fn s_AudioUnitRemoveRenderNotify(env: &mut Environment, regs: &mut Regs) {
    let proc_ptr = regs.arg_int(1);
    let ref_con = regs.arg_int(2);
    let proc_clean = crate::objc::strip_pac_preserve_scudo(proc_ptr) & !3;
    crate::state(env)
        .graphics
        .audio_render_callbacks
        .retain(|&(p, r)| !(p == proc_clean && r == ref_con));
    regs.set_ret_int(0);
}

pub fn s_AUGraphSetNodeInputCallback(env: &mut Environment, regs: &mut Regs) {
    // OSStatus AUGraphSetNodeInputCallback(AUGraph inGraph [x0], AUNode inDestNode [x1], UInt32 inDestInputNumber [x2], const AURenderCallbackStruct *inInputCallback [x3])
    let cb_ptr = regs.arg_int(3);
    if cb_ptr >= 0x1000 {
        let proc_ptr = unsafe { guest_read_u64(cb_ptr) };
        let ref_con = unsafe { guest_read_u64(cb_ptr + 8) };
        let proc_clean = crate::objc::strip_pac_preserve_scudo(proc_ptr) & !3;
        if proc_clean >= 0x10000 {
            let list = &mut crate::state(env).graphics.audio_render_callbacks;
            if !list.contains(&(proc_clean, ref_con)) {
                list.push((proc_clean, ref_con));
            }
        }
    }
    regs.set_ret_int(0);
}

fn hm_avaudioplayer_init_url(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let url_obj = regs.x[2];
    let err_out = regs.x[3];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let player = if recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("AVAudioPlayer")
    };
    let path = crate::state(env)
        .objc
        .read_nsstring(url_obj)
        .unwrap_or_default();
    let sandbox_root = env.sandbox_root.clone();
    let resolved = if !path.is_empty() {
        let r = crate::state(env).libc.resolve_path(&sandbox_root, &path);
        if r.exists() {
            r.to_string_lossy().to_string()
        } else {
            let bundle = crate::state(env).foundation.bundle_path.clone();
            let bcand = format!("{bundle}/{}", path.trim_start_matches('/'));
            if std::path::Path::new(&bcand).exists() {
                bcand
            } else {
                path
            }
        }
    } else {
        String::new()
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&player) {
        o.str_val = Some(resolved);
        o.props.insert("volume".to_string(), 1.0f64.to_bits());
        o.props.insert("loops".to_string(), 0);
        o.props.insert("playing".to_string(), 0);
    }
    regs.set_ret_int(player);
}

fn hm_avaudioplayer_init_data(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let err_out = regs.x[3];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let player = if recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("AVAudioPlayer")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&player) {
        o.props.insert("volume".to_string(), 1.0f64.to_bits());
        o.props.insert("loops".to_string(), 0);
        o.props.insert("playing".to_string(), 0);
    }
    regs.set_ret_int(player);
}

fn hm_avaudioplayer_play(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let mut cmd_opt: Option<String> = None;
    let mut rust_play: Option<(String, i64, f64)> = None;
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("playing".to_string(), 1);
        if let Some(ref path) = o.str_val {
            if !path.is_empty() {
                let loops = o.props.get("loops").copied().unwrap_or(0) as i64;
                let vol = o
                    .props
                    .get("volume")
                    .copied()
                    .map(f64::from_bits)
                    .unwrap_or(1.0);
                rust_play = Some((path.clone(), loops, vol));
            }
        }
    }
    if let Some((path, loops, vol)) = rust_play {
        // Apple containers (CAF/AIFF/WAV, incl. IMA4) that Android's
        // MediaPlayer cannot play are decoded here and fed to the ring.
        if let Some(pcm) = crate::audio_file::decode_file(std::path::Path::new(&path)) {
            crate::audio_file::start_player(recv, pcm, loops != 0, vol as f32);
            log_once!("audio: AVAudioPlayer play -> decoded in-process {}", path);
        } else {
            cmd_opt = Some(format!("PLAY\t{}\t{}\t{:.2}", path, loops, vol));
            log_once!("audio: AVAudioPlayer play -> MediaPlayer");
        }
    }
    if let Some(cmd) = cmd_opt {
        if let Ok(mut fb) = display_buffer().lock() {
            if fb.audio_commands.len() < 32 {
                fb.audio_commands.push_back(cmd);
            }
        }
    }
    regs.set_ret_int(1);
}

fn hm_avaudioplayer_stop(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("playing".to_string(), 0);
    }
    crate::audio_file::stop_player(recv);
    if let Ok(mut fb) = display_buffer().lock() {
        if fb.audio_commands.len() < 32 {
            fb.audio_commands.push_back("STOP".to_string());
        }
    }
    regs.set_ret_int(0);
}

fn hm_avaudioplayer_is_playing(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let p = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("playing").copied())
        .unwrap_or(0);
    regs.set_ret_int((p != 0) as u64);
}

fn hm_avaudioplayer_set_volume(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let v = f32::from_bits(regs.v[0][0] as u32).clamp(0.0, 1.0) as f64;
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("volume".to_string(), v.to_bits());
    }
    regs.set_ret_int(0);
}

fn hm_avaudioplayer_volume(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let v = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("volume").copied())
        .map(f64::from_bits)
        .unwrap_or(1.0) as f32;
    regs.set_ret_f32(v);
}

fn hm_avaudioplayer_set_loops(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let loops = regs.x[2];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("loops".to_string(), loops);
    }
    regs.set_ret_int(0);
}

fn hm_avaudioplayer_loops(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let loops = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("loops").copied())
        .unwrap_or(0);
    regs.set_ret_int(loops);
}

fn hm_avaudioplayer_duration(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_f64(120.0);
}

fn hm_avaudioplayer_current_time(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_f64(0.0);
}

pub fn register(tables: &mut Vec<(&'static str, HostFn)>) {
    let entries: &[(&'static str, HostFn)] = &[
        // Metal
        (
            "MTLCreateSystemDefaultDevice",
            s_MTLCreateSystemDefaultDevice,
        ),
        ("MTLCopyAllDevices", s_MTLCopyAllDevices),
        // UIKit
        ("UIApplicationMain", s_UIApplicationMain),
        ("UIGraphicsBeginImageContext", s_UIGraphicsBeginImageContext),
        (
            "UIGraphicsBeginImageContextWithOptions",
            s_UIGraphicsBeginImageContext,
        ),
        ("UIGraphicsGetCurrentContext", s_UIGraphicsGetCurrentContext),
        (
            "UIGraphicsGetImageFromCurrentImageContext",
            s_UIGraphicsGetImageFromCurrentImageContext,
        ),
        ("UIGraphicsEndImageContext", s_UIGraphicsEndImageContext),
        ("UIGraphicsPushContext", s_glNoop),
        ("UIGraphicsPopContext", s_glNoop),
        // QuartzCore
        ("CACurrentMediaTime", s_CACurrentMediaTime),
        // CoreGraphics & ImageIO
        ("CGColorSpaceCreateDeviceRGB", s_CGColorSpaceCreateDeviceRGB),
        (
            "CGColorSpaceCreateDeviceGray",
            s_CGColorSpaceCreateDeviceRGB,
        ),
        ("CGColorSpaceCreateWithName", s_CGColorSpaceCreateDeviceRGB),
        ("CGColorSpaceRelease", crate::foundation::s_CFRelease),
        ("CGColorSpaceRetain", crate::foundation::s_CFRetain),
        ("CGBitmapContextCreate", s_CGBitmapContextCreate),
        ("CGBitmapContextCreateImage", s_CGBitmapContextCreateImage),
        ("CGBitmapContextGetData", s_CGBitmapContextGetData),
        ("CGBitmapContextGetWidth", s_CGBitmapContextGetWidth),
        ("CGBitmapContextGetHeight", s_CGBitmapContextGetHeight),
        (
            "CGBitmapContextGetBytesPerRow",
            s_CGBitmapContextGetBytesPerRow,
        ),
        (
            "CGBitmapContextGetBitsPerComponent",
            s_CGImageGetBitsPerComponent,
        ),
        ("CGBitmapContextGetBitsPerPixel", s_CGImageGetBitsPerPixel),
        ("CGContextRelease", crate::foundation::s_CFRelease),
        ("CGContextRetain", crate::foundation::s_CFRetain),
        ("CGContextFillRect", s_glNoop),
        ("CGContextClearRect", s_glNoop),
        ("CGContextDrawImage", s_CGContextDrawImage),
        ("CGContextSaveGState", s_glNoop),
        ("CGContextRestoreGState", s_glNoop),
        ("CGContextTranslateCTM", s_glNoop),
        ("CGContextScaleCTM", s_glNoop),
        ("CGContextRotateCTM", s_glNoop),
        ("CGContextConcatCTM", s_glNoop),
        ("CGContextSetBlendMode", s_glNoop),
        ("CGContextSetAlpha", s_glNoop),
        ("CGContextSetRGBFillColor", s_glNoop),
        ("CGContextSetRGBStrokeColor", s_glNoop),
        ("CGContextSetFillColorWithColor", s_glNoop),
        ("CGContextSetStrokeColorWithColor", s_glNoop),
        ("CGContextSetInterpolationQuality", s_glNoop),
        ("CGImageGetWidth", s_CGImageGetWidth),
        ("CGImageGetHeight", s_CGImageGetHeight),
        ("CGImageGetBitsPerComponent", s_CGImageGetBitsPerComponent),
        ("CGImageGetBitsPerPixel", s_CGImageGetBitsPerPixel),
        ("CGImageGetBytesPerRow", s_CGImageGetBytesPerRow),
        ("CGImageGetAlphaInfo", s_CGImageGetAlphaInfo),
        ("CGImageGetBitmapInfo", s_CGImageGetAlphaInfo),
        ("CGImageGetColorSpace", s_CGColorSpaceCreateDeviceRGB),
        ("CGImageGetDataProvider", s_CGImageGetDataProvider),
        ("CGImageCreateCopy", s_CGImageCreateFromProvider),
        ("CGImageCreateWithImageInRect", s_CGImageCreateFromProvider),
        (
            "CGImageCreateWithPNGDataProvider",
            s_CGImageCreateFromProvider,
        ),
        (
            "CGImageCreateWithJPEGDataProvider",
            s_CGImageCreateFromProvider,
        ),
        ("CGImageRelease", crate::foundation::s_CFRelease),
        ("CGImageRetain", crate::foundation::s_CFRetain),
        ("CGDataProviderCopyData", s_CGDataProviderCopyData),
        (
            "CGDataProviderCreateWithFilename",
            s_CGDataProviderCreateWithFilename,
        ),
        ("CGDataProviderCreateWithURL", s_CGDataProviderCreateWithURL),
        (
            "CGDataProviderCreateWithCFData",
            s_CGDataProviderCreateWithCFData,
        ),
        (
            "CGDataProviderCreateWithData",
            s_CGDataProviderCreateWithData,
        ),
        ("CGDataProviderRelease", crate::foundation::s_CFRelease),
        ("CGDataProviderRetain", crate::foundation::s_CFRetain),
        (
            "CGImageSourceCreateWithData",
            s_CGDataProviderCreateWithCFData,
        ),
        ("CGImageSourceCreateWithURL", s_CGDataProviderCreateWithURL),
        (
            "CGImageSourceCreateImageAtIndex",
            s_CGImageSourceCreateImageAtIndex,
        ),
        ("CGImageSourceGetCount", s_CGImageSourceGetCount),
        // OpenGL ES 2.0 / 3.0
        ("glClearColor", s_glClearColor),
        ("glClear", s_glClear),
        ("glClearDepthf", s_glNoop),
        ("glClearStencil", s_glNoop),
        ("glViewport", s_glNoop),
        ("glScissor", s_glNoop),
        ("glEnable", s_glNoop),
        ("glDisable", s_glNoop),
        ("glBlendFunc", s_glNoop),
        ("glBlendFuncSeparate", s_glNoop),
        ("glDepthFunc", s_glNoop),
        ("glDepthMask", s_glNoop),
        ("glCullFace", s_glNoop),
        ("glFrontFace", s_glNoop),
        ("glGenTextures", s_glGenObjects),
        ("glDeleteTextures", s_glNoop),
        ("glBindTexture", s_glBindTexture),
        ("glActiveTexture", s_glNoop),
        ("glTexImage2D", s_glTexImage2D),
        ("glTexSubImage2D", s_glTexSubImage2D),
        ("glTexParameteri", s_glNoop),
        ("glTexParameterf", s_glNoop),
        ("glGenerateMipmap", s_glNoop),
        ("glGenBuffers", s_glGenObjects),
        ("glDeleteBuffers", s_glNoop),
        ("glBindBuffer", s_glBindBuffer),
        ("glBufferData", s_glBufferData),
        ("glBufferSubData", s_glBufferSubData),
        ("glGenFramebuffers", s_glGenObjects),
        ("glDeleteFramebuffers", s_glNoop),
        ("glBindFramebuffer", s_glNoop),
        ("glFramebufferTexture2D", s_glNoop),
        ("glFramebufferRenderbuffer", s_glNoop),
        ("glCheckFramebufferStatus", s_glCheckFramebufferStatus),
        ("glGenRenderbuffers", s_glGenObjects),
        ("glDeleteRenderbuffers", s_glNoop),
        ("glBindRenderbuffer", s_glNoop),
        ("glRenderbufferStorage", s_glNoop),
        (
            "glGetRenderbufferParameteriv",
            s_glGetRenderbufferParameteriv,
        ),
        (
            "glGetRenderbufferParameterivOES",
            s_glGetRenderbufferParameteriv,
        ),
        ("glCreateShader", s_glCreateShaderOrProgram),
        ("glShaderSource", s_glNoop),
        ("glCompileShader", s_glNoop),
        ("glGetShaderiv", s_glGetShaderOrProgramiv),
        ("glGetShaderPrecisionFormat", s_glGetShaderPrecisionFormat),
        ("glGetShaderInfoLog", s_glNoop),
        ("glDeleteShader", s_glNoop),
        ("glCreateProgram", s_glCreateShaderOrProgram),
        ("glAttachShader", s_glNoop),
        ("glBindAttribLocation", s_glBindAttribLocation),
        ("glLinkProgram", s_glNoop),
        ("glGetProgramiv", s_glGetShaderOrProgramiv),
        ("glGetProgramInfoLog", s_glNoop),
        ("glUseProgram", s_glNoop),
        ("glDeleteProgram", s_glNoop),
        ("glGetAttribLocation", s_glGetAttribLocation),
        ("glGetUniformLocation", s_glGetUniformLocation),
        ("glEnableVertexAttribArray", s_glEnableVertexAttribArray),
        ("glDisableVertexAttribArray", s_glDisableVertexAttribArray),
        ("glVertexAttribPointer", s_glVertexAttribPointer),
        ("glUniform1i", s_glNoop),
        ("glUniform2i", s_glNoop),
        ("glUniform3i", s_glNoop),
        ("glUniform4i", s_glNoop),
        ("glUniform1iv", s_glNoop),
        ("glUniform2iv", s_glNoop),
        ("glUniform3iv", s_glNoop),
        ("glUniform4iv", s_glNoop),
        ("glUniform1f", s_glNoop),
        ("glUniform2f", s_glNoop),
        ("glUniform3f", s_glNoop),
        ("glUniform4f", s_glUniform4f),
        ("glUniform1fv", s_glNoop),
        ("glUniform2fv", s_glNoop),
        ("glUniform3fv", s_glNoop),
        ("glUniform4fv", s_glNoop),
        ("glUniform1ui", s_glNoop),
        ("glUniform2ui", s_glNoop),
        ("glUniform3ui", s_glNoop),
        ("glUniform4ui", s_glNoop),
        ("glUniform1uiv", s_glNoop),
        ("glUniform2uiv", s_glNoop),
        ("glUniform3uiv", s_glNoop),
        ("glUniform4uiv", s_glNoop),
        ("glUniformMatrix2fv", s_glNoop),
        ("glUniformMatrix3fv", s_glNoop),
        ("glUniformMatrix4fv", s_glUniformMatrix4fv),
        ("glUniformMatrix2x3fv", s_glNoop),
        ("glUniformMatrix3x2fv", s_glNoop),
        ("glUniformMatrix2x4fv", s_glNoop),
        ("glUniformMatrix4x2fv", s_glNoop),
        ("glUniformMatrix3x4fv", s_glNoop),
        ("glUniformMatrix4x3fv", s_glNoop),
        ("glVertexAttrib1f", s_glNoop),
        ("glVertexAttrib2f", s_glNoop),
        ("glVertexAttrib3f", s_glNoop),
        ("glVertexAttrib4f", s_glNoop),
        ("glVertexAttrib1fv", s_glNoop),
        ("glVertexAttrib2fv", s_glNoop),
        ("glVertexAttrib3fv", s_glNoop),
        ("glVertexAttrib4fv", s_glNoop),
        ("glVertexAttribIPointer", s_glNoop),
        ("glVertexAttribDivisor", s_glNoop),
        ("glVertexAttribDivisorEXT", s_glNoop),
        ("glDrawArrays", s_glDrawArrays),
        ("glDrawElements", s_glDrawElements),
        ("glDrawArraysInstanced", s_glDrawArrays),
        ("glDrawElementsInstanced", s_glDrawElements),
        ("glDrawArraysInstancedEXT", s_glDrawArrays),
        ("glDrawElementsInstancedEXT", s_glDrawElements),
        ("glDrawRangeElements", s_glDrawElements),
        ("glFlush", s_glNoop),
        ("glFinish", s_glNoop),
        ("glGetError", s_glGetError),
        ("glGetString", s_glGetString),
        ("glGetStringi", s_glGetString),
        ("glGetIntegerv", s_glGetIntegerv),
        ("glGetFloatv", s_glGetIntegerv),
        ("glGetBooleanv", s_glGetIntegerv),
        ("glPixelStorei", s_glNoop),
        ("glColorMask", s_glNoop),
        ("glBlendEquation", s_glNoop),
        ("glBlendEquationSeparate", s_glNoop),
        ("glBlendColor", s_glNoop),
        ("glStencilFunc", s_glNoop),
        ("glStencilFuncSeparate", s_glNoop),
        ("glStencilOp", s_glNoop),
        ("glStencilOpSeparate", s_glNoop),
        ("glStencilMask", s_glNoop),
        ("glStencilMaskSeparate", s_glNoop),
        ("glDepthRangef", s_glNoop),
        ("glPolygonOffset", s_glNoop),
        ("glLineWidth", s_glNoop),
        ("glSampleCoverage", s_glNoop),
        ("glHint", s_glNoop),
        ("glCompressedTexImage2D", s_glNoop),
        ("glCompressedTexSubImage2D", s_glNoop),
        ("glCopyTexImage2D", s_glNoop),
        ("glCopyTexSubImage2D", s_glNoop),
        ("glTexStorage2D", s_glNoop),
        ("glTexStorage3D", s_glNoop),
        ("glTexImage3D", s_glNoop),
        ("glTexSubImage3D", s_glNoop),
        ("glReadPixels", s_glNoop),
        ("glReadBuffer", s_glNoop),
        ("glDrawBuffers", s_glNoop),
        ("glBlitFramebuffer", s_glNoop),
        ("glInvalidateFramebuffer", s_glNoop),
        ("glDiscardFramebufferEXT", s_glNoop),
        ("glRenderbufferStorageMultisample", s_glNoop),
        ("glRenderbufferStorageMultisampleAPPLE", s_glNoop),
        ("glResolveMultisampleFramebufferAPPLE", s_glNoop),
        ("glDetachShader", s_glNoop),
        ("glValidateProgram", s_glNoop),
        ("glReleaseShaderCompiler", s_glNoop),
        ("glGetActiveAttrib", s_glGetActiveAttribOrUniform),
        ("glGetActiveUniform", s_glGetActiveAttribOrUniform),
        ("glGetUniformBlockIndex", s_glNoop),
        ("glUniformBlockBinding", s_glNoop),
        ("glBindBufferBase", s_glNoop),
        ("glBindBufferRange", s_glNoop),
        ("glMapBufferRange", s_glMapBufferOES),
        ("glMapBufferOES", s_glMapBufferOES),
        ("glUnmapBuffer", s_glUnmapBufferOES),
        ("glUnmapBufferOES", s_glUnmapBufferOES),
        ("glFlushMappedBufferRange", s_glNoop),
        ("glGenSamplers", s_glGenObjects),
        ("glDeleteSamplers", s_glNoop),
        ("glBindSampler", s_glNoop),
        ("glSamplerParameteri", s_glNoop),
        ("glSamplerParameterf", s_glNoop),
        ("glGenQueries", s_glGenObjects),
        ("glDeleteQueries", s_glNoop),
        ("glBeginQuery", s_glNoop),
        ("glEndQuery", s_glNoop),
        ("glFenceSync", s_alcOpenDevice),
        ("glDeleteSync", s_glNoop),
        ("glClientWaitSync", s_glNoop),
        ("glWaitSync", s_glNoop),
        ("glPushGroupMarkerEXT", s_glNoop),
        ("glPopGroupMarkerEXT", s_glNoop),
        ("glInsertEventMarkerEXT", s_glNoop),
        ("glLabelObjectEXT", s_glNoop),
        ("glGenVertexArrays", s_glGenObjects),
        ("glBindVertexArray", s_glNoop),
        ("glDeleteVertexArrays", s_glNoop),
        ("glGenVertexArraysOES", s_glGenObjects),
        ("glBindVertexArrayOES", s_glNoop),
        ("glDeleteVertexArraysOES", s_glNoop),
        ("glGenFramebuffersOES", s_glGenObjects),
        ("glBindFramebufferOES", s_glNoop),
        ("glDeleteFramebuffersOES", s_glNoop),
        ("glFramebufferTexture2DOES", s_glNoop),
        ("glFramebufferRenderbufferOES", s_glNoop),
        ("glCheckFramebufferStatusOES", s_glCheckFramebufferStatus),
        ("glGenRenderbuffersOES", s_glGenObjects),
        ("glBindRenderbufferOES", s_glNoop),
        ("glDeleteRenderbuffersOES", s_glNoop),
        ("glRenderbufferStorageOES", s_glNoop),
        ("glMatrixMode", s_glNoop),
        ("glLoadIdentity", s_glNoop),
        ("glLoadMatrixf", s_glNoop),
        ("glMultMatrixf", s_glNoop),
        ("glPushMatrix", s_glNoop),
        ("glPopMatrix", s_glNoop),
        ("glOrthof", s_glOrthof),
        ("glFrustumf", s_glNoop),
        ("glTranslatef", s_glNoop),
        ("glRotatef", s_glNoop),
        ("glScalef", s_glNoop),
        ("glColor4f", s_glUniform4f),
        ("glColor4ub", s_glNoop),
        ("glEnableClientState", s_glNoop),
        ("glDisableClientState", s_glNoop),
        ("glVertexPointer", s_glVertexPointer),
        ("glColorPointer", s_glColorPointer),
        ("glTexCoordPointer", s_glTexCoordPointer),
        ("glNormalPointer", s_glNoop),
        ("glClientActiveTexture", s_glNoop),
        ("glTexEnvi", s_glNoop),
        ("glTexEnvf", s_glNoop),
        ("glAlphaFunc", s_glNoop),
        ("glShadeModel", s_glNoop),
        // AudioToolbox / AUGraph / AudioUnit / AudioSession / OpenAL
        ("NewAUGraph", s_NewAUGraph),
        ("DisposeAUGraph", s_glNoop),
        ("AUGraphOpen", s_glNoop),
        ("AUGraphClose", s_glNoop),
        ("AUGraphAddNode", s_AUGraphAddNode),
        ("AUGraphRemoveNode", s_glNoop),
        ("AUGraphNodeInfo", s_AUGraphNodeInfo),
        ("AUGraphGetNodeCount", s_glNoop),
        ("AUGraphGetIndNode", s_glNoop),
        ("AUGraphConnectNodeInput", s_glNoop),
        ("AUGraphDisconnectNodeInput", s_glNoop),
        ("AUGraphClearConnections", s_glNoop),
        ("AUGraphGetNumberOfInteractions", s_glNoop),
        ("AUGraphGetInteractionInfo", s_glNoop),
        ("AUGraphCountNodeInteractions", s_glNoop),
        ("AUGraphGetNodeInteractions", s_glNoop),
        ("AUGraphInitialize", s_glNoop),
        ("AUGraphUninitialize", s_glNoop),
        ("AUGraphStart", s_glNoop),
        ("AUGraphStop", s_glNoop),
        ("AUGraphIsRunning", s_glNoop),
        ("AUGraphIsInitialized", s_glNoop),
        ("AUGraphIsOpen", s_glNoop),
        ("AUGraphUpdate", s_glNoop),
        ("AUGraphSetNodeInputCallback", s_AUGraphSetNodeInputCallback),
        ("AUGraphAddRenderNotify", s_glNoop),
        ("AUGraphRemoveRenderNotify", s_glNoop),
        ("CAShow", s_glNoop),
        
        
        
        
        
        
        ("AudioServicesAddSystemSoundCompletion", s_glNoop),
        ("AudioServicesPlaySystemSoundWithCompletion", crate::audio_file::s_AudioServicesPlaySystemSound),
        ("AudioServicesPlayAlertSoundWithCompletion", crate::audio_file::s_AudioServicesPlaySystemSound),
        ("AudioServicesRemoveSystemSoundCompletion", s_glNoop),
        ("AudioServicesGetPropertyInfo", s_glNoop),
        ("AudioServicesGetProperty", s_glNoop),
        ("AudioServicesSetProperty", s_glNoop),
        ("AudioOutputUnitStart", s_glNoop),
        ("AudioOutputUnitStop", s_glNoop),
        ("AudioUnitInitialize", s_glNoop),
        ("AudioUnitUninitialize", s_glNoop),
        ("AudioUnitReset", s_glNoop),
        ("AudioUnitSetProperty", s_AudioUnitSetProperty),
        ("AudioUnitGetProperty", s_AudioUnitGetProperty),
        ("AudioUnitGetPropertyInfo", s_AudioUnitGetPropertyInfo),
        ("AudioUnitSetParameter", s_glNoop),
        ("AudioUnitGetParameter", s_glNoop),
        ("AudioUnitRender", s_AudioUnitRender),
        ("AudioUnitProcess", s_glNoop),
        ("AudioUnitProcessMultiple", s_glNoop),
        ("AudioUnitAddRenderNotify", s_AudioUnitAddRenderNotify),
        ("AudioUnitRemoveRenderNotify", s_AudioUnitRemoveRenderNotify),
        ("AudioUnitAddPropertyListener", s_glNoop),
        ("AudioUnitRemovePropertyListenerWithUserData", s_glNoop),
        ("AudioComponentFindNext", s_alcOpenDevice),
        ("AudioComponentCount", s_alcMakeContextCurrent),
        ("AudioComponentCopyName", s_glNoop),
        ("AudioComponentGetDescription", s_glNoop),
        ("AudioComponentGetVersion", s_glNoop),
        ("AudioComponentInstanceNew", s_AudioComponentInstanceNew),
        ("AudioComponentInstanceDispose", s_glNoop),
        ("AudioComponentInstanceGetComponent", s_alcOpenDevice),
        ("AudioComponentInstanceCanDo", s_alcMakeContextCurrent),
        ("AudioConverterNew", s_AudioConverterNew),
        ("AudioConverterNewSpecific", s_AudioConverterNew),
        ("AudioConverterDispose", s_glNoop),
        ("AudioConverterReset", s_glNoop),
        ("AudioConverterGetProperty", s_glNoop),
        ("AudioConverterGetPropertyInfo", s_glNoop),
        ("AudioConverterSetProperty", s_glNoop),
        ("AudioConverterConvertBuffer", s_glNoop),
        
        ("AudioConverterConvertComplexBuffer", s_glNoop),
        ("AudioFormatGetProperty", s_glNoop),
        ("AudioFormatGetPropertyInfo", s_glNoop),
        ("AudioSessionInitialize", s_glNoop),
        ("AudioSessionSetActive", s_glNoop),
        ("AudioSessionSetActiveWithFlags", s_glNoop),
        ("AudioSessionSetProperty", s_AudioSessionSetProperty),
        ("AudioSessionGetProperty", s_AudioSessionGetProperty),
        ("AudioSessionGetPropertySize", s_AudioSessionGetPropertySize),
        ("AudioSessionAddPropertyListener", s_glNoop),
        ("AudioSessionRemovePropertyListener", s_glNoop),
        ("AudioSessionRemovePropertyListenerWithUserData", s_glNoop),
        ("AudioFileOpenWithCallbacks", s_glNoop),
        ("AudioFileInitializeWithCallbacks", s_glNoop),
        ("AudioFileReadPackets", s_glNoop),
        ("AudioFileStreamOpen", s_glNoop),
        ("AudioFileStreamParseBytes", s_glNoop),
        ("AudioFileStreamSeek", s_glNoop),
        ("AudioFileStreamGetProperty", s_glNoop),
        ("AudioFileStreamGetPropertyInfo", s_glNoop),
        ("AudioFileStreamSetProperty", s_glNoop),
        ("AudioFileStreamClose", s_glNoop),
        ("ExtAudioFileWrite", s_glNoop),
        ("ExtAudioFileWriteAsync", s_glNoop),
        ("ExtAudioFileSeek", s_glNoop),
        ("ExtAudioFileTell", s_glNoop),
        ("ExtAudioFileDispose", s_glNoop),
        ("AudioQueueNewOutput", s_AudioQueueNewOutput),
        (
            "AudioQueueNewOutputWithDispatchQueue",
            s_AudioQueueNewOutputDispatch,
        ),
        ("AudioQueueNewInput", s_AudioQueueNewInput),
        (
            "AudioQueueNewInputWithDispatchQueue",
            s_AudioQueueNewInputDispatch,
        ),
        ("AudioQueueAllocateBuffer", s_AudioQueueAllocateBuffer),
        (
            "AudioQueueAllocateBufferWithPacketDescriptions",
            s_AudioQueueAllocateBuffer,
        ),
        ("AudioQueueFreeBuffer", s_AudioQueueFreeBuffer),
        ("AudioQueueEnqueueBuffer", s_AudioQueueEnqueueBuffer),
        (
            "AudioQueueEnqueueBufferWithParameters",
            s_AudioQueueEnqueueBuffer,
        ),
        ("AudioQueueStart", s_AudioQueueStart),
        ("AudioQueuePrime", s_AudioQueueStart),
        ("AudioQueuePause", s_AudioQueuePause),
        ("AudioQueueStop", s_AudioQueueStop),
        ("AudioQueueFlush", s_AudioQueueReset),
        ("AudioQueueReset", s_AudioQueueReset),
        ("AudioQueueDispose", s_AudioQueueDispose),
        ("AudioQueueGetParameter", s_glNoop),
        ("AudioQueueSetParameter", s_glNoop),
        ("AudioQueueGetProperty", s_glNoop),
        ("AudioQueueSetProperty", s_glNoop),
        ("AudioQueueGetPropertySize", s_glNoop),
        ("AudioQueueAddPropertyListener", s_glNoop),
        ("AudioQueueRemovePropertyListener", s_glNoop),
        ("AudioQueueCreateTimeline", s_glNoop),
        ("AudioQueueDisposeTimeline", s_glNoop),
        ("AudioQueueGetCurrentTime", s_AudioQueueGetCurrentTime),
        ("AudioQueueDeviceGetCurrentTime", s_glNoop),
        ("AudioQueueDeviceTranslateTime", s_glNoop),
        ("AudioQueueDeviceGetNearestStartTime", s_glNoop),
        ("AudioQueueSetOfflineRenderFormat", s_glNoop),
        ("AudioQueueOfflineRender", s_glNoop),
        // CoreMedia & CoreVideo
        ("CMTimeMake", s_CMTimeMake),
        ("CMTimeMakeWithSeconds", s_CMTimeMakeWithSeconds),
        ("CMTimeGetSeconds", s_CMTimeGetSeconds),
        ("CMTimeCompare", s_glNoop),
        ("CMTimeAdd", s_CMTimeMake),
        ("CMTimeSubtract", s_CMTimeMake),
        ("CMTimeConvertScale", s_CMTimeMake),
        ("CMTimeRangeMake", s_CMTimeMake),
        ("CMAudioFormatDescriptionCreate", s_glNoop),
        ("CMVideoFormatDescriptionCreate", s_glNoop),
        ("CMVideoFormatDescriptionCreateForImageBuffer", s_glNoop),
        ("CMSampleBufferCreate", s_glNoop),
        ("CMSampleBufferGetImageBuffer", s_glNoop),
        ("CMSampleBufferGetPresentationTimeStamp", s_CMTimeMake),
        ("CMSampleBufferGetDuration", s_CMTimeMake),
        ("CMSampleBufferGetFormatDescription", s_glNoop),
        ("CMSampleBufferGetDataBuffer", s_glNoop),
        ("CMSampleBufferIsValid", s_alcMakeContextCurrent),
        ("CMBlockBufferGetDataPointer", s_glNoop),
        ("CMBlockBufferGetDataLength", s_glNoop),
        ("CMClockGetHostTimeClock", s_alcOpenDevice),
        ("CMClockGetTime", s_CMTimeMake),
        (
            "CVOpenGLESTextureCacheCreate",
            s_CVOpenGLESTextureCacheCreate,
        ),
        (
            "CVOpenGLESTextureCacheCreateTextureFromImage",
            s_CVOpenGLESTextureCacheCreateTextureFromImage,
        ),
        ("CVOpenGLESTextureCacheFlush", s_glNoop),
        ("CVOpenGLESTextureGetTarget", s_CVOpenGLESTextureGetTarget),
        ("CVOpenGLESTextureGetName", s_CVOpenGLESTextureGetName),
        ("CVPixelBufferCreate", s_CVPixelBufferCreate),
        ("CVPixelBufferCreateWithBytes", s_CVPixelBufferCreate),
        ("CVPixelBufferLockBaseAddress", s_glNoop),
        ("CVPixelBufferUnlockBaseAddress", s_glNoop),
        ("CVPixelBufferGetBaseAddress", s_CGBitmapContextGetData),
        (
            "CVPixelBufferGetBaseAddressOfPlane",
            s_CGBitmapContextGetData,
        ),
        ("CVPixelBufferGetWidth", s_CGBitmapContextGetWidth),
        ("CVPixelBufferGetHeight", s_CGBitmapContextGetHeight),
        (
            "CVPixelBufferGetBytesPerRow",
            s_CGBitmapContextGetBytesPerRow,
        ),
        (
            "CVPixelBufferGetBytesPerRowOfPlane",
            s_CGBitmapContextGetBytesPerRow,
        ),
        ("CVPixelBufferGetPixelFormatType", s_CGImageGetAlphaInfo),
        ("CVPixelBufferGetDataSize", s_CGBitmapContextGetBytesPerRow),
        ("CVPixelBufferGetPlaneCount", s_glNoop),
        ("CVPixelBufferIsPlanar", s_glNoop),
        ("CVPixelBufferRelease", crate::foundation::s_CFRelease),
        ("CVPixelBufferRetain", crate::foundation::s_CFRetain),
        ("CVBufferRelease", crate::foundation::s_CFRelease),
        ("CVBufferRetain", crate::foundation::s_CFRetain),
        ("CVMetalTextureCacheCreate", s_CVOpenGLESTextureCacheCreate),
        (
            "CVMetalTextureCacheCreateTextureFromImage",
            s_CVOpenGLESTextureCacheCreateTextureFromImage,
        ),
        ("CVMetalTextureGetTexture", s_CGImageCreateFromProvider),
        ("CVMetalTextureCacheFlush", s_glNoop),
        ("alcOpenDevice", s_alcOpenDevice),
        ("alcCreateContext", s_alcCreateContext),
        ("alcMakeContextCurrent", s_alcMakeContextCurrent),
        ("alcProcessContext", s_glNoop),
        ("alcSuspendContext", s_glNoop),
        ("alcGetCurrentContext", s_alcCreateContext),
        ("alcGetContextsDevice", s_alcOpenDevice),
        ("alcDestroyContext", s_glNoop),
        ("alcCloseDevice", s_glNoop),
        ("alcGetError", s_glNoop),
        ("alGenBuffers", s_glGenObjects),
        ("alDeleteBuffers", s_alDeleteBuffers),
        ("alBufferData", s_alBufferData),
        ("alGenSources", s_glGenObjects),
        ("alDeleteSources", s_alDeleteSources),
        ("alSourcei", s_alSourcei),
        ("alSourcef", s_alSourcef),
        ("alSource3f", s_alSourcef),
        ("alSourcefv", s_alSourcef),
        ("alGetSourcei", s_alGetSourcei),
        ("alGetSourcef", s_glNoop),
        ("alSourcePlay", s_alSourcePlay),
        ("alSourceStop", s_alSourceStop),
        ("alSourcePause", s_alSourcePause),
        ("alSourceRewind", s_alSourceRewind),
        ("alSourceQueueBuffers", s_alSourceQueueBuffers),
        ("alSourceUnqueueBuffers", s_alSourceUnqueueBuffers),
        ("alListenerf", s_glNoop),
        ("alListener3f", s_glNoop),
        ("alListenerfv", s_glNoop),
        ("alDistanceModel", s_glNoop),
        ("alDopplerFactor", s_glNoop),
        ("alSpeedOfSound", s_glNoop),
        ("alGetError", s_glNoop),
        // CoreGraphicsGeometry & CGAffineTransform & CoreText & UIImage helpers
        ("CGRectGetWidth", s_CGRectGetWidth),
        ("CGRectGetHeight", s_CGRectGetHeight),
        ("CGRectGetMinX", s_CGRectGetMinX),
        ("CGRectGetMidX", s_CGRectGetMidX),
        ("CGRectGetMaxX", s_CGRectGetMaxX),
        ("CGRectGetMinY", s_CGRectGetMinY),
        ("CGRectGetMidY", s_CGRectGetMidY),
        ("CGRectGetMaxY", s_CGRectGetMaxY),
        ("CGRectIsEmpty", s_glNoop),
        ("CGRectIsNull", s_glNoop),
        ("CGRectIsInfinite", s_glNoop),
        ("CGRectEqualToRect", s_glNoop),
        ("CGPointEqualToPoint", s_glNoop),
        ("CGSizeEqualToSize", s_glNoop),
        ("CGRectContainsPoint", s_glNoop),
        ("CGRectIntersectsRect", s_glNoop),
        ("CGAffineTransformMake", s_CGAffineTransformIdentityRet),
        (
            "CGAffineTransformMakeTranslation",
            s_CGAffineTransformIdentityRet,
        ),
        ("CGAffineTransformMakeScale", s_CGAffineTransformIdentityRet),
        (
            "CGAffineTransformMakeRotation",
            s_CGAffineTransformIdentityRet,
        ),
        ("CGAffineTransformTranslate", s_CGAffineTransformIdentityRet),
        ("CGAffineTransformScale", s_CGAffineTransformIdentityRet),
        ("CGAffineTransformRotate", s_CGAffineTransformIdentityRet),
        ("CGAffineTransformConcat", s_CGAffineTransformIdentityRet),
        ("CGAffineTransformInvert", s_CGAffineTransformIdentityRet),
        (
            "CGAffineTransformIsIdentity",
            crate::foundation::s_CFGetTypeID,
        ),
        (
            "CGAffineTransformEqualToTransform",
            crate::foundation::s_CFGetTypeID,
        ),
        ("CGColorCreate", s_CGColorSpaceCreateDeviceRGB),
        ("CGColorCreateGenericRGB", s_CGColorSpaceCreateDeviceRGB),
        ("CGColorRelease", crate::foundation::s_CFRelease),
        ("CGColorRetain", crate::foundation::s_CFRetain),
        ("CGPathCreateMutable", s_CGColorSpaceCreateDeviceRGB),
        ("CGPathCreateWithRect", s_CGColorSpaceCreateDeviceRGB),
        ("CGPathRelease", crate::foundation::s_CFRelease),
        ("CGContextBeginPath", s_glNoop),
        ("CGContextMoveToPoint", s_glNoop),
        ("CGContextAddLineToPoint", s_glNoop),
        ("CGContextAddArc", s_glNoop),
        ("CGContextClosePath", s_glNoop),
        ("CGContextDrawPath", s_glNoop),
        ("CGContextFillPath", s_glNoop),
        ("CGContextStrokePath", s_glNoop),
        ("CGContextStrokeRect", s_glNoop),
        ("CGContextClip", s_glNoop),
        ("CGContextSetLineWidth", s_glNoop),
        ("CTFontCreateWithName", s_CTFontCreate),
        ("CTFontCreateWithFontDescriptor", s_CTFontCreate),
        ("CTFontCreateUIFontForLanguage", s_CTFontCreate),
        ("CTFontGetAscent", s_CTFontMetric),
        ("CTFontGetDescent", s_CTFontMetric),
        ("CTFontGetLeading", s_CTFontMetric),
        ("CTFontGetSize", s_CTFontMetric),
        ("CTFontGetGlyphsForCharacters", s_glNoop),
        ("CTFontGetAdvancesForGlyphs", s_CTFontMetric),
        ("CTFontGetBoundingRectsForGlyphs", s_glNoop),
        ("CTLineCreateWithAttributedString", s_CTFontCreate),
        ("CTLineDraw", s_glNoop),
        ("CTLineGetTypographicBounds", s_CTFontMetric),
        ("CTFramesetterCreateWithAttributedString", s_CTFontCreate),
        ("CTFramesetterCreateFrame", s_CTFontCreate),
        ("CTFrameDraw", s_glNoop),
        ("UIImagePNGRepresentation", s_UIImagePNGRepresentation),
        ("UIImageJPEGRepresentation", s_UIImagePNGRepresentation),
        ("UIImageWriteToSavedPhotosAlbum", s_glNoop),
    ];
    tables.extend_from_slice(entries);
}

// --- UIKit first responder & soft keyboard (UIKeyInput) -----------------------

fn hm_uiview_can_become_first(
    _env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    regs.set_ret_int(1);
}

fn hm_uiview_become_first(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    crate::state(env).graphics.first_responder = recv;
    if let Ok(mut fb) = display_buffer().lock() {
        fb.keyboard_commands.push_back("KBSHOW".to_string());
    }
    regs.set_ret_int(1); // BOOL YES
}

fn hm_uiview_resign_first(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    if crate::state(env).graphics.first_responder == recv {
        crate::state(env).graphics.first_responder = 0;
        if let Ok(mut fb) = display_buffer().lock() {
            fb.keyboard_commands.push_back("KBHIDE".to_string());
        }
    }
    regs.set_ret_int(1);
}

fn hm_uiview_is_first(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    regs.set_ret_int((crate::state(env).graphics.first_responder == recv) as u64);
}

fn hm_uikeyinput_insert_text(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text = crate::objc::nsstring_or_cstring(env, regs.x[2]).unwrap_or_default();
    crate::state(env)
        .graphics
        .uitext_fields
        .entry(recv)
        .or_default()
        .push_str(&text);
    regs.set_ret_int(0);
}

fn hm_uikeyinput_delete_backward(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    if let Some(text) = crate::state(env).graphics.uitext_fields.get_mut(&recv) {
        text.pop();
    }
    regs.set_ret_int(0);
}

fn hm_uikeyinput_has_text(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(
        crate::state(env)
            .graphics
            .uitext_fields
            .get(&recv)
            .map(|s| !s.is_empty())
            .unwrap_or(false) as u64,
    );
}

fn hm_uitextfield_text(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text = crate::state(env)
        .graphics
        .uitext_fields
        .get(&recv)
        .cloned()
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(ns);
}

fn hm_uitextfield_set_text(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text = crate::objc::nsstring_or_cstring(env, regs.x[2]).unwrap_or_default();
    crate::state(env).graphics.uitext_fields.insert(recv, text);
    regs.set_ret_int(0);
}

pub fn init(env: &mut Environment) {
    let classes = [
        "MTLDevice",
        "MTLCommandQueue",
        "MTLCommandBuffer",
        "MTLRenderCommandEncoder",
        "MTLBuffer",
        "MTLTexture",
        "MTLTextureDescriptor",
        "MTLLibrary",
        "MTLFunction",
        "MTLRenderPipelineDescriptor",
        "MTLRenderPipelineState",
        "MTLRenderPassDescriptor",
        "MTLRenderPassColorAttachmentDescriptorArray",
        "MTLRenderPassColorAttachmentDescriptor",
        "MTLDepthStencilDescriptor",
        "MTLDepthStencilState",
        "MTLSamplerDescriptor",
        "MTLSamplerState",
        "MTLVertexDescriptor",
        "MTKView",
        "GLKView",
        "GLKViewController",
        "CALayer",
        "CAMetalLayer",
        "CAMetalDrawable",
        "CAEAGLLayer",
        "CADisplayLink",
        "CATransaction",
        "CABasicAnimation",
        "EAGLContext",
        "UIApplication",
        "UIScreen",
        "UIDevice",
        "UIWindow",
        "UIViewController",
        "UINavigationController",
        "UIView",
        "UILabel",
        "UIButton",
        "UIImageView",
        "UIImage",
        "UIColor",
        "UIFont",
        "UITouch",
        "UIEvent",
        "UIResponder",
        "UIStoryboard",
        "UINib",
        "UIAlertController",
        "UIAlertView",
        "UIActionSheet",
        "UIWebView",
        "WKWebView",
        "UITextField",
        "UITextView",
        "UIScrollView",
        "UITableView",
        "UICollectionView",
        "UIActivityIndicatorView",
        "UIPasteboard",
        "UIGestureRecognizer",
        "UITapGestureRecognizer",
        "UIPanGestureRecognizer",
        "UIPinchGestureRecognizer",
        "UIRotationGestureRecognizer",
        "UISwipeGestureRecognizer",
        "UILongPressGestureRecognizer",
        "AVAudioSession",
        "AVAudioPlayer",
        "AVPlayer",
        "AVPlayerItem",
        "AVPlayerLayer",
        "AVURLAsset",
        "MPMoviePlayerController",
        "MPMusicPlayerController",
        "MPVolumeView",
        "GCController",
        "GKLocalPlayer",
        "GKScore",
        "GKAchievement",
        "GKLeaderboard",
        "GKGameCenterViewController",
        "SKPaymentQueue",
        "SKProductsRequest",
        "SKProduct",
        "SKPayment",
        "SKMutablePayment",
        "SKPaymentTransaction",
        "SKStoreReviewController",
        "SKStoreProductViewController",
        "ASIdentifierManager",
        "CTTelephonyNetworkInfo",
        "CTCarrier",
        "CMMotionManager",
        "CMAccelerometerData",
        "CMGyroData",
        "CMDeviceMotion",
    ];
    for c in classes {
        let cls = crate::state(env).objc.ensure_class(c, Some("NSObject"));
        let meta = crate::state(env).objc.classes.get(c).unwrap().metaclass_ptr;
        env.register_hle_variable(&format!("_OBJC_CLASS_$_{c}"), cls);
        env.register_hle_variable(&format!("_OBJC_METACLASS_$_{c}"), meta);
    }

    // Export CoreGraphics zero constants (CGRectZero = 32 zero bytes).
    let cg_zero = guest_malloc(64).to_bits();
    let cg_ident = guest_malloc(64).to_bits();
    unsafe {
        crate::guest_zero(cg_zero, 64);
        crate::guest_zero(cg_ident, 64);
        // CGAffineTransformIdentity: a=1.0, b=0, c=0, d=1.0, tx=0, ty=0
        guest_write_u64(cg_ident, 1.0f64.to_bits());
        guest_write_u64(cg_ident + 24, 1.0f64.to_bits());
    }
    env.register_hle_variable("_CGRectZero", cg_zero);
    env.register_hle_variable("_CGPointZero", cg_zero);
    env.register_hle_variable("_CGSizeZero", cg_zero);
    env.register_hle_variable("_CGAffineTransformIdentity", cg_ident);

    let objc = &mut crate::state(env).objc;

    // Metal methods
    objc.add_instance_method("MTLDevice", "name", MethodImp::Host(hm_mtldevice_name));
    objc.add_instance_method(
        "MTLDevice",
        "supportsFamily:",
        MethodImp::Host(hm_mtldevice_true),
    );
    objc.add_instance_method(
        "MTLDevice",
        "supportsFeatureSet:",
        MethodImp::Host(hm_mtldevice_true),
    );
    objc.add_instance_method(
        "MTLDevice",
        "supportsTextureSampleCount:",
        MethodImp::Host(hm_mtldevice_true),
    );
    objc.add_instance_method(
        "MTLDevice",
        "hasUnifiedMemory",
        MethodImp::Host(hm_mtldevice_true),
    );
    objc.add_instance_method(
        "MTLDevice",
        "isLowPower",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_instance_method(
        "MTLDevice",
        "isHeadless",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_instance_method(
        "MTLDevice",
        "maxThreadsPerThreadgroup",
        MethodImp::Host(hm_mtldevice_max_threads),
    );
    objc.add_instance_method(
        "MTLDevice",
        "recommendedMaxWorkingSetSize",
        MethodImp::Host(hm_mtldevice_working_set),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newCommandQueue",
        MethodImp::Host(hm_mtldevice_new_queue),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newCommandQueueWithMaxCommandBufferCount:",
        MethodImp::Host(hm_mtldevice_new_queue),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newBufferWithLength:options:",
        MethodImp::Host(hm_mtldevice_new_buffer_len),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newBufferWithBytes:length:options:",
        MethodImp::Host(hm_mtldevice_new_buffer_bytes),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newBufferWithBytesNoCopy:length:options:deallocator:",
        MethodImp::Host(hm_mtldevice_new_buffer_bytes),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newTextureWithDescriptor:",
        MethodImp::Host(hm_mtldevice_new_texture),
    );
    for sel in [
        "newDefaultLibrary",
        "newDefaultLibraryWithBundle:error:",
        "newLibraryWithFile:error:",
        "newLibraryWithURL:error:",
        "newLibraryWithData:error:",
        "newLibraryWithSource:options:error:",
    ] {
        objc.add_instance_method("MTLDevice", sel, MethodImp::Host(hm_mtldevice_new_library));
    }
    objc.add_instance_method(
        "MTLDevice",
        "newRenderPipelineStateWithDescriptor:error:",
        MethodImp::Host(hm_mtldevice_new_pso),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newComputePipelineStateWithFunction:error:",
        MethodImp::Host(hm_mtldevice_new_pso),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newDepthStencilStateWithDescriptor:",
        MethodImp::Host(hm_mtldevice_new_depth),
    );
    objc.add_instance_method(
        "MTLDevice",
        "newSamplerStateWithDescriptor:",
        MethodImp::Host(hm_mtldevice_new_sampler),
    );

    objc.add_instance_method(
        "MTLBuffer",
        "contents",
        MethodImp::Host(hm_mtlbuffer_contents),
    );
    objc.add_instance_method("MTLBuffer", "length", MethodImp::Host(hm_mtlbuffer_length));
    objc.add_class_method(
        "MTLTextureDescriptor",
        "texture2DDescriptorWithPixelFormat:width:height:mipmapped:",
        MethodImp::Host(hm_mtltexdesc_2d),
    );
    objc.add_instance_method(
        "MTLTexture",
        "replaceRegion:mipmapLevel:withBytes:bytesPerRow:",
        MethodImp::Host(hm_mtltexture_replace),
    );
    objc.add_instance_method(
        "MTLTexture",
        "replaceRegion:mipmapLevel:slice:withBytes:bytesPerRow:bytesPerImage:",
        MethodImp::Host(hm_mtltexture_replace),
    );
    objc.add_instance_method(
        "MTLLibrary",
        "newFunctionWithName:",
        MethodImp::Host(hm_mtllibrary_new_fn),
    );
    objc.add_instance_method(
        "MTLCommandQueue",
        "commandBuffer",
        MethodImp::Host(hm_mtlqueue_cmdbuf),
    );
    objc.add_instance_method(
        "MTLCommandQueue",
        "commandBufferWithUnretainedReferences",
        MethodImp::Host(hm_mtlqueue_cmdbuf),
    );
    objc.add_class_method(
        "MTLRenderPassDescriptor",
        "renderPassDescriptor",
        MethodImp::Host(hm_mtlpassdesc_new),
    );
    objc.add_instance_method(
        "MTLRenderPassColorAttachmentDescriptorArray",
        "objectAtIndexedSubscript:",
        MethodImp::Host(hm_mtlcolorarr_at),
    );
    objc.add_instance_method(
        "MTLRenderPassColorAttachmentDescriptor",
        "setClearColor:",
        MethodImp::Host(hm_mtlatt_set_clear_color),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "renderCommandEncoderWithDescriptor:",
        MethodImp::Host(hm_mtlcmdbuf_render_encoder),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "computeCommandEncoder",
        MethodImp::Host(hm_mtlcmdbuf_other_encoder),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "blitCommandEncoder",
        MethodImp::Host(hm_mtlcmdbuf_other_encoder),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "presentDrawable:",
        MethodImp::Host(hm_mtlcmdbuf_present),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "commit",
        MethodImp::Host(hm_mtlcmdbuf_commit),
    );
    objc.add_instance_method(
        "MTLCommandBuffer",
        "addCompletedHandler:",
        MethodImp::Host(hm_mtlcmdbuf_add_handler),
    );
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "setVertexBuffer:offset:atIndex:",
        MethodImp::Host(hm_mtlenc_set_vbuf),
    );
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "setFragmentTexture:atIndex:",
        MethodImp::Host(hm_mtlenc_set_tex_idx),
    );
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "setVertexTexture:atIndex:",
        MethodImp::Host(hm_mtlenc_set_tex_idx),
    );
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "setFragmentTexture:",
        MethodImp::Host(hm_mtlenc_set_tex_idx),
    );
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "setRenderPipelineState:",
        MethodImp::Host(hm_mtlenc_set_pso),
    );
    for sel in [
        "setVertexBytes:length:atIndex:",
        "setFragmentBytes:length:atIndex:",
    ] {
        objc.add_instance_method(
            "MTLRenderCommandEncoder",
            sel,
            MethodImp::Host(hm_mtlenc_set_bytes),
        );
    }
    for sel in ["setVertexFunction:", "setFragmentFunction:"] {
        objc.add_instance_method(
            "MTLRenderPipelineDescriptor",
            sel,
            MethodImp::Host(hm_mtlpso_desc_set_fn),
        );
    }
    for sel in [
        "drawPrimitives:vertexStart:vertexCount:",
        "drawPrimitives:vertexStart:vertexCount:instanceCount:",
        "drawIndexedPrimitives:indexCount:indexType:indexBuffer:indexBufferOffset:",
        "drawIndexedPrimitives:indexCount:indexType:indexBuffer:indexBufferOffset:instanceCount:",
    ] {
        objc.add_instance_method(
            "MTLRenderCommandEncoder",
            sel,
            MethodImp::Host(hm_mtlenc_draw),
        );
    }
    objc.add_instance_method(
        "MTLRenderCommandEncoder",
        "endEncoding",
        MethodImp::Host(hm_mtlenc_end),
    );
    objc.add_instance_method(
        "CAMetalLayer",
        "nextDrawable",
        MethodImp::Host(hm_cametallayer_next_drawable),
    );
    objc.add_instance_method(
        "MTKView",
        "currentDrawable",
        MethodImp::Host(hm_cametallayer_next_drawable),
    );
    objc.add_instance_method(
        "MTKView",
        "currentRenderPassDescriptor",
        MethodImp::Host(hm_mtlpassdesc_new),
    );
    objc.add_instance_method(
        "CAMetalDrawable",
        "texture",
        MethodImp::Host(hm_cametaldrawable_texture),
    );

    // EAGLContext & CADisplayLink
    objc.add_instance_method(
        "EAGLContext",
        "initWithAPI:",
        MethodImp::Host(hm_eaglcontext_init),
    );
    objc.add_instance_method(
        "EAGLContext",
        "initWithAPI:sharegroup:",
        MethodImp::Host(hm_eaglcontext_init),
    );
    objc.add_class_method(
        "EAGLContext",
        "setCurrentContext:",
        MethodImp::Host(hm_eaglcontext_set_current),
    );
    objc.add_class_method(
        "EAGLContext",
        "currentContext",
        MethodImp::Host(hm_eaglcontext_current),
    );
    objc.add_instance_method(
        "EAGLContext",
        "renderbufferStorage:fromDrawable:",
        MethodImp::Host(hm_eaglcontext_storage),
    );
    objc.add_instance_method(
        "EAGLContext",
        "presentRenderbuffer:",
        MethodImp::Host(hm_eaglcontext_present),
    );
    objc.add_class_method(
        "CADisplayLink",
        "displayLinkWithTarget:selector:",
        MethodImp::Host(hm_cadisplaylink_create),
    );
    objc.add_instance_method(
        "UIScreen",
        "displayLinkWithTarget:selector:",
        MethodImp::Host(hm_cadisplaylink_create),
    );
    for runloop_sel in ["addToRunLoop:forMode:", "removeFromRunLoop:forMode:"] {
        objc.add_instance_method(
            "CADisplayLink",
            runloop_sel,
            MethodImp::Host(hm_cadisplaylink_add_to_runloop),
        );
    }
    objc.add_instance_method(
        "CADisplayLink",
        "duration",
        MethodImp::Host(hm_cadisplaylink_duration),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "targetTimestamp",
        MethodImp::Host(hm_cadisplaylink_timestamp),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "timestamp",
        MethodImp::Host(hm_cadisplaylink_timestamp),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "preferredFramesPerSecond",
        MethodImp::Host(hm_uiscreen_max_fps),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "invalidate",
        MethodImp::Host(hm_cadisplaylink_invalidate),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "removeFromRunLoop:forMode:",
        MethodImp::Host(hm_cadisplaylink_invalidate),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "setPaused:",
        MethodImp::Host(hm_cadisplaylink_set_paused),
    );
    objc.add_instance_method(
        "CADisplayLink",
        "isPaused",
        MethodImp::Host(hm_cadisplaylink_is_paused),
    );

    // UnityFramework fallback class & methods (overwritten if real UnityFramework dylib defines them)
    let _ = objc.ensure_class("UnityFramework", Some("NSObject"));
    let _ = objc.ensure_class("UnityAppController", Some("NSObject"));
    objc.add_class_method(
        "UnityFramework",
        "getInstance",
        MethodImp::Host(hm_unity_framework_instance),
    );
    objc.add_class_method(
        "UnityFramework",
        "loadUnity",
        MethodImp::Host(hm_unity_framework_instance),
    );
    objc.add_instance_method(
        "UnityFramework",
        "runUIApplicationMainWithArgc:argv:",
        MethodImp::Host(hm_unity_framework_run),
    );
    objc.add_instance_method(
        "UnityFramework",
        "runEmbeddedWithArgc:argv:appLaunchOpts:",
        MethodImp::Host(hm_unity_framework_run),
    );
    objc.add_instance_method(
        "UnityFramework",
        "appController",
        MethodImp::Host(hm_unity_framework_app_controller),
    );

    // UIKit classes
    objc.add_class_method(
        "UIApplication",
        "sharedApplication",
        MethodImp::Host(hm_uiapp_shared),
    );
    objc.add_instance_method(
        "UIApplication",
        "statusBarOrientation",
        MethodImp::Host(hm_uiapp_status_bar_orientation),
    );
    objc.add_instance_method(
        "UIApplication",
        "setStatusBarOrientation:",
        MethodImp::Host(hm_uiapp_set_status_bar_orientation),
    );
    objc.add_instance_method(
        "UIApplication",
        "setStatusBarOrientation:animated:",
        MethodImp::Host(hm_uiapp_set_status_bar_orientation),
    );
    objc.add_instance_method(
        "UIDevice",
        "orientation",
        MethodImp::Host(hm_uiapp_status_bar_orientation),
    );
    objc.add_class_method("UIScreen", "mainScreen", MethodImp::Host(hm_uiscreen_main));
    objc.add_instance_method("UIScreen", "bounds", MethodImp::Host(hm_uiscreen_bounds));
    objc.add_instance_method(
        "UIScreen",
        "nativeBounds",
        MethodImp::Host(hm_uiscreen_bounds),
    );
    objc.add_instance_method("UIScreen", "scale", MethodImp::Host(hm_uiscreen_scale));
    objc.add_instance_method(
        "UIScreen",
        "nativeScale",
        MethodImp::Host(hm_uiscreen_scale),
    );
    objc.add_instance_method(
        "UIScreen",
        "maximumFramesPerSecond",
        MethodImp::Host(hm_uiscreen_max_fps),
    );
    objc.add_class_method(
        "UIDevice",
        "currentDevice",
        MethodImp::Host(hm_uidevice_current),
    );
    objc.add_instance_method(
        "UIDevice",
        "systemVersion",
        MethodImp::Host(hm_uidevice_sysver),
    );
    objc.add_instance_method(
        "UIDevice",
        "systemName",
        MethodImp::Host(hm_uidevice_sysname),
    );
    for sel in ["model", "localizedModel", "name"] {
        objc.add_instance_method("UIDevice", sel, MethodImp::Host(hm_uidevice_model));
    }
    // Compatibility: startup/lifecycle shims from device logs.
    objc.add_instance_method(
        "UIDevice",
        "batteryState",
        MethodImp::Host(hm_uidevice_battery_state),
    );
    objc.add_instance_method(
        "UIDevice",
        "batteryLevel",
        MethodImp::Host(hm_uidevice_battery_level),
    );
    for sel in [
        "beginGeneratingDeviceOrientationNotifications",
        "endGeneratingDeviceOrientationNotifications",
    ] {
        objc.add_instance_method("UIDevice", sel, MethodImp::Host(hm_uidevice_noop));
    }
    for sel in [
        "viewWillAppear:",
        "viewDidAppear:",
        "viewWillDisappear:",
        "viewDidDisappear:",
        "viewDidLoad",
    ] {
        objc.add_instance_method("UIViewController", sel, MethodImp::Host(hm_uiviewcontroller_noop));
    }
    objc.add_class_method(
        "GCController",
        "controllers",
        MethodImp::Host(hm_gccontroller_controllers),
    );
    objc.add_class_method(
        "GCController",
        "startWirelessControllerDiscoveryWithCompletionHandler:",
        MethodImp::Host(hm_gccontroller_discovery),
    );
    objc.add_class_method(
        "GCController",
        "stopWirelessControllerDiscovery",
        MethodImp::Host(hm_gccontroller_stop),
    );
    objc.add_class_method(
        "SLComposeViewController",
        "isAvailableForServiceType:",
        MethodImp::Host(hm_slcompose_available),
    );
    for sel in [
        "subscriberCellularProvider",
        "currentRadioAccessTechnology",
        "currentSubscriberCellularProvider",
    ] {
        objc.add_instance_method(
            "CTTelephonyNetworkInfo",
            sel,
            MethodImp::Host(hm_cttelephony_nil),
        );
    }
    objc.add_instance_method(
        "UIDevice",
        "identifierForVendor",
        MethodImp::Host(hm_uidevice_uuid),
    );
    objc.add_instance_method(
        "UIDevice",
        "batteryLevel",
        MethodImp::Host(hm_uidevice_battery),
    );
    objc.add_instance_method(
        "UIDevice",
        "userInterfaceIdiom",
        MethodImp::Host(hm_mtldevice_false),
    );

    // AdSupport / GameKit / StoreKit / AVAudioSession / UIPasteboard / UIFont
    objc.add_class_method(
        "ASIdentifierManager",
        "sharedManager",
        MethodImp::Host(hm_shared_singleton),
    );
    objc.add_instance_method(
        "ASIdentifierManager",
        "advertisingIdentifier",
        MethodImp::Host(hm_uidevice_uuid),
    );
    objc.add_instance_method(
        "ASIdentifierManager",
        "isAdvertisingTrackingEnabled",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_class_method(
        "GKLocalPlayer",
        "localPlayer",
        MethodImp::Host(hm_shared_singleton),
    );
    objc.add_instance_method(
        "GKLocalPlayer",
        "isAuthenticated",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_class_method(
        "SKPaymentQueue",
        "defaultQueue",
        MethodImp::Host(hm_shared_singleton),
    );
    objc.add_class_method(
        "SKPaymentQueue",
        "canMakePayments",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_instance_method(
        "SKPaymentQueue",
        "transactions",
        MethodImp::Host(hm_empty_array),
    );
    objc.add_class_method(
        "AVAudioSession",
        "sharedInstance",
        MethodImp::Host(hm_shared_singleton),
    );
    for sel in ["setCategory:error:", "setActive:error:"] {
        objc.add_instance_method("AVAudioSession", sel, MethodImp::Host(hm_true_err_x3));
    }
    for sel in ["setCategory:withOptions:error:", "setActive:withOptions:error:"] {
        objc.add_instance_method("AVAudioSession", sel, MethodImp::Host(hm_true_err_x4));
    }
    objc.add_instance_method(
        "AVAudioSession",
        "otherAudioPlaying",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_instance_method(
        "AVAudioSession",
        "sampleRate",
        MethodImp::Host(hm_avaudiosession_rate),
    );
    // Volume/route probes: unregistered getters return 0.0 and engines
    // treat "outputVolume == 0" as the user muting the device — silence.
    for sel in [
        "outputVolume",
        "promptStyle",
        "IOBufferDuration",
        "outputLatency",
        "inputLatency",
    ] {
        objc.add_instance_method(
            "AVAudioSession",
            sel,
            MethodImp::Host(hm_avaudiosession_volume),
        );
    }
    for sel in ["maximumOutputNumberOfChannels", "preferredIOBufferDuration"] {
        objc.add_instance_method(
            "AVAudioSession",
            sel,
            MethodImp::Host(hm_avaudiosession_channels),
        );
    }
    for sel in ["outputNumberOfChannels", "inputNumberOfChannels"] {
        objc.add_instance_method(
            "AVAudioSession",
            sel,
            MethodImp::Host(hm_avaudiosession_out_channels),
        );
    }
    for sel in [
        "setPreferredSampleRate:error:",
        "setPreferredIOBufferDuration:error:",
        "setPreferredOutputNumberOfChannels:error:",
    ] {
        objc.add_instance_method("AVAudioSession", sel, MethodImp::Host(hm_true_err_x3));
    }
    // AVAudioPlayer
    objc.add_instance_method(
        "AVAudioPlayer",
        "initWithContentsOfURL:error:",
        MethodImp::Host(hm_avaudioplayer_init_url),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "initWithContentsOfURL:fileTypeHint:error:",
        MethodImp::Host(hm_avaudioplayer_init_url),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "initWithData:error:",
        MethodImp::Host(hm_avaudioplayer_init_data),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "initWithData:fileTypeHint:error:",
        MethodImp::Host(hm_avaudioplayer_init_data),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "prepareToPlay",
        MethodImp::Host(hm_mtldevice_true),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "play",
        MethodImp::Host(hm_avaudioplayer_play),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "playAtTime:",
        MethodImp::Host(hm_avaudioplayer_play),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "pause",
        MethodImp::Host(hm_avaudioplayer_stop),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "stop",
        MethodImp::Host(hm_avaudioplayer_stop),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "isPlaying",
        MethodImp::Host(hm_avaudioplayer_is_playing),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "setVolume:",
        MethodImp::Host(hm_avaudioplayer_set_volume),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "volume",
        MethodImp::Host(hm_avaudioplayer_volume),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "setNumberOfLoops:",
        MethodImp::Host(hm_avaudioplayer_set_loops),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "numberOfLoops",
        MethodImp::Host(hm_avaudioplayer_loops),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "duration",
        MethodImp::Host(hm_avaudioplayer_duration),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "currentTime",
        MethodImp::Host(hm_avaudioplayer_current_time),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "setCurrentTime:",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_instance_method(
        "AVAudioPlayer",
        "setDelegate:",
        MethodImp::Host(hm_mtldevice_false),
    );
    objc.add_class_method(
        "UIPasteboard",
        "generalPasteboard",
        MethodImp::Host(hm_shared_singleton),
    );
    for sel in [
        "systemFontOfSize:",
        "boldSystemFontOfSize:",
        "italicSystemFontOfSize:",
        "fontWithName:size:",
    ] {
        objc.add_class_method("UIFont", sel, MethodImp::Host(hm_shared_singleton));
    }
    objc.add_class_method("UIFont", "familyNames", MethodImp::Host(hm_empty_array));
    objc.add_class_method(
        "UIFont",
        "fontNamesForFamilyName:",
        MethodImp::Host(hm_empty_array),
    );

    for vcls in [
        "UIView",
        "UIWindow",
        "UILabel",
        "UIButton",
        "UIImageView",
        "MTKView",
        "GLKView",
        "CALayer",
        "CAMetalLayer",
        "CAEAGLLayer",
    ] {
        objc.add_instance_method(
            vcls,
            "initWithFrame:",
            MethodImp::Host(hm_uiview_init_frame),
        );
        objc.add_instance_method(
            vcls,
            "initWithCoder:",
            MethodImp::Host(hm_uiview_init_coder),
        );
        objc.add_instance_method(vcls, "setFrame:", MethodImp::Host(hm_uiview_set_frame));
        objc.add_instance_method(vcls, "frame", MethodImp::Host(hm_uiview_frame));
        objc.add_instance_method(vcls, "setBounds:", MethodImp::Host(hm_uiview_set_frame));
        objc.add_instance_method(vcls, "bounds", MethodImp::Host(hm_uiview_bounds));
        objc.add_instance_method(vcls, "center", MethodImp::Host(hm_uiview_center));
        objc.add_instance_method(vcls, "contentScaleFactor", MethodImp::Host(hm_uiview_scale));
        objc.add_instance_method(
            vcls,
            "setContentScaleFactor:",
            MethodImp::Host(hm_uiview_set_scale),
        );
        objc.add_instance_method(vcls, "contentsScale", MethodImp::Host(hm_uiview_scale));
        objc.add_instance_method(
            vcls,
            "setContentsScale:",
            MethodImp::Host(hm_uiview_set_scale),
        );
        objc.add_instance_method(
            vcls,
            "setMultipleTouchEnabled:",
            MethodImp::Host(hm_mtldevice_false),
        );
        objc.add_instance_method(
            vcls,
            "isMultipleTouchEnabled",
            MethodImp::Host(hm_mtldevice_true),
        );
        objc.add_instance_method(
            vcls,
            "setUserInteractionEnabled:",
            MethodImp::Host(hm_mtldevice_false),
        );
        objc.add_instance_method(
            vcls,
            "isUserInteractionEnabled",
            MethodImp::Host(hm_mtldevice_true),
        );
        objc.add_instance_method(vcls, "setOpaque:", MethodImp::Host(hm_mtldevice_false));
        objc.add_instance_method(
            vcls,
            "drawableProperties",
            MethodImp::Host(hm_calayer_drawable_props),
        );
        objc.add_instance_method(
            vcls,
            "setDrawableProperties:",
            MethodImp::Host(hm_calayer_set_drawable_props),
        );
        objc.add_instance_method(vcls, "setHidden:", MethodImp::Host(hm_uiview_set_hidden));
        objc.add_instance_method(vcls, "layer", MethodImp::Host(hm_uiview_layer));
        objc.add_instance_method(vcls, "addSubview:", MethodImp::Host(hm_uiview_add_subview));
        objc.add_instance_method(
            vcls,
            "setBackgroundColor:",
            MethodImp::Host(hm_uiview_set_bg),
        );
    }
    objc.add_instance_method(
        "UIImageView",
        "initWithImage:",
        MethodImp::Host(hm_uiimageview_set_image),
    );
    objc.add_instance_method(
        "UIImageView",
        "setImage:",
        MethodImp::Host(hm_uiimageview_set_image),
    );
    objc.add_instance_method(
        "UIWindow",
        "makeKeyAndVisible",
        MethodImp::Host(hm_uiwindow_make_key),
    );
    objc.add_instance_method(
        "UIWindow",
        "makeKeyWindow",
        MethodImp::Host(hm_uiwindow_make_key),
    );
    objc.add_instance_method(
        "UIWindow",
        "setRootViewController:",
        MethodImp::Host(hm_uiwindow_set_root_vc),
    );
    objc.add_instance_method(
        "UIWindow",
        "rootViewController",
        MethodImp::Host(hm_uiwindow_root_vc),
    );
    objc.add_instance_method(
        "UIApplication",
        "delegate",
        MethodImp::Host(hm_uiapp_delegate),
    );
    objc.add_instance_method(
        "UIApplication",
        "setDelegate:",
        MethodImp::Host(hm_uiapp_set_delegate),
    );
    objc.add_instance_method("UIViewController", "view", MethodImp::Host(hm_uivc_view));
    objc.add_instance_method(
        "UIViewController",
        "setView:",
        MethodImp::Host(hm_uivc_set_view),
    );
    objc.add_instance_method(
        "UIViewController",
        "isViewLoaded",
        MethodImp::Host(hm_uivc_is_view_loaded),
    );
    // UITouch & UIEvent
    objc.add_instance_method(
        "UITouch",
        "locationInView:",
        MethodImp::Host(hm_uitouch_location),
    );
    objc.add_instance_method(
        "UITouch",
        "previousLocationInView:",
        MethodImp::Host(hm_uitouch_prev_location),
    );
    objc.add_instance_method(
        "UITouch",
        "preciseLocationInView:",
        MethodImp::Host(hm_uitouch_location),
    );
    objc.add_instance_method(
        "UITouch",
        "precisePreviousLocationInView:",
        MethodImp::Host(hm_uitouch_prev_location),
    );
    objc.add_instance_method("UITouch", "view", MethodImp::Host(hm_uitouch_view));
    objc.add_instance_method("UITouch", "window", MethodImp::Host(hm_uitouch_window));
    objc.add_instance_method("UITouch", "phase", MethodImp::Host(hm_uitouch_phase));
    objc.add_instance_method("UITouch", "tapCount", MethodImp::Host(hm_uitouch_tap_count));
    objc.add_instance_method(
        "UITouch",
        "timestamp",
        MethodImp::Host(hm_uitouch_timestamp),
    );
    // UIKit first responder & soft keyboard (UIKeyInput). A game view that
    // takes first responder makes the Android soft keyboard appear; typed
    // characters are delivered back through `insertText:`/`deleteBackward`.
    for class in ["UIView", "UITextField", "UITextView", "UIControl"] {
        objc.add_instance_method(
            class,
            "canBecomeFirstResponder",
            MethodImp::Host(hm_uiview_can_become_first),
        );
        objc.add_instance_method(
            class,
            "becomeFirstResponder",
            MethodImp::Host(hm_uiview_become_first),
        );
        objc.add_instance_method(
            class,
            "resignFirstResponder",
            MethodImp::Host(hm_uiview_resign_first),
        );
        objc.add_instance_method(
            class,
            "isFirstResponder",
            MethodImp::Host(hm_uiview_is_first),
        );
    }
    for class in ["UITextField", "UITextView"] {
        objc.add_instance_method(
            class,
            "insertText:",
            MethodImp::Host(hm_uikeyinput_insert_text),
        );
        objc.add_instance_method(
            class,
            "deleteBackward",
            MethodImp::Host(hm_uikeyinput_delete_backward),
        );
        objc.add_instance_method(class, "hasText", MethodImp::Host(hm_uikeyinput_has_text));
        objc.add_instance_method(class, "text", MethodImp::Host(hm_uitextfield_text));
        objc.add_instance_method(class, "setText:", MethodImp::Host(hm_uitextfield_set_text));
    }
    objc.add_instance_method("UIEvent", "allTouches", MethodImp::Host(hm_uievent_touches));
    objc.add_instance_method(
        "UIEvent",
        "touchesForView:",
        MethodImp::Host(hm_uievent_touches),
    );
    objc.add_instance_method(
        "UIEvent",
        "touchesForWindow:",
        MethodImp::Host(hm_uievent_touches),
    );
    objc.add_instance_method("UILabel", "setText:", MethodImp::Host(hm_uilabel_set_text));
    objc.add_instance_method(
        "UIButton",
        "setTitle:forState:",
        MethodImp::Host(hm_uibutton_set_title),
    );
    objc.add_instance_method(
        "UIButton",
        "addTarget:action:forControlEvents:",
        MethodImp::Host(hm_uibutton_add_target),
    );
    objc.add_class_method(
        "UIColor",
        "colorWithRed:green:blue:alpha:",
        MethodImp::Host(hm_uicolor_rgba),
    );
    for preset in [
        "whiteColor",
        "blackColor",
        "redColor",
        "greenColor",
        "blueColor",
        "yellowColor",
        "orangeColor",
        "grayColor",
        "lightGrayColor",
        "darkGrayColor",
        "clearColor",
    ] {
        objc.add_class_method("UIColor", preset, MethodImp::Host(hm_uicolor_preset));
    }
    objc.add_class_method("UIImage", "imageNamed:", MethodImp::Host(hm_uiimage_named));
    objc.add_class_method(
        "UIImage",
        "imageWithContentsOfFile:",
        MethodImp::Host(hm_uiimage_named),
    );
    objc.add_instance_method(
        "UIImage",
        "initWithContentsOfFile:",
        MethodImp::Host(hm_uiimage_init_file),
    );
    objc.add_class_method(
        "UIImage",
        "imageWithData:",
        MethodImp::Host(hm_uiimage_with_data),
    );
    objc.add_instance_method(
        "UIImage",
        "initWithData:",
        MethodImp::Host(hm_uiimage_with_data),
    );
    objc.add_instance_method("UIImage", "CGImage", MethodImp::Host(hm_uiimage_cgimage));
    objc.add_instance_method("UIImage", "size", MethodImp::Host(hm_uiimage_size));
    objc.add_instance_method("UIImage", "scale", MethodImp::Host(hm_uiimage_scale));

    let mtl_dev = crate::state(env).objc.alloc_object("MTLDevice");
    let mtl_q = crate::state(env).objc.alloc_object("MTLCommandQueue");
    let screen = crate::state(env).objc.alloc_object("UIScreen");
    let dev = crate::state(env).objc.alloc_object("UIDevice");
    let app = crate::state(env).objc.alloc_object("UIApplication");
    let gfx = &mut crate::state(env).graphics;
    gfx.mtl_device = mtl_dev;
    gfx.mtl_queue = mtl_q;
    gfx.main_screen = screen;
    gfx.current_device = dev;
    gfx.shared_app = app;
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100,
        ],
        ':' => [
            0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '>' => [
            0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        _ => [0b00000; 7],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn render_scale_is_the_reported_screen_scale() {
        // TouchHLE-style scale hack: the picked absolute scale IS what
        // UIScreen.scale reports and what the drawables are sized by;
        // Auto (0.0) follows the device model's native scale.
        let mut env = i2d64_core::env::Environment::new(i2d64_core::settings::Settings::default());
        let base = env.settings.device_model().scale;
        env.settings.render_scale = 0.0;
        assert_eq!(screen_scale(&env), base);
        env.settings.render_scale = 0.5;
        assert_eq!(screen_scale(&env), 0.5);
        env.settings.render_scale = 3.0;
        assert_eq!(screen_scale(&env), 3.0);
    }

    use super::*;

    #[test]
    fn rotate_rgba_90_cw_swaps_dimensions() {
        let src = vec![
            10, 20, 30, 255, // (0,0)
            40, 50, 60, 255, // (0,1)
        ];
        let (nw, nh, out) = rotate_rgba_90_cw(&src, 1, 2);
        assert_eq!((nw, nh), (2, 1));
        assert_eq!(out.len(), 8);
    }
}

#[cfg(test)]
mod audio_keyboard_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// Serializes tests that touch the shared PCM ring.
    static RING_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn pull_audio_pcm_drains_ring_and_caps() {
        let _guard = RING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut ring = audio_ring().lock().unwrap();
            ring.clear();
            for i in 0..10i16 {
                ring.push_back(i);
            }
        }
        let mut out = [0i16; 4];
        assert_eq!(pull_audio_pcm(&mut out), 4);
        assert_eq!(out, [0, 1, 2, 3]);
        let mut tail = [0i16; 16];
        assert_eq!(pull_audio_pcm(&mut tail), 6);
        assert_eq!(&tail[..6], &[4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn openal_mixer_streams_pcm_with_gain_and_loop() {
        let _guard = RING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut env = Environment::new(Settings::default());
        {
            let mut ring = audio_ring().lock().unwrap();
            ring.clear();
        }
        // Upload 8 mono frames (AL_FORMAT_MONO16 = 0x1101) at 44.1 kHz
        // through the REAL ABI order: (buffer, format, data, size, freq).
        let pcm: Vec<i16> = (1..=8).map(|i| i * 1000).collect();
        let data = guest_malloc(16).to_bits();
        let bytes: Vec<u8> = pcm.iter().flat_map(|s| s.to_le_bytes()).collect();
        unsafe { crate::guest_write(data, &bytes) };
        let mut regs = Regs::new();
        regs.x[0] = 1;
        regs.x[1] = 0x1101;
        regs.x[2] = data;
        regs.x[3] = 16;
        regs.x[4] = 44_100;
        s_alBufferData(&mut env, &mut regs);
        assert_eq!(
            crate::state(&mut env)
                .graphics
                .al_buffers
                .get(&1)
                .map(|b| b.samples.clone()),
            Some(pcm.clone())
        );

        // Attach + loop + gain 0.5 + play.
        regs = Regs::new();
        regs.x[0] = 2;
        regs.x[1] = 0x1009; // AL_BUFFER
        regs.x[2] = 1;
        s_alSourcei(&mut env, &mut regs);
        regs = Regs::new();
        regs.x[0] = 2;
        regs.x[1] = 0x1007; // AL_LOOPING
        regs.x[2] = 1;
        s_alSourcei(&mut env, &mut regs);
        regs = Regs::new();
        regs.x[0] = 2;
        regs.x[1] = 0x100A; // AL_GAIN
        regs.x[2] = 0.5f32.to_bits() as u64;
        s_alSourcef(&mut env, &mut regs);
        regs = Regs::new();
        regs.x[0] = 2;
        s_alSourcePlay(&mut env, &mut regs);

        // One tick of the mixer: 735 frames of a looping 8-frame buffer.
        mix_al_sources(&mut env);
        let mut out = vec![0i16; 735 * 2];
        assert_eq!(pull_audio_pcm(&mut out), 735 * 2);
        // Gain 0.5 on frames 1000..=8000 => 500..=4000, looping.
        assert_eq!(out[0], 500);
        assert_eq!(out[2], 1000);
        assert_eq!(out[14], 4000);
        assert_eq!(out[16], 500); // wrapped back to frame 0

        // Source state reports PLAYING and unqueue-safe bookkeeping.
        regs = Regs::new();
        regs.x[0] = 2;
        regs.x[1] = 0x1010; // AL_SOURCE_STATE
        regs.x[2] = 0x1234;
        // out pointer: use a real guest slot.
        let out_ptr = guest_malloc(8).to_bits();
        regs.x[2] = out_ptr;
        s_alGetSourcei(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u32(out_ptr) }, 0x1012); // AL_PLAYING

        // Stop silences future mixes.
        regs = Regs::new();
        regs.x[0] = 2;
        s_alSourceStop(&mut env, &mut regs);
        {
            let mut ring = audio_ring().lock().unwrap();
            ring.clear();
        }
        mix_al_sources(&mut env);
        {
            let ring = audio_ring().lock().unwrap();
            assert!(ring.is_empty());
        }
    }

    #[test]
    fn keyboard_input_queues_chars_and_backspaces() {
        {
            let mut fb = display_buffer().lock().unwrap();
            fb.keyboard_text.clear();
        }
        keyboard_input("hi");
        keyboard_backspace(1);
        {
            let mut fb = display_buffer().lock().unwrap();
            assert_eq!(
                fb.keyboard_text.iter().copied().collect::<Vec<_>>(),
                vec!['h', 'i', '\u{08}']
            );
            fb.keyboard_text.clear();
        }
    }

    #[test]
    fn audio_session_returns_real_hardware_properties() {
        let mut env = Environment::new(Settings::default());
        let out = guest_malloc(64).to_bits();
        let size_ptr = guest_malloc(8).to_bits();

        // 'chsr' CurrentHardwareSampleRate -> 44100.0 f64.
        unsafe {
            crate::guest_write_u32(size_ptr, 8);
            crate::guest_zero(out, 8);
        }
        let mut regs = Regs::new();
        regs.x[0] = 0x6368_7372;
        regs.x[1] = size_ptr;
        regs.x[2] = out;
        s_AudioSessionGetProperty(&mut env, &mut regs);
        let rate = f64::from_bits(unsafe { crate::guest_read_u64(out) });
        assert_eq!(rate, 44_100.0);

        // 'choc' OutputNumberChannels -> 2.
        unsafe {
            crate::guest_write_u32(size_ptr, 4);
            crate::guest_zero(out, 4);
        }
        regs = Regs::new();
        regs.x[0] = 0x6368_6f63;
        regs.x[1] = size_ptr;
        regs.x[2] = out;
        s_AudioSessionGetProperty(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u32(out) }, 2);

        // Unknown ids stay zero-filled but succeed.
        unsafe {
            crate::guest_write_u32(size_ptr, 4);
            crate::guest_zero(out, 4);
        }
        regs = Regs::new();
        regs.x[0] = 0x7a7a_7a7a;
        regs.x[1] = size_ptr;
        regs.x[2] = out;
        s_AudioSessionGetProperty(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn become_first_responder_records_target_and_commands() {
        let mut env = Environment::new(Settings::default());
        {
            let mut fb = display_buffer().lock().unwrap();
            fb.keyboard_commands.clear();
        }
        let mut regs = Regs::new();
        hm_uiview_become_first(&mut env, &mut regs, 0x1234, "becomeFirstResponder");
        assert_eq!(regs.x[0], 1);
        assert_eq!(crate::state(&mut env).graphics.first_responder, 0x1234);
        hm_uiview_is_first(&mut env, &mut regs, 0x1234, "isFirstResponder");
        assert_eq!(regs.x[0], 1);
        hm_uiview_is_first(&mut env, &mut regs, 0x9999, "isFirstResponder");
        assert_eq!(regs.x[0], 0);
        {
            let mut fb = display_buffer().lock().unwrap();
            assert!(fb.keyboard_commands.iter().any(|c| c == "KBSHOW"));
            fb.keyboard_commands.clear();
        }
        hm_uiview_resign_first(&mut env, &mut regs, 0x1234, "resignFirstResponder");
        assert_eq!(crate::state(&mut env).graphics.first_responder, 0);
        {
            let fb = display_buffer().lock().unwrap();
            assert!(fb.keyboard_commands.iter().any(|c| c == "KBHIDE"));
        }
    }
}

#[cfg(test)]
mod bgra_swizzle_tests {
    use super::{look_at_matrix, ortho_matrix, perspective_matrix};

    #[test]
    fn ortho_matrix_is_diagonal_for_symmetric_bounds() {
        let m = ortho_matrix(-1.0, 1.0, -1.0, 1.0, -1.0, 1.0);
        assert_eq!(m[0], 1.0);
        assert_eq!(m[5], 1.0);
        assert_eq!(m[10], -1.0);
        assert_eq!(m[15], 1.0);
        assert_eq!(m[12], 0.0);
    }

    #[test]
    fn perspective_matrix_places_focal_length() {
        let m = perspective_matrix(90.0, 1.0, 1.0, 100.0);
        assert!((m[0] - 1.0).abs() < 1e-5);
        assert!((m[5] - 1.0).abs() < 1e-5);
        assert_eq!(m[11], -1.0);
        // 2*f*n/(n-f) with n=1, f=100 is negative — the standard GL sign.
        assert!((m[14] - (2.0 * 100.0 / (1.0 - 100.0))).abs() < 1e-4);
    }

    #[test]
    fn look_at_matrix_translates_for_eye_offset() {
        // Looking down -Z from (0,0,5): view = translate(0,0,-5).
        let m = look_at_matrix([0.0, 0.0, 5.0], [0.0, 0.0, 0.0], [0.0, 1.0, 0.0]);
        assert_eq!(&m[0..4], &[1.0, 0.0, 0.0, 0.0]);
        assert_eq!(&m[4..8], &[0.0, 1.0, 0.0, 0.0]);
        assert_eq!(&m[8..12], &[0.0, 0.0, 1.0, 0.0]);
        assert!((m[14] + 5.0).abs() < 1e-5);
        assert_eq!(m[15], 1.0);
    }

    use super::{decode_pcm_frames, resample_stereo_s16, GuestAudioFormat};

    #[test]
    fn float32_stereo_decodes_clamped() {
        let fmt = GuestAudioFormat { rate: 44100.0, float: true, signed: true, bits: 32, channels: 2, noninterleaved: false };
        // frames: (0.5,-0.5) then (2.0,-2.0 -> clamped)
        let mut src = Vec::new();
        for v in [0.5f32, -0.5, 2.0, -2.0] {
            src.extend_from_slice(&v.to_le_bytes());
        }
        let out = decode_pcm_frames(&src, None, 2, &fmt);
        assert_eq!(out[0], 16383); // 0.5 * 32767
        assert_eq!(out[1], -16383);
        assert_eq!(out[2], 32767);
        assert_eq!(out[3], -32767);
    }

    #[test]
    fn s16_mono_duplicates_to_stereo() {
        let fmt = GuestAudioFormat { rate: 44100.0, float: false, signed: true, bits: 16, channels: 1, noninterleaved: false };
        let src = [7i16, -9].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>();
        let out = decode_pcm_frames(&src, None, 2, &fmt);
        assert_eq!(out, vec![7, 7, -9, -9]);
    }

    #[test]
    fn noninterleaved_float32_reads_both_planes() {
        let fmt = GuestAudioFormat { rate: 48000.0, float: true, signed: true, bits: 32, channels: 2, noninterleaved: true };
        let mut left = Vec::new();
        let mut right = Vec::new();
        for v in [0.25f32, -0.25] { left.extend_from_slice(&v.to_le_bytes()); }
        for v in [0.75f32, -0.75] { right.extend_from_slice(&v.to_le_bytes()); }
        let out = decode_pcm_frames(&left, Some(&right), 2, &fmt);
        assert_eq!(out[0], 8191);
        assert_eq!(out[1], 24575);
        assert_eq!(out[2], -8191);
        assert_eq!(out[3], -24575);
    }

    #[test]
    fn resample_identity_and_upsample() {
        let frames = [100i16, -100, 200, -200, 300, -300];
        let same = resample_stereo_s16(&frames, 44100.0);
        assert_eq!(same, frames);
        let up = resample_stereo_s16(&frames, 22050.0);
        // 3 frames in at half rate -> ~6 frames out
        assert_eq!(up.len() / 2, 6);
        assert_eq!(&up[..2], &[100, -100]);
    }

    #[test]
    fn asbd_rejects_compressed_and_bad_rates() {
        assert!(GuestAudioFormat::from_asbd(44100.0f64.to_bits(), 0x6c70_636d, 0xc, 4, 2, 16).is_some());
        assert!(GuestAudioFormat::from_asbd(48000.0f64.to_bits(), 0x6161_6320, 0, 4, 2, 16).is_none());
        assert!(GuestAudioFormat::from_asbd(44100.0f64.to_bits(), 0x6c70_636d, 0x1, 8, 2, 32).map(|f| f.float).unwrap_or(false));
    }

    use super::swizzle_row_to_rgba;

    #[test]
    fn bgra_unsigned_byte_swizzles_to_rgba() {
        let mut dst = [0u8; 8];
        swizzle_row_to_rgba(&mut dst, &[1, 2, 3, 4, 250, 251, 252, 253], false);
        assert_eq!(dst, [3, 2, 1, 4, 252, 251, 250, 253]);
    }

    #[test]
    fn bgra_packed_argb_swizzles_to_rgba() {
        let mut dst = [0u8; 4];
        swizzle_row_to_rgba(&mut dst, &[9, 1, 2, 3], true);
        assert_eq!(dst, [1, 2, 3, 9]);
    }

    #[test]
    fn swizzle_handles_empty_rows() {
        let mut dst = [0u8; 0];
        swizzle_row_to_rgba(&mut dst, &[], false);
    }
}

#[cfg(test)]
mod fastmem_tests {
    use super::*;

    #[test]
    fn native_span_fill_matches_reference() {
        for count in [0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 64, 100] {
            let mut a = vec![0xAAu8; count * 4 + 8];
            let mut b = a.clone();
            let px: u32 = 0x11223344;
            let bytes = px.to_le_bytes();
            // reference: per-pixel writes
            for i in 0..count {
                b[i * 4..i * 4 + 4].copy_from_slice(&bytes);
            }
            DisplayBuffer::native_span(&mut a, count, px);
            assert_eq!(a, b, "span fill mismatch at count={count}");
            // guard bytes untouched
            assert_eq!(a[count * 4..], vec![0xAAu8; 8]);
        }
    }

    #[test]
    fn fill_rect_opaque_matches_reference() {
        let mut d = DisplayBuffer::new(20, 12);
        let mut r = DisplayBuffer::new(20, 12);
        // paint a rect with alpha 255 and check byte equality with a
        // manual reference implementation.
        d.fill_rect(3, 2, 7, 5, [10, 20, 30, 255]);
        for y in 2..7 {
            for x in 3..10 {
                let idx = (y as usize * 20 + x as usize) * 4;
                r.rgba[idx..idx + 4].copy_from_slice(&[10, 20, 30, 255]);
            }
        }
        assert_eq!(d.rgba, r.rgba);
        // blended fill still behaves
        d.fill_rect(0, 0, 20, 12, [255, 255, 255, 128]);
        assert_eq!(d.rgba[3], 255, "blend keeps opaque dst alpha");
    }

    #[test]
    fn fill_all_matches_reference() {
        let mut d = DisplayBuffer::new(7, 3);
        d.clear(1, 2, 3, 4);
        for px in d.rgba.chunks_exact(4) {
            assert_eq!(px, &[1, 2, 3, 4]);
        }
    }
}
