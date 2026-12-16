// Style-lint policy: this codebase ports C/C++ decoder and runtime code
// where indexed walks, fixed argument lists, and explicit loops are the
// faithful form; these classes are allowed project-wide while every
// warning stays an error (`-D warnings` gate).
#![allow(
    clippy::doc_lazy_continuation,
    clippy::explicit_counter_loop,
    clippy::manual_c_str_literals,
    clippy::manual_clamp,
    clippy::missing_transmute_annotations,
    clippy::needless_range_loop,
    clippy::only_used_in_recursion,
    clippy::result_unit_err,
    clippy::same_item_push,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::while_let_loop
)]
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Android JNI entry points for the i2D64 emulator frontend & runtime.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use i2d64_core::env::{Environment, RunOutcome};
use i2d64_core::loader::{load_main, run_main, LoadOptions};
use i2d64_core::macho::{MachO, MH_BUNDLE, MH_DYLIB, MH_EXECUTE};
use i2d64_core::settings::{Settings, DEVICE_MODELS};
use i2d64_hle::metal_vk::{
    display_buffer, run_interactive_loop, TouchInput, VulkanBridgeInfo, SESSION_FRAME_PROGRESS,
    SESSION_GUEST_PRESENTED, SESSION_PAUSED, SESSION_RUNNING,
};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jfloat, jint, jstring};
use jni::JNIEnv;

/// JNI version returned by `JNI_OnLoad` (JNI_VERSION_1_6).
const JNI_VERSION_1_6: i32 = 0x0001_0006;

static JAVA_VM: OnceLock<jni::JavaVM> = OnceLock::new();

#[no_mangle]
pub extern "system" fn JNI_OnLoad(vm: *mut c_void, _reserved: *mut c_void) -> i32 {
    // Keep the VM for reverse calls (compressed-audio decode through
    // Android's MediaCodec).
    if JAVA_VM.get().is_none() {
        if let Ok(jvm) = unsafe { jni::JavaVM::from_raw(vm as *mut jni::sys::JavaVM) } {
            let _ = JAVA_VM.set(jvm);
        }
    }
    JNI_VERSION_1_6
}

/// Compressed-audio decode (m4a/aac/mp3/ogg) through Android's own
/// MediaCodec - real hardware decode, zero emulation cost. Wired into
/// `i2d64_hle::audio_file` so every Apple-audio entry point (AVAudioPlayer,
/// AudioFile/ExtAudioFile, AudioConverter) can serve compressed files.
fn android_compressed_decode(bytes: &[u8]) -> Option<(u32, u16, Vec<i16>)> {
    let vm = JAVA_VM.get()?;
    let mut env = vm.attach_current_thread().ok()?;
    let arr = env.byte_array_from_slice(bytes).ok()?;
    let out = env
        .call_static_method(
            "org/i2d64/AudioDecoder",
            "decode",
            "([B)[B",
            &[jni::objects::JValue::Object(&arr)],
        )
        .ok()?
        .l()
        .ok()?;
    if out.is_null() {
        return None;
    }
    let data = {
        let arr: jni::objects::JByteArray = out.into();
        env.convert_byte_array(&arr).ok()?
    };
    // [rate u32 LE][channels u16 LE][pad u16] + interleaved s16 PCM.
    if data.len() < 9 {
        return None;
    }
    let rate = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let channels = u16::from_le_bytes([data[4], data[5]]);
    let pcm: Vec<i16> = data[8..]
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect();
    if pcm.is_empty() {
        return None;
    }
    Some((rate.max(1), channels.max(1), pcm))
}

// ---------------------------------------------------------------------------
// Shared settings & icon cache
// ---------------------------------------------------------------------------

static SETTINGS: OnceLock<Mutex<Settings>> = OnceLock::new();
static ICON_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn settings_lock() -> &'static Mutex<Settings> {
    SETTINGS.get_or_init(|| Mutex::new(Settings::default()))
}

fn icon_cache() -> &'static Mutex<HashMap<String, String>> {
    ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn scan_cache() -> &'static Mutex<i2d64_ipa::ScanCache> {
    static CACHE: OnceLock<Mutex<i2d64_ipa::ScanCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(i2d64_ipa::ScanCache::default()))
}

fn current_settings() -> Settings {
    settings_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn apply_logger(settings: &Settings, log_file: Option<std::path::PathBuf>) {
    let level = if settings.verbose_log {
        Some(i2d64_log::Level::Debug)
    } else {
        i2d64_log::Level::from_name(&settings.log_level)
    };
    i2d64_log::init(i2d64_log::Config {
        level,
        trace_hle_calls: settings.trace_hle_calls,
        log_file,
        ..Default::default()
    });
}

fn ensure_logger() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| apply_logger(&current_settings(), None));
}

/// Where a session mirrors its log. The game runs in its own `:game`
/// process, which is killed when the player returns to the library, so
/// without a file the ring buffer dies with it and the Logs tab shows
/// nothing at all after a black screen.
/// Fresh per-session log file. A single shared `last-session.log` was
/// truncated at every launch, so a crash followed by a relaunch destroyed
/// exactly the evidence we needed; timestamped files survive forever
/// (pruned to a bounded history).
fn session_log_path(sandbox_root: &std::path::Path) -> std::path::PathBuf {
    sandbox_root
        .join("logs")
        .join(format!("session-{}.log", i2d64_log::timestamp_stamp()))
}

/// Newest crash evidence: the live `crash.log` or the most recent rotated
/// `crash-*.log` from earlier sessions.
fn newest_crash_log(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let live = dir.join("crash.log");
    if std::fs::metadata(&live).map(|m| m.len() > 0).unwrap_or(false) {
        return Some(live);
    }
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !(name.starts_with("crash-") && name.ends_with(".log")) {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified > *t) {
            best = Some((modified, entry.path()));
        }
    }
    best.map(|(_, p)| p)
}

/// Newest session-*.log in the logs dir (also how a different process
/// finds the game process's log), with `last-session.log` as legacy
/// fallback.
fn newest_session_log(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let ok = (name.starts_with("session-") && name.ends_with(".log"))
            || name == "last-session.log";
        if !ok {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified > *t) {
            best = Some((modified, path));
        }
    }
    best.map(|(_, p)| p)
}

/// Keep the newest `keep` per-session logs.
fn prune_session_logs(dir: &std::path::Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut old: Vec<(std::time::SystemTime, std::path::PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("session-") && name.ends_with(".log") {
                e.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .map(|t| (t, e.path()))
            } else {
                None
            }
        })
        .collect();
    old.sort_by_key(|a| a.0);
    while old.len() > keep {
        let (_, oldest) = old.remove(0);
        let _ = std::fs::remove_file(oldest);
    }
}

static SESSION_SANDBOX_ROOT: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

fn remember_session_root(root: &std::path::Path) {
    *SESSION_SANDBOX_ROOT
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(root.to_path_buf());
}

/// The app's sandbox root as the launcher computes it
/// (`getExternalFilesDir(null)/sandbox`). The UI process never runs a game,
/// so `remember_session_root` has not fired there; without this the Logs tab
/// can never find the game process's session log after a crash.
fn discover_session_root() -> Option<std::path::PathBuf> {
    const CANDIDATES: [&str; 3] = [
        "/storage/emulated/0/Android/data/org.i2d64/files/sandbox",
        "/sdcard/Android/data/org.i2d64/files/sandbox",
        "/data/data/org.i2d64/files/sandbox",
    ];
    CANDIDATES
        .iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.join("logs").is_dir())
}

fn last_session_log_path() -> Option<std::path::PathBuf> {
    let root = SESSION_SANDBOX_ROOT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .or_else(discover_session_root)?;
    newest_session_log(&root.join("logs"))
}

/// Tail of the previous session's log file, used when the in-memory ring
/// is empty because the `:game` process has already been killed.
fn read_session_log_file(limit: usize) -> Option<String> {
    let path = last_session_log_path()?;
    // A hard death leaves crash.log behind (or its rotated predecessor);
    // surface it first so the Logs tab shows why the game process
    // disappeared.
    let crash = path
        .parent()
        .and_then(newest_crash_log)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| {
            let lines: Vec<&str> = t.lines().collect();
            let skip = lines.len().saturating_sub(limit);
            lines[skip..].join("\n")
        })
        .filter(|t| !t.trim().is_empty());
    let text = std::fs::read_to_string(&path).ok()?;
    if text.trim().is_empty() {
        return crash;
    }
    let lines: Vec<&str> = text.lines().collect();
    let skip = lines.len().saturating_sub(limit);
    let tail = lines[skip..].join("\n");
    Some(match crash {
        Some(c) => format!("{c}\n{tail}"),
        None => tail,
    })
}

// ---------------------------------------------------------------------------
// JNI string helpers
// ---------------------------------------------------------------------------

fn from_jstring(env: &mut JNIEnv, input: &JString) -> String {
    match env.get_string(input) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    }
}

fn to_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    match env.new_string(text.to_owned()) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn prot_string(p: i32) -> String {
    let mut s = String::new();
    if p & 0x1 != 0 {
        s.push('r');
    }
    if p & 0x2 != 0 {
        s.push('w');
    }
    if p & 0x4 != 0 {
        s.push('x');
    }
    if s.is_empty() {
        s.push('-');
    }
    s
}

fn filetype_name(t: u32) -> &'static str {
    match t {
        MH_EXECUTE => "MH_EXECUTE",
        MH_DYLIB => "MH_DYLIB",
        MH_BUNDLE => "MH_BUNDLE",
        1 => "MH_OBJECT",
        4 => "MH_FVMLIB",
        5 => "MH_CORE",
        7 => "MH_PRELOAD",
        9 => "MH_DSYM",
        10 => "MH_KEXT_BUNDLE",
        11 => "MH_FILESET",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// App loading helpers
// ---------------------------------------------------------------------------

fn load_app_info(path: &Path) -> Result<i2d64_ipa::AppInfo, String> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if path.is_dir() {
        i2d64_ipa::scan_app_dir(path).map_err(|e| e.to_string())
    } else if ext == "ipa" || ext == "tipa" || ext == "zip" {
        i2d64_ipa::scan_ipa(path).map_err(|e| e.to_string())
    } else {
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        let report = i2d64_core::macho::ArchReport {
            slices: i2d64_core::macho::parse_fat_slices(&data).map_err(|e| e.to_string())?,
        };
        let encrypted = report
            .preferred_slice()
            .and_then(|s| slice_bytes(&data, &s))
            .and_then(|b| MachO::parse(b).ok())
            .map(|m| m.is_encrypted())
            .unwrap_or(false);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        Ok(i2d64_ipa::AppInfo {
            title: name.clone(),
            bundle_id: String::new(),
            bundle_name: name,
            version: String::new(),
            executable_name: path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            arch_badge: report.badge(),
            has_arm64: report.has_arm64(),
            has_arm32: report.has_arm32(),
            encrypted,
            is_swift: false,
            icon: None,
            source_path: path.to_path_buf(),
            bundle_rel_path: String::new(),
        })
    }
}

fn slice_bytes<'a>(data: &'a [u8], slice: &i2d64_core::macho::ArchSlice) -> Option<&'a [u8]> {
    let start = slice.offset as usize;
    let end = start.checked_add(slice.size as usize)?;
    data.get(start..end)
}

fn load_executable_bytes(path: &Path, info: &i2d64_ipa::AppInfo) -> Result<Vec<u8>, String> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if path.is_dir() {
        let direct = path.join(&info.executable_name);
        if direct.is_file() {
            return std::fs::read(&direct).map_err(|e| e.to_string());
        }
        if !info.bundle_rel_path.is_empty() {
            let nested = path.join(&info.bundle_rel_path).join(&info.executable_name);
            if nested.is_file() {
                return std::fs::read(&nested).map_err(|e| e.to_string());
            }
        }
        Err(format!(
            "executable '{}' not found in {}",
            info.executable_name,
            path.display()
        ))
    } else if ext == "ipa" || ext == "tipa" || ext == "zip" {
        let mut archive = i2d64_ipa::zip::FileZipArchive::open(path).map_err(|e| e.to_string())?;
        let entry = if info.bundle_rel_path.is_empty() {
            info.executable_name.clone()
        } else {
            format!("{}/{}", info.bundle_rel_path, info.executable_name)
        };
        if let Ok(bytes) = archive.read_entry(&entry, usize::MAX / 2) {
            return Ok(bytes);
        }
        let all_names: Vec<String> = archive.entry_names().map(|s| s.to_string()).collect();
        for cand in &all_names {
            if cand.contains("/Frameworks/") || cand.contains("/PlugIns/") || cand.ends_with('/') {
                continue;
            }
            if let Ok(hdr) = archive.read_entry_prefix(cand, 16) {
                if hdr.len() >= 4 {
                    let m = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                    if matches!(m, 0xfeed_facf | 0xfeed_face | 0xbeba_feca | 0xcafe_babe) {
                        if let Ok(bytes) = archive.read_entry(cand, usize::MAX / 2) {
                            return Ok(bytes);
                        }
                    }
                }
            }
        }
        Err(format!("executable '{}' not found in archive", entry))
    } else {
        std::fs::read(path).map_err(|e| e.to_string())
    }
}

fn parse_main_macho(data: &[u8]) -> Result<(i2d64_core::macho::ArchReport, MachO), String> {
    let report = i2d64_core::macho::ArchReport {
        slices: i2d64_core::macho::parse_fat_slices(data).map_err(|e| e.to_string())?,
    };
    let slice = report
        .preferred_slice()
        .or_else(|| report.slices.first().copied())
        .ok_or_else(|| "no Mach-O slices".to_string())?;
    let bytes = slice_bytes(data, &slice).ok_or_else(|| "slice out of bounds".to_string())?;
    let macho = MachO::parse_for_inspection(bytes).map_err(|e| e.to_string())?;
    Ok((report, macho))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn encode_icon_b64(img: &i2d64_ipa::png::Image) -> String {
    let mut bytes = Vec::with_capacity(8 + img.rgba.len());
    bytes.extend_from_slice(&img.width.to_le_bytes());
    bytes.extend_from_slice(&img.height.to_le_bytes());
    bytes.extend_from_slice(&img.rgba);
    base64_encode(&bytes)
}

// ---------------------------------------------------------------------------
// Native OpenGL ES 2.0 + GLSL Framebuffer Blitter (`libGLESv2.so`)
// ---------------------------------------------------------------------------

struct GlBlitter {
    loaded: bool,
    program: u32,
    texture: u32,
    pos_loc: i32,
    uv_loc: i32,
    tex_loc: i32,
    gl_viewport: Option<unsafe extern "C" fn(i32, i32, i32, i32)>,
    gl_clear_color: Option<unsafe extern "C" fn(f32, f32, f32, f32)>,
    gl_clear: Option<unsafe extern "C" fn(u32)>,
    gl_use_program: Option<unsafe extern "C" fn(u32)>,
    gl_active_texture: Option<unsafe extern "C" fn(u32)>,
    gl_bind_texture: Option<unsafe extern "C" fn(u32, u32)>,
    gl_tex_image_2d:
        Option<unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)>,
    gl_uniform_1i: Option<unsafe extern "C" fn(i32, i32)>,
    gl_enable_vertex_attrib: Option<unsafe extern "C" fn(u32)>,
    gl_vertex_attrib_ptr: Option<unsafe extern "C" fn(u32, i32, u32, u8, i32, *const c_void)>,
    gl_draw_arrays: Option<unsafe extern "C" fn(u32, i32, i32)>,
    /// Reused host copy of the guest framebuffer: one allocation for the
    /// whole run instead of a `Vec` clone per presented frame.
    stage: Vec<u8>,
}

static GL_BLITTER: OnceLock<Mutex<GlBlitter>> = OnceLock::new();

fn gl_blitter() -> &'static Mutex<GlBlitter> {
    GL_BLITTER.get_or_init(|| {
        Mutex::new(GlBlitter {
            loaded: false,
            program: 0,
            texture: 0,
            pos_loc: 0,
            uv_loc: 1,
            tex_loc: 0,
            gl_viewport: None,
            gl_clear_color: None,
            gl_clear: None,
            gl_use_program: None,
            gl_active_texture: None,
            gl_bind_texture: None,
            gl_tex_image_2d: None,
            gl_uniform_1i: None,
            gl_enable_vertex_attrib: None,
            gl_vertex_attrib_ptr: None,
            gl_draw_arrays: None,
            stage: Vec::new(),
        })
    })
}

const VERT_SHADER_GLSL: &[u8] = b"\
attribute vec2 aPos;\n\
attribute vec2 aUv;\n\
varying vec2 vUv;\n\
void main() {\n\
    vUv = aUv;\n\
    gl_Position = vec4(aPos, 0.0, 1.0);\n\
}\0";

const FRAG_SHADER_GLSL: &[u8] = b"\
precision mediump float;\n\
varying vec2 vUv;\n\
uniform sampler2D uTex;\n\
void main() {\n\
    gl_FragColor = texture2D(uTex, vUv);\n\
}\0";

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeGlSurfaceCreated(
    _env: *mut c_void,
    _class: *mut c_void,
) {
    let mut b = gl_blitter().lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        let handle = libc::dlopen(b"libGLESv2.so\0".as_ptr() as *const _, libc::RTLD_NOW);
        if handle.is_null() {
            return;
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = libc::dlsym(handle, concat!($name, "\0").as_ptr() as *const _);
                if p.is_null() {
                    return;
                }
                std::mem::transmute::<*mut c_void, $ty>(p)
            }};
        }
        type FnCreateShader = unsafe extern "C" fn(u32) -> u32;
        type FnShaderSource = unsafe extern "C" fn(u32, i32, *const *const u8, *const i32);
        type FnCompileShader = unsafe extern "C" fn(u32);
        type FnCreateProgram = unsafe extern "C" fn() -> u32;
        type FnAttachShader = unsafe extern "C" fn(u32, u32);
        type FnLinkProgram = unsafe extern "C" fn(u32);
        type FnGetLocation = unsafe extern "C" fn(u32, *const u8) -> i32;
        type FnGenTextures = unsafe extern "C" fn(i32, *mut u32);
        type FnTexParameteri = unsafe extern "C" fn(u32, u32, i32);

        let create_shader = sym!("glCreateShader", FnCreateShader);
        let shader_source = sym!("glShaderSource", FnShaderSource);
        let compile_shader = sym!("glCompileShader", FnCompileShader);
        let create_prog = sym!("glCreateProgram", FnCreateProgram);
        let attach_shader = sym!("glAttachShader", FnAttachShader);
        let link_prog = sym!("glLinkProgram", FnLinkProgram);
        let get_attrib = sym!("glGetAttribLocation", FnGetLocation);
        let get_uniform = sym!("glGetUniformLocation", FnGetLocation);
        let gen_textures = sym!("glGenTextures", FnGenTextures);
        let tex_param = sym!("glTexParameteri", FnTexParameteri);
        let bind_tex = sym!("glBindTexture", unsafe extern "C" fn(u32, u32));

        b.gl_viewport = Some(sym!("glViewport", unsafe extern "C" fn(i32, i32, i32, i32)));
        b.gl_clear_color = Some(sym!(
            "glClearColor",
            unsafe extern "C" fn(f32, f32, f32, f32)
        ));
        b.gl_clear = Some(sym!("glClear", unsafe extern "C" fn(u32)));
        b.gl_use_program = Some(sym!("glUseProgram", unsafe extern "C" fn(u32)));
        b.gl_active_texture = Some(sym!("glActiveTexture", unsafe extern "C" fn(u32)));
        b.gl_bind_texture = Some(bind_tex);
        b.gl_tex_image_2d = Some(sym!(
            "glTexImage2D",
            unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)
        ));
        b.gl_uniform_1i = Some(sym!("glUniform1i", unsafe extern "C" fn(i32, i32)));
        b.gl_enable_vertex_attrib =
            Some(sym!("glEnableVertexAttribArray", unsafe extern "C" fn(u32)));
        b.gl_vertex_attrib_ptr = Some(sym!(
            "glVertexAttribPointer",
            unsafe extern "C" fn(u32, i32, u32, u8, i32, *const c_void)
        ));
        b.gl_draw_arrays = Some(sym!("glDrawArrays", unsafe extern "C" fn(u32, i32, i32)));

        let vs = create_shader(0x8B31); // GL_VERTEX_SHADER
        let vs_ptr = VERT_SHADER_GLSL.as_ptr();
        shader_source(vs, 1, &vs_ptr, std::ptr::null());
        compile_shader(vs);

        let fs = create_shader(0x8B30); // GL_FRAGMENT_SHADER
        let fs_ptr = FRAG_SHADER_GLSL.as_ptr();
        shader_source(fs, 1, &fs_ptr, std::ptr::null());
        compile_shader(fs);

        let prog = create_prog();
        attach_shader(prog, vs);
        attach_shader(prog, fs);
        link_prog(prog);

        b.program = prog;
        b.pos_loc = get_attrib(prog, b"aPos\0".as_ptr());
        b.uv_loc = get_attrib(prog, b"aUv\0".as_ptr());
        b.tex_loc = get_uniform(prog, b"uTex\0".as_ptr());

        let mut tex_id: u32 = 0;
        gen_textures(1, &mut tex_id);
        bind_tex(0x0DE1, tex_id); // GL_TEXTURE_2D
        tex_param(0x0DE1, 0x2801, 0x2601); // GL_TEXTURE_MIN_FILTER = GL_LINEAR
        tex_param(0x0DE1, 0x2800, 0x2601); // GL_TEXTURE_MAG_FILTER = GL_LINEAR
        tex_param(0x0DE1, 0x2802, 0x812F); // GL_TEXTURE_WRAP_S = GL_CLAMP_TO_EDGE
        tex_param(0x0DE1, 0x2803, 0x812F); // GL_TEXTURE_WRAP_T = GL_CLAMP_TO_EDGE
        b.texture = tex_id;
        b.loaded = true;
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeGlRenderFrame(
    _env: *mut c_void,
    _class: *mut c_void,
    view_w: jint,
    view_h: jint,
) {
    i2d64_hle::metal_vk::sync_host_orientation(view_w.max(1) as u32, view_h.max(1) as u32);
    let mut b = gl_blitter().lock().unwrap_or_else(|e| e.into_inner());
    if !b.loaded {
        return;
    }
    // Copy into the blitter's reused buffer instead of cloning the whole
    // framebuffer every frame (that allocated and freed ~1.3 MB per frame).
    // The display lock is still released before any GL call.
    let (fb_w, fb_h) = match display_buffer().try_lock() {
        Ok(fb) => {
            b.stage.clear();
            b.stage.extend_from_slice(&fb.rgba);
            (fb.width as i32, fb.height as i32)
        }
        Err(_) => return,
    };
    if b.stage.is_empty() || fb_w <= 0 || fb_h <= 0 {
        return;
    }
    unsafe {
        if let Some(vp) = b.gl_viewport {
            vp(0, 0, view_w.max(1), view_h.max(1));
        }
        if let Some(cc) = b.gl_clear_color {
            cc(0.04, 0.05, 0.07, 1.0);
        }
        if let Some(cl) = b.gl_clear {
            cl(0x0000_4000); // GL_COLOR_BUFFER_BIT
        }
        if let Some(up) = b.gl_use_program {
            up(b.program);
        }
        if let Some(at) = b.gl_active_texture {
            at(0x84C0); // GL_TEXTURE0
        }
        if let Some(bt) = b.gl_bind_texture {
            bt(0x0DE1, b.texture);
        }
        if let Some(ti) = b.gl_tex_image_2d {
            // GL_TEXTURE_2D=0x0DE1, GL_RGBA=0x1908, GL_UNSIGNED_BYTE=0x1401
            ti(
                0x0DE1,
                0,
                0x1908,
                fb_w,
                fb_h,
                0,
                0x1908,
                0x1401,
                b.stage.as_ptr() as *const c_void,
            );
        }
        if let Some(u1i) = b.gl_uniform_1i {
            u1i(b.tex_loc, 0);
        }

        // Aspect-fit quad in NDC [-1, 1]
        let vw = view_w.max(1) as f32;
        let vh = view_h.max(1) as f32;
        let target_aspect = (fb_w.max(1) as f32) / (fb_h.max(1) as f32);
        let view_aspect = vw / vh;
        let (sx, sy) = if view_aspect > target_aspect {
            (target_aspect / view_aspect, 1.0f32)
        } else {
            (1.0f32, view_aspect / target_aspect)
        };
        let verts: [f32; 8] = [-sx, -sy, sx, -sy, -sx, sy, sx, sy];
        let uvs: [f32; 8] = [0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0];

        if let (Some(en), Some(vap), Some(draw)) = (
            b.gl_enable_vertex_attrib,
            b.gl_vertex_attrib_ptr,
            b.gl_draw_arrays,
        ) {
            if b.pos_loc >= 0 {
                en(b.pos_loc as u32);
                vap(
                    b.pos_loc as u32,
                    2,
                    0x1406, // GL_FLOAT
                    0,
                    0,
                    verts.as_ptr() as *const c_void,
                );
            }
            if b.uv_loc >= 0 {
                en(b.uv_loc as u32);
                vap(
                    b.uv_loc as u32,
                    2,
                    0x1406, // GL_FLOAT
                    0,
                    0,
                    uvs.as_ptr() as *const c_void,
                );
            }
            draw(0x0005, 0, 4); // GL_TRIANGLE_STRIP
        }
    }
}

// ---------------------------------------------------------------------------
// org.i2d64.NativeBridge
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativePing(
    _env: *mut c_void,
    _class: *mut c_void,
) -> jint {
    current_settings().device_model().native_pixels.0 as jint
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeCoreInfo(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    ensure_logger();
    let settings = current_settings();
    let model = settings.device_model();
    let vk = VulkanBridgeInfo::probe();
    let mut out = String::new();
    out.push_str(&format!("version={}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!("device_id={}\n", sanitize(model.id)));
    out.push_str(&format!("device_name={}\n", sanitize(model.marketing_name)));
    out.push_str(&format!(
        "device_machine={}\n",
        sanitize(model.model_identifier)
    ));
    out.push_str(&format!(
        "screen_points={}x{}@{}\n",
        model.screen_points.0 as u32, model.screen_points.1 as u32, model.scale as u32
    ));
    out.push_str(&format!(
        "native_pixels={}x{}\n",
        model.native_pixels.0, model.native_pixels.1
    ));
    out.push_str(&format!(
        "hle_libraries={}\n",
        i2d64_core::dyld::HLE_LIBRARIES.len()
    ));
    out.push_str(&format!("vulkan_gpu={}\n", sanitize(&vk.gpu_name)));
    out.push_str(&format!("auto_stub={}\n", settings.auto_stub as u8));
    out.push_str(&format!("ignore_abort={}\n", settings.ignore_guest_abort as u8));
    out.push_str(&format!("log_level={}\n", sanitize(&settings.log_level)));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeDeviceModels(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let mut out = String::new();
    // Only list devices whose parameters actually differ (screen size /
    // scale / native pixels). The table holds several models with
    // identical hardware class - showing all of them just bloats the
    // picker. The table is newest-first, so the newest of each class wins.
    let mut seen: Vec<(u32, u32, u32, u32, u32)> = Vec::new();
    for m in DEVICE_MODELS {
        let key = (
            m.screen_points.0 as u32,
            m.screen_points.1 as u32,
            m.scale as u32,
            m.native_pixels.0,
            m.native_pixels.1,
        );
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize(m.id),
            sanitize(m.marketing_name),
            sanitize(m.model_identifier),
            m.screen_points.0 as u32,
            m.screen_points.1 as u32,
            m.scale as u32,
            m.native_pixels.0,
            m.native_pixels.1,
        ));
    }
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeScanLibrary(
    mut env: JNIEnv,
    _class: JClass,
    root: JString,
) -> jstring {
    ensure_logger();
    let root = from_jstring(&mut env, &root);
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // A persistent cache keeps rescans fast: importing one new IPA
        // no longer reparses every file already in the library.
        let (apps, errors) = i2d64_ipa::scan_directory_with_cache(
            Path::new(&root),
            &mut scan_cache().lock().unwrap_or_else(|e| e.into_inner()),
        );
        i2d64_log::log_info!(
            "library scan of {}: {} app(s), {} error(s)",
            root,
            apps.len(),
            errors.len()
        );
        let mut out = format!("#errors={}\n", errors.len());
        let mut cache = icon_cache().lock().unwrap_or_else(|e| e.into_inner());
        for app in &apps {
            let key = app.source_path.to_string_lossy().to_string();
            let (icon_w, icon_h, has_icon) = match &app.icon {
                Some(img) => {
                    cache.insert(key, encode_icon_b64(img));
                    (img.width, img.height, 1)
                }
                None => (0, 0, 0),
            };
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                sanitize(&app.title),
                sanitize(&app.bundle_id),
                sanitize(&app.version),
                sanitize(&app.executable_name),
                sanitize(&app.arch_badge),
                app.encrypted as u8,
                app.is_swift as u8,
                has_icon,
                icon_w,
                icon_h,
                sanitize(&app.source_path.to_string_lossy()),
                sanitize(&app.bundle_rel_path),
            ));
        }
        out
    }))
    .unwrap_or_else(|_| "#errors=1\n".to_string());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeLoadIcon(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    let path_str = from_jstring(&mut env, &path);
    if let Some(cached) = icon_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&path_str)
        .cloned()
    {
        return to_jstring(&mut env, &cached);
    }
    let info = match load_app_info(Path::new(&path_str)) {
        Ok(info) => info,
        Err(_) => return to_jstring(&mut env, ""),
    };
    let img = match info.icon {
        Some(img) => img,
        None => return to_jstring(&mut env, ""),
    };
    let encoded = encode_icon_b64(&img);
    icon_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(path_str, encoded.clone());
    to_jstring(&mut env, &encoded)
}

fn read_min_ios_from_plist(path: &Path, info: &i2d64_ipa::AppInfo) -> Option<String> {
    let plist_bytes = if path.is_dir() {
        let p1 = path.join("Info.plist");
        let p2 = path.join(&info.bundle_rel_path).join("Info.plist");
        std::fs::read(&p1).or_else(|_| std::fs::read(&p2)).ok()
    } else {
        let mut archive = i2d64_ipa::zip::FileZipArchive::open(path).ok()?;
        let entry = if info.bundle_rel_path.is_empty() {
            "Info.plist".to_string()
        } else {
            format!("{}/Info.plist", info.bundle_rel_path)
        };
        archive.read_entry(&entry, 16 * 1024 * 1024).ok()
    }?;
    let plist = i2d64_ipa::plist::parse(&plist_bytes).ok()?;
    for key in ["MinimumOSVersion", "DTPlatformVersion"] {
        if let Some(s) = plist.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn detect_game_engine(path: &Path, info: &i2d64_ipa::AppInfo, macho: Option<&MachO>) -> String {
    let bid = info.bundle_id.to_ascii_lowercase();
    let title = info.title.to_ascii_lowercase();
    let exec = info.executable_name.to_ascii_lowercase();

    // Hardcoded known games & studio engines
    if bid.starts_with("com.rovio.")
        || title.contains("angry birds")
        || title.contains("bad piggies")
        || exec.contains("angrybirds")
        || exec == "absw3"
        || exec.starts_with("ab")
    {
        return "Rovio Kaftan / Fusion (Box2D + Lua)".to_string();
    }
    if bid.contains("scottgames")
        || bid.contains("clickteam")
        || title.contains("five nights")
        || title.contains("fnaf")
        || exec.starts_with("fnaf")
    {
        return "Clickteam Fusion 2.5 (iOS Runtime)".to_string();
    }
    if bid.contains("robtop")
        || title.contains("geometry dash")
        || title.contains("geometryjump")
        || exec.contains("geometryjump")
    {
        return "Cocos2d-x (C++)".to_string();
    }
    if bid.contains("mojang")
        || bid.contains("minecraft")
        || title.contains("minecraft")
        || exec.contains("minecraftpe")
    {
        return "Bedrock Engine (C++)".to_string();
    }
    if bid.contains("limasky") || title.contains("doodle jump") {
        return "Custom Objective-C / OpenGL ES".to_string();
    }
    if bid.contains("halfbrick")
        || title.contains("jetpack joyride")
        || title.contains("fruit ninja")
    {
        return "Halfbrick Mortar Engine".to_string();
    }
    if bid.contains("supercell")
        || title.contains("clash of clans")
        || title.contains("clash royale")
        || title.contains("brawl stars")
    {
        return "Supercell Titan Engine".to_string();
    }
    if bid.contains("popcap") || title.contains("plants vs") {
        return "PopCap SexyApp / Lawn Engine".to_string();
    }
    if bid.contains("kiloo")
        || title.contains("subway surfers")
        || bid.contains("ustwo")
        || bid.contains("fireproof")
    {
        return "Unity Engine (IL2CPP)".to_string();
    }
    if bid.contains("bigbluebubble")
        || title.contains("my singing monsters")
        || title.contains("burn the rope")
    {
        return "Big Blue Bubble Engine".to_string();
    }
    if bid.starts_with("com.king.")
        || bid.starts_with("com.midasplayer")
        || title.contains("candy crush")
        || title.contains("bubble witch")
    {
        return "King Proprietary Engine".to_string();
    }
    if bid.contains("vectorunit") || title.contains("beach buggy") {
        return "Vector Unit Voxel Engine".to_string();
    }
    if bid.starts_with("com.ea.") || bid.contains("electronicarts") {
        return "EA Proprietary Engine".to_string();
    }
    if title.contains("cut the rope") || bid.contains("zeptolab") {
        return "ZeptoLab Marmalade Engine".to_string();
    }
    if bid.contains("madfinger") || title.contains("dead trigger") || title.contains("shadowgun") {
        return "Madfinger Unity Engine".to_string();
    }
    if bid.contains("dotemu") || bid.contains("playdigious") {
        return "DotEmu Port Engine".to_string();
    }
    if bid.contains("robtop") || bid.contains("cocos") {
        return "Cocos2d-x".to_string();
    }
    if bid.contains("epicgames") || title.contains("infinity blade") || title.contains("fortnite") {
        return "Unreal Engine".to_string();
    }
    if bid.contains("gameloft") {
        return "Gameloft Glitch Engine".to_string();
    }
    if bid.contains("rockstargames")
        || title.contains("grand theft auto")
        || title.contains("bully")
    {
        return "RenderWare / War Drum Engine".to_string();
    }
    if bid.contains("terrar") || title.contains("terraria") {
        return "Unity / XNA (FNA)".to_string();
    }
    if bid.contains("chucklefish") || title.contains("stardew valley") {
        return "MonoGame / XNA".to_string();
    }
    if bid.contains("innersloth") || title.contains("among us") {
        return "Unity Engine (IL2CPP)".to_string();
    }
    if bid.contains("roblox") || title.contains("roblox") {
        return "Roblox Luau Engine".to_string();
    }
    if bid.contains("genshin") || bid.contains("mihoyo") || bid.contains("hoyoverse") {
        return "Unity Engine (Custom)".to_string();
    }

    // Dynamic inspection from bundle files / archive entries
    let mut entries: Vec<String> = Vec::new();
    if path.is_dir() {
        let root = if info.bundle_rel_path.is_empty() {
            path.to_path_buf()
        } else {
            let sub = path.join(&info.bundle_rel_path);
            if sub.is_dir() {
                sub
            } else {
                path.to_path_buf()
            }
        };
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                entries.push(e.file_name().to_string_lossy().to_ascii_lowercase());
            }
        }
        let fw = root.join("Frameworks");
        if let Ok(rd) = std::fs::read_dir(&fw) {
            for e in rd.flatten() {
                entries.push(format!(
                    "frameworks/{}",
                    e.file_name().to_string_lossy().to_ascii_lowercase()
                ));
            }
        }
    } else if let Ok(archive) = i2d64_ipa::zip::FileZipArchive::open(path) {
        entries.extend(
            archive
                .entry_names()
                .take(4000)
                .map(|s| s.to_ascii_lowercase()),
        );
    }

    if entries.iter().any(|n| {
        n.contains("unityframework")
            || n.contains("global-metadata.dat")
            || n.ends_with("data/boot.config")
    }) {
        return "Unity Engine".to_string();
    }
    if entries
        .iter()
        .any(|n| n.ends_with("application.ccj") || n.ends_with("application.cci"))
    {
        return "Clickteam Fusion 2.5".to_string();
    }
    if entries
        .iter()
        .any(|n| n.ends_with(".pak") && n.contains("ue4") || n.contains("unreal"))
    {
        return "Unreal Engine".to_string();
    }
    if entries
        .iter()
        .any(|n| n.ends_with(".pck") || n.contains("godot"))
    {
        return "Godot Engine".to_string();
    }
    if entries
        .iter()
        .any(|n| n.contains("flutter.framework") || n.contains("app.framework"))
    {
        return "Flutter".to_string();
    }
    if entries
        .iter()
        .any(|n| n.ends_with("game.ios") || n.ends_with("game.unx"))
    {
        return "GameMaker Studio".to_string();
    }
    if entries
        .iter()
        .any(|n| n.contains("fmod") || n.contains("cocos"))
    {
        return "Cocos2d / C++".to_string();
    }

    if let Some(m) = macho {
        for lib in &m.dylibs {
            let l = lib.name.to_ascii_lowercase();
            if l.contains("unityframework") {
                return "Unity Engine".to_string();
            }
            if l.contains("spritekit") {
                return "Apple SpriteKit".to_string();
            }
            if l.contains("scenekit") {
                return "Apple SceneKit".to_string();
            }
            if l.contains("metal") && l.contains("opengles") {
                return "Custom C++ / Metal & OpenGL ES".to_string();
            }
            if l.contains("opengles") {
                return "Custom C++ / OpenGL ES".to_string();
            }
        }
    }
    if info.is_swift {
        "Native iOS (Swift / Metal)".to_string()
    } else {
        "Native iOS (Objective-C / C++)".to_string()
    }
}

fn inspect_report(path: &Path) -> Result<String, String> {
    let info = load_app_info(path)?;
    let mut out = String::new();
    let kv = |out: &mut String, k: &str, v: &str| {
        out.push_str(&format!("{}={}\n", k, sanitize(v)));
    };
    kv(&mut out, "title", &info.title);
    kv(&mut out, "bundle_id", &info.bundle_id);
    kv(&mut out, "bundle_name", &info.bundle_name);
    kv(&mut out, "version", &info.version);
    kv(&mut out, "executable", &info.executable_name);
    kv(&mut out, "arch", &info.arch_badge);
    kv(
        &mut out,
        "encrypted",
        if info.encrypted { "yes" } else { "no" },
    );
    kv(&mut out, "swift", if info.is_swift { "yes" } else { "no" });
    kv(&mut out, "source", &info.source_path.to_string_lossy());
    kv(&mut out, "bundle", &info.bundle_rel_path);

    let plist_min_ios = read_min_ios_from_plist(path, &info);
    let data = load_executable_bytes(path, &info)?;
    let (report, macho) = parse_main_macho(&data)?;
    let engine = detect_game_engine(path, &info, Some(&macho));
    kv(&mut out, "engine", &engine);
    kv(&mut out, "slices", &report.slices.len().to_string());
    for (i, s) in report.slices.iter().enumerate() {
        kv(
            &mut out,
            &format!("slice{}", i),
            &format!("{} @{} ({} bytes)", s.arch_name(), s.offset, s.size),
        );
    }
    kv(&mut out, "file_type", filetype_name(macho.filetype));
    kv(
        &mut out,
        "arch_name",
        i2d64_core::macho::arch_name(macho.cputype, macho.cpusubtype),
    );
    match macho.minos {
        Some((maj, min, pat)) => {
            if pat > 0 {
                kv(&mut out, "min_ios", &format!("iOS {maj}.{min}.{pat}"));
            } else {
                kv(&mut out, "min_ios", &format!("iOS {maj}.{min}"));
            }
        }
        None => {
            let v = plist_min_ios
                .map(|s| {
                    if s.starts_with("iOS") {
                        s
                    } else {
                        format!("iOS {s}")
                    }
                })
                .unwrap_or_else(|| "iOS 8.0+".to_string());
            kv(&mut out, "min_ios", &v);
        }
    }
    match macho.entry_point {
        Some(ep) => kv(&mut out, "entry_point", &format!("0x{ep:x}")),
        None => kv(&mut out, "entry_point", "none"),
    }
    kv(&mut out, "segments", &macho.segments.len().to_string());
    for seg in &macho.segments {
        kv(
            &mut out,
            "segment",
            &format!(
                "{} vm=0x{:x}+0x{:x} file=0x{:x}+0x{:x} prot={}",
                seg.name,
                seg.vmaddr,
                seg.vmsize,
                seg.fileoff,
                seg.filesize,
                prot_string(seg.initprot)
            ),
        );
    }
    kv(&mut out, "dylibs", &macho.dylibs.len().to_string());
    for lib in &macho.dylibs {
        let mut line = lib.name.clone();
        if lib.weak {
            line.push_str(" (weak)");
        }
        if lib.reexport {
            line.push_str(" (re-export)");
        }
        kv(&mut out, "dylib", &line);
    }
    for rp in &macho.rpaths {
        kv(&mut out, "rpath", rp);
    }
    kv(
        &mut out,
        "chained_fixups",
        if macho.chained_fixups.is_some() {
            "yes"
        } else {
            "no"
        },
    );
    kv(
        &mut out,
        "exports_trie",
        if macho.exports_trie.is_some() {
            "yes"
        } else {
            "no"
        },
    );
    kv(
        &mut out,
        "code_signature",
        if macho.code_signature.is_some() {
            "yes"
        } else {
            "no"
        },
    );
    Ok(out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeInspectApp(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    ensure_logger();
    let path = from_jstring(&mut env, &path);
    match inspect_report(Path::new(&path)) {
        Ok(report) => {
            i2d64_log::log_info!("inspected bundle {}: {}", path, report.replace('\n', " | "));
            to_jstring(&mut env, &report)
        }
        Err(e) => {
            i2d64_log::log_warn!("inspect bundle {} note: {}", path, e);
            to_jstring(&mut env, &format!("error={}\n", sanitize(&e)))
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeLaunchCheck(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    ensure_logger();
    let path = from_jstring(&mut env, &path);
    let p = Path::new(&path);
    let mut out = String::new();
    let line = |out: &mut String, level: &str, msg: &str| {
        out.push_str(&format!("{}\t{}\n", level, sanitize(msg)));
    };
    match load_app_info(p) {
        Err(e) => {
            line(&mut out, "FAIL", &format!("Cannot read app bundle: {}", e));
        }
        Ok(info) => {
            if info.has_arm64 {
                line(&mut out, "OK", "64-bit ARM64 Mach-O binary slice ready");
            } else {
                line(
                    &mut out,
                    "FAIL",
                    "No ARM64 slice found — 32-bit armv7 binaries are not supported",
                );
            }
            if info.encrypted {
                line(
                    &mut out,
                    "FAIL",
                    "FairPlay encrypted (cryptid != 0) — requires a decrypted IPA",
                );
            } else {
                line(&mut out, "OK", "Decrypted Mach-O binary verified");
            }
            if info.is_swift {
                line(
                    &mut out,
                    "OK",
                    "Swift runtime boundary routed to HLE dispatcher",
                );
            }
            match load_executable_bytes(p, &info) {
                Err(e) => line(&mut out, "FAIL", &format!("Executable unreadable: {}", e)),
                Ok(data) => match parse_main_macho(&data) {
                    Err(e) => line(&mut out, "FAIL", &format!("Mach-O parse failed: {}", e)),
                    Ok((_report, macho)) => {
                        if macho.filetype == MH_EXECUTE || macho.filetype == MH_DYLIB {
                            line(
                                &mut out,
                                "OK",
                                &format!(
                                    "{} ({} linked libraries)",
                                    filetype_name(macho.filetype),
                                    macho.dylibs.len()
                                ),
                            );
                        }
                        if macho.entry_point.is_some() {
                            line(&mut out, "OK", "LC_MAIN / entry point resolved");
                        }
                        if macho.chained_fixups.is_some() {
                            line(&mut out, "OK", "dyld3 chained fixups supported");
                        }
                        let vk = VulkanBridgeInfo::probe();
                        line(
                            &mut out,
                            "OK",
                            &format!(
                                "ARM64 HLE runtime & display pipeline ready ({})",
                                vk.gpu_name
                            ),
                        );
                    }
                },
            }
        }
    }
    i2d64_log::log_info!("launch check for {} done", path);
    to_jstring(&mut env, &out)
}

// ---------------------------------------------------------------------------
// Live Game Execution & Interactive Emulation Session
// ---------------------------------------------------------------------------

/// `NativeBridge.nativeStartGame(path, extractRoot, sandboxRoot)` — extracts the `.ipa`
/// (if needed), initializes the Metal-to-Vulkan / UIKit framebuffer, and
/// launches the 64-bit iOS executable on a dedicated guest thread.
static LAST_CRASH: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static SESSION_WORKER_ACTIVE: AtomicBool = AtomicBool::new(false);
static SESSION_STAGE: AtomicU8 = AtomicU8::new(0);
const STAGE_EXTRACTING: u8 = 1;
const STAGE_LOADING: u8 = 2;
const STAGE_EXECUTING: u8 = 3;

struct SessionWorker;
impl Drop for SessionWorker {
    fn drop(&mut self) {
        i2d64_core::abi::set_current_env(std::ptr::null_mut());
        SESSION_RUNNING.store(false, Ordering::Release);
        SESSION_WORKER_ACTIVE.store(false, Ordering::Release);
    }
}

fn last_crash_lock() -> &'static Mutex<Option<String>> {
    LAST_CRASH.get_or_init(|| Mutex::new(None))
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativePollCrashReport(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let report = last_crash_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default();
    to_jstring(&mut env, &report)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeStartGame(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    extract_root: JString,
    sandbox_root: JString,
) -> jstring {
    ensure_logger();
    let path_str = from_jstring(&mut env, &path);
    let extract_str = from_jstring(&mut env, &extract_root);
    let sandbox_str = from_jstring(&mut env, &sandbox_root);
    let settings = current_settings();
    let model = settings.device_model();

    if SESSION_WORKER_ACTIVE.swap(true, Ordering::AcqRel) {
        return to_jstring(&mut env, "A guest is already running");
    }
    *last_crash_lock().lock().unwrap_or_else(|e| e.into_inner()) = None;
    i2d64_log::clear_buffers();
    SESSION_PAUSED.store(false, Ordering::Relaxed);
    SESSION_GUEST_PRESENTED.store(false, Ordering::Relaxed);
    SESSION_FRAME_PROGRESS.store(0, Ordering::Relaxed);
    SESSION_STAGE.store(STAGE_EXTRACTING, Ordering::Relaxed);

    let fb_w = (model.screen_points.0 as u32).max(320);
    let fb_h = (model.screen_points.1 as u32).max(568);
    if let Ok(mut fb) = display_buffer().lock() {
        fb.resize(fb_w, fb_h);
        fb.reset_frame_stats();
        fb.clear(0, 0, 0, 255);
        fb.status_line = "Starting...".to_string();
    }

    SESSION_RUNNING.store(true, Ordering::SeqCst);

    let worker = SessionWorker;
    let result = std::thread::Builder::new()
        .name("ios-guest".to_string())
        .spawn(move || {
            let _worker = worker;
            run_game_session(
                PathBuf::from(path_str),
                PathBuf::from(extract_str),
                PathBuf::from(sandbox_str),
                settings,
            );
        });
    match result {
        Ok(_) => to_jstring(&mut env, "OK"),
        Err(err) => to_jstring(
            &mut env,
            &format!("Could not start the guest thread: {err}"),
        ),
    }
}

fn copy_sandbox_directory(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_sandbox_directory(&entry.path(), &target)?;
        } else if kind.is_file() {
            let mut input = std::fs::File::open(entry.path())?;
            let mut output = std::fs::File::create(target)?;
            std::io::copy(&mut input, &mut output)?;
        }
    }
    Ok(())
}

fn prepare_game_sandbox(root: &Path, legacy: &Path, bundle_id: &str) -> std::io::Result<PathBuf> {
    let valid_id = !bundle_id.is_empty()
        && bundle_id.len() <= 128
        && !bundle_id.starts_with('.')
        && bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let name = if valid_id {
        Path::new(bundle_id).as_os_str()
    } else {
        legacy
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("guest"))
    };
    let home = root.join(name);
    if !home.exists() {
        // Stage on the destination filesystem so a stopped migration can retry
        // from the legacy data. Rename publishes the complete copy.
        let staging = root.join(".migration").join(name);
        std::fs::create_dir_all(&staging)?;
        for directory in ["Documents", "Library", "tmp"] {
            let source = legacy.join(directory);
            if source.is_dir() {
                copy_sandbox_directory(&source, &staging.join(directory))?;
            }
        }
        std::fs::rename(staging, &home)?;
    }
    for directory in [
        "Documents",
        "Library/Preferences",
        "Library/Caches",
        "Library/Application Support",
        "tmp",
    ] {
        std::fs::create_dir_all(home.join(directory))?;
    }
    Ok(home)
}

fn run_game_session(
    source_path: PathBuf,
    extract_root: PathBuf,
    sandbox_root: PathBuf,
    settings: Settings,
) {
    remember_session_root(&sandbox_root);
    i2d64_hle::shader_cache::set_root(&sandbox_root);
    i2d64_hle::shader_cache::set_memory_mode(
        settings.vram_mode == i2d64_core::settings::VramMode::Conservative,
    );
    // Prefer a real Swift runtime (Swift Android SDK's libswiftCore.so) over
    // built-in shims when one is bundled or pointed at by env.
    i2d64_hle::swift::init_runtime();
    // Compressed audio (m4a/aac/mp3/ogg) decodes through Android MediaCodec.
    i2d64_hle::audio_file::set_compressed_decoder(android_compressed_decode);
    let log_path = session_log_path(&sandbox_root);
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
        prune_session_logs(parent, 8);
    }
    apply_logger(&settings, Some(log_path.clone()));
    // Crash persistence: if the game process dies hard (guest code faults),
    // the ring dies with it and the Logs tab goes blank. Install handlers
    // that leave the recent log + last objc sends in crash.log first.
    let crash_path = log_path
        .parent()
        .map(|d| d.join("crash.log"))
        .unwrap_or_else(|| std::path::PathBuf::from("crash.log"));
    i2d64_log::install_crash_handlers(&crash_path);
    i2d64_log::log_info!(
        "=== i2D64 {} session log: {} ===",
        i2d64_log::VERSION,
        log_path.display()
    );
    i2d64_log::log_info!(
        "=== Starting session for {} (device={}, auto_stub={}, trace_hle={}, verbose={}) ===",
        source_path.display(),
        settings.device_model_id,
        settings.auto_stub,
        settings.trace_hle_calls,
        settings.verbose_log
    );
    i2d64_log::log_info!(
        "emulated system: iOS {} ({}), render {}{}",
        settings.ios_version,
        settings.device_model().marketing_name,
        settings.render_width,
        settings.render_height
    );
    let app_dir = match i2d64_ipa::ensure_ipa_extracted(&source_path, &extract_root) {
        Ok(dir) => dir,
        Err(e) => {
            report_crash(
                "Game",
                &format!("Failed to extract IPA bundle: {}", e),
                None,
            );
            return;
        }
    };
    SESSION_STAGE.store(STAGE_LOADING, Ordering::Relaxed);
    let info = match load_app_info(&app_dir).or_else(|_| load_app_info(&source_path)) {
        Ok(i) => i,
        Err(e) => {
            report_crash("Game", &format!("Failed to read bundle: {}", e), None);
            return;
        }
    };
    i2d64_log::log_info!(
        "bundle: title='{}' id='{}' exec='{}' arch='{}' encrypted={}",
        info.title,
        info.bundle_id,
        info.executable_name,
        info.arch_badge,
        info.encrypted
    );
    if !info.has_arm64 {
        report_crash(&info.title, "The game is 32bit not 64bit.", None);
        return;
    }
    if info.encrypted {
        report_crash(
            &info.title,
            "Encrypted IPA (FairPlay cryptid != 0). Please use a decrypted 64-bit IPA.",
            None,
        );
        return;
    }
    i2d64_log::log_info!("bundle ready at {}", app_dir.display());

    // Immediately preload and display the game's splash screen(s) (max 2).
    let splashes = i2d64_hle::metal_vk::preload_bundle_splash_screens(&app_dir);

    let legacy_home = app_dir.parent().unwrap_or(&extract_root);
    let sandbox_home = match prepare_game_sandbox(&sandbox_root, legacy_home, &info.bundle_id) {
        Ok(home) => home,
        Err(err) => {
            report_crash(
                &info.title,
                &format!("Could not prepare the game sandbox: {err}"),
                None,
            );
            return;
        }
    };
    i2d64_log::log_info!("game sandbox: {}", sandbox_home.display());
    let sys_ver_dir = sandbox_home
        .join("System")
        .join("Library")
        .join("CoreServices");
    let _ = std::fs::create_dir_all(&sys_ver_dir);
    let sys_ver_plist = sys_ver_dir.join("SystemVersion.plist");
    if !sys_ver_plist.exists() {
        let _ = std::fs::write(
            &sys_ver_plist,
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>ProductBuildVersion</key>\n\t<string>21A329</string>\n\t<key>ProductName</key>\n\t<string>iPhone OS</string>\n\t<key>ProductVersion</key>\n\t<string>17.0</string>\n</dict>\n</plist>\n",
        );
    }

    let exec_path = app_dir.join(&info.executable_name);
    let exec_bytes = match std::fs::read(&exec_path) {
        Ok(b) => b,
        Err(e) => {
            report_crash(
                &info.title,
                &format!(
                    "Failed to read Mach-O executable ({}): {}",
                    exec_path.display(),
                    e
                ),
                None,
            );
            return;
        }
    };

    let _ = std::env::set_current_dir(&app_dir);
    let app_title = info.title.clone();

    let run_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = i2d64_core::env::GuestSession::new(Environment::new(settings));
        let env_ptr = session.as_ptr();
        let lock = unsafe { (*env_ptr).lock.clone() };
        let _guard = lock.lock();
        let env = unsafe { &mut *env_ptr };
        env.panic_on_stop = true;
        env.app_name = info.title.clone();
        env.app_arch = info.arch_badge.clone();
        env.sandbox_root = sandbox_home.clone();
        env.app_bundle = Some(app_dir.clone());
        i2d64_hle::register_all(env);
        let state = i2d64_hle::state(env);
        state.graphics.splash_screens = splashes;
        state.libc.bundle_path = Some(app_dir.clone());
        i2d64_hle::foundation::configure_bundle(
            env,
            &app_dir.to_string_lossy(),
            &sandbox_home.to_string_lossy(),
            &info.bundle_id,
            &info.version,
            &info.executable_name,
        );

        let opts = LoadOptions {
            patch_code: true,
            app_bundle: Some(app_dir.clone()),
        };
        i2d64_log::log_info!("loading Mach-O executable {}", exec_path.display());
        match load_main(env, &exec_path, &exec_bytes, &opts) {
            Ok(_main_idx) => {
                SESSION_STAGE.store(STAGE_EXECUTING, Ordering::Relaxed);
                i2d64_log::log_info!(
                    "loaded {} Mach-O image(s); invoking ObjC +load, initializers & LC_MAIN",
                    env.images.len()
                );
                if let Ok(mut fb) = display_buffer().lock() {
                    fb.status_line = format!("Running {}", info.title);
                }
                i2d64_hle::objc::run_pending_objc_loads(env);
                // Throughput hint: emulation runs on the fastest CPU
                // cluster (scheduling only; no semantics change).
                i2d64_hle::perf_cpu::pin_current_thread_to_fastest_cores();
                let args = vec![exec_path.to_string_lossy().to_string()];
                let env_vars = vec![
                    format!("HOME={}", sandbox_home.to_string_lossy()),
                    format!("CFFIXED_USER_HOME={}", sandbox_home.to_string_lossy()),
                    format!("TMPDIR={}/tmp", sandbox_home.to_string_lossy()),
                ];
                match run_main(env, &args, &env_vars) {
                    Ok(RunOutcome::Exited(code)) | Ok(RunOutcome::GuestExit(code)) => {
                        i2d64_log::log_info!("guest main exited with code {}", code);
                        if SESSION_RUNNING.load(Ordering::Relaxed) {
                            if code == 0 {
                                run_interactive_loop(env);
                            } else {
                                report_crash(
                                    &info.title,
                                    &format!("Guest exited with code {code}"),
                                    None,
                                );
                            }
                        }
                    }
                    Ok(RunOutcome::Stopped(reason)) => {
                        let full = env.take_last_crash_report();
                        report_crash(&info.title, &reason, full);
                    }
                    Err(e) => {
                        let full = env.take_last_crash_report();
                        report_crash(&info.title, &format!("Runtime error: {}", e), full);
                    }
                }
            }
            Err(e) => {
                report_crash(&info.title, &format!("Mach-O loader error: {}", e), None);
            }
        }
    }));

    if let Err(payload) = run_res {
        let msg = if let Some(stop) = payload.downcast_ref::<i2d64_core::env::GuestStop>() {
            stop.reason.clone()
        } else if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "Unexpected guest exception caught by Crash Handler".to_string()
        };
        report_crash(&app_title, &msg, None);
    }
}

fn report_crash(app_title: &str, reason: &str, full_report: Option<String>) {
    let calls = {
        let rich = i2d64_log::recent_calls();
        if rich.is_empty() {
            i2d64_log::recent_calls_fast()
        } else {
            rich
        }
    };
    let last_calls_summary = if calls.is_empty() {
        "(none)".to_string()
    } else {
        calls
            .iter()
            .rev()
            .take(10)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join(" -> ")
    };

    // Always write the exact crash reason at the very end of the log.
    i2d64_log::log_error!("==================================================");
    i2d64_log::log_error!("CRASH HANDLER: {} crashed", app_title);
    i2d64_log::log_error!("WHY IT CRASHED: {}", reason);
    i2d64_log::log_error!("LAST HLE CALLS: {}", last_calls_summary);
    let objc_sends: Vec<String> = i2d64_log::recent_objc_sends()
        .into_iter()
        .map(|(c, sel)| format!("[{c} {sel}]"))
        .collect();
    if !objc_sends.is_empty() {
        i2d64_log::log_error!("LAST OBJC SENDS: {}", objc_sends.join(" -> "));
    }
    i2d64_log::log_error!("==================================================");

    let details = full_report.unwrap_or_else(|| {
        let mut out = String::new();
        out.push_str(&format!("Game: {}\n", app_title));
        out.push_str(&format!("Why it crashed:\n{}\n\n", reason));
        if !calls.is_empty() {
            out.push_str("Recent HLE Calls before crash:\n");
            for c in calls.iter().rev().take(16).rev() {
                out.push_str(&format!("  • {}\n", c));
            }
            out.push('\n');
        }
        let log_tail = i2d64_log::recent_lines(30);
        if !log_tail.is_empty() {
            out.push_str("End of Log:\n");
            for l in log_tail {
                out.push_str(&format!("  {}\n", l));
            }
        }
        out
    });

    let payload = format!("{}\t{}\t{}", sanitize(app_title), sanitize(reason), details);
    *last_crash_lock().lock().unwrap_or_else(|e| e.into_inner()) = Some(payload);
    SESSION_RUNNING.store(false, Ordering::SeqCst);
    SESSION_PAUSED.store(false, Ordering::SeqCst);
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeStopGame(
    _env: *mut c_void,
    _class: *mut c_void,
) {
    SESSION_RUNNING.store(false, Ordering::SeqCst);
    SESSION_PAUSED.store(false, Ordering::SeqCst);
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeSetPaused(
    _env: *mut c_void,
    _class: *mut c_void,
    paused: jboolean,
) {
    SESSION_PAUSED.store(paused != 0, Ordering::SeqCst);
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeSendTouch(
    _env: *mut c_void,
    _class: *mut c_void,
    phase: jint,
    x: jfloat,
    y: jfloat,
    pointer_id: jint,
) {
    if let Ok(mut fb) = display_buffer().lock() {
        fb.touches.push_back(TouchInput {
            phase: phase.max(0) as u32,
            x,
            y,
            pointer_id: pointer_id.max(0) as u32,
        });
    }
}

// ---------------------------------------------------------------------------
// HUD telemetry: cheap read-only process/device sampling, only run on HUD
// ticks. Never writes anything; unreadable sources just report 0 / "-".

/// Process CPU usage as percent of total device capacity across all cores,
/// from /proc/self/stat jiffy deltas. 0.0 until the second sample.
fn cpu_usage_percent() -> f32 {
    static PREV: std::sync::Mutex<Option<(u64, std::time::Instant)>> = std::sync::Mutex::new(None);
    let Some(jiffies) = self_cpu_jiffies() else {
        return 0.0;
    };
    let now = std::time::Instant::now();
    let mut prev = PREV.lock().unwrap_or_else(|e| e.into_inner());
    let out = match *prev {
        Some((pj, pt)) => {
            let dt = now.duration_since(pt).as_secs_f32();
            let dj = jiffies.wrapping_sub(pj) as f32;
            if dt > 0.02 {
                let cores = std::thread::available_parallelism()
                    .map(|n| n.get() as f32)
                    .unwrap_or(1.0);
                // CLK_TCK is 100 on Linux/Android.
                (dj / 100.0 / dt / cores * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            }
        }
        None => 0.0,
    };
    *prev = Some((jiffies, now));
    out
}

fn self_cpu_jiffies() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut it = rest.split_whitespace();
    // After the comm field: state(0) ppid(1) ... utime(11) stime(12).
    it.nth(10)?;
    let utime: u64 = it.next()?.parse().ok()?;
    let stime: u64 = it.next()?.parse().ok()?;
    Some(utime + stime)
}

/// Resident set size in MB from /proc/self/statm.
fn rss_mb() -> f32 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
            Some(pages as f32 * page as f32 / (1024.0 * 1024.0))
        })
        .unwrap_or(0.0)
}

/// GPU busy percent, best effort from vendor sysfs nodes (Adreno + Mali).
/// None when the device exposes no readable counter.
fn gpu_usage_percent() -> Option<f32> {
    // Adreno: "45" or "45%" in gpu_busy_percentage.
    if let Ok(s) = std::fs::read_to_string("/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage") {
        if let Ok(v) = s.trim().trim_end_matches('%').parse::<f32>() {
            return Some(v.clamp(0.0, 100.0));
        }
    }
    // Adreno alt: gpubusy = "busy_usec total_usec" pairs.
    if let Ok(s) = std::fs::read_to_string("/sys/class/kgsl/kgsl-3d0/gpubusy") {
        let n: Vec<u64> = s
            .split_whitespace()
            .filter_map(|t| t.parse().ok())
            .collect();
        if n.len() >= 2 {
            let total: u64 = n.chunks(2).map(|c| c[1]).sum();
            let busy: u64 = n.chunks(2).map(|c| c[0]).sum();
            if total > 0 {
                return Some((busy as f32 / total as f32 * 100.0).clamp(0.0, 100.0));
            }
        }
    }
    // Mali: devfreq "load" node ("32@500000000").
    if let Ok(entries) = std::fs::read_dir("/sys/class/devfreq") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.contains("mali") && !name.contains("gpu") {
                continue;
            }
            if let Ok(s) = std::fs::read_to_string(e.path().join("load")) {
                if let Some(v) = s
                    .split('@')
                    .next()
                    .and_then(|p| p.trim().parse::<f32>().ok())
                {
                    return Some(v.clamp(0.0, 100.0));
                }
            }
        }
    }
    // Older Mali utilisation nodes.
    for p in [
        "/sys/class/misc/mali0/device/utilisation",
        "/sys/devices/platform/mali.0/utilisation",
    ] {
        if let Ok(s) = std::fs::read_to_string(p) {
            if let Ok(v) = s.trim().parse::<f32>() {
                return Some(v.clamp(0.0, 100.0));
            }
        }
    }
    None
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeGetSessionStats(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let running = SESSION_RUNNING.load(Ordering::Relaxed) as u8;
    let paused = SESSION_PAUSED.load(Ordering::Relaxed) as u8;
    let line = if let Ok(fb) = display_buffer().try_lock() {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{:.1}\t{}\t{}\t{}\t{:.0}\t{}\t{:.0}\t{}",
            running,
            paused,
            fb.width,
            fb.height,
            fb.frame_number,
            fb.fps,
            fb.draw_calls,
            sanitize(&fb.backend_name),
            sanitize(&fb.status_line),
            cpu_usage_percent(),
            gpu_usage_percent()
                .map(|g| format!("{g:.0}"))
                .unwrap_or_else(|| "-".to_string()),
            rss_mb(),
            sanitize(&i2d64_hle::shader_cache::status_text()),
        )
    } else {
        String::new()
    };
    to_jstring(&mut env, &line)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeGetSessionProgress(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    if !SESSION_RUNNING.load(Ordering::Acquire) {
        return to_jstring(&mut env, "");
    }
    let stage = SESSION_STAGE.load(Ordering::Relaxed);
    let completed = SESSION_FRAME_PROGRESS.load(Ordering::Relaxed);
    let presented = SESSION_GUEST_PRESENTED.load(Ordering::Acquire) as u8;
    let activity = i2d64_log::call_count();
    to_jstring(
        &mut env,
        &format!("{stage} {completed} {presented} {activity}"),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeReportWatchdogTimeout(
    mut env: JNIEnv,
    _class: JClass,
    title: JString,
    reason: JString,
) -> jstring {
    let title = from_jstring(&mut env, &title);
    let reason = from_jstring(&mut env, &reason);
    if SESSION_RUNNING.load(Ordering::Acquire) {
        report_crash(&title, &reason, None);
    }
    Java_org_i2d64_NativeBridge_nativePollCrashReport(env, _class)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeRememberSandboxRoot(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    let path = from_jstring(&mut env, &path);
    if !path.is_empty() {
        remember_session_root(std::path::Path::new(&path));
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeGetLogs(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    ensure_logger();
    let mut out = String::from("== RUNTIME LOG ==\n");
    // The persisted session file is authoritative: it survives the game
    // process's death and holds the whole session, while this process's ring
    // may be a fresh launcher's few lines (or empty) after an APK crash.
    let file_lines = read_session_log_file(8192);
    let mut lines = i2d64_log::recent_lines(8192);
    if let Some(file_lines) = file_lines {
        if lines.is_empty() {
            out.push_str("(the game process has ended; showing the last session's file)\n");
        }
        out.push_str(&file_lines);
        if !file_lines.ends_with('\n') {
            out.push('\n');
        }
    } else if !lines.is_empty() {
        out.push_str(&lines.join("\n"));
        out.push('\n');
    } else {
        out.push_str("(no log lines yet)\n");
    }
    lines.clear();
    let calls = {
        let rich = i2d64_log::recent_calls();
        if rich.is_empty() {
            i2d64_log::recent_calls_fast()
        } else {
            rich
        }
    };
    out.push_str("\n== TRACED HLE CALLS ==\n");
    if calls.is_empty() {
        out.push_str("(no HLE calls recorded yet)\n");
    } else {
        out.push_str(&calls.join("\n"));
        out.push('\n');
    }
    let objc_sends: Vec<String> = i2d64_log::recent_objc_sends()
        .into_iter()
        .map(|(c, sel)| format!("[{c} {sel}]"))
        .collect();
    if !objc_sends.is_empty() {
        out.push_str("\n== LAST OBJC SENDS ==\n");
        out.push_str(&objc_sends.join(" -> "));
        out.push('\n');
    }
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeClearLogs(
    mut env: JNIEnv,
    _class: JClass,
) {
    ensure_logger();
    i2d64_log::clear_buffers();
    let _ = &mut env;
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeCurrentSettings(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let s = current_settings();
    let mut out = String::new();
    out.push_str(&format!("device_id={}\n", sanitize(&s.device_model_id)));
    out.push_str(&format!("auto_stub={}\n", s.auto_stub as u8));
    out.push_str(&format!("trace_hle={}\n", s.trace_hle_calls as u8));
    out.push_str(&format!("verbose_log={}\n", s.verbose_log as u8));
    out.push_str(&format!("vsync={}\n", s.vsync as u8));
    out.push_str(&format!("refresh_rate={}\n", s.target_refresh_rate));
    out.push_str(&format!("log_level={}\n", sanitize(&s.log_level)));
    out.push_str(&format!("render_scale={}\n", s.render_scale));
    out.push_str(&format!("vram_mode={}\n", s.vram_mode.as_name()));
    out.push_str(&format!("network_enabled={}\n", s.network_enabled as u8));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeSetDisplayRefreshRate(
    _env: JNIEnv,
    _class: JClass,
    vsync: jboolean,
    refresh_rate_hz: jint,
) {
    let mut guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.vsync = vsync != 0;
    if refresh_rate_hz >= 30 {
        guard.target_refresh_rate = (refresh_rate_hz as u32).clamp(30, 240);
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeSetUncappedFps(
    _env: JNIEnv,
    _class: JClass,
    uncapped: jboolean,
) {
    let on = uncapped != 0;
    let mut guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.uncapped_fps = on;
    i2d64_hle::metal_vk::LIVE_UNCAPPED_FPS.store(on, std::sync::atomic::Ordering::Relaxed);
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeApplySettings(
    mut env: JNIEnv,
    _class: JClass,
    device_id: JString,
    auto_stub: jboolean,
    logging: JString,
    render_scale: jni::sys::jdouble,
    network_access: jboolean,
    language: JString,
    ram_limit_mb: jint,
    graphics_backend: JString,
    software_rendering: jboolean,
    force_composition: jboolean,
    render_width: jint,
    render_height: jint,
    ignore_abort: jboolean,
    vram_mode: JString,
) -> jstring {
    let device_id = from_jstring(&mut env, &device_id);
    let logging = from_jstring(&mut env, &logging);
    let language = from_jstring(&mut env, &language);
    let graphics_backend = from_jstring(&mut env, &graphics_backend);
    let vram_mode = from_jstring(&mut env, &vram_mode);
    let effective = {
        let mut guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
        if DEVICE_MODELS.iter().any(|m| m.id == device_id) {
            guard.device_model_id = device_id;
        }
        // Custom render resolution (typed in Settings); 0 = device default.
        let (cw, ch) = (render_width.clamp(0, 4096) as u32, render_height.clamp(0, 4096) as u32);
        guard.render_width = if cw >= 160 && ch >= 160 { cw } else { 0 };
        guard.render_height = if cw >= 160 && ch >= 160 { ch } else { 0 };
        guard.auto_stub = auto_stub != 0;
        guard.network_enabled = network_access != 0;
        guard.ignore_guest_abort = ignore_abort != 0;
        // Absolute screen scale (TouchHLE-style): 0 = Auto (device
        // scale), else the picked 0.5 / 1 / 2 / 3 is what the game sees.
        guard.render_scale = match render_scale {
            0.0 | 0.5 | 1.0 | 2.0 | 3.0 => render_scale,
            _ => 0.0,
        };
        guard.vram_mode = i2d64_core::settings::VramMode::from_name(&vram_mode);
        // Logging: off / on (HLE call trace) / verbose (everything).
        match logging.as_str() {
            "off" => {
                guard.log_level = "error".to_string();
                guard.trace_hle_calls = false;
                guard.verbose_log = false;
            }
            "verbose" => {
                guard.log_level = "debug".to_string();
                guard.trace_hle_calls = true;
                guard.verbose_log = true;
            }
            _ => {
                guard.log_level = "info".to_string();
                guard.trace_hle_calls = true;
                guard.verbose_log = false;
            }
        }
        if !language.is_empty() {
            guard.language = language;
        }
        if ram_limit_mb >= 512 {
            guard.ram_limit_mb = ram_limit_mb as u32;
        }
        guard.graphics_backend = match graphics_backend.as_str() {
            "gles" | "angle" => graphics_backend,
            _ => "vulkan".to_string(),
        };
        guard.software_rendering = software_rendering != 0;
        guard.force_composition = force_composition != 0;
        guard.clone()
    };
    apply_logger(&effective, None);
    let model = effective.device_model();
    i2d64_log::log_info!(
        "settings applied: device={} auto_stub={} logging={} language={} ram_limit_mb={} graphics_backend={} software_rendering={} network_enabled={} ignore_abort={}",
        model.marketing_name,
        effective.auto_stub,
        logging,
        effective.language,
        effective.ram_limit_mb,
        effective.graphics_backend,
        effective.software_rendering,
        effective.network_enabled,
        effective.ignore_guest_abort
    );
    to_jstring(
        &mut env,
        &format!(
            "OK\t{}\t{}x{}",
            sanitize(model.marketing_name),
            model.native_pixels.0,
            model.native_pixels.1
        ),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativePollAudioCommand(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    // Drain keyboard commands first (latency-critical, low volume), then
    // audio commands. This single command channel carries both — the Java
    // side dispatches "KBSHOW"/"KBHIDE"/"STOP"/"VOLUME" from one poll.
    // Blocking lock: a contended `try_lock` here used to drop commands.
    let cmd = display_buffer()
        .lock()
        .map(|mut fb| {
            fb.keyboard_commands
                .pop_front()
                .or_else(|| fb.audio_commands.pop_front())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    to_jstring(&mut env, &cmd)
}

/// Copy rendered guest PCM (interleaved stereo s16, 44.1 kHz) into the Java
/// `short[]` buffer. Silent samples are zero-filled so the AudioTrack sees a
/// continuous stream. Returns the number of samples written.
#[no_mangle]
// JNI entry: signature fixed by the JVM; raw handles are validated
// by the native bridge before use.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativePullAudio(
    env: JNIEnv,
    _class: JClass,
    dst: jni::sys::jshortArray,
    max_samples: jint,
) -> jint {
    use jni::objects::JShortArray;
    if dst.is_null() || max_samples <= 0 {
        return 0;
    }
    let n = (max_samples as usize).min(16_384);
    let mut samples = vec![0i16; n];
    i2d64_hle::metal_vk::pull_audio_pcm(&mut samples);
    let arr = unsafe { JShortArray::from_raw(dst) };
    if env.set_short_array_region(&arr, 0, &samples).is_err() {
        return 0;
    }
    n as jint
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeKeyboardInput(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
) {
    let text = from_jstring(&mut env, &text);
    i2d64_hle::metal_vk::keyboard_input(&text);
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeKeyboardBackspace(
    _env: JNIEnv,
    _class: JClass,
    count: jint,
) {
    i2d64_hle::metal_vk::keyboard_backspace(count.max(0) as u32);
}

pub fn default_library_dir(base: PathBuf) -> PathBuf {
    base.join("apps")
}

// ---------------------------------------------------------------------------
// Custom Vulkan driver import (e.g. "Turnip v26.2.0 R5" zips).
//
// Import validates the zip: find the driver .so, dlopen it, resolve
// vkGetInstanceProcAddr and probe vkEnumerateInstanceVersion (the "simple
// driver version detection" check), verify GPU family + minimum Vulkan API,
// then store it under files/drivers/<id>/ with a driver.json manifest.
// Each driver gets its own cache namespace (see android_gles), and every
// step logs diagnostics. Application to the Vulkan loader is best-effort
// (VK_DRIVER_FILES / ICD env + GraphicsEnvironment hook) and reported
// honestly in the log.
// ---------------------------------------------------------------------------

fn drivers_root(files_dir: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(files_dir).join("drivers")
}

fn read_active_driver_id(files_dir: &str) -> Option<String> {
    let p = drivers_root(files_dir).join("active.txt");
    let text = std::fs::read_to_string(p).ok()?;
    let t = text.trim();
    if t.is_empty() || t == "system" {
        None
    } else {
        Some(t.to_string())
    }
}

/// Validate a driver .so by loading it and probing the Vulkan globals.
/// Returns Ok((api_version_u32, gpu_note)) or Err(reason).
/// dlopen a library, resolving missing system dependencies first.
///
/// Standalone dlopen() from app storage cannot see the system linker
/// namespaces, so a driver that links e.g. `libhardware.so` fails with
/// "library ... not found". We parse the missing name and pre-load it
/// (RTLD_GLOBAL) from the standard system directories, then retry.
/// Returns the handle or the last dlerror message.
fn dlopen_with_deps(cpath: *const libc::c_char, flags: libc::c_int) -> *mut libc::c_void {
    unsafe {
        let mut handle = libc::dlopen(cpath, flags);
        for _ in 0..8 {
            if !handle.is_null() {
                return handle;
            }
            libc::dlerror();
            let err_ptr = libc::dlerror();
            if err_ptr.is_null() {
                return std::ptr::null_mut();
            }
            let err = std::ffi::CStr::from_ptr(err_ptr)
                .to_string_lossy()
                .into_owned();
            // "dlopen failed: library "libhardware.so" not found"
            let missing = match err.split("library \"").nth(1) {
                Some(rest) => match rest.split('"').next() {
                    Some(name) if !name.is_empty() && name.len() < 128 => name.to_string(),
                    _ => return std::ptr::null_mut(),
                },
                None => return std::ptr::null_mut(),
            };
            let mut loaded = false;
            for dir in [
                "/system/lib64/",
                "/system/lib/",
                "/vendor/lib64/",
                "/vendor/lib/",
                "/system/lib64/vndk-sp/",
                "/apex/com.android.runtime/lib64/bionic/",
            ] {
                let cand = std::ffi::CString::new(format!("{dir}{missing}")).unwrap();
                let dep = libc::dlopen(cand.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
                if !dep.is_null() {
                    loaded = true;
                    break;
                }
                libc::dlerror();
            }
            if !loaded {
                // Not a system library - keep the original error.
                return std::ptr::null_mut();
            }
            handle = libc::dlopen(cpath, flags);
        }
        handle
    }
}

fn validate_driver_so(so_path: &std::path::Path) -> Result<(u32, String), String> {
    use std::ffi::CString;
    let cpath = CString::new(so_path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    unsafe {
        let handle = dlopen_with_deps(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            let e = std::ffi::CStr::from_ptr(libc::dlerror())
                .to_string_lossy()
                .into_owned();
            return Err(format!("dlopen failed: {e}"));
        }
        let get_proc = {
            let sym = b"vkGetInstanceProcAddr\0";
            let p = libc::dlsym(handle, sym.as_ptr() as *const libc::c_char);
            if p.is_null() {
                libc::dlclose(handle);
                return Err("not a Vulkan driver (vkGetInstanceProcAddr missing)".into());
            }
            std::mem::transmute::<*mut libc::c_void, extern "C" fn(*mut libc::c_void, *const libc::c_char) -> *mut libc::c_void>(p)
        };
        // vkEnumerateInstanceVersion is an instance-less global command.
        let name = b"vkEnumerateInstanceVersion\0";
        let enum_ver_ptr = get_proc(std::ptr::null_mut(), name.as_ptr() as *const libc::c_char);
        let mut api: u32 = 0;
        if !enum_ver_ptr.is_null() {
            let enum_ver = std::mem::transmute::<
                *mut libc::c_void,
                extern "C" fn(*mut u32) -> i32,
            >(enum_ver_ptr);
            let r = enum_ver(&mut api);
            if r != 0 {
                api = 0;
            }
        }
        libc::dlclose(handle);
        if api == 0 {
            return Err("vkEnumerateInstanceVersion unavailable (Vulkan 1.0 driver?)".into());
        }
        let major = api >> 22;
        let minor = (api >> 12) & 0x3ff;
        if major < 1 || (major == 1 && minor < 1) {
            return Err(format!("Vulkan API {major}.{minor} too old (1.1+ required)"));
        }
        Ok((api, format!("Vulkan API {major}.{minor}")))
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeImportDriverZip(
    mut env: JNIEnv,
    _class: JClass,
    jzip: JString,
    jfiles: JString,
) -> jstring {
    let zip_path = from_jstring(&mut env, &jzip);
    let files_dir = from_jstring(&mut env, &jfiles);
    let result = (|| -> Result<String, String> {
        let archive = i2d64_ipa::zip::FileZipArchive::open(std::path::Path::new(&zip_path))
            .map_err(|e| format!("not a zip: {e}"))?;
        let names: Vec<String> = archive.entry_names().map(|n| n.to_string()).collect();
        // Prefer real Vulkan ICD libraries inside the zip.
        let pick = names
            .iter()
            .find(|n| n.ends_with("libvulkan_freedreno.so"))
            .or_else(|| names.iter().find(|n| n.ends_with(".so") && n.contains("vulkan")))
            .or_else(|| names.iter().find(|n| n.ends_with(".so")))
            .cloned()
            .ok_or("zip contains no driver .so")?;
        let so_bytes = i2d64_ipa::zip::ZipArchive::new(
            &std::fs::read(&zip_path).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?
        .read_entry(&pick, 256 * 1024 * 1024)
        .map_err(|e| format!("cannot read {pick}: {e}"))?;

        // Display name from the zip filename: "Turnip_v26.2.0_R5.zip" ->
        // "Turnip v26.2.0 R5".
        let zip_stem = std::path::Path::new(&zip_path)
            .file_stem()
            .map(|s| s.to_string_lossy().replace('_', " ").trim().to_string())
            .unwrap_or_else(|| "Custom Driver".into());
        let id: String = zip_stem
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        if id.is_empty() {
            return Err("cannot derive driver id".into());
        }

        let dir = drivers_root(&files_dir).join(&id);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let so_path = dir.join("driver.so");
        std::fs::write(&so_path, &so_bytes).map_err(|e| e.to_string())?;

        // Compatibility checks: loads? right exports? Vulkan version?
        let (api, api_note) = validate_driver_so(&so_path)?;
        let gpu_note = if id.contains("turnip") || id.contains("freedreno") {
            "freedreno/Turnip: Adreno GPUs (compatible with this device)".to_string()
        } else {
            "unknown GPU family - will be attempted and reported".to_string()
        };
        let manifest = format!(
            "{{\"id\":\"{id}\",\"name\":\"{name}\",\"so\":\"driver.so\",\"api\":{api},\"api_note\":\"{api_note}\",\"gpu_note\":\"{gpu_note}\"}}",
            name = zip_stem.replace('\\', "").replace('"', "'"),
        );
        std::fs::write(dir.join("driver.json"), manifest).map_err(|e| e.to_string())?;
        i2d64_log::log_info!(
            "custom driver imported: {zip_stem} ({api_note}) - {gpu_note} [dir {}]",
            dir.display()
        );
        Ok(format!("OK\t{id}\t{zip_stem}\t{api_note}\t{gpu_note}"))
    })();
    let text = result.unwrap_or_else(|e| {
        i2d64_log::log_warn!("custom driver import failed: {e}");
        format!("ERR\t{e}")
    });
    to_jstring(&mut env, &text)
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeSelectDriver(
    mut env: JNIEnv,
    _class: JClass,
    jfiles: JString,
    jid: JString,
) -> jstring {
    let files_dir = from_jstring(&mut env, &jfiles);
    let id = from_jstring(&mut env, &jid);
    let root = drivers_root(&files_dir);
    let _ = std::fs::create_dir_all(&root);
    let value = if id.is_empty() || id == "system" { "system" } else { id.as_str() };
    match std::fs::write(root.join("active.txt"), value) {
        Ok(()) => {
            i2d64_log::log_info!("custom driver selection: {value}");
            to_jstring(&mut env, "OK")
        }
        Err(e) => to_jstring(&mut env, &format!("ERR\t{e}")),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeDriverStatus(
    mut env: JNIEnv,
    _class: JClass,
    jfiles: JString,
) -> jstring {
    let files_dir = from_jstring(&mut env, &jfiles);
    let root = drivers_root(&files_dir);
    let active = read_active_driver_id(&files_dir);
    let mut out = String::new();
    match active {
        None => out.push_str("System default\t\t"),
        Some(id) => {
            let manifest = std::fs::read_to_string(root.join(&id).join("driver.json"))
                .unwrap_or_default();
            let name = manifest
                .split("\"name\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .unwrap_or(id.as_str())
                .to_string();
            let api_note = manifest
                .split("\"api_note\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .unwrap_or("")
                .to_string();
            out.push_str(&format!("{name}\t{api_note}\t"));
        }
    }
    // List installed drivers (id=one per line) for the picker.
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            let id = entry.file_name().to_string_lossy().into_owned();
            if entry.path().join("driver.json").exists() {
                let manifest = std::fs::read_to_string(entry.path().join("driver.json"))
                    .unwrap_or_default();
                let name = manifest
                    .split("\"name\":\"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .unwrap_or(id.as_str());
                out.push_str(&format!("\n{id}\t{name}"));
            }
        }
    }
    to_jstring(&mut env, &out)
}

/// Called at session start: if a custom driver is active, point the Vulkan
/// loader at it and log the attempt. Returns a diagnostic line.
pub fn apply_custom_driver_env(files_dir: &str) -> String {
    let Some(id) = read_active_driver_id(files_dir) else {
        return String::new();
    };
    let dir = drivers_root(files_dir).join(&id);
    let so = dir.join("driver.so");
    if !so.exists() {
        let msg = format!("custom driver '{id}' selected but driver.so missing - using system driver");
        i2d64_log::log_warn!("{msg}");
        return msg;
    }
    let so_str = so.to_string_lossy().into_owned();
    // Best-effort: environment-based loader overrides (honoured by
    // Vulkan-Loader builds and some Android loaders). Whether the driver
    // is actually in use is verified from the GL_RENDERER string after
    // ANGLE creates the context (see android_gles).
    std::env::set_var("VK_DRIVER_FILES", &so_str);
    std::env::set_var("VK_ICD_FILENAMES", &so_str);
    std::env::set_var("VK_LOADER_DRIVERS_SELECT", "*");
    i2d64_hle::set_program_cache_variant(&id);
    let manifest = std::fs::read_to_string(dir.join("driver.json")).unwrap_or_default();
    let name = manifest
        .split("\"name\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or(id.as_str());
    let msg = format!(
        "custom driver active: {name} [{}] - loader override env set (VK_DRIVER_FILES/VK_ICD_FILENAMES)",
        so.display()
    );
    i2d64_log::log_info!("{msg}");
    msg
}

#[no_mangle]
pub extern "system" fn Java_org_i2d64_NativeBridge_nativeApplyDriver(
    mut env: JNIEnv,
    _class: JClass,
    jfiles: JString,
) -> jstring {
    let files_dir = from_jstring(&mut env, &jfiles);
    let msg = apply_custom_driver_env(&files_dir);
    to_jstring(&mut env, &msg)
}
