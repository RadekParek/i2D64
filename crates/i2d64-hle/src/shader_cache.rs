// The cache pipeline (keying, blob encode/decode, disk paths) runs on
// android builds and is pinned by host tests; on host lib builds the
// entry points are only reached from android-gated code.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]
//! Persistent GLES program-binary cache ("compile once, launch fast").
//!
//! MC links its GLSL materials as worlds load; through ANGLE that is
//! GLSL -> SPIR-V -> driver pipeline work and it dominates loading
//! screens. This module records the shader sources each program links
//! from, hashes them plus the attrib bindings and driver identity into a
//! cache key, and stores the driver's own program binary under
//! `{sandbox}/shadercache/`. On later launches the same program is
//! rebuilt with `glProgramBinary` (a fast deserialize) instead of a full
//! compile+link, and a warm-up pass when the GL context first becomes
//! current validates every stored binary while the UI shows progress.
//!
//! Every cache path is best-effort: a missing, stale, or unreadable entry
//! falls back to the real compile+link, so deleting `shadercache/` (or a
//! driver update invalidating it) only costs the original compile time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

#[cfg(target_os = "android")]
use i2d64_core::abi::{HostFn, Regs};
#[cfg(target_os = "android")]
use i2d64_core::env::Environment;
#[cfg(target_os = "android")]
use i2d64_log::log_info;

#[cfg(target_os = "android")]
use crate::android_gles::{current, driver, gl_lib_handle, software};

// On-disk cache format + GL constants: exercised by the android path;
// kept (not stripped) on host builds so the format stays in one place.
const BLOB_MAGIC: &[u8; 4] = b"i2S1";
const BLOB_VERSION: u32 = 1;
#[cfg(target_os = "android")]
const MAX_SHADER_BYTES: usize = 1 << 20;
const MAX_BINARY_BYTES: usize = 64 << 20;

const GL_LINK_STATUS: u32 = 0x8b82;
const GL_PROGRAM_BINARY_LENGTH: u32 = 0x8741;

// Progress phases for the launch-time UI.
const PHASE_IDLE: u8 = 0;
const PHASE_WARMING: u8 = 1;
const PHASE_WARMED: u8 = 2;

// -----------------------------------------------------------------------
// Pure helpers (unit-tested): hashing and the on-disk blob format.
// -----------------------------------------------------------------------

fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Deterministic key over the link inputs: driver identity, each attached
/// shader (type + source, order-insensitive), and each explicit attrib
/// binding (index + name, order-insensitive).
pub(crate) fn cache_key(
    shaders: &mut [(u32, Vec<u8>)],
    attribs: &mut [(u32, String)],
    driver_tag: &str,
) -> u64 {
    shaders.sort();
    attribs.sort();
    let mut h = fnv1a(driver_tag.as_bytes(), 0xcbf2_9ce4_8422_2325);
    h = fnv1a(&[0xff], h);
    for (ty, src) in shaders.iter() {
        h = fnv1a(&ty.to_le_bytes(), h);
        h = fnv1a(&(src.len() as u64).to_le_bytes(), h);
        h = fnv1a(src, h);
    }
    h = fnv1a(&[0xfe], h);
    for (idx, name) in attribs.iter() {
        h = fnv1a(&idx.to_le_bytes(), h);
        h = fnv1a(name.as_bytes(), h);
        h = fnv1a(&[0], h);
    }
    h
}

/// `magic | version | key | driver_tag | binary_format | payload`.
pub(crate) fn encode_blob(
    key: u64,
    driver_tag: &str,
    binary_format: u32,
    payload: &[u8],
) -> Vec<u8> {
    let tag = driver_tag.as_bytes();
    let mut out = Vec::with_capacity(32 + tag.len() + payload.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&BLOB_VERSION.to_le_bytes());
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&(tag.len() as u16).to_le_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&binary_format.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn decode_blob(bytes: &[u8]) -> Option<(u64, String, u32, Vec<u8>)> {
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let end = at.checked_add(n)?;
        if end > bytes.len() {
            return None;
        }
        let s = &bytes[*at..end];
        *at = end;
        Some(s)
    };
    if take(&mut at, 4)? != BLOB_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
    if version != BLOB_VERSION {
        return None;
    }
    let key = u64::from_le_bytes(take(&mut at, 8)?.try_into().ok()?);
    let tag_len = u16::from_le_bytes(take(&mut at, 2)?.try_into().ok()?) as usize;
    let tag = String::from_utf8(take(&mut at, tag_len)?.to_vec()).ok()?;
    let binary_format = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
    let payload_len = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
    if payload_len > MAX_BINARY_BYTES {
        return None;
    }
    let payload = take(&mut at, payload_len)?.to_vec();
    Some((key, tag, binary_format, payload))
}

fn blob_path(root: &Path, key: u64) -> PathBuf {
    root.join(format!("{key:016x}.bin"))
}

// -----------------------------------------------------------------------
// Session state: recorded sources, cache root, progress counters.
// -----------------------------------------------------------------------

struct ShaderRec {
    ty: u32,
    source: Vec<u8>,
}

#[derive(Default)]
struct ProgramRec {
    shaders: Vec<u32>,
    attribs: Vec<(u32, String)>,
}

#[derive(Default)]
struct Session {
    root: Option<PathBuf>,
    driver_tag: Option<String>,
    shaders: HashMap<u32, ShaderRec>,
    programs: HashMap<u32, ProgramRec>,
    last_built: Option<Instant>,
}

fn session() -> &'static Mutex<Session> {
    static SESSION: OnceLock<Mutex<Session>> = OnceLock::new();
    SESSION.get_or_init(|| Mutex::new(Session::default()))
}

static WARM_STARTED: AtomicBool = AtomicBool::new(false);
static PHASE: AtomicU8 = AtomicU8::new(PHASE_IDLE);
static WARM_CUR: AtomicU32 = AtomicU32::new(0);
static WARM_TOTAL: AtomicU32 = AtomicU32::new(0);
static BUILT: AtomicU32 = AtomicU32::new(0);

/// Point the cache at `{sandbox}/shadercache` for a new session.
pub fn set_root(sandbox: &Path) {
    if sandbox.as_os_str().is_empty() {
        return;
    }
    if let Ok(mut s) = session().lock() {
        s.root = Some(sandbox.join("shadercache"));
        s.driver_tag = None;
        s.shaders.clear();
        s.programs.clear();
        s.last_built = None;
    }
    WARM_STARTED.store(false, Ordering::Relaxed);
    PHASE.store(PHASE_IDLE, Ordering::Relaxed);
    WARM_CUR.store(0, Ordering::Relaxed);
    WARM_TOTAL.store(0, Ordering::Relaxed);
    BUILT.store(0, Ordering::Relaxed);
}

#[cfg(target_os = "android")]
fn driver_tag() -> String {
    let mut s = session().lock().expect("shader cache poisoned");
    if s.driver_tag.is_none() {
        // SAFETY: called with the GL context current on this thread.
        let tag = unsafe {
            let version = driver::glGetString(0x1f02);
            let renderer = driver::glGetString(0x1f01);
            format!(
                "{}|{}",
                crate::android_gles::cstr(version),
                crate::android_gles::cstr(renderer)
            )
        };
        s.driver_tag = Some(tag);
    }
    s.driver_tag.clone().unwrap_or_default()
}

/// Short status string for the Java launch overlay, e.g.
/// `Precompiling shaders 12/43` or `Compiling shaders (27 cached)`.
pub fn status_text() -> String {
    match PHASE.load(Ordering::Relaxed) {
        PHASE_WARMING => format!(
            "Precompiling shaders {}/{}",
            WARM_CUR.load(Ordering::Relaxed),
            WARM_TOTAL.load(Ordering::Relaxed)
        ),
        _ => {
            let built = BUILT.load(Ordering::Relaxed);
            let recent = session()
                .lock()
                .ok()
                .and_then(|s| s.last_built.map(|t| t.elapsed().as_secs() < 5))
                .unwrap_or(false);
            if built > 0 && recent {
                format!("Compiling shaders ({built} cached)")
            } else {
                String::new()
            }
        }
    }
}

// -----------------------------------------------------------------------
// Optional program-binary entry points (present on any ES3 driver).
// Missing symbols simply disable caching; nothing else changes.
// -----------------------------------------------------------------------

type GetProgramBinaryFn = unsafe extern "C" fn(u32, i32, *mut i32, *mut u32, *mut std::ffi::c_void);
type ProgramBinaryFn = unsafe extern "C" fn(u32, u32, *const std::ffi::c_void, i32);

#[cfg(target_os = "android")]
struct ProgBinApi {
    get_program_binary: GetProgramBinaryFn,
    program_binary: ProgramBinaryFn,
}

#[cfg(target_os = "android")]
fn prog_bin_api() -> Option<&'static ProgBinApi> {
    static API: OnceLock<Option<ProgBinApi>> = OnceLock::new();
    API.get_or_init(|| {
        let lib = gl_lib_handle();
        if lib.is_null() {
            return None;
        }
        // SAFETY: the driver library stays loaded for the process
        // lifetime; transmuted signatures match the GLES3 spec.
        unsafe {
            let get =
                crate::android_gles::dlsym_fn::<GetProgramBinaryFn>(lib, b"glGetProgramBinary\0")?;
            let set =
                crate::android_gles::dlsym_fn::<ProgramBinaryFn>(lib, b"glProgramBinary\0")?;
            Some(ProgBinApi {
                get_program_binary: get,
                program_binary: set,
            })
        }
    })
    .as_ref()
}

// -----------------------------------------------------------------------
// HLE handlers: record link inputs, replay or build the binary cache.
// -----------------------------------------------------------------------

#[cfg(target_os = "android")]
fn record_shader_source(shader: u32, count: i32, strings: *const *const u8, length: *const i32) {
    if count <= 0 || strings.is_null() {
        return;
    }
    let mut source = Vec::new();
    // SAFETY: pointers come from the guest's own glShaderSource call and
    // address this process's mapped memory (same contract as the driver
    // call below). Reads are bounded.
    unsafe {
        for i in 0..count as usize {
            let p = *strings.add(i);
            if p.is_null() {
                continue;
            }
            let len = if length.is_null() {
                let mut n = 0usize;
                while n < MAX_SHADER_BYTES && *p.add(n) != 0 {
                    n += 1;
                }
                n
            } else {
                (*length.add(i)).max(0) as usize
            };
            let len = len.min(MAX_SHADER_BYTES.saturating_sub(source.len()));
            source.extend_from_slice(std::slice::from_raw_parts(p, len));
            if source.len() >= MAX_SHADER_BYTES {
                break;
            }
        }
    }
    if let Ok(mut s) = session().lock() {
        let ty = s.shaders.get(&shader).map(|r| r.ty).unwrap_or(0);
        s.shaders.insert(shader, ShaderRec { ty, source });
    }
}

#[cfg(target_os = "android")]
fn s_glCreateShader(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glCreateShader", env, regs);
        return;
    };
    let shader_type = regs.arg_int(0) as u32;
    // SAFETY: the context is current on this thread.
    let shader = unsafe { driver::glCreateShader(shader_type) };
    if shader != 0 {
        if let Ok(mut s) = session().lock() {
            s.shaders.insert(
                shader,
                ShaderRec {
                    ty: shader_type,
                    source: Vec::new(),
                },
            );
        }
    }
    regs.set_ret_int(u64::from(shader));
}

#[cfg(target_os = "android")]
fn s_glShaderSource(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glShaderSource", env, regs);
        return;
    };
    let shader = regs.arg_int(0) as u32;
    let count = regs.arg_int(1) as i32;
    let strings = regs.arg_int(2) as *const *const u8;
    let length = regs.arg_int(3) as *const i32;
    record_shader_source(shader, count, strings, length);
    // SAFETY: the context is current and the guest passed these pointers
    // for the driver to read.
    unsafe {
        driver::glShaderSource(shader, count, strings, length);
    }
}

#[cfg(target_os = "android")]
fn s_glAttachShader(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glAttachShader", env, regs);
        return;
    };
    let program = regs.arg_int(0) as u32;
    let shader = regs.arg_int(1) as u32;
    if let Ok(mut s) = session().lock() {
        let rec = s.programs.entry(program).or_default();
        if !rec.shaders.contains(&shader) {
            rec.shaders.push(shader);
        }
    }
    // SAFETY: the context is current on this thread.
    unsafe {
        driver::glAttachShader(program, shader);
    }
}

#[cfg(target_os = "android")]
fn s_glBindAttribLocation(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glBindAttribLocation", env, regs);
        return;
    };
    let program = regs.arg_int(0) as u32;
    let index = regs.arg_int(1) as u32;
    let name_ptr = regs.arg_int(2) as *const u8;
    // SAFETY: the name pointer comes from the guest's own call and
    // addresses mapped memory (same contract as the driver call).
    let name = unsafe { crate::android_gles::cstr(name_ptr) };
    if let Ok(mut s) = session().lock() {
        let rec = s.programs.entry(program).or_default();
        rec.attribs.retain(|(i, _)| *i != index);
        rec.attribs.push((index, name));
    }
    // SAFETY: the context is current on this thread.
    unsafe {
        driver::glBindAttribLocation(program, index, name_ptr);
    }
}

#[cfg(target_os = "android")]
fn s_glDeleteShader(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glDeleteShader", env, regs);
        return;
    };
    let shader = regs.arg_int(0) as u32;
    if let Ok(mut s) = session().lock() {
        s.shaders.remove(&shader);
    }
    // SAFETY: the context is current on this thread.
    unsafe {
        driver::glDeleteShader(shader);
    }
}

#[cfg(target_os = "android")]
fn s_glDeleteProgram(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glDeleteProgram", env, regs);
        return;
    };
    let program = regs.arg_int(0) as u32;
    if let Ok(mut s) = session().lock() {
        s.programs.remove(&program);
    }
    // SAFETY: the context is current on this thread.
    unsafe {
        driver::glDeleteProgram(program);
    }
}

#[cfg(target_os = "android")]
fn link_inputs(program: u32, driver_tag: &str) -> Option<u64> {
    let mut s = session().lock().ok()?;
    let rec = s.programs.get(&program)?;
    let mut shaders = Vec::new();
    for sh in &rec.shaders {
        let r = s.shaders.get(sh)?;
        shaders.push((r.ty, r.source.clone()));
    }
    let mut attribs = rec.attribs.clone();
    drop(s);
    Some(cache_key(&mut shaders, &mut attribs, driver_tag))
}

#[cfg(target_os = "android")]
fn s_glLinkProgram(env: &mut Environment, regs: &mut Regs) {
    let Some(_) = current(env) else {
        software("glLinkProgram", env, regs);
        return;
    };
    let program = regs.arg_int(0) as u32;
    let tag = driver_tag();
    let key = if tag.is_empty() {
        None
    } else {
        link_inputs(program, &tag)
    };
    let root = session().lock().ok().and_then(|s| s.root.clone());
    let api = prog_bin_api();

    // 1. Replay a cached binary into the guest's program.
    let mut linked = false;
    if let (Some(key), Some(root), Some(api)) = (key, root.as_deref(), api) {
        let path = blob_path(root, key);
        if let Some((stored_key, stored_tag, format, payload)) = std::fs::read(&path)
            .ok()
            .and_then(|b| decode_blob(&b))
        {
            if stored_key == key && stored_tag == tag {
                // SAFETY: the context is current; the blob was produced by
                // this driver (checked above) and validated on save.
                unsafe {
                    (api.program_binary)(
                        program,
                        format,
                        payload.as_ptr().cast(),
                        payload.len() as i32,
                    );
                }
                let mut status = 0;
                // SAFETY: the context is current on this thread.
                unsafe {
                    driver::glGetProgramiv(program, GL_LINK_STATUS, &mut status);
                }
                linked = status == 1;
            }
        }
    }

    // 2. Fall back to the real compile+link, then store the binary.
    if !linked {
        // SAFETY: the context is current on this thread.
        unsafe {
            driver::glLinkProgram(program);
        }
        if let (Some(key), Some(root), Some(api)) = (key, root.as_deref(), api) {
            let mut status = 0;
            // SAFETY: the context is current on this thread.
            unsafe {
                driver::glGetProgramiv(program, GL_LINK_STATUS, &mut status);
            }
            if status == 1 {
                let mut len = 0;
                // SAFETY: the context is current on this thread.
                unsafe {
                    driver::glGetProgramiv(program, GL_PROGRAM_BINARY_LENGTH, &mut len);
                }
                if len > 0 && (len as usize) <= MAX_BINARY_BYTES {
                    let mut payload = vec![0u8; len as usize];
                    let mut format: u32 = 0;
                    let mut size = 0;
                    // SAFETY: the context is current; the buffer is
                    // exactly the driver-reported binary length.
                    unsafe {
                        (api.get_program_binary)(
                            program,
                            len,
                            &mut size,
                            &mut format,
                            payload.as_mut_ptr().cast(),
                        );
                    }
                    payload.truncate(size.max(0) as usize);
                    if !payload.is_empty() {
                        let blob = encode_blob(key, &tag, format, &payload);
                        let path = blob_path(root, key);
                        if std::fs::write(&path, &blob).is_ok() {
                            BUILT.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut s) = session().lock() {
                                s.last_built = Some(Instant::now());
                            }
                        }
                    }
                }
            }
        }
    }
    regs.set_ret_int(0);
}

/// Validate every stored binary and warm the driver's pipelines. Runs
/// once per session, with the GL context current, before the guest draws
/// anything; the launch overlay shows `WARM_CUR/WARM_TOTAL` progress.
#[cfg(target_os = "android")]
pub(crate) fn prewarm() {
    if WARM_STARTED.swap(true, Ordering::Relaxed) {
        return;
    }
    let root = session().lock().ok().and_then(|s| s.root.clone());
    let Some(root) = root else {
        return;
    };
    let Some(api) = prog_bin_api() else {
        return;
    };
    let Ok(rd) = std::fs::read_dir(&root) else {
        return;
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .collect();
    files.sort();
    let total = files.len() as u32;
    if total == 0 {
        return;
    }
    PHASE.store(PHASE_WARMING, Ordering::Relaxed);
    WARM_TOTAL.store(total, Ordering::Relaxed);
    let tag = driver_tag();
    let mut ok = 0u32;
    for path in &files {
        let good = std::fs::read(path)
            .ok()
            .and_then(|b| decode_blob(&b))
            .map(|(_key, stored_tag, format, payload)| {
                if stored_tag != tag {
                    return false;
                }
                // SAFETY: the context is current on this thread.
                unsafe {
                    let scratch = driver::glCreateProgram();
                    if scratch == 0 {
                        return false;
                    }
                    (api.program_binary)(
                        scratch,
                        format,
                        payload.as_ptr().cast(),
                        payload.len() as i32,
                    );
                    let mut status = 0;
                    driver::glGetProgramiv(scratch, GL_LINK_STATUS, &mut status);
                    driver::glDeleteProgram(scratch);
                    status == 1
                }
            });
        if good == Some(true) {
            ok += 1;
        } else {
            // Stale or corrupt: drop it so the next link rebuilds it.
            let _ = std::fs::remove_file(path);
        }
        WARM_CUR.fetch_add(1, Ordering::Relaxed);
    }
    PHASE.store(PHASE_WARMED, Ordering::Relaxed);
    log_info!(
        "shader cache: prewarmed {ok}/{total} programs from {}",
        root.display()
    );
}

/// Install the caching wrappers over the plain forwarders. Call after
/// `android_gles::register`.
#[cfg(target_os = "android")]
pub(super) fn register(tables: &mut [(&'static str, HostFn)]) {
    let ours: HashMap<&str, HostFn> = [
        ("glCreateShader", s_glCreateShader as HostFn),
        ("glShaderSource", s_glShaderSource as HostFn),
        ("glAttachShader", s_glAttachShader as HostFn),
        ("glBindAttribLocation", s_glBindAttribLocation as HostFn),
        ("glLinkProgram", s_glLinkProgram as HostFn),
        ("glDeleteShader", s_glDeleteShader as HostFn),
        ("glDeleteProgram", s_glDeleteProgram as HostFn),
    ]
    .into_iter()
    .collect();
    for (name, handler) in tables.iter_mut() {
        if let Some(h) = ours.get(name) {
            *handler = *h;
        }
    }
}

#[cfg(test)]
mod shader_cache_tests {
    use super::*;

    #[test]
    fn key_is_order_insensitive_and_content_sensitive() {
        let mut a = vec![
            (0x8b31, b"void main(){}".to_vec()),
            (0x8b30, b"void main2(){}".to_vec()),
        ];
        let mut b = vec![
            (0x8b30, b"void main2(){}".to_vec()),
            (0x8b31, b"void main(){}".to_vec()),
        ];
        let mut attrs_a = vec![(1, "pos".to_string()), (0, "uv".to_string())];
        let mut attrs_b = vec![(0, "uv".to_string()), (1, "pos".to_string())];
        let ka = cache_key(&mut a, &mut attrs_a, "tag");
        let kb = cache_key(&mut b, &mut attrs_b, "tag");
        assert_eq!(ka, kb, "insertion order must not change the key");
        let mut c = vec![(0x8b31, b"void main3(){}".to_vec())];
        let mut attrs_c = vec![(1, "pos".to_string())];
        let kc = cache_key(&mut c, &mut attrs_c, "tag");
        assert_ne!(ka, kc, "different sources must change the key");
        let mut attrs_d = vec![(1, "pos".to_string()), (0, "uv".to_string())];
        let kd = cache_key(&mut a, &mut attrs_d, "other-driver");
        assert_ne!(ka, kd, "driver identity must change the key");
    }

    #[test]
    fn blob_roundtrip_and_corruption() {
        let payload = vec![7u8; 100];
        let blob = encode_blob(0xdead_beef, "renderer|version", 0x9251, &payload);
        let (key, tag, format, out) = decode_blob(&blob).expect("roundtrip");
        assert_eq!(key, 0xdead_beef);
        assert_eq!(tag, "renderer|version");
        assert_eq!(format, 0x9251);
        assert_eq!(out, payload);
        assert!(decode_blob(&blob[..20]).is_none(), "truncated blob rejected");
        let mut bad = blob.clone();
        bad[0] = b'X';
        assert!(decode_blob(&bad).is_none(), "bad magic rejected");
    }

    #[test]
    fn status_empty_without_activity() {
        assert_eq!(status_text(), String::new());
    }

    #[test]
    fn blob_path_is_stable() {
        let p = blob_path(Path::new("/tmp/x"), 255);
        assert!(p.to_string_lossy().ends_with("00000000000000ff.bin"));
    }
}
