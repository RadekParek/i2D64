//! Run EAGL ES 3 calls on Android's OpenGL ES driver on the guest thread.
//! Publish the drawable's color renderbuffer through the existing display buffer.

use std::{collections::HashMap, ffi::c_void, ptr, sync::OnceLock};

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_log::log_info;

use super::metal_vk::display_buffer;

type EglHandle = usize;

const EGL_NONE: i32 = 0x3038;
const EGL_HEIGHT: i32 = 0x3056;
const EGL_WIDTH: i32 = 0x3057;
const EGL_OPENGL_ES_BIT: i32 = 0x1;
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_ES3_BIT: i32 = 0x0040;
const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
const EGL_OPENGL_ES_API: u32 = 0x30a0;

const GL_RENDERBUFFER: u32 = 0x8d41;
const GL_RENDERBUFFER_BINDING: u32 = 0x8ca7;
const GL_RENDERBUFFER_WIDTH: u32 = 0x8d42;
const GL_MAX_RENDERBUFFER_SIZE: u32 = 0x84e8;
const GL_RENDERBUFFER_HEIGHT: u32 = 0x8d43;
const GL_READ_FRAMEBUFFER: u32 = 0x8ca8;
const GL_DRAW_FRAMEBUFFER: u32 = 0x8ca9;
const GL_DRAW_FRAMEBUFFER_BINDING: u32 = 0x8ca6;
const GL_SCISSOR_TEST: u32 = 0x0c11;
const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
const GL_LINEAR: u32 = 0x2601;
const GL_READ_FRAMEBUFFER_BINDING: u32 = 0x8caa;
const GL_FRAMEBUFFER_BINDING: u32 = 0x8d40;
const GL_FRAMEBUFFER: u32 = 0x8d40;
const GL_VIEWPORT: u32 = 0x0ba2;
const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8cd5;
const GL_COLOR_ATTACHMENT0: u32 = 0x8ce0;
const GL_RGBA: u32 = 0x1908;
const GL_RGBA8: u32 = 0x8058;
const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_PIXEL_PACK_BUFFER: u32 = 0x88eb;
const GL_PIXEL_PACK_BUFFER_BINDING: u32 = 0x88ed;
const GL_PACK_ROW_LENGTH: u32 = 0x0d02;
const GL_PACK_SKIP_ROWS: u32 = 0x0d03;
const GL_PACK_SKIP_PIXELS: u32 = 0x0d04;
const GL_PACK_ALIGNMENT: u32 = 0x0d05;
const GL_RENDERER: u32 = 0x1f01;
const GL_VERSION: u32 = 0x1f02;
const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30fb;

pub(crate) unsafe fn cstr(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
}

// ---------------------------------------------------------------------------
// Runtime-loaded EGL/GLES driver.
//
// The backend setting picks the implementation: `angle` loads the ANGLE
// driver (`libEGL_angle.so` + `libGLESv2_angle.so`) and falls back to the
// native driver when the device does not provide it; `vulkan` and `gles`
// use the native Android OpenGL ES driver. Entry points are resolved with
// dlsym at context creation, so every backend runs the same code path.
// ---------------------------------------------------------------------------

const DRIVER_NONE: u8 = 0;
const DRIVER_SYSTEM: u8 = 1;
const DRIVER_ANGLE: u8 = 2;

/// Software rendering preference (set from the settings screen). When on,
/// contexts initialize ANGLE's SwiftShader (CPU Vulkan) display so GL
/// rasterizes on the CPU; when off the historical GPU path is unchanged.
static WANT_SOFTWARE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// ANGLE platform display extension constants (ANGLE `eglext_angle.h`).
const EGL_PLATFORM_ANGLE_ANGLE: u32 = 0x3202;
const EGL_PLATFORM_ANGLE_TYPE_ANGLE: u32 = 0x3203;
const EGL_PLATFORM_ANGLE_TYPE_VULKAN_ANGLE: u32 = 0x3450;
const EGL_PLATFORM_ANGLE_DEVICE_TYPE_ANGLE: u32 = 0x3209;
const EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE_ANGLE: u32 = 0x320A;
const EGL_PLATFORM_ANGLE_DEVICE_TYPE_SWIFTSHADER_ANGLE: u32 = 0x3487;
/// `EGL_ANGLE_program_cache_control` (verified against ANGLE's
/// `include/EGL/eglext_angle.h`): the driver's compiled-program cache.
const EGL_CONTEXT_PROGRAM_BINARY_CACHE_ENABLED_ANGLE: u32 = 0x3459;
const EGL_PROGRAM_CACHE_SIZE_ANGLE: u32 = 0x3455;

/// Record the software-rendering preference from the settings screen.
pub(crate) fn set_software_rendering(on: bool) {
    WANT_SOFTWARE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Non-zero when the "Metal -> Vulkan" backend is active: the ANGLE display
/// is created explicitly on the Vulkan platform instead of the driver
/// default, so the setting is literal and not dependent on ANGLE defaults.
static PREFER_VULKAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Handle of the loaded EGL library (ANGLE), for optional extension entry
/// points such as the program-cache control.
static EGL_LIB: std::sync::atomic::AtomicPtr<c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Per-game directory for the persistent ANGLE program cache.
static PROGRAM_CACHE_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Per-driver cache namespace: a custom driver (Turnip &c.) compiles
/// programs differently from the system driver, so its cache must be kept
/// separate ("driver cache separation").
static PROGRAM_CACHE_VARIANT: OnceLock<String> = OnceLock::new();

/// Set the driver cache namespace (e.g. "system", "turnip-v26-2-0-r5").
pub fn set_program_cache_variant(variant: &str) {
    let _ = PROGRAM_CACHE_VARIANT.set(variant.to_string());
}

/// Where to keep the driver's compiled-program cache across sessions.
pub(crate) fn set_program_cache_dir(path: &std::path::Path) {
    let _ = PROGRAM_CACHE_DIR.set(path.to_path_buf());
}

/// `eglGetPlatformDisplay` / `eglGetPlatformDisplayEXT` signature.
type GetPlatformDisplayFn = unsafe extern "C" fn(u32, usize, *const i32) -> EglHandle;

struct EglApi {
    get_display: unsafe extern "C" fn(EglHandle) -> EglHandle,
    get_platform_display: Option<GetPlatformDisplayFn>,
    initialize: unsafe extern "C" fn(EglHandle, *mut i32, *mut i32) -> u32,
    bind_api: unsafe extern "C" fn(u32) -> u32,
    choose_config:
        unsafe extern "C" fn(EglHandle, *const i32, *mut EglHandle, i32, *mut i32) -> u32,
    create_pbuffer_surface: unsafe extern "C" fn(EglHandle, EglHandle, *const i32) -> EglHandle,
    create_context: unsafe extern "C" fn(EglHandle, EglHandle, EglHandle, *const i32) -> EglHandle,
    make_current: unsafe extern "C" fn(EglHandle, EglHandle, EglHandle, EglHandle) -> u32,
    get_current_context: unsafe extern "C" fn() -> EglHandle,
    destroy_surface: unsafe extern "C" fn(EglHandle, EglHandle) -> u32,
    destroy_context: unsafe extern "C" fn(EglHandle, EglHandle) -> u32,
    get_error: unsafe extern "C" fn() -> i32,
}

static SYSTEM_EGL: OnceLock<EglApi> = OnceLock::new();
static ANGLE_EGL: OnceLock<EglApi> = OnceLock::new();
static ACTIVE_DRIVER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(DRIVER_NONE);
static LIVE_CONTEXTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// dlopen `lib_names` in order, returning the first handle that loads.
unsafe fn dlopen_first(lib_names: &[&[u8]]) -> *mut c_void {
    for name in lib_names {
        let handle = libc::dlopen(name.as_ptr() as *const libc::c_char, libc::RTLD_NOW);
        if !handle.is_null() {
            return handle;
        }
    }
    ptr::null_mut()
}

pub(crate) unsafe fn dlsym_fn<T>(lib: *mut c_void, name: &[u8]) -> Option<T> {
    let ptr = libc::dlsym(lib, name.as_ptr() as *const libc::c_char);
    if ptr.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy(&ptr))
    }
}

unsafe fn load_egl_api(lib: *mut c_void) -> Option<EglApi> {
    Some(EglApi {
        get_display: dlsym_fn(lib, b"eglGetDisplay\0")?,
        get_platform_display: dlsym_fn(lib, b"eglGetPlatformDisplay\0")
            .or_else(|| dlsym_fn(lib, b"eglGetPlatformDisplayEXT\0")),
        initialize: dlsym_fn(lib, b"eglInitialize\0")?,
        bind_api: dlsym_fn(lib, b"eglBindAPI\0")?,
        choose_config: dlsym_fn(lib, b"eglChooseConfig\0")?,
        create_pbuffer_surface: dlsym_fn(lib, b"eglCreatePbufferSurface\0")?,
        create_context: dlsym_fn(lib, b"eglCreateContext\0")?,
        make_current: dlsym_fn(lib, b"eglMakeCurrent\0")?,
        get_current_context: dlsym_fn(lib, b"eglGetCurrentContext\0")?,
        destroy_surface: dlsym_fn(lib, b"eglDestroySurface\0")?,
        destroy_context: dlsym_fn(lib, b"eglDestroyContext\0")?,
        get_error: dlsym_fn(lib, b"eglGetError\0")?,
    })
}

/// GL entry points are loaded from the same library as the EGL one; the
/// table itself is generated by the `gles!` macro below (one typed fn
/// pointer per wrapped call).
fn egl_api() -> &'static EglApi {
    match ACTIVE_DRIVER.load(std::sync::atomic::Ordering::Relaxed) {
        DRIVER_ANGLE => ANGLE_EGL.get(),
        _ => SYSTEM_EGL.get(),
    }
    .expect("EGL driver loaded")
}

/// Select and load the GL driver for `backend` (`vulkan`, `gles`, `angle`).
/// Idempotent; a backend switch with live contexts is deferred to the
/// next session. Returns true when a driver is available.
pub(crate) fn ensure_driver(backend: &str) -> bool {
    use std::sync::atomic::Ordering;
    // "Metal -> Vulkan" (the `vulkan` default) runs on the ANGLE driver
    // translating to Vulkan — it has top priority over the native GLES
    // driver and is the fallback for every other choice. Only an explicit
    // "OpenGL ES 3.2" selection tries the system driver first.
    // Software rendering rasterizes through ANGLE's SwiftShader display,
    // so it routes to the ANGLE driver too.
    let prefer_system = backend == "gles" && !WANT_SOFTWARE.load(Ordering::Relaxed);
    let want = if prefer_system {
        DRIVER_SYSTEM
    } else {
        DRIVER_ANGLE
    };
    PREFER_VULKAN.store(backend == "vulkan", Ordering::Relaxed);
    let current = ACTIVE_DRIVER.load(Ordering::Relaxed);
    if current == want && driver::ready() {
        return true;
    }
    if LIVE_CONTEXTS.load(Ordering::Relaxed) > 0 && current != DRIVER_NONE {
        log_info!("Android GLES: graphics backend change to '{backend}' takes effect next session");
        return true;
    }
    // SAFETY: the library handles stay loaded for the process lifetime
    // and all symbols are resolved before any entry point is called.
    unsafe {
        if want == DRIVER_ANGLE && !ANGLE_EGL.get().is_some() {
            let egl_lib = dlopen_first(&[
                b"libEGL_angle.so\0",
                b"EGL_angle.so\0",
                b"libEGL_angle.so.1\0",
            ]);
            let gl_lib = dlopen_first(&[
                b"libGLESv2_angle.so\0",
                b"GLESv2_angle.so\0",
                b"libGLESv2_angle.so.1\0",
            ]);
            if egl_lib.is_null() || gl_lib.is_null() {
                log_info!(
                    "Android GLES: ANGLE driver not present on this device; using the native GLES driver"
                );
            } else {
                match (load_egl_api(egl_lib), driver::load(gl_lib)) {
                    (Some(egl), Some(gl)) => {
                        let _ = ANGLE_EGL.set(egl);
                        EGL_LIB.store(egl_lib, std::sync::atomic::Ordering::Relaxed);
                        GL_LIB.store(gl_lib, std::sync::atomic::Ordering::Relaxed);
                        driver::install_angle(gl);
                    }
                    _ => log_info!(
                        "Android GLES: ANGLE driver is missing entry points; using the native GLES driver"
                    ),
                }
            }
        }
        if want == DRIVER_ANGLE && ANGLE_EGL.get().is_some() && driver::angle_ready() {
            driver::select_angle();
            ACTIVE_DRIVER.store(DRIVER_ANGLE, Ordering::Release);
            log_info!("Android GLES: driver = ANGLE");
            return true;
        }
        if !SYSTEM_EGL.get().is_some() {
            let egl_lib = dlopen_first(&[b"libEGL.so\0", b"libEGL.so.1\0"]);
            let gl_lib = dlopen_first(&[
                b"libGLESv3.so\0",
                b"libGLESv3.so.0\0",
                b"libGLESv2.so\0",
                b"libGLESv2.so.2\0",
            ]);
            if egl_lib.is_null() || gl_lib.is_null() {
                log_info!("Android GLES: no native EGL/GLES driver could be loaded");
                return false;
            }
            match (load_egl_api(egl_lib), driver::load(gl_lib)) {
                (Some(egl), Some(gl)) => {
                    let _ = SYSTEM_EGL.set(egl);
                    GL_LIB.store(gl_lib, std::sync::atomic::Ordering::Relaxed);
                    driver::install_system(gl);
                }
                _ => {
                    log_info!("Android GLES: native GLES driver is missing entry points");
                    return false;
                }
            }
        }
        driver::select_system();
        ACTIVE_DRIVER.store(DRIVER_SYSTEM, Ordering::Release);
        if driver::ready() {
            return true;
        }
    }
    // The preferred driver failed to load: give the other one a turn rather
    // than dying — Metal -> Vulkan stays the top fallback priority.
    if current != DRIVER_ANGLE && want == DRIVER_SYSTEM {
        log_info!("Android GLES: native GLES driver unavailable; falling back to Metal -> Vulkan (ANGLE)");
        return ensure_driver("vulkan");
    }
    driver::ready()
}

#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglGetDisplay(native_display: EglHandle) -> EglHandle {
    (egl_api().get_display)(native_display)
}

/// Pick the EGL display for context creation. "Metal -> Vulkan" asks ANGLE
/// for the Vulkan platform on the hardware device explicitly (MoltenVK-style
/// direct translation, no driver defaults involved). Software rendering
/// requests the SwiftShader (CPU Vulkan) device instead, and everything
/// falls back to the plain default display when this ANGLE build does not
/// provide the platform.
unsafe fn egl_select_display() -> EglHandle {
    let on_angle = ACTIVE_DRIVER.load(std::sync::atomic::Ordering::Relaxed) == DRIVER_ANGLE;
    if on_angle && (PREFER_VULKAN.load(std::sync::atomic::Ordering::Relaxed) || WANT_SOFTWARE.load(std::sync::atomic::Ordering::Relaxed)) {
        if let Some(get_platform_display) = egl_api().get_platform_display {
            let device = if WANT_SOFTWARE.load(std::sync::atomic::Ordering::Relaxed) {
                EGL_PLATFORM_ANGLE_DEVICE_TYPE_SWIFTSHADER_ANGLE
            } else {
                EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE_ANGLE
            };
            let attrs = [
                EGL_PLATFORM_ANGLE_TYPE_ANGLE as i32,
                EGL_PLATFORM_ANGLE_TYPE_VULKAN_ANGLE as i32,
                EGL_PLATFORM_ANGLE_DEVICE_TYPE_ANGLE as i32,
                device as i32,
                EGL_NONE,
            ];
            let display = get_platform_display(EGL_PLATFORM_ANGLE_ANGLE, 0, attrs.as_ptr());
            if display != 0 && eglInitialize(display, ptr::null_mut(), ptr::null_mut()) != 0 {
                if WANT_SOFTWARE.load(std::sync::atomic::Ordering::Relaxed) {
                    log_info!("Android GLES: software rendering via ANGLE SwiftShader (CPU)");
                } else {
                    log_info!("Android GLES: Metal -> Vulkan via ANGLE (hardware Vulkan device)");
                }
                return display;
            }
            log_info!(
                "Android GLES: requested Vulkan platform unavailable; falling back to the default display"
            );
        }
    }
    eglGetDisplay(0)
}

/// Optional `EGL_ANGLE_program_cache_control` entry points (present on the
/// ANGLE driver; resolved late so a trimmed build simply skips caching).
struct ProgramCacheApi {
    get_attrib: unsafe extern "C" fn(EglHandle, u32) -> i32,
    query: unsafe extern "C" fn(EglHandle, i32, *mut c_void, *mut i32, *mut c_void, *mut i32),
    populate: unsafe extern "C" fn(EglHandle, *const c_void, i32, *const c_void, i32),
}

static PROGRAM_CACHE_API: OnceLock<Option<ProgramCacheApi>> = OnceLock::new();

fn program_cache_api() -> Option<&'static ProgramCacheApi> {
    PROGRAM_CACHE_API.get_or_init(|| {
        let lib = EGL_LIB.load(std::sync::atomic::Ordering::Relaxed);
        if lib.is_null() {
            return None;
        }
        // SAFETY: the EGL library stays loaded for the process lifetime.
        unsafe {
            let get_attrib = dlsym_fn(lib, b"eglProgramCacheGetAttribANGLE\0")?;
            let query = dlsym_fn(lib, b"eglProgramCacheQueryANGLE\0")?;
            let populate = dlsym_fn(lib, b"eglProgramCachePopulateANGLE\0")?;
            Some(ProgramCacheApi {
                get_attrib,
                query,
                populate,
            })
        }
    })
    .as_ref()
}

fn program_cache_path() -> Option<std::path::PathBuf> {
    PROGRAM_CACHE_DIR.get().map(|d| {
        let variant = PROGRAM_CACHE_VARIANT.get().map(String::as_str).unwrap_or("system");
        d.join(format!("i2d64-angle-program-cache-{variant}.bin"))
    })
}

/// Seed the driver's compiled-program cache from the previous session so
/// the Metal -> Vulkan path stops paying shader-compile cost twice.
fn program_cache_populate(display: EglHandle) {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if DONE.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let (Some(api), Some(path)) = (program_cache_api(), program_cache_path()) else {
        return;
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    if bytes.len() < 12 || &bytes[..4] != b"I2PC" {
        return;
    }
    let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let mut off = 8usize;
    let mut loaded = 0usize;
    for _ in 0..count {
        if off + 8 > bytes.len() {
            break;
        }
        let klen = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        let blen = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        off += 8;
        if klen > 1 << 20 || blen > 1 << 25 || off + klen + blen > bytes.len() {
            break;
        }
        let key = &bytes[off..off + klen];
        let bin = &bytes[off + klen..off + klen + blen];
        off += klen + blen;
        // SAFETY: display is a live ANGLE display; the buffers outlive the call.
        unsafe {
            (api.populate)(
                display,
                key.as_ptr() as *const c_void,
                klen as i32,
                bin.as_ptr() as *const c_void,
                blen as i32,
            );
        }
        loaded += 1;
    }
    log_info!("ANGLE program cache: loaded {loaded} compiled programs from disk");
}

/// Persist the driver's compiled-program cache (called periodically and at
/// session end).
pub(crate) fn program_cache_save(display: EglHandle) {
    let (Some(api), Some(path)) = (program_cache_api(), program_cache_path()) else {
        return;
    };
    // SAFETY: display is a live ANGLE display.
    let entries = unsafe { (api.get_attrib)(display, EGL_PROGRAM_CACHE_SIZE_ANGLE) };
    if entries <= 0 {
        return;
    }
    let mut out = Vec::with_capacity(1 << 16);
    out.extend_from_slice(b"I2PC");
    out.extend_from_slice(&(entries as u32).to_le_bytes());
    let mut saved = 0u32;
    for index in 0..entries {
        let (mut klen, mut blen) = (0i32, 0i32);
        // SAFETY: the two-pass query protocol is the documented ANGLE API.
        unsafe {
            (api.query)(display, index, ptr::null_mut(), &mut klen, ptr::null_mut(), &mut blen);
        }
        if klen <= 0 || blen <= 0 || klen > 1 << 20 || blen > 1 << 25 {
            continue;
        }
        let mut key = vec![0u8; klen as usize];
        let mut bin = vec![0u8; blen as usize];
        unsafe {
            (api.query)(
                display,
                index,
                key.as_mut_ptr() as *mut c_void,
                &mut klen,
                bin.as_mut_ptr() as *mut c_void,
                &mut blen,
            );
        }
        if out.len() + klen as usize + blen as usize + 8 > 64 << 20 {
            break;
        }
        out.extend_from_slice(&(klen as u32).to_le_bytes());
        out.extend_from_slice(&(blen as u32).to_le_bytes());
        out.extend_from_slice(&key[..klen as usize]);
        out.extend_from_slice(&bin[..blen as usize]);
        saved += 1;
    }
    if saved > 0 {
        out[4..8].copy_from_slice(&saved.to_le_bytes());
        if std::fs::write(&path, &out).is_ok() {
            log_info!("ANGLE program cache: saved {saved} compiled programs to disk");
        }
    }
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglInitialize(display: EglHandle, major: *mut i32, minor: *mut i32) -> u32 {
    (egl_api().initialize)(display, major, minor)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglBindAPI(api: u32) -> u32 {
    (egl_api().bind_api)(api)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglChooseConfig(
    display: EglHandle,
    attrs: *const i32,
    configs: *mut EglHandle,
    capacity: i32,
    count: *mut i32,
) -> u32 {
    (egl_api().choose_config)(display, attrs, configs, capacity, count)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglCreatePbufferSurface(
    display: EglHandle,
    config: EglHandle,
    attrs: *const i32,
) -> EglHandle {
    (egl_api().create_pbuffer_surface)(display, config, attrs)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglCreateContext(
    display: EglHandle,
    config: EglHandle,
    share: EglHandle,
    attrs: *const i32,
) -> EglHandle {
    (egl_api().create_context)(display, config, share, attrs)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglMakeCurrent(
    display: EglHandle,
    draw: EglHandle,
    read: EglHandle,
    context: EglHandle,
) -> u32 {
    (egl_api().make_current)(display, draw, read, context)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglGetCurrentContext() -> EglHandle {
    (egl_api().get_current_context)()
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglDestroySurface(display: EglHandle, surface: EglHandle) -> u32 {
    (egl_api().destroy_surface)(display, surface)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglDestroyContext(display: EglHandle, context: EglHandle) -> u32 {
    (egl_api().destroy_context)(display, context)
}
#[inline(always)]
#[allow(non_snake_case)]
unsafe fn eglGetError() -> i32 {
    (egl_api().get_error)()
}

pub(super) struct Context {
    display: EglHandle,
    surface: EglHandle,
    surface_size: (i32, i32),
    config: EglHandle,
    context: EglHandle,
    read_framebuffer: u32,
    output_framebuffer: u32,
    output_renderbuffer: u32,
    output_size: (i32, i32),
    display_size: (i32, i32),
    pixels: Vec<u8>,
    draws: u64,
    logged_present_failure: bool,
    logged_driver_info: std::cell::Cell<bool>,
}

impl Context {
    pub(super) fn new(backend: &str) -> Option<Self> {
        if !ensure_driver(backend) {
            return None;
        }
        let configs = [
            EGL_SURFACE_TYPE,
            EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_ES3_BIT,
            EGL_NONE,
        ];
        // The GLES 3.2 and ANGLE backends request an ES 3.2 context; if the
        // driver cannot create one, fall back to ES 3 and then ES 2.
        let want_es32 = backend != "gles";
        // Program-binary-cache-enabled variants first (ANGLE
        // EGL_ANGLE_program_cache_control); drivers that reject the
        // attribute fall through to the plain tries below, so a trimmed
        // build or the system driver never loses the context.
        let attr_es32c = [
            EGL_CONTEXT_MAJOR_VERSION,
            3,
            EGL_CONTEXT_MINOR_VERSION,
            2,
            EGL_CONTEXT_PROGRAM_BINARY_CACHE_ENABLED_ANGLE as i32,
            1,
            EGL_NONE,
        ];
        let attr_es32 = [
            EGL_CONTEXT_MAJOR_VERSION,
            3,
            EGL_CONTEXT_MINOR_VERSION,
            2,
            EGL_NONE,
        ];
        let attr_es3c = [
            EGL_CONTEXT_MAJOR_VERSION,
            3,
            EGL_CONTEXT_PROGRAM_BINARY_CACHE_ENABLED_ANGLE as i32,
            1,
            EGL_NONE,
        ];
        let attr_es3 = [EGL_CONTEXT_MAJOR_VERSION, 3, EGL_NONE];
        let attr_es2c = [
            EGL_CONTEXT_MAJOR_VERSION,
            2,
            EGL_CONTEXT_PROGRAM_BINARY_CACHE_ENABLED_ANGLE as i32,
            1,
            EGL_NONE,
        ];
        let attr_es2 = [EGL_CONTEXT_MAJOR_VERSION, 2, EGL_NONE];
        let mut config = 0;
        let mut count = 0;
        // SAFETY: a null native display selects EGL_DEFAULT_DISPLAY, the
        // attribute arrays are terminated with EGL_NONE and the driver
        // entry points were resolved by `ensure_driver`.
        unsafe {
            let display = egl_select_display();
            if display == 0
                || eglInitialize(display, ptr::null_mut(), ptr::null_mut()) == 0
                || eglBindAPI(EGL_OPENGL_ES_API) == 0
                || eglChooseConfig(display, configs.as_ptr(), &mut config, 1, &mut count) == 0
                || count == 0
            {
                return None;
            }
            let surface = eglCreatePbufferSurface(
                display,
                config,
                [EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE].as_ptr(),
            );
            if surface == 0 {
                return None;
            }
            program_cache_populate(display);
            let tries: &[&[i32]] = if want_es32 {
                &[
                    &attr_es32c,
                    &attr_es32,
                    &attr_es3c,
                    &attr_es3,
                    &attr_es2c,
                    &attr_es2,
                ]
            } else {
                &[&attr_es3c, &attr_es3, &attr_es2c, &attr_es2]
            };
            let mut context = 0;
            for attrs in tries {
                context = eglCreateContext(display, config, 0, attrs.as_ptr());
                if context != 0 {
                    break;
                }
            }
            if context == 0 {
                eglDestroySurface(display, surface);
                return None;
            }
            LIVE_CONTEXTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = MAIN_EGL.set((display, config, context));
            Some(Self {
                display,
                surface,
                surface_size: (1, 1),
                config,
                context,
                read_framebuffer: 0,
                output_framebuffer: 0,
                output_renderbuffer: 0,
                output_size: (0, 0),
                display_size: (0, 0),
                pixels: Vec::new(),
                draws: 0,
                logged_present_failure: false,
                logged_driver_info: std::cell::Cell::new(false),
            })
        }
    }

    /// Open a GLES 1.1 context for fixed-function engines (Clickteam
    /// Fusion / FNAF, cocos2d-x / Geometry Dash). ANGLE implements ES 1.1
    /// on top of the same Vulkan backend, so these games render on the GPU
    /// too; if the bundled driver lacks ES 1 entry points this returns
    /// `None` and the software rasterizer stays in charge.
    pub(crate) fn new_es1(backend: &str) -> Option<Self> {
        if !ensure_driver(backend) {
            return None;
        }
        let configs = [
            EGL_SURFACE_TYPE,
            EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_ES_BIT,
            EGL_NONE,
        ];
        let attr_es1c = [
            EGL_CONTEXT_MAJOR_VERSION,
            1,
            EGL_CONTEXT_PROGRAM_BINARY_CACHE_ENABLED_ANGLE as i32,
            1,
            EGL_NONE,
        ];
        let attr_es1 = [EGL_CONTEXT_MAJOR_VERSION, 1, EGL_NONE];
        let mut config = 0;
        let mut count = 0;
        unsafe {
            let display = egl_select_display();
            if display == 0
                || eglInitialize(display, ptr::null_mut(), ptr::null_mut()) == 0
                || eglBindAPI(EGL_OPENGL_ES_API) == 0
                || eglChooseConfig(display, configs.as_ptr(), &mut config, 1, &mut count) == 0
                || count == 0
            {
                return None;
            }
            let surface = eglCreatePbufferSurface(
                display,
                config,
                [EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE].as_ptr(),
            );
            if surface == 0 {
                return None;
            }
            program_cache_populate(display);
            let mut context = eglCreateContext(display, config, 0, attr_es1c.as_ptr());
            if context == 0 {
                context = eglCreateContext(display, config, 0, attr_es1.as_ptr());
            }
            if context == 0 {
                eglDestroySurface(display, surface);
                return None;
            }
            if !es1::ensure_loaded() {
                eglDestroySurface(display, surface);
                return None;
            }
            LIVE_CONTEXTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = MAIN_EGL.set((display, config, context));
            Some(Self {
                display,
                surface,
                surface_size: (1, 1),
                config,
                context,
                read_framebuffer: 0,
                output_framebuffer: 0,
                output_renderbuffer: 0,
                output_size: (0, 0),
                display_size: (0, 0),
                pixels: Vec::new(),
                draws: 0,
                logged_present_failure: false,
                logged_driver_info: std::cell::Cell::new(false),
            })
        }
    }

    pub(super) fn make_current(&self) -> bool {
        let ok =
            unsafe { eglMakeCurrent(self.display, self.surface, self.surface, self.context) != 0 };
        if ok && !self.logged_driver_info.get() {
            self.logged_driver_info.set(true);
            // SAFETY: the context is current on this thread.
            unsafe {
                let version = driver::glGetString(GL_VERSION);
                let renderer = driver::glGetString(GL_RENDERER);
                let ver = cstr(version);
                let ren = cstr(renderer);
                log_info!("Android GLES: context ready (GL_VERSION={ver}, GL_RENDERER={ren})");
            }
        }
        ok
    }

    pub(super) fn clear_current(&self) -> bool {
        unsafe { eglMakeCurrent(self.display, 0, 0, 0) != 0 }
    }

    pub(super) fn log_egl_failure(operation: &str) {
        let error = unsafe { eglGetError() };
        log_info!("Android GLES: {operation} failed (EGL {error:#06x})");
    }



    /// Size the default renderbuffer to `points * scale` pixels. The
    /// points come from the settings-driven guest screen (custom
    /// resolutions land exactly on their typed pixel size), never from
    /// the mutable display buffer - a previous frame's pixel dimensions
    /// would be multiplied by the scale a second time on re-allocation.
    /// The live EGL handles `(display, config, context)`, for creating
    /// shared worker contexts (shader-cache prewarm).
    pub(crate) fn egl_triplet(&self) -> (EglHandle, EglHandle, EglHandle) {
        (self.display, self.config, self.context)
    }

    pub(super) fn allocate_drawable_points(
        &mut self,
        target: u32,
        points_w: f64,
        points_h: f64,
        scale: f64,
    ) -> bool {
        let width = (points_w * scale).round() as i32;
        let height = (points_h * scale).round() as i32;
        unsafe {
            if target != GL_RENDERBUFFER || integer(GL_RENDERBUFFER_BINDING) == 0 {
                return false;
            }
            let max = integer(GL_MAX_RENDERBUFFER_SIZE);
            if width <= 0 || height <= 0 || width > max || height > max {
                log_info!("Android GLES: drawable {width}x{height} exceeds device limits (maximum {max}); lower the resolution scale");
                return false;
            }
            driver::glRenderbufferStorage(target, GL_RGBA8, width, height);
            if renderbuffer_size() != (width, height) {
                return false;
            }
        }
        log_info!(
            "Android GLES: drawable {width}x{height} at {scale}x screen scale ({points_w}x{points_h} points)"
        );
        self.display_size = (width, height);
        true
    }

    pub(super) fn publish(&mut self, target: u32) -> bool {
        // Keep the Metal -> Vulkan pipeline cache on disk as it grows so a
        // killed session still pays for shader compilation only once.
        static PUBLISH_COUNT: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let frames = PUBLISH_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if frames % 2000 == 1999 {
            program_cache_save(self.display);
        }
        let Some((width, height)) = self.read_drawable(target) else {
            self.log_present_failure_once("could not read a complete drawable");
            return false;
        };
        // The Android blitter expects the top row first.
        let row_bytes = width as usize * 4;
        for row in 0..height as usize / 2 {
            let top = row * row_bytes;
            let bottom = (height as usize - 1 - row) * row_bytes;
            let (top_rows, bottom_rows) = self.pixels.split_at_mut(bottom);
            top_rows[top..top + row_bytes].swap_with_slice(&mut bottom_rows[..row_bytes]);
        }
        let Ok(mut frame) = display_buffer().lock() else {
            return false;
        };
        frame.publish_gles(
            width,
            height,
            &mut self.pixels,
            std::mem::take(&mut self.draws),
        );
        true
    }

    /// Grow the EGL pbuffer so the default framebuffer (FB0) can hold
    /// the game's rendering. The context and its GL objects survive the
    /// surface swap.
    fn resize_surface(&mut self, width: i32, height: i32) -> bool {
        unsafe {
            eglMakeCurrent(self.display, 0, 0, 0);
            eglDestroySurface(self.display, self.surface);
            let surface = eglCreatePbufferSurface(
                self.display,
                self.config,
                [EGL_WIDTH, width, EGL_HEIGHT, height, EGL_NONE].as_ptr(),
            );
            if surface == 0
                || eglMakeCurrent(self.display, surface, surface, self.context) == 0
            {
                Self::log_egl_failure("resize pbuffer");
                return false;
            }
            self.surface = surface;
            self.surface_size = (width, height);
            log_info!("Android GLES: EGL surface resized to {width}x{height}");
            true
        }
    }

    fn log_present_failure_once(&mut self, reason: &str) {
        if !self.logged_present_failure {
            log_info!("Android GLES: presentRenderbuffer: {reason}");
            self.logged_present_failure = true;
        }
    }

    /// Backstop for engines that render into their own framebuffer (or
    /// the default one) and still call `presentRenderbuffer:`. Reads
    /// whatever framebuffer is bound for reading; the viewport is the
    /// game's own render size.
    fn read_framebuffer_backstop(&mut self) -> Option<(u32, u32)> {
        unsafe {
            let fb = integer(GL_FRAMEBUFFER_BINDING) as u32;
            if driver::glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE {
                self.log_present_failure_once("bound framebuffer is incomplete");
                return None;
            }
            let mut vp = [0i32; 4];
            driver::glGetIntegerv(GL_VIEWPORT, vp.as_mut_ptr());
            let (width, height) = (vp[2], vp[3]);
            if width <= 0 || height <= 0 {
                self.log_present_failure_once("no drawable size (empty viewport)");
                return None;
            }
            if fb == 0 && (width, height) != self.surface_size {
                if !self.resize_surface(width, height) {
                    self.log_present_failure_once("could not resize the EGL surface");
                    return None;
                }
                // The resize cleared the surface; the next frame draws
                // into the grown one. Nothing to publish yet.
                return None;
            }
            self.read_rgba(width, height);
            Some((width as u32, height as u32))
        }
    }

    fn read_drawable(&mut self, target: u32) -> Option<(u32, u32)> {
        if target != GL_RENDERBUFFER {
            return None;
        }
        // SAFETY: the context is current and the byte vector is sized for
        // the tightly packed RGBA read below.
        unsafe {
            let renderbuffer = integer(GL_RENDERBUFFER_BINDING) as u32;
            let source_size = renderbuffer_size();
            let (mut width, mut height) = self.display_size;
            // Some engines (Cocos2d-x and friends) size the renderbuffer
            // themselves and never call renderbufferStorage:fromDrawable:.
            // Adopt the bound renderbuffer as the drawable in that case -
            // otherwise every present fails and the splash screen freezes
            // while the game happily renders behind it.
            if width == 0 || height == 0 {
                if source_size.0 > 0 && source_size.1 > 0 {
                    width = source_size.0;
                    height = source_size.1;
                    self.display_size = (width, height);
                    log_info!(
                        "Android GLES: drawable {width}x{height} adopted from the game's own renderbuffer"
                    );
                } else {
                    // No usable renderbuffer at all: read whatever the
                    // game is rendering into instead of dropping frames.
                    return self.read_framebuffer_backstop();
                }
            }
            if renderbuffer == 0 {
                return self.read_framebuffer_backstop();
            }
            if self.read_framebuffer == 0 {
                driver::glGenFramebuffers(1, &mut self.read_framebuffer);
                if self.read_framebuffer == 0 {
                    return None;
                }
            }

            let previous_read = integer(GL_READ_FRAMEBUFFER_BINDING) as u32;
            driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, self.read_framebuffer);
            driver::glFramebufferRenderbuffer(
                GL_READ_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_RENDERBUFFER,
                renderbuffer,
            );
            let complete =
                driver::glCheckFramebufferStatus(GL_READ_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
            if !complete {
                driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, previous_read);
                return self.read_framebuffer_backstop();
            }
            if source_size != (width, height) && !self.downsample(source_size, renderbuffer) {
                driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, previous_read);
                self.log_present_failure_once("downsample blit failed");
                return None;
            }
            self.read_rgba(width, height);
            driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, previous_read);
            Some((width as u32, height as u32))
        }
    }

    unsafe fn downsample(&mut self, source: (i32, i32), renderbuffer: u32) -> bool {
        let (width, height) = self.display_size;
        let previous_draw = integer(GL_DRAW_FRAMEBUFFER_BINDING) as u32;
        if self.output_framebuffer == 0 {
            driver::glGenFramebuffers(1, &mut self.output_framebuffer);
            driver::glGenRenderbuffers(1, &mut self.output_renderbuffer);
            if self.output_framebuffer == 0 || self.output_renderbuffer == 0 {
                return false;
            }
        }
        driver::glBindFramebuffer(GL_DRAW_FRAMEBUFFER, self.output_framebuffer);
        if self.output_size != (width, height) {
            driver::glBindRenderbuffer(GL_RENDERBUFFER, self.output_renderbuffer);
            driver::glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, width, height);
            driver::glBindRenderbuffer(GL_RENDERBUFFER, renderbuffer);
            driver::glFramebufferRenderbuffer(
                GL_DRAW_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_RENDERBUFFER,
                self.output_renderbuffer,
            );
            if driver::glCheckFramebufferStatus(GL_DRAW_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE {
                driver::glBindFramebuffer(GL_DRAW_FRAMEBUFFER, previous_draw);
                return false;
            }
            self.output_size = (width, height);
        }

        let scissor = integer(GL_SCISSOR_TEST) != 0;
        if scissor {
            driver::glDisable(GL_SCISSOR_TEST);
        }
        driver::glBlitFramebuffer(
            0,
            0,
            source.0,
            source.1,
            0,
            0,
            width,
            height,
            GL_COLOR_BUFFER_BIT,
            GL_LINEAR,
        );
        if scissor {
            driver::glEnable(GL_SCISSOR_TEST);
        }
        driver::glBindFramebuffer(GL_DRAW_FRAMEBUFFER, previous_draw);
        driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, self.output_framebuffer);
        true
    }

    unsafe fn read_rgba(&mut self, width: i32, height: i32) {
        const PACK_STATE: [(u32, i32); 4] = [
            (GL_PACK_ALIGNMENT, 1),
            (GL_PACK_ROW_LENGTH, 0),
            (GL_PACK_SKIP_ROWS, 0),
            (GL_PACK_SKIP_PIXELS, 0),
        ];
        let saved_pack = PACK_STATE.map(|(parameter, value)| {
            let previous = integer(parameter);
            driver::glPixelStorei(parameter, value);
            (parameter, previous)
        });
        let pack_buffer = integer(GL_PIXEL_PACK_BUFFER_BINDING) as u32;
        driver::glBindBuffer(GL_PIXEL_PACK_BUFFER, 0);
        self.pixels.resize(width as usize * height as usize * 4, 0);
        driver::glReadPixels(
            0,
            0,
            width,
            height,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            self.pixels.as_mut_ptr().cast(),
        );
        driver::glBindBuffer(GL_PIXEL_PACK_BUFFER, pack_buffer);
        for (parameter, value) in saved_pack {
            driver::glPixelStorei(parameter, value);
        }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        LIVE_CONTEXTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        unsafe {
            if eglGetCurrentContext() == self.context {
                self.clear_current();
            }
            eglDestroyContext(self.display, self.context);
            eglDestroySurface(self.display, self.surface);
        }
        // The UI also uses EGL_DEFAULT_DISPLAY, so leave the display initialized.
    }
}

unsafe fn integer(parameter: u32) -> i32 {
    let mut value = 0;
    driver::glGetIntegerv(parameter, &mut value);
    value
}

unsafe fn renderbuffer_size() -> (i32, i32) {
    let (mut width, mut height) = (0, 0);
    driver::glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &mut width);
    driver::glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &mut height);
    (width, height)
}

pub(crate) fn current(env: &mut Environment) -> Option<&mut Context> {
    let graphics = &mut crate::state(env).graphics;
    graphics.android_gles.get_mut(&graphics.current_eagl_ctx)
}

/// The process's main GL context triplet (display, config, context),
/// captured once at creation so prewarm workers can attach shared
/// contexts without threading `Environment` through.
static MAIN_EGL: OnceLock<(EglHandle, EglHandle, EglHandle)> = OnceLock::new();

pub(crate) fn main_egl() -> Option<(EglHandle, EglHandle, EglHandle)> {
    MAIN_EGL.get().copied()
}

/// A per-worker EGL context sharing the main context's object namespace.
/// Owned by one prewarm thread at a time; `make_current` binds it to the
/// calling thread and `Drop` tears the context down.
pub(crate) struct WorkerGl {
    display: EglHandle,
    surface: EglHandle,
    context: EglHandle,
}

impl WorkerGl {
    pub(crate) fn make_current(&self) -> bool {
        // SAFETY: handles are live until Drop.
        unsafe { eglMakeCurrent(self.display, self.surface, self.surface, self.context) != 0 }
    }
}

impl Drop for WorkerGl {
    fn drop(&mut self) {
        // SAFETY: release the current binding before destroying.
        unsafe {
            eglMakeCurrent(self.display, 0, 0, 0);
            eglDestroyContext(self.display, self.context);
            eglDestroySurface(self.display, self.surface);
        }
    }
}

/// Create a pbuffer + shared ES3 context for a shader-prewarm worker
/// thread. Any failure returns `None` and the caller falls back to
/// single-threaded prewarm (older drivers, trimmed EGL, etc.).
pub(crate) fn new_worker_gl(
    display: EglHandle,
    config: EglHandle,
    share: EglHandle,
) -> Option<WorkerGl> {
    // SAFETY: display/config come from a live Context; the attribute
    // arrays are EGL_NONE-terminated; handles are destroyed in Drop.
    unsafe {
        let surface = eglCreatePbufferSurface(
            display,
            config,
            [EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE].as_ptr(),
        );
        if surface == 0 {
            return None;
        }
        let attrs = [EGL_CONTEXT_MAJOR_VERSION, 3, EGL_NONE];
        let context = eglCreateContext(display, config, share, attrs.as_ptr());
        if context == 0 {
            eglDestroySurface(display, surface);
            return None;
        }
        Some(WorkerGl {
            display,
            surface,
            context,
        })
    }
}

static SOFTWARE_GL: OnceLock<HashMap<&'static str, HostFn>> = OnceLock::new();

static GL_LIB: std::sync::atomic::AtomicPtr<c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Handle of the GLES driver library the bridge loaded (ANGLE or system),
/// for late `dlsym` of optional entry points.
pub(crate) fn gl_lib_handle() -> *mut c_void {
    GL_LIB.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn software(name: &str, env: &mut Environment, regs: &mut Regs) {
    if let Some(handler) = SOFTWARE_GL.get().and_then(|gl| gl.get(name)) {
        handler(env, regs);
    }
}

macro_rules! argument {
    ($regs:ident, x, $slot:literal, $ty:ty) => {
        $regs.arg_int($slot) as $ty
    };
    ($regs:ident, v, $slot:literal, $ty:ty) => {
        $regs.arg_f32($slot)
    };
    ($regs:ident, stack, $offset:literal, $ty:ty) => {
        (($regs.sp + $offset) as *const $ty).read_unaligned()
    };
}

macro_rules! return_value {
    ($regs:ident, $result:ident) => {
        let _ = $result;
    };
    ($regs:ident, $result:ident, $ty:ty) => {
        $regs.set_ret_int($result as u64);
    };
}

// x and v refer to the separate AArch64 integer and FP argument registers.
// Explicit stack offsets account for Darwin's packed 32-bit stack arguments.
macro_rules! gles {
    ($(fn $name:ident($($param:ident: $ty:ty = $bank:ident $slot:literal),*) $(-> $ret:ty)?;)* ) => {
        pub(super) mod driver {
            use super::c_void;
            use std::sync::OnceLock;

            pub(super) struct Api {
                pub glBlitFramebuffer: unsafe extern "C" fn(
                    i32, i32, i32, i32, i32, i32, i32, i32, u32, u32,
                ),
                $(pub $name: unsafe extern "C" fn($($param: $ty),*) $(-> $ret)?,)*
            }

            static SYSTEM: OnceLock<Api> = OnceLock::new();
            static ANGLE: OnceLock<Api> = OnceLock::new();
            static USE_ANGLE: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);

            impl Api {
                /// Resolve every GL entry point from an already-opened
                /// driver library.
                pub(super) unsafe fn load(lib: *mut c_void) -> Option<Api> {
                    Some(Api {
                        glBlitFramebuffer: super::dlsym_fn(
                            lib, b"glBlitFramebuffer\0")?,
                        $($name: super::dlsym_fn(
                            lib, concat!(stringify!($name), "\0").as_bytes())?,)*
                    })
                }
            }

            pub(super) unsafe fn load(lib: *mut c_void) -> Option<Api> {
                Api::load(lib)
            }
            pub(super) fn install_system(api: Api) {
                let _ = SYSTEM.set(api);
            }
            pub(super) fn install_angle(api: Api) {
                let _ = ANGLE.set(api);
            }
            pub(super) fn select_system() {
                USE_ANGLE.store(false, std::sync::atomic::Ordering::Release);
            }
            pub(super) fn select_angle() {
                USE_ANGLE.store(true, std::sync::atomic::Ordering::Release);
            }
            pub(super) fn angle_ready() -> bool {
                ANGLE.get().is_some()
            }
            pub(super) fn ready() -> bool {
                active_opt().is_some()
            }
            fn active_opt() -> Option<&'static Api> {
                if USE_ANGLE.load(std::sync::atomic::Ordering::Relaxed) {
                    ANGLE.get()
                } else {
                    SYSTEM.get()
                }
            }
            pub(super) fn active() -> &'static Api {
                active_opt().expect("GL driver loaded")
            }

            #[inline(always)]
            #[allow(non_snake_case)]
            pub(crate) unsafe fn glBlitFramebuffer(
                src_x0: i32, src_y0: i32, src_x1: i32, src_y1: i32,
                dst_x0: i32, dst_y0: i32, dst_x1: i32, dst_y1: i32,
                mask: u32, filter: u32,
            ) {
                (active().glBlitFramebuffer)(
                    src_x0, src_y0, src_x1, src_y1,
                    dst_x0, dst_y0, dst_x1, dst_y1,
                    mask, filter,
                )
            }

            $(
                #[inline(always)]
                #[allow(non_snake_case)]
                pub(crate) unsafe fn $name($($param: $ty),*) $(-> $ret)? {
                    (active().$name)($($param),*)
                }
            )*
        }

        $(
            #[allow(non_snake_case)]
            fn $name(env: &mut Environment, regs: &mut Regs) {
                let Some(context) = current(env) else {
                    software(stringify!($name), env, regs);
                    return;
                };
                // SAFETY: the context is current on the caller's thread and
                // AArch64 guest pointers address this process's mapped memory.
                let result = unsafe { driver::$name($(argument!(regs, $bank, $slot, $ty)),*) };
                if matches!(stringify!($name), "glDrawArrays" | "glDrawElements") {
                    context.draws += 1;
                }
                return_value!(regs, result $(, $ret)?);
            }
        )*

        pub(super) fn register(tables: &mut [(&'static str, HostFn)]) {
            let native: HashMap<&str, HostFn> = [
                $((stringify!($name), $name as HostFn),)*
                ("glBindRenderbufferOES", glBindRenderbufferOES),
                ("glFramebufferRenderbufferOES", glFramebufferRenderbufferOES),
                ("glGenRenderbuffersOES", glGenRenderbuffersOES),
                ("glRenderbufferStorageOES", glRenderbufferStorageOES),
            ].into_iter().collect();
            SOFTWARE_GL.get_or_init(|| {
                tables.iter().filter(|(name, _)| native.contains_key(name)).copied().collect()
            });
            for (name, handler) in tables {
                if let Some(native) = native.get(name) {
                    *handler = *native;
                }
            }
        }
    };
}

macro_rules! alias {
    ($name:ident, $core:ident) => {
        #[allow(non_snake_case)]
        fn $name(env: &mut Environment, regs: &mut Regs) {
            if current(env).is_some() {
                $core(env, regs);
            } else {
                software(stringify!($name), env, regs);
            }
        }
    };
}
alias!(glBindRenderbufferOES, glBindRenderbuffer);
alias!(glFramebufferRenderbufferOES, glFramebufferRenderbuffer);
alias!(glGenRenderbuffersOES, glGenRenderbuffers);
alias!(glRenderbufferStorageOES, glRenderbufferStorage);

gles! {
    fn glActiveTexture(texture: u32 = x 0);
    fn glAttachShader(program: u32 = x 0, shader: u32 = x 1);
    fn glBindAttribLocation(program: u32 = x 0, index: u32 = x 1, name: *const u8 = x 2);
    fn glBindBuffer(target: u32 = x 0, buffer: u32 = x 1);
    fn glBindFramebuffer(target: u32 = x 0, framebuffer: u32 = x 1);
    fn glBindRenderbuffer(target: u32 = x 0, renderbuffer: u32 = x 1);
    fn glBindTexture(target: u32 = x 0, texture: u32 = x 1);
    fn glBindVertexArray(array: u32 = x 0);
    fn glBlendFunc(sfactor: u32 = x 0, dfactor: u32 = x 1);
    fn glBlendFuncSeparate(src_rgb: u32 = x 0, dst_rgb: u32 = x 1, src_alpha: u32 = x 2, dst_alpha: u32 = x 3);
    fn glBlendEquation(mode: u32 = x 0);
    fn glBlendEquationSeparate(mode_rgb: u32 = x 0, mode_alpha: u32 = x 1);
    fn glBlendColor(red: f32 = v 0, green: f32 = v 1, blue: f32 = v 2, alpha: f32 = v 3);
    fn glBufferData(target: u32 = x 0, size: isize = x 1, data: *const c_void = x 2, usage: u32 = x 3);
    fn glBufferSubData(target: u32 = x 0, offset: isize = x 1, size: isize = x 2, data: *const c_void = x 3);
    fn glCheckFramebufferStatus(target: u32 = x 0) -> u32;
    fn glClear(mask: u32 = x 0);
    fn glClearColor(red: f32 = v 0, green: f32 = v 1, blue: f32 = v 2, alpha: f32 = v 3);
    fn glClearDepthf(depth: f32 = v 0);
    fn glClearStencil(s: i32 = x 0);
    fn glCopyTexImage2D(target: u32 = x 0, level: i32 = x 1, internalformat: u32 = x 2, x: i32 = x 3, y: i32 = x 4, width: i32 = x 5, height: i32 = x 6, border: i32 = x 7);
    fn glCopyTexSubImage2D(target: u32 = x 0, level: i32 = x 1, xoffset: i32 = x 2, yoffset: i32 = x 3, x: i32 = x 4, y: i32 = x 5, width: i32 = x 6, height: i32 = x 7);
    fn glColorMask(red: u8 = x 0, green: u8 = x 1, blue: u8 = x 2, alpha: u8 = x 3);
    fn glCompileShader(shader: u32 = x 0);
    fn glCompressedTexImage2D(target: u32 = x 0, level: i32 = x 1, internalformat: u32 = x 2, width: i32 = x 3, height: i32 = x 4, border: i32 = x 5, imageSize: i32 = x 6, data: *const c_void = x 7);
    fn glCreateProgram() -> u32;
    fn glCreateShader(value_type: u32 = x 0) -> u32;
    fn glCullFace(mode: u32 = x 0);
    fn glFrontFace(mode: u32 = x 0);
    fn glDeleteBuffers(n: i32 = x 0, buffers: *const u32 = x 1);
    fn glDeleteFramebuffers(n: i32 = x 0, framebuffers: *const u32 = x 1);
    fn glDeleteProgram(program: u32 = x 0);
    fn glDeleteRenderbuffers(n: i32 = x 0, renderbuffers: *const u32 = x 1);
    fn glDeleteShader(shader: u32 = x 0);
    fn glDeleteTextures(n: i32 = x 0, textures: *const u32 = x 1);
    fn glDeleteVertexArrays(n: i32 = x 0, arrays: *const u32 = x 1);
    fn glDepthFunc(func: u32 = x 0);
    fn glDepthMask(flag: u8 = x 0);
    fn glDepthRangef(n: f32 = v 0, f: f32 = v 1);
    fn glDetachShader(program: u32 = x 0, shader: u32 = x 1);
    fn glDisable(cap: u32 = x 0);
    fn glDisableVertexAttribArray(index: u32 = x 0);
    fn glDrawArrays(mode: u32 = x 0, first: i32 = x 1, count: i32 = x 2);
    fn glDrawElements(mode: u32 = x 0, count: i32 = x 1, value_type: u32 = x 2, indices: *const c_void = x 3);
    fn glEnable(cap: u32 = x 0);
    fn glEnableVertexAttribArray(index: u32 = x 0);
    fn glFinish();
    fn glFlush();
    fn glLineWidth(width: f32 = v 0);
    fn glFramebufferRenderbuffer(target: u32 = x 0, attachment: u32 = x 1, renderbuffertarget: u32 = x 2, renderbuffer: u32 = x 3);
    fn glFramebufferTexture2D(target: u32 = x 0, attachment: u32 = x 1, textarget: u32 = x 2, texture: u32 = x 3, level: i32 = x 4);
    fn glGenBuffers(n: i32 = x 0, buffers: *mut u32 = x 1);
    fn glGenFramebuffers(n: i32 = x 0, framebuffers: *mut u32 = x 1);
    fn glGenRenderbuffers(n: i32 = x 0, renderbuffers: *mut u32 = x 1);
    fn glGenTextures(n: i32 = x 0, textures: *mut u32 = x 1);
    fn glGenVertexArrays(n: i32 = x 0, arrays: *mut u32 = x 1);
    fn glGenerateMipmap(target: u32 = x 0);
    fn glGetActiveAttrib(program: u32 = x 0, index: u32 = x 1, bufSize: i32 = x 2, length: *mut i32 = x 3, size: *mut i32 = x 4, value_type: *mut u32 = x 5, name: *mut u8 = x 6);
    fn glGetActiveUniform(program: u32 = x 0, index: u32 = x 1, bufSize: i32 = x 2, length: *mut i32 = x 3, size: *mut i32 = x 4, value_type: *mut u32 = x 5, name: *mut u8 = x 6);
    fn glGetAttribLocation(program: u32 = x 0, name: *const u8 = x 1) -> i32;
    fn glGetError() -> u32;
    fn glGetIntegerv(pname: u32 = x 0, data: *mut i32 = x 1);
    fn glGetFloatv(pname: u32 = x 0, data: *mut f32 = x 1);
    fn glGetBooleanv(pname: u32 = x 0, data: *mut u8 = x 1);
    fn glGetBufferParameteriv(target: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
    fn glGetAttachedShaders(program: u32 = x 0, max_count: i32 = x 1, count: *mut i32 = x 2, shaders: *mut u32 = x 3);
    fn glIsEnabled(cap: u32 = x 0) -> u8;
    fn glIsTexture(texture: u32 = x 0) -> u8;
    fn glGetProgramInfoLog(program: u32 = x 0, bufSize: i32 = x 1, length: *mut i32 = x 2, infoLog: *mut u8 = x 3);
    fn glGetProgramiv(program: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
    fn glValidateProgram(program: u32 = x 0);
    fn glGetRenderbufferParameteriv(target: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
    fn glGetShaderInfoLog(shader: u32 = x 0, bufSize: i32 = x 1, length: *mut i32 = x 2, infoLog: *mut u8 = x 3);
    fn glGetShaderPrecisionFormat(shadertype: u32 = x 0, precisiontype: u32 = x 1, range: *mut i32 = x 2, precision: *mut i32 = x 3);
    fn glGetShaderiv(shader: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
    fn glGetString(name: u32 = x 0) -> *const u8;
    fn glGetUniformLocation(program: u32 = x 0, name: *const u8 = x 1) -> i32;
    fn glLinkProgram(program: u32 = x 0);
    fn glPixelStorei(pname: u32 = x 0, param: i32 = x 1);
    fn glPolygonOffset(factor: f32 = v 0, units: f32 = v 1);
    fn glReadPixels(x: i32 = x 0, y: i32 = x 1, width: i32 = x 2, height: i32 = x 3, format: u32 = x 4, value_type: u32 = x 5, pixels: *mut c_void = x 6);
    fn glReleaseShaderCompiler();
    fn glRenderbufferStorage(target: u32 = x 0, internalformat: u32 = x 1, width: i32 = x 2, height: i32 = x 3);
    fn glRenderbufferStorageMultisample(target: u32 = x 0, samples: i32 = x 1, internalformat: u32 = x 2, width: i32 = x 3, height: i32 = x 4);
    fn glScissor(x: i32 = x 0, y: i32 = x 1, width: i32 = x 2, height: i32 = x 3);
    fn glShaderSource(shader: u32 = x 0, count: i32 = x 1, string: *const *const u8 = x 2, length: *const i32 = x 3);
    fn glStencilFunc(func: u32 = x 0, reference: i32 = x 1, mask: u32 = x 2);
    fn glStencilFuncSeparate(face: u32 = x 0, func: u32 = x 1, reference: i32 = x 2, mask: u32 = x 3);
    fn glStencilMask(mask: u32 = x 0);
    fn glStencilOp(fail: u32 = x 0, zfail: u32 = x 1, zpass: u32 = x 2);
    fn glStencilOpSeparate(face: u32 = x 0, fail: u32 = x 1, zfail: u32 = x 2, zpass: u32 = x 3);
    fn glTexImage2D(target: u32 = x 0, level: i32 = x 1, internalformat: i32 = x 2, width: i32 = x 3, height: i32 = x 4, border: i32 = x 5, format: u32 = x 6, value_type: u32 = x 7, pixels: *const c_void = x 8);
    fn glTexParameteri(target: u32 = x 0, pname: u32 = x 1, param: i32 = x 2);
    fn glTexStorage2D(target: u32 = x 0, levels: i32 = x 1, internalformat: u32 = x 2, width: i32 = x 3, height: i32 = x 4);
    fn glTexSubImage2D(target: u32 = x 0, level: i32 = x 1, xoffset: i32 = x 2, yoffset: i32 = x 3, width: i32 = x 4, height: i32 = x 5, format: u32 = x 6, value_type: u32 = x 7, pixels: *const c_void = x 8);
    fn glTexSubImage3D(target: u32 = x 0, level: i32 = x 1, xoffset: i32 = x 2, yoffset: i32 = x 3, zoffset: i32 = x 4, width: i32 = x 5, height: i32 = x 6, depth: i32 = x 7, format: u32 = stack 0, value_type: u32 = stack 4, pixels: *const c_void = stack 8);
    fn glUniform1fv(location: i32 = x 0, count: i32 = x 1, value: *const f32 = x 2);
    fn glUniform1i(location: i32 = x 0, value: i32 = x 1);
    fn glUniform1iv(location: i32 = x 0, count: i32 = x 1, value: *const i32 = x 2);
    fn glUniform2fv(location: i32 = x 0, count: i32 = x 1, value: *const f32 = x 2);
    fn glUniform2iv(location: i32 = x 0, count: i32 = x 1, value: *const i32 = x 2);
    fn glUniform3fv(location: i32 = x 0, count: i32 = x 1, value: *const f32 = x 2);
    fn glUniform3iv(location: i32 = x 0, count: i32 = x 1, value: *const i32 = x 2);
    fn glUniform4fv(location: i32 = x 0, count: i32 = x 1, value: *const f32 = x 2);
    fn glUniform4iv(location: i32 = x 0, count: i32 = x 1, value: *const i32 = x 2);
    fn glUniformMatrix2fv(location: i32 = x 0, count: i32 = x 1, transpose: u8 = x 2, value: *const f32 = x 3);
    fn glUniformMatrix3fv(location: i32 = x 0, count: i32 = x 1, transpose: u8 = x 2, value: *const f32 = x 3);
    fn glUniformMatrix4fv(location: i32 = x 0, count: i32 = x 1, transpose: u8 = x 2, value: *const f32 = x 3);
    fn glUseProgram(program: u32 = x 0);
    fn glVertexAttribPointer(index: u32 = x 0, size: i32 = x 1, value_type: u32 = x 2, normalized: u8 = x 3, stride: i32 = x 4, pointer: *const c_void = x 5);
    fn glViewport(x: i32 = x 0, y: i32 = x 1, width: i32 = x 2, height: i32 = x 3);
}

/// BGRA texture uploads. iOS games (Minecraft 0.10.4) upload pixels as
/// `GL_BGRA` (0x80e1); GLES drivers want RGBA for `GL_RGBA`, so the R and B
/// bytes are swapped here and the driver sees plain RGBA — without this the
/// colors render with red and blue exchanged (purple / wrong hues).
fn swizzle_bgra_upload(
    width: i32,
    height: i32,
    value_type: u32,
    pixels: *const c_void,
) -> Option<(Vec<u8>, u32, u32)> {
    if pixels.is_null() || width <= 0 || height <= 0 {
        return None;
    }
    // B,G,R,A memory layout: GL_UNSIGNED_BYTE and GL_UNSIGNED_INT_8_8_8_8_REV
    // with a BGRA format. A,R,G,B layout: GL_UNSIGNED_INT_8_8_8_8 with BGRA.
    let packed_argb = match value_type {
        0x1401 | 0x8368 => false, // GL_UNSIGNED_BYTE, GL_UNSIGNED_INT_8_8_8_8_REV
        0x8367 => true,           // GL_UNSIGNED_INT_8_8_8_8
        _ => return None,
    };
    // Respect the guest's GL_UNPACK_ROW_LENGTH / GL_UNPACK_ALIGNMENT.
    let (mut row_len, mut align) = (0i32, 4i32);
    unsafe {
        driver::glGetIntegerv(0x0d22, &mut row_len); // GL_UNPACK_ROW_LENGTH
        driver::glGetIntegerv(0x0cf5, &mut align); // GL_UNPACK_ALIGNMENT
    }
    let row_bytes = width as usize * 4;
    let src_stride = if row_len > 0 {
        row_len as usize * 4
    } else {
        let a = align.max(1) as usize;
        (row_bytes + a - 1) / a * a
    };
    let mut out = vec![0u8; row_bytes * height as usize];
    let src = unsafe { std::slice::from_raw_parts(pixels as *const u8, src_stride * height as usize) };
    for y in 0..height as usize {
        crate::metal_vk::swizzle_row_to_rgba(
            &mut out[y * row_bytes..(y + 1) * row_bytes],
            &src[y * src_stride..y * src_stride + row_bytes],
            packed_argb,
        );
    }
    Some((out, row_len as u32, align as u32))
}

#[allow(non_snake_case)]
fn teximage2d_bgra(env: &mut Environment, regs: &mut Regs) {
    let Some(_context) = current(env) else {
        software("glTexImage2D", env, regs);
        return;
    };
    let target = regs.arg_int(0) as u32;
    let level = regs.arg_int(1) as i32;
    let internalformat = regs.arg_int(2) as i32;
    let width = regs.arg_int(3) as i32;
    let height = regs.arg_int(4) as i32;
    let border = regs.arg_int(5) as i32;
    let format = regs.arg_int(6) as u32;
    let value_type = regs.arg_int(7) as u32;
    let pixels = regs.arg_int(8) as *const c_void;
    if format == 0x80e1 {
        if let Some((buf, row_len, align)) = swizzle_bgra_upload(width, height, value_type, pixels) {
            // The buffer is tightly packed; give the driver matching state.
            unsafe {
                driver::glPixelStorei(0x0d22, 0); // GL_UNPACK_ROW_LENGTH
                driver::glPixelStorei(0x0cf5, 1); // GL_UNPACK_ALIGNMENT
                driver::glTexImage2D(
                    target,
                    level,
                    0x1908, // GL_RGBA
                    width,
                    height,
                    border,
                    0x1908, // GL_RGBA
                    0x1401, // GL_UNSIGNED_BYTE
                    buf.as_ptr() as *const c_void,
                );
                driver::glPixelStorei(0x0d22, row_len as i32);
                driver::glPixelStorei(0x0cf5, align as i32);
            }
            return;
        }
    }
    unsafe {
        driver::glTexImage2D(
            target, level, internalformat, width, height, border, format, value_type, pixels,
        );
    }
}

#[allow(non_snake_case)]
fn texsubimage2d_bgra(env: &mut Environment, regs: &mut Regs) {
    let Some(_context) = current(env) else {
        software("glTexSubImage2D", env, regs);
        return;
    };
    let target = regs.arg_int(0) as u32;
    let level = regs.arg_int(1) as i32;
    let xoffset = regs.arg_int(2) as i32;
    let yoffset = regs.arg_int(3) as i32;
    let width = regs.arg_int(4) as i32;
    let height = regs.arg_int(5) as i32;
    let format = regs.arg_int(6) as u32;
    let value_type = regs.arg_int(7) as u32;
    let pixels = regs.arg_int(8) as *const c_void;
    if format == 0x80e1 {
        if let Some((buf, row_len, align)) = swizzle_bgra_upload(width, height, value_type, pixels) {
            unsafe {
                driver::glPixelStorei(0x0d22, 0);
                driver::glPixelStorei(0x0cf5, 1);
                driver::glTexSubImage2D(
                    target,
                    level,
                    xoffset,
                    yoffset,
                    width,
                    height,
                    0x1908,
                    0x1401,
                    buf.as_ptr() as *const c_void,
                );
                driver::glPixelStorei(0x0d22, row_len as i32);
                driver::glPixelStorei(0x0cf5, align as i32);
            }
            return;
        }
    }
    unsafe {
        driver::glTexSubImage2D(
            target, level, xoffset, yoffset, width, height, format, value_type, pixels,
        );
    }
}

/// Install the BGRA-aware texture upload wrappers over the plain forwarders.
pub(crate) fn register_texture_overrides(tables: &mut [(&'static str, HostFn)]) {
    let overrides: HashMap<&str, HostFn> = [
        ("glTexImage2D", teximage2d_bgra as HostFn),
        ("glTexSubImage2D", texsubimage2d_bgra as HostFn),
    ]
    .into_iter()
    .collect();
    for (name, handler) in tables {
        if let Some(native) = overrides.get(name) {
            *handler = *native;
        }
    }
}

// ---- GLES 1.1 fixed-function entry points ------------------------------
//
// These resolve *optionally* from the same driver library: a missing ES1
// symbol must never break the ES2/ES3 API load the way `Api::load`'s `?`
// chain would. When the driver provides them (ANGLE implements ES 1.1),
// fixed-function engines — Clickteam Fusion (FNAF), cocos2d-x (Geometry
// Dash) — render on the GPU; otherwise their calls fall through to the
// software rasterizer handlers untouched.

macro_rules! gles1 {
    ($(fn $name:ident($($param:ident: $ty:ty = $bank:ident $slot:literal),*) $(-> $ret:ty)?;)*) => {
        pub(crate) mod es1 {
            use super::c_void;
            use std::sync::OnceLock;

            pub(super) struct Es1Api {
                $(pub $name: Option<unsafe extern "C" fn($($param: $ty),*) $(-> $ret)?>,)*
            }

            static ES1: OnceLock<Es1Api> = OnceLock::new();

            impl Es1Api {
                unsafe fn load(lib: *mut c_void) -> Es1Api {
                    Es1Api {
                        $($name: super::dlsym_fn(lib, concat!(stringify!($name), "\0").as_bytes()),)*
                    }
                }
            }

            /// Resolve the ES1 entry points once. Returns false when the
            /// driver exposes no fixed-function API at all.
            pub(crate) unsafe fn ensure_loaded() -> bool {
                let api = ES1.get_or_init(|| Es1Api::load(super::gl_lib_handle()));
                api.glMatrixMode.is_some() || api.glVertexPointer.is_some()
            }

            fn active() -> Option<&'static Es1Api> {
                ES1.get()
            }

            $(
                #[allow(non_snake_case)]
                pub(crate) fn $name($($param: $ty),*) $(-> $ret)? {
                    let Some(f) = active().and_then(|a| a.$name) else {
                        // Not resolved: behave like the old no-op stubs.
                        $(let _ = stringify!($param);)*
                        $(let _ = $param;)*
                        return $(default_ret!($ret))?;
                    };
                    unsafe { f($($param),*) }
                }
            )*
        }

        $(
            #[allow(non_snake_case)]
            fn $name(env: &mut Environment, regs: &mut Regs) {
                let Some(_context) = current(env) else {
                    software(stringify!($name), env, regs);
                    return;
                };
                let result = es1::$name($(argument!(regs, $bank, $slot, $ty)),*);
                return_value!(regs, result $(, $ret)?);
            }
        )*

        pub(crate) fn register_es1(tables: &mut [(&'static str, HostFn)]) {
            let native: HashMap<&str, HostFn> = [
                $((stringify!($name), $name as HostFn),)*
            ].into_iter().collect();
            for (name, handler) in tables {
                if let Some(native) = native.get(name) {
                    *handler = *native;
                }
            }
        }
    };
}

macro_rules! default_ret {
    (u8) => { 0u8 };
    (i32) => { 0i32 };
    (u32) => { 0u32 };
    () => {};
}

gles1! {
    fn glAlphaFunc(func: u32 = x 0, ref_: f32 = v 0);
    fn glClipPlanef(plane: u32 = x 0, equation: *const f32 = x 1);
    fn glColor4f(red: f32 = v 0, green: f32 = v 1, blue: f32 = v 2, alpha: f32 = v 3);
    fn glColor4ub(red: u8 = x 0, green: u8 = x 1, blue: u8 = x 2, alpha: u8 = x 3);
    fn glColorPointer(size: i32 = x 0, value_type: u32 = x 1, stride: i32 = x 2, pointer: *const c_void = x 3);
    fn glDisableClientState(array: u32 = x 0);
    fn glEnableClientState(array: u32 = x 0);
    fn glFrustumf(left: f32 = v 0, right: f32 = v 1, bottom: f32 = v 2, top: f32 = v 3, near: f32 = v 4, far: f32 = v 5);
    fn glGetLightfv(light: u32 = x 0, pname: u32 = x 1, params: *mut f32 = x 2);
    fn glGetMaterialfv(face: u32 = x 0, pname: u32 = x 1, params: *mut f32 = x 2);
    fn glGetPointerv(pname: u32 = x 0, params: *mut *mut c_void = x 1);
    fn glGetTexEnvfv(target: u32 = x 0, pname: u32 = x 1, params: *mut f32 = x 2);
    fn glGetTexEnviv(target: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
    fn glLightModelf(pname: u32 = x 0, param: f32 = v 0);
    fn glLightModelfv(pname: u32 = x 0, params: *const f32 = x 1);
    fn glLightf(light: u32 = x 0, pname: u32 = x 1, param: f32 = v 0);
    fn glLightfv(light: u32 = x 0, pname: u32 = x 1, params: *const f32 = x 2);
    fn glLoadIdentity();
    fn glLoadMatrixf(m: *const f32 = x 0);
    fn glLogicOp(opcode: u32 = x 0);
    fn glMaterialf(face: u32 = x 0, pname: u32 = x 1, param: f32 = v 0);
    fn glMaterialfv(face: u32 = x 0, pname: u32 = x 1, params: *const f32 = x 2);
    fn glMatrixMode(mode: u32 = x 0);
    fn glMultMatrixf(m: *const f32 = x 0);
    fn glMultiTexCoord4f(target: u32 = x 0, s: f32 = v 0, t: f32 = v 1, r: f32 = v 2, q: f32 = v 3);
    fn glNormal3f(nx: f32 = v 0, ny: f32 = v 1, nz: f32 = v 2);
    fn glNormalPointer(value_type: u32 = x 0, stride: i32 = x 1, pointer: *const c_void = x 2);
    fn glOrthof(left: f32 = v 0, right: f32 = v 1, bottom: f32 = v 2, top: f32 = v 3, near: f32 = v 4, far: f32 = v 5);
    fn glPointParameterf(pname: u32 = x 0, param: f32 = v 0);
    fn glPointSize(size: f32 = v 0);
    fn glPopMatrix();
    fn glPushMatrix();
    fn glRotatef(angle: f32 = v 0, x: f32 = v 1, y: f32 = v 2, z: f32 = v 3);
    fn glSampleCoverage(value: f32 = v 0, invert: u8 = x 0);
    fn glScalef(x: f32 = v 0, y: f32 = v 1, z: f32 = v 2);
    fn glShadeModel(mode: u32 = x 0);
    fn glTexEnvf(target: u32 = x 0, pname: u32 = x 1, param: f32 = v 0);
    fn glTexEnvfv(target: u32 = x 0, pname: u32 = x 1, params: *const f32 = x 2);
    fn glTexEnvi(target: u32 = x 0, pname: u32 = x 1, param: i32 = x 2);
    fn glTexEnviv(target: u32 = x 0, pname: u32 = x 1, params: *const i32 = x 2);
    fn glTexParameterf(target: u32 = x 0, pname: u32 = x 1, param: f32 = v 0);
    fn glTranslatef(x: f32 = v 0, y: f32 = v 1, z: f32 = v 2);
    fn glVertexPointer(size: i32 = x 0, value_type: u32 = x 1, stride: i32 = x 2, pointer: *const c_void = x 3);
}

// ---- GLU helpers (OpenGLES ES1 library on iOS) --------------------------
//
// Real matrix math: build the matrix and hand it to glMultMatrixf exactly
// like the fixed-function pipeline expects. Fixed-function engines (cocos2d-x,
// Clickteam) call these from the OpenGLES framework.

#[allow(non_snake_case)]
fn gluPerspective(env: &mut Environment, regs: &mut Regs) {
    let Some(_context) = current(env) else {
        software("gluPerspective", env, regs);
        return;
    };
    let fovy = regs.arg_f32(0);
    let aspect = regs.arg_f32(1);
    let near = regs.arg_f32(2);
    let far = regs.arg_f32(3);
    let m = crate::metal_vk::perspective_matrix(fovy, aspect, near, far);
    es1::glMultMatrixf(m.as_ptr());
}

#[allow(non_snake_case)]
fn gluOrtho2D(env: &mut Environment, regs: &mut Regs) {
    let Some(_context) = current(env) else {
        software("gluOrtho2D", env, regs);
        return;
    };
    let l = regs.arg_f32(0);
    let r = regs.arg_f32(1);
    let b = regs.arg_f32(2);
    let t = regs.arg_f32(3);
    let m = crate::metal_vk::ortho_matrix(l, r, b, t, -1.0, 1.0);
    es1::glMultMatrixf(m.as_ptr());
}

#[allow(non_snake_case)]
fn gluLookAt(env: &mut Environment, regs: &mut Regs) {
    let Some(_context) = current(env) else {
        software("gluLookAt", env, regs);
        return;
    };
    // Nine floats: d0..d7 then the packed 32-bit stack slot.
    let eye = [regs.arg_f32(0), regs.arg_f32(1), regs.arg_f32(2)];
    let center = [regs.arg_f32(3), regs.arg_f32(4), regs.arg_f32(5)];
    // The ninth float arrives in the packed stack slot (d0..d7 hold eight).
    let up_z = unsafe { argument!(regs, stack, 0, f32) };
    let up = [regs.arg_f32(6), regs.arg_f32(7), up_z];
    let m = crate::metal_vk::look_at_matrix(eye, center, up);
    es1::glMultMatrixf(m.as_ptr());
}

/// Register the GLU helpers over the fixed-function tables.
pub(crate) fn register_glu(tables: &mut [(&'static str, HostFn)]) {
    let native: HashMap<&str, HostFn> = [
        ("gluPerspective", gluPerspective as HostFn),
        ("gluOrtho2D", gluOrtho2D as HostFn),
        ("gluLookAt", gluLookAt as HostFn),
    ]
    .into_iter()
    .collect();
    for (name, handler) in tables {
        if let Some(native) = native.get(name) {
            *handler = *native;
        }
    }
}
