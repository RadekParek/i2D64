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
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_ES3_BIT: i32 = 0x0040;
const EGL_CONTEXT_CLIENT_VERSION: i32 = 0x3098;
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

#[link(name = "EGL")]
extern "C" {
    fn eglGetDisplay(native_display: EglHandle) -> EglHandle;
    fn eglInitialize(display: EglHandle, major: *mut i32, minor: *mut i32) -> u32;
    fn eglBindAPI(api: u32) -> u32;
    fn eglChooseConfig(
        display: EglHandle,
        attrs: *const i32,
        configs: *mut EglHandle,
        capacity: i32,
        count: *mut i32,
    ) -> u32;
    fn eglCreatePbufferSurface(
        display: EglHandle,
        config: EglHandle,
        attrs: *const i32,
    ) -> EglHandle;
    fn eglCreateContext(
        display: EglHandle,
        config: EglHandle,
        share: EglHandle,
        attrs: *const i32,
    ) -> EglHandle;
    fn eglMakeCurrent(
        display: EglHandle,
        draw: EglHandle,
        read: EglHandle,
        context: EglHandle,
    ) -> u32;
    fn eglGetCurrentContext() -> EglHandle;
    fn eglDestroySurface(display: EglHandle, surface: EglHandle) -> u32;
    fn eglDestroyContext(display: EglHandle, context: EglHandle) -> u32;
    fn eglGetError() -> i32;
}

pub(super) struct Context {
    display: EglHandle,
    surface: EglHandle,
    context: EglHandle,
    read_framebuffer: u32,
    output_framebuffer: u32,
    output_renderbuffer: u32,
    output_size: (i32, i32),
    display_size: (i32, i32),
    pixels: Vec<u8>,
    draws: u64,
    logged_present_failure: bool,
}

impl Context {
    pub(super) fn new() -> Option<Self> {
        let configs = [
            EGL_SURFACE_TYPE,
            EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_ES3_BIT,
            EGL_NONE,
        ];
        let mut config = 0;
        let mut count = 0;
        // SAFETY: a null native display selects EGL_DEFAULT_DISPLAY and the
        // attribute arrays are terminated with EGL_NONE.
        unsafe {
            let display = eglGetDisplay(0);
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
            let context = eglCreateContext(
                display,
                config,
                0,
                [EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE].as_ptr(),
            );
            if context == 0 {
                eglDestroySurface(display, surface);
                return None;
            }
            Some(Self {
                display,
                surface,
                context,
                read_framebuffer: 0,
                output_framebuffer: 0,
                output_renderbuffer: 0,
                output_size: (0, 0),
                display_size: (0, 0),
                pixels: Vec::new(),
                draws: 0,
                logged_present_failure: false,
            })
        }
    }

    pub(super) fn make_current(&self) -> bool {
        unsafe { eglMakeCurrent(self.display, self.surface, self.surface, self.context) != 0 }
    }

    pub(super) fn clear_current(&self) -> bool {
        unsafe { eglMakeCurrent(self.display, 0, 0, 0) != 0 }
    }

    pub(super) fn log_egl_failure(operation: &str) {
        let error = unsafe { eglGetError() };
        log_info!("Android GLES: {operation} failed (EGL {error:#06x})");
    }

    pub(super) fn allocate_drawable(&mut self, target: u32, scale: f64) -> bool {
        let Ok(frame) = display_buffer().lock() else {
            return false;
        };
        let display_size = (frame.width as i32, frame.height as i32);
        drop(frame);
        let width = (f64::from(display_size.0) * scale).round() as i32;
        let height = (f64::from(display_size.1) * scale).round() as i32;
        unsafe {
            if target != GL_RENDERBUFFER || integer(GL_RENDERBUFFER_BINDING) == 0 {
                return false;
            }
            let max = integer(GL_MAX_RENDERBUFFER_SIZE);
            if width <= 0 || height <= 0 || width > max || height > max {
                log_info!("Android GLES: drawable {width}x{height} exceeds device limits (maximum {max}); lower Scalehack");
                return false;
            }
            driver::glRenderbufferStorage(target, GL_RGBA8, width, height);
            if renderbuffer_size() != (width, height) {
                return false;
            }
        }
        log_info!("Android GLES: drawable {width}x{height} at {scale}x content scale");
        self.display_size = display_size;
        true
    }

    pub(super) fn publish(&mut self, target: u32) -> bool {
        let Some((width, height)) = self.read_drawable(target) else {
            if !self.logged_present_failure {
                log_info!("Android GLES: presentRenderbuffer could not read a complete drawable");
                self.logged_present_failure = true;
            }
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

    fn read_drawable(&mut self, target: u32) -> Option<(u32, u32)> {
        let (width, height) = self.display_size;
        if target != GL_RENDERBUFFER || width == 0 || height == 0 {
            return None;
        }
        // SAFETY: the context is current and the byte vector is sized for
        // the tightly packed RGBA read below.
        unsafe {
            let renderbuffer = integer(GL_RENDERBUFFER_BINDING) as u32;
            if renderbuffer == 0 {
                return None;
            }
            let source_size = renderbuffer_size();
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
                return None;
            }
            if source_size != (width, height) && !self.downsample(source_size, renderbuffer) {
                driver::glBindFramebuffer(GL_READ_FRAMEBUFFER, previous_read);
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

fn current(env: &mut Environment) -> Option<&mut Context> {
    let graphics = &mut crate::state(env).graphics;
    graphics.android_gles.get_mut(&graphics.current_eagl_ctx)
}

static SOFTWARE_GL: OnceLock<HashMap<&'static str, HostFn>> = OnceLock::new();

fn software(name: &str, env: &mut Environment, regs: &mut Regs) {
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
        mod driver {
            use super::c_void;
            #[link(name = "GLESv3")]
            extern "C" {
                pub(super) fn glBlitFramebuffer(
                    src_x0: i32, src_y0: i32, src_x1: i32, src_y1: i32,
                    dst_x0: i32, dst_y0: i32, dst_x1: i32, dst_y1: i32,
                    mask: u32, filter: u32,
                );
                $(pub(super) fn $name($($param: $ty),*) $(-> $ret)?;)*
            }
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
    fn glBufferData(target: u32 = x 0, size: isize = x 1, data: *const c_void = x 2, usage: u32 = x 3);
    fn glBufferSubData(target: u32 = x 0, offset: isize = x 1, size: isize = x 2, data: *const c_void = x 3);
    fn glCheckFramebufferStatus(target: u32 = x 0) -> u32;
    fn glClear(mask: u32 = x 0);
    fn glClearColor(red: f32 = v 0, green: f32 = v 1, blue: f32 = v 2, alpha: f32 = v 3);
    fn glClearDepthf(depth: f32 = v 0);
    fn glClearStencil(s: i32 = x 0);
    fn glColorMask(red: u8 = x 0, green: u8 = x 1, blue: u8 = x 2, alpha: u8 = x 3);
    fn glCompileShader(shader: u32 = x 0);
    fn glCompressedTexImage2D(target: u32 = x 0, level: i32 = x 1, internalformat: u32 = x 2, width: i32 = x 3, height: i32 = x 4, border: i32 = x 5, imageSize: i32 = x 6, data: *const c_void = x 7);
    fn glCreateProgram() -> u32;
    fn glCreateShader(value_type: u32 = x 0) -> u32;
    fn glCullFace(mode: u32 = x 0);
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
    fn glFlush();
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
    fn glGetProgramInfoLog(program: u32 = x 0, bufSize: i32 = x 1, length: *mut i32 = x 2, infoLog: *mut u8 = x 3);
    fn glGetProgramiv(program: u32 = x 0, pname: u32 = x 1, params: *mut i32 = x 2);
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
