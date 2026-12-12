//! Redundant GL state-call elimination.
//!
//! Games re-send large amounts of identical GL state every frame
//! (`glBindTexture` to the texture already bound, the same sampler
//! uniform before every draw, identical texture parameters, ...). Each of
//! those calls costs a guest->host dispatch plus a driver round-trip.
//! This module remembers the last value of hot state and skips the calls
//! that cannot change anything — the safe core of "draw call batching":
//! real draw merging can reorder blending and would change pixels, while
//! redundant state elimination is observably identical (a repeat of a
//! valid call produces the same GL state and no error).
//!
//! Conservative invalidation keeps the remaining corner cases closed:
//! state queries (`glGetIntegerv`), object deletion and program relinks
//! flush the remembered values, and every cache miss just forwards.

use std::collections::HashMap;

/// Pure bookkeeping (unit-tested); the HLE wrappers below consult it.
///
/// The keying mirrors the real GL state model exactly:
/// - texture bindings live on `(texture unit, target)`,
/// - attrib pointers / vertex-attrib enables / element-array bindings
///   live on the current VAO (any VAO change drops them),
/// - blend/depth/cull/colormask are global,
/// - uniforms live on the current program (any program change drops
///   them),
/// - texture parameters live on texture *objects* and are not tracked
///   (the calls are too rare to be worth the keying risk).
#[derive(Default)]
pub(crate) struct StateTracker {
    textures: HashMap<(u32, u32), u32>,
    buffers: HashMap<u32, u32>,
    enables: HashMap<u32, bool>,
    active_tex: Option<u32>,
    blend: Option<(u32, u32)>,
    blend_sep: Option<(u32, u32, u32, u32)>,
    depth_func: Option<u32>,
    depth_mask: Option<u8>,
    cull: Option<u32>,
    color_mask: Option<(u8, u8, u8, u8)>,
    attrib_ptr: HashMap<u32, (i32, u32, u8, i32, u64)>,
    vao: Option<u32>,
    program: Option<u32>,
    uniforms: HashMap<i32, (u32, u64)>,
}

impl StateTracker {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn clear_uniforms(&mut self) {
        self.uniforms.clear();
    }

    pub(crate) fn on_delete_textures(&mut self) {
        self.textures.clear();
    }

    pub(crate) fn on_delete_buffers(&mut self) {
        self.buffers.clear();
    }

    /// GL_ELEMENT_ARRAY_BUFFER, attrib pointers and vertex-attrib enables
    /// are VAO state: forget them whenever the VAO binding changes.
    pub(crate) fn bind_vertex_array(&mut self, vao: u32) -> bool {
        if self.vao == Some(vao) {
            return true;
        }
        self.vao = Some(vao);
        self.attrib_ptr.clear();
        self.enables.clear();
        self.buffers.retain(|&target, _| target != 0x8893);
        false
    }

    pub(crate) fn on_delete_program(&mut self) {
        self.program = None;
        self.uniforms.clear();
    }

    /// Returns `true` when the call can be skipped (state already set).
    /// Bindings live on the current texture unit, so both take part in
    /// the key.
    pub(crate) fn bind_texture(&mut self, target: u32, id: u32) -> bool {
        let unit = self.active_tex.unwrap_or(0x84c0);
        if self.textures.get(&(unit, target)) == Some(&id) {
            return true;
        }
        self.textures.insert((unit, target), id);
        false
    }

    pub(crate) fn active_texture(&mut self, tex: u32) -> bool {
        if self.active_tex == Some(tex) {
            return true;
        }
        self.active_tex = Some(tex);
        false
    }

    /// Only `GL_ARRAY_BUFFER` and `GL_ELEMENT_ARRAY_BUFFER` are tracked:
    /// indexed binding points (`glBindBufferBase`/`Range`) also mutate the
    /// generic binding of other targets behind our back, so those always
    /// forward. `GL_ELEMENT_ARRAY_BUFFER` state is dropped on VAO changes.
    pub(crate) fn bind_buffer(&mut self, target: u32, id: u32) -> bool {
        if target != 0x8892 && target != 0x8893 {
            return false;
        }
        if self.buffers.get(&target) == Some(&id) {
            return true;
        }
        self.buffers.insert(target, id);
        false
    }

    pub(crate) fn enable(&mut self, cap: u32, on: bool) -> bool {
        if self.enables.get(&cap) == Some(&on) {
            return true;
        }
        self.enables.insert(cap, on);
        false
    }

    pub(crate) fn blend_func(&mut self, s: u32, d: u32) -> bool {
        if self.blend == Some((s, d)) {
            return true;
        }
        self.blend = Some((s, d));
        false
    }

    pub(crate) fn blend_func_separate(&mut self, a: u32, b: u32, c: u32, d: u32) -> bool {
        if self.blend_sep == Some((a, b, c, d)) {
            return true;
        }
        self.blend_sep = Some((a, b, c, d));
        false
    }

    pub(crate) fn depth_func(&mut self, func: u32) -> bool {
        if self.depth_func == Some(func) {
            return true;
        }
        self.depth_func = Some(func);
        false
    }

    pub(crate) fn depth_mask(&mut self, flag: u8) -> bool {
        if self.depth_mask == Some(flag) {
            return true;
        }
        self.depth_mask = Some(flag);
        false
    }

    pub(crate) fn cull_face(&mut self, mode: u32) -> bool {
        if self.cull == Some(mode) {
            return true;
        }
        self.cull = Some(mode);
        false
    }

    pub(crate) fn color_mask(&mut self, r: u8, g: u8, b: u8, a: u8) -> bool {
        if self.color_mask == Some((r, g, b, a)) {
            return true;
        }
        self.color_mask = Some((r, g, b, a));
        false
    }

    pub(crate) fn vertex_attrib_pointer(
        &mut self,
        index: u32,
        size: i32,
        ty: u32,
        normalized: u8,
        stride: i32,
        ptr_bits: u64,
    ) -> bool {
        let key = index;
        let val = (size, ty, normalized, stride, ptr_bits);
        if self.attrib_ptr.get(&key) == Some(&val) {
            return true;
        }
        self.attrib_ptr.insert(key, val);
        false
    }

    /// Returns `true` when the same program is already current.
    pub(crate) fn use_program(&mut self, program: u32) -> bool {
        if self.program == Some(program) {
            return true;
        }
        self.program = Some(program);
        self.uniforms.clear();
        false
    }

    pub(crate) fn uniform(&mut self, location: i32, kind: u32, value_hash: u64) -> bool {
        if self.uniforms.get(&location) == Some(&(kind, value_hash)) {
            return true;
        }
        self.uniforms.insert(location, (kind, value_hash));
        false
    }
}

#[cfg(target_os = "android")]
fn tracker() -> &'static std::sync::Mutex<StateTracker> {
    use std::sync::{Mutex, OnceLock};
    static T: OnceLock<Mutex<StateTracker>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(StateTracker::default()))
}

/// Called from the shader cache before/after a program relink.
#[cfg(target_os = "android")]
pub(crate) fn invalidate_uniforms() {
    if let Ok(mut t) = tracker().lock() {
        t.clear_uniforms();
    }
}

/// Called from the shader cache when a program is deleted.
#[cfg(target_os = "android")]
pub(crate) fn invalidate_program() {
    if let Ok(mut t) = tracker().lock() {
        t.on_delete_program();
    }
}

#[cfg(target_os = "android")]
mod handlers {
    use super::tracker;
    use crate::android_gles::{current, driver, software};
    use i2d64_core::abi::Regs;
    use i2d64_core::env::Environment;

    fn fnv(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    macro_rules! state_fn {
        ($name:ident, $method:ident, $($arg:ident : $ty:ty => $slot:expr),+) => {
            #[allow(non_snake_case)]
            pub(super) fn $name(env: &mut Environment, regs: &mut Regs) {
                let Some(_) = current(env) else {
                    software(stringify!($name), env, regs);
                    return;
                };
                $(let $arg = regs.arg_int($slot) as $ty;)+
                {
                    let mut t = tracker().lock().expect("gl state");
                    if t.$method($($arg),+) {
                        return;
                    }
                }
                // SAFETY: the context is current on this thread.
                unsafe { driver::$name($($arg),+) };
            }
        };
    }

    state_fn!(glBindTexture, bind_texture, target: u32 => 0, id: u32 => 1);
    state_fn!(glActiveTexture, active_texture, tex: u32 => 0);
    state_fn!(glBindBuffer, bind_buffer, target: u32 => 0, id: u32 => 1);
    state_fn!(glBlendFunc, blend_func, s: u32 => 0, d: u32 => 1);
    state_fn!(glBlendFuncSeparate, blend_func_separate, a: u32 => 0, b: u32 => 1, c: u32 => 2, d: u32 => 3);
    state_fn!(glDepthFunc, depth_func, func: u32 => 0);
    state_fn!(glDepthMask, depth_mask, flag: u8 => 0);
    state_fn!(glCullFace, cull_face, mode: u32 => 0);
    state_fn!(glColorMask, color_mask, r: u8 => 0, g: u8 => 1, b: u8 => 2, a: u8 => 3);

    #[allow(non_snake_case)]
    pub(super) fn glEnable(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glEnable", env, regs);
            return;
        };
        let cap = regs.arg_int(0) as u32;
        {
            let mut t = tracker().lock().expect("gl state");
            if t.enable(cap, true) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glEnable(cap) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glDisable(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glDisable", env, regs);
            return;
        };
        let cap = regs.arg_int(0) as u32;
        {
            let mut t = tracker().lock().expect("gl state");
            if t.enable(cap, false) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glDisable(cap) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glUseProgram(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glUseProgram", env, regs);
            return;
        };
        let program = regs.arg_int(0) as u32;
        {
            let mut t = tracker().lock().expect("gl state");
            if t.use_program(program) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glUseProgram(program) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glBindVertexArray(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glBindVertexArray", env, regs);
            return;
        };
        let array = regs.arg_int(0) as u32;
        {
            let mut t = tracker().lock().expect("gl state");
            if t.bind_vertex_array(array) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glBindVertexArray(array) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glVertexAttribPointer(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glVertexAttribPointer", env, regs);
            return;
        };
        let index = regs.arg_int(0) as u32;
        let size = regs.arg_int(1) as i32;
        let ty = regs.arg_int(2) as u32;
        let normalized = regs.arg_int(3) as u8;
        let stride = regs.arg_int(4) as i32;
        let ptr = regs.arg_int(5);
        {
            let mut t = tracker().lock().expect("gl state");
            if t.vertex_attrib_pointer(index, size, ty, normalized, stride, ptr) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe {
            driver::glVertexAttribPointer(index, size, ty, normalized, stride, ptr as *const _)
        };
    }

    #[allow(non_snake_case)]
    pub(super) fn glUniform1i(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glUniform1i", env, regs);
            return;
        };
        let location = regs.arg_int(0) as i32;
        let value = regs.arg_int(1) as i32;
        {
            let mut t = tracker().lock().expect("gl state");
            if t.uniform(location, 1, value as u32 as u64) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glUniform1i(location, value) };
    }

    macro_rules! uniform_vec_fn {
        ($name:ident, $kind:expr, $elems:expr, $ty:ty) => {
            #[allow(non_snake_case)]
            pub(super) fn $name(env: &mut Environment, regs: &mut Regs) {
                let Some(_) = current(env) else {
                    software(stringify!($name), env, regs);
                    return;
                };
                let location = regs.arg_int(0) as i32;
                let count = regs.arg_int(1) as i32;
                let value = regs.arg_int(2) as *const $ty;
                let hash = if location >= 0 && count > 0 && !value.is_null() {
                    // SAFETY: the pointer comes from the guest's own call.
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            value.cast::<u8>(),
                            (count as usize) * $elems * core::mem::size_of::<$ty>(),
                        )
                    };
                    fnv(bytes)
                } else {
                    0
                };
                {
                    let mut t = tracker().lock().expect("gl state");
                    if t.uniform(location, $kind, hash.wrapping_add(count as u64)) {
                        return;
                    }
                }
                // SAFETY: the context is current on this thread.
                unsafe { driver::$name(location, count, value) };
            }
        };
    }

    uniform_vec_fn!(glUniform1fv, 11, 1, f32);
    uniform_vec_fn!(glUniform1iv, 12, 1, i32);
    uniform_vec_fn!(glUniform2fv, 21, 2, f32);
    uniform_vec_fn!(glUniform3fv, 31, 3, f32);
    uniform_vec_fn!(glUniform4fv, 41, 4, f32);

    #[allow(non_snake_case)]
    pub(super) fn glUniformMatrix4fv(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glUniformMatrix4fv", env, regs);
            return;
        };
        let location = regs.arg_int(0) as i32;
        let count = regs.arg_int(1) as i32;
        let transpose = regs.arg_int(2) as u8;
        let value = regs.arg_int(3) as *const f32;
        let hash = if location >= 0 && count > 0 && !value.is_null() {
            // SAFETY: the pointer comes from the guest's own call.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    value.cast::<u8>(),
                    (count as usize) * 16 * core::mem::size_of::<f32>(),
                )
            };
            fnv(bytes).wrapping_add(u64::from(transpose) << 32)
        } else {
            0
        };
        {
            let mut t = tracker().lock().expect("gl state");
            if t.uniform(location, 44, hash.wrapping_add(count as u64)) {
                return;
            }
        }
        // SAFETY: the context is current on this thread.
        unsafe { driver::glUniformMatrix4fv(location, count, transpose, value) };
    }

    // Invalidation hooks: queries and deletes flush remembered values.

    #[allow(non_snake_case)]
    pub(super) fn glGetIntegerv(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glGetIntegerv", env, regs);
            return;
        };
        {
            let mut t = tracker().lock().expect("gl state");
            t.clear();
        }
        let pname = regs.arg_int(0) as u32;
        let data = regs.arg_int(1) as *mut i32;
        // SAFETY: the context is current and the pointer is the guest's.
        unsafe { driver::glGetIntegerv(pname, data) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glDeleteTextures(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glDeleteTextures", env, regs);
            return;
        };
        {
            let mut t = tracker().lock().expect("gl state");
            t.on_delete_textures();
        }
        let n = regs.arg_int(0) as i32;
        let textures = regs.arg_int(1) as *const u32;
        // SAFETY: the context is current and the pointer is the guest's.
        unsafe { driver::glDeleteTextures(n, textures) };
    }

    #[allow(non_snake_case)]
    pub(super) fn glDeleteBuffers(env: &mut Environment, regs: &mut Regs) {
        let Some(_) = current(env) else {
            software("glDeleteBuffers", env, regs);
            return;
        };
        {
            let mut t = tracker().lock().expect("gl state");
            t.on_delete_buffers();
        }
        let n = regs.arg_int(0) as i32;
        let buffers = regs.arg_int(1) as *const u32;
        // SAFETY: the context is current and the pointer is the guest's.
        unsafe { driver::glDeleteBuffers(n, buffers) };
    }
}

/// Install the state-elimination wrappers. Call after
/// `shader_cache::register` (wraps only plain forwarders).
#[cfg(target_os = "android")]
pub(super) fn register(tables: &mut [(&'static str, i2d64_core::abi::HostFn)]) {
    use i2d64_core::abi::HostFn;
    let ours: std::collections::HashMap<&str, HostFn> = [
        ("glBindTexture", handlers::glBindTexture as HostFn),
        ("glActiveTexture", handlers::glActiveTexture as HostFn),
        ("glBindBuffer", handlers::glBindBuffer as HostFn),
        ("glBlendFunc", handlers::glBlendFunc as HostFn),
        ("glBlendFuncSeparate", handlers::glBlendFuncSeparate as HostFn),
        ("glDepthFunc", handlers::glDepthFunc as HostFn),
        ("glDepthMask", handlers::glDepthMask as HostFn),
        ("glCullFace", handlers::glCullFace as HostFn),
        ("glColorMask", handlers::glColorMask as HostFn),
        ("glEnable", handlers::glEnable as HostFn),
        ("glDisable", handlers::glDisable as HostFn),
        ("glUseProgram", handlers::glUseProgram as HostFn),
        ("glBindVertexArray", handlers::glBindVertexArray as HostFn),
        ("glVertexAttribPointer", handlers::glVertexAttribPointer as HostFn),
        ("glUniform1i", handlers::glUniform1i as HostFn),
        ("glUniform1fv", handlers::glUniform1fv as HostFn),
        ("glUniform1iv", handlers::glUniform1iv as HostFn),
        ("glUniform2fv", handlers::glUniform2fv as HostFn),
        ("glUniform3fv", handlers::glUniform3fv as HostFn),
        ("glUniform4fv", handlers::glUniform4fv as HostFn),
        ("glUniformMatrix4fv", handlers::glUniformMatrix4fv as HostFn),
        ("glGetIntegerv", handlers::glGetIntegerv as HostFn),
        ("glDeleteTextures", handlers::glDeleteTextures as HostFn),
        ("glDeleteBuffers", handlers::glDeleteBuffers as HostFn),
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
mod gl_state_tests {
    use super::*;

    #[test]
    fn repeats_are_skipped_and_changes_forwarded() {
        let mut t = StateTracker::default();
        assert!(!t.bind_texture(0x0de1, 7), "first bind forwards");
        assert!(t.bind_texture(0x0de1, 7), "identical repeat is skipped");
        assert!(!t.bind_texture(0x0de1, 8), "different id forwards");
        assert!(!t.bind_texture(0x8513, 7), "other target forwards");
    }

    #[test]
    fn uniform_repeat_skips_but_program_switch_resets() {
        let mut t = StateTracker::default();
        assert!(!t.use_program(1));
        assert!(!t.uniform(3, 1, 42));
        assert!(t.uniform(3, 1, 42), "identical uniform skipped");
        assert!(!t.uniform(3, 1, 43), "changed value forwards");
        assert!(!t.use_program(2), "program switch forwards");
        assert!(!t.uniform(3, 1, 42), "uniform cache cleared on switch");
    }

    #[test]
    fn deletes_and_queries_flush() {
        let mut t = StateTracker::default();
        assert!(!t.bind_texture(0x0de1, 7));
        t.on_delete_textures();
        assert!(!t.bind_texture(0x0de1, 7), "binding re-forwards after delete");
        assert!(!t.enable(0x0b71, true));
        t.clear();
        assert!(!t.enable(0x0b71, true), "query flush forces forward");
    }

    #[test]
    fn same_texture_on_two_units_both_forward() {
        // The regression behind the black boxes: texture bindings are
        // per texture unit, so binding the same texture after switching
        // units must NOT be skipped.
        let mut t = StateTracker::default();
        assert!(!t.active_texture(0x84c0));
        assert!(!t.bind_texture(0x0de1, 7), "unit 0 binds tex 7");
        assert!(!t.active_texture(0x84c1));
        assert!(
            !t.bind_texture(0x0de1, 7),
            "same texture on unit 1 must forward"
        );
        assert!(t.bind_texture(0x0de1, 7), "immediate repeat may skip");
        assert!(!t.active_texture(0x84c0));
        assert!(
            t.bind_texture(0x0de1, 7),
            "unit 0 still holds tex 7 — the repeat is genuinely redundant"
        );
        assert!(
            !t.bind_texture(0x0de1, 8),
            "a different texture on unit 0 must forward"
        );
    }

    #[test]
    fn vao_switch_resets_attribs_enables_and_element_buffers() {
        let mut t = StateTracker::default();
        assert!(!t.bind_vertex_array(1));
        assert!(!t.bind_buffer(0x8893, 5), "element buffer on VAO 1");
        assert!(!t.vertex_attrib_pointer(0, 3, 0x1406, 0, 12, 0));
        assert!(!t.enable(0x8642, true), "vertex attrib enable on VAO 1");
        assert!(!t.bind_vertex_array(2), "VAO switch forwards");
        assert!(!t.bind_buffer(0x8893, 5), "element buffer re-forwards");
        assert!(
            !t.vertex_attrib_pointer(0, 3, 0x1406, 0, 12, 0),
            "attrib pointer re-forwards after VAO switch"
        );
        assert!(!t.enable(0x8642, true), "enable re-forwards after VAO switch");
    }

    #[test]
    fn untracked_buffer_targets_always_forward() {
        let mut t = StateTracker::default();
        assert!(!t.bind_buffer(0x8a11, 3), "uniform buffer target not cached");
        assert!(!t.bind_buffer(0x8a11, 3), "still forwards on repeat");
    }

    #[test]
    fn vector_uniforms_track_count_and_bytes() {
        let mut t = StateTracker::default();
        assert!(!t.uniform(0, 41, 111));
        assert!(t.uniform(0, 41, 111));
        assert!(!t.uniform(0, 41, 112), "different bytes forward");
        assert!(!t.uniform(0, 31, 111), "different kind forwards");
    }
}
