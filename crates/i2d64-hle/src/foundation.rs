/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! CoreFoundation (`CoreFoundation.framework`) and Foundation
//! (`Foundation.framework`) high-level emulation.

use crate::objc::{msg_send_1, MethodImp};
use crate::{guest_read_u64, guest_strdup, guest_string, guest_write_u32, guest_write_u64};
use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::guest_malloc;
use i2d64_log::log_info;
use p256::ecdsa::SigningKey;
use std::collections::HashMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct RegisteredTimer {
    pub timer_obj: GuestUSize,
    pub target: GuestUSize,
    pub selector: String,
    pub interval: f64,
    pub repeats: bool,
}

pub struct FoundationState {
    pub main_bundle: GuestUSize,
    pub file_manager: GuestUSize,
    pub user_defaults: GuestUSize,
    pub notification_center: GuestUSize,
    pub main_run_loop: GuestUSize,
    pub process_info: GuestUSize,
    pub main_thread: GuestUSize,
    pub bundle_path: String,
    pub sandbox_home: String,
    pub bundle_id: String,
    pub bundle_version: String,
    pub executable_name: String,
    pub defaults_kv: HashMap<String, GuestUSize>,
    pub timers: Vec<RegisteredTimer>,
    pub cstr_cache: HashMap<String, GuestUSize>,
    keychain: Vec<HashMap<String, GuestUSize>>,
    sec_keys: HashMap<GuestUSize, (SigningKey, bool)>,
}

impl FoundationState {
    pub fn new() -> Self {
        Self {
            main_bundle: 0,
            file_manager: 0,
            user_defaults: 0,
            notification_center: 0,
            main_run_loop: 0,
            process_info: 0,
            main_thread: 0,
            bundle_path: "/App.app".to_string(),
            sandbox_home: "/tmp".to_string(),
            bundle_id: "org.i2d64.guest".to_string(),
            bundle_version: "1.0".to_string(),
            executable_name: "App".to_string(),
            defaults_kv: HashMap::new(),
            timers: Vec::new(),
            cstr_cache: HashMap::new(),
            keychain: Vec::new(),
            sec_keys: HashMap::new(),
        }
    }

    pub fn intern_cstr(&mut self, s: &str) -> GuestUSize {
        if let Some(&p) = self.cstr_cache.get(s) {
            return p;
        }
        let p = guest_strdup(s);
        self.cstr_cache.insert(s.to_string(), p);
        p
    }
}

/// Configure bundle & sandbox paths before running `main`.
pub fn configure_bundle(
    env: &mut Environment,
    bundle_dir: &str,
    sandbox_home: &str,
    bundle_id: &str,
    version: &str,
    exec_name: &str,
) {
    let f = &mut crate::state(env).foundation;
    f.bundle_path = bundle_dir.to_string();
    f.sandbox_home = sandbox_home.to_string();
    if !bundle_id.is_empty() {
        f.bundle_id = bundle_id.to_string();
    }
    if !version.is_empty() {
        f.bundle_version = version.to_string();
    }
    if !exec_name.is_empty() {
        f.executable_name = exec_name.to_string();
    }
}

/// Tick any active `NSTimer`s on the main runloop.
pub fn tick_timers(env: &mut Environment) {
    let timers: Vec<(GuestUSize, GuestUSize, String, bool)> = crate::state(env)
        .foundation
        .timers
        .iter()
        .map(|t| (t.timer_obj, t.target, t.selector.clone(), t.repeats))
        .collect();
    crate::state(env).foundation.timers.retain(|t| t.repeats);
    for (timer_obj, target, sel, _) in timers {
        if target != 0 && !sel.is_empty() {
            let _ = msg_send_1(env, target, &sel, timer_obj);
        }
    }
}

// ---------------------------------------------------------------------------
// NSString / NSMutableString / CFString
// ---------------------------------------------------------------------------

fn hm_nsstring_with_utf8(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let cstr = regs.x[2];
    let text = unsafe { guest_string(cstr) }.unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(ns);
}

fn hm_nsstring_empty(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let ns = crate::state(env).objc.alloc_nsstring("");
    regs.set_ret_int(ns);
}

fn hm_nsstring_with_format(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let fmt_ptr = regs.x[2];
    let fmt = crate::state(env)
        .objc
        .read_nsstring(fmt_ptr)
        .unwrap_or_default();
    let text = format_nslog(env, regs, &fmt);
    let ns = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(ns);
}

fn hm_nsstring_utf8(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let cstr = crate::state(env).foundation.intern_cstr(&text);
    regs.set_ret_int(cstr);
}

fn hm_nsstring_length(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let len = crate::state(env)
        .objc
        .read_nsstring(recv)
        .map(|s| s.encode_utf16().count())
        .unwrap_or(0);
    regs.set_ret_int(len as u64);
}

fn hm_nsstring_is_equal(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    if recv == other {
        regs.set_ret_int(1);
        return;
    }
    let a = crate::state(env).objc.read_nsstring(recv);
    let b = crate::state(env).objc.read_nsstring(other);
    regs.set_ret_int((a.is_some() && a == b) as u64);
}

fn hm_nsstring_append(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let b = crate::state(env)
        .objc
        .read_nsstring(other)
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&format!("{a}{b}"));
    regs.set_ret_int(ns);
}

fn hm_nsstring_append_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let b = crate::state(env)
        .objc
        .read_nsstring(other)
        .unwrap_or_default();
    let joined = if a.ends_with('/') || a.is_empty() {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    };
    let ns = crate::state(env).objc.alloc_nsstring(&joined);
    regs.set_ret_int(ns);
}

fn hm_nsstring_delete_last_path(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let parent = std::path::Path::new(&a)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&parent);
    regs.set_ret_int(ns);
}

fn hm_nsstring_last_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let name = std::path::Path::new(&a)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&name);
    regs.set_ret_int(ns);
}

fn hm_nsstring_data_using_encoding(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let data_obj = alloc_nsdata(env, text.as_bytes());
    regs.set_ret_int(data_obj);
}

// ---------------------------------------------------------------------------
// NSData / NSMutableData
// ---------------------------------------------------------------------------

pub fn alloc_nsdata(env: &mut Environment, bytes: &[u8]) -> GuestUSize {
    let obj = crate::state(env).objc.alloc_object("NSData");
    populate_nsdata(env, obj, bytes);
    obj
}

fn populate_nsdata(env: &mut Environment, obj: GuestUSize, bytes: &[u8]) {
    let buf = guest_malloc(bytes.len().max(16) as GuestUSize).to_bits();
    if buf != 0 {
        unsafe { crate::guest_zero(buf, bytes.len().max(16)) };
        if !bytes.is_empty() {
            unsafe { crate::guest_write(buf, bytes) };
        }
    }
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
        entry.props.insert("bytes_ptr".to_string(), buf);
        entry.props.insert("length".to_string(), bytes.len() as u64);
        entry.bytes_val = bytes.to_vec();
    }
}

fn hm_nsdata_empty(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let obj = if sel.starts_with("init") && recv != 0 {
        populate_nsdata(env, recv, &[]);
        recv
    } else {
        alloc_nsdata(env, &[])
    };
    regs.set_ret_int(obj);
}

fn hm_nsdata_with_length(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let len = (regs.x[2] as usize).min(usize::MAX / 2);
    let bytes = vec![0u8; len];
    let obj = if sel.starts_with("init") && recv != 0 {
        populate_nsdata(env, recv, &bytes);
        recv
    } else {
        alloc_nsdata(env, &bytes)
    };
    regs.set_ret_int(obj);
}

fn hm_nsdata_with_bytes(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let ptr = regs.x[2];
    let len = regs.x[3] as usize;
    let bytes = if ptr >= 0x1000 && len > 0 && len <= usize::MAX / 2 {
        unsafe { crate::guest_read(ptr, len) }
    } else {
        Vec::new()
    };
    let obj = if sel.starts_with("init") && recv != 0 {
        populate_nsdata(env, recv, &bytes);
        recv
    } else {
        alloc_nsdata(env, &bytes)
    };
    regs.set_ret_int(obj);
}

fn hm_nsdata_with_data(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let src = regs.x[2];
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&src)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    let obj = if sel.starts_with("init") && recv != 0 {
        populate_nsdata(env, recv, &bytes);
        recv
    } else {
        alloc_nsdata(env, &bytes)
    };
    regs.set_ret_int(obj);
}

fn resolve_nsdata_path(env: &mut Environment, arg: GuestUSize) -> String {
    if let Some(p) = crate::state(env)
        .objc
        .objects
        .get(&arg)
        .and_then(|o| o.props.get("path").copied())
    {
        if let Some(s) = crate::state(env).objc.read_nsstring(p) {
            return s;
        }
    }
    crate::state(env)
        .objc
        .read_nsstring(arg)
        .unwrap_or_default()
}

fn hm_nsdata_with_file(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let path = resolve_nsdata_path(env, regs.x[2]);
    let err_out = if sel.contains("options:error:") {
        regs.x[4]
    } else if sel.contains("error:") {
        regs.x[3]
    } else {
        0
    };
    if err_out >= 0x1000 {
        unsafe { crate::guest_write_u64(err_out, 0) };
    }
    let mapped = crate::libc::translate_guest_path(env, &path);
    let data = std::fs::read(&mapped).or_else(|_| std::fs::read(&path));
    if let Ok(bytes) = data {
        let obj = if sel.starts_with("init") && recv != 0 {
            populate_nsdata(env, recv, &bytes);
            recv
        } else {
            alloc_nsdata(env, &bytes)
        };
        regs.set_ret_int(obj);
    } else {
        regs.set_ret_int(0);
    }
}

fn hm_nsdata_bytes(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let ptr = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("bytes_ptr").copied())
        .unwrap_or(0);
    regs.set_ret_int(ptr);
}

fn hm_nsdata_length(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let len = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("length").copied())
        .unwrap_or(0);
    regs.set_ret_int(len);
}

fn hm_nsdata_get_bytes(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let dst = regs.x[2];
    if dst < 0x1000 {
        regs.set_ret_int(0);
        return;
    }
    let Some(bytes) = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.bytes_val.clone())
    else {
        regs.set_ret_int(0);
        return;
    };
    if sel == "getBytes:range:" {
        let loc = (regs.x[3] as usize).min(bytes.len());
        let len = (regs.x[4] as usize).min(bytes.len().saturating_sub(loc));
        if len > 0 {
            unsafe { crate::guest_write(dst, &bytes[loc..loc + len]) };
        }
    } else if sel == "getBytes:length:" {
        let len = (regs.x[3] as usize).min(bytes.len());
        if len > 0 {
            unsafe { crate::guest_write(dst, &bytes[..len]) };
        }
    } else {
        if !bytes.is_empty() {
            unsafe { crate::guest_write(dst, &bytes) };
        }
    }
    regs.set_ret_int(0);
}

fn hm_nsdata_subdata(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let loc = regs.x[2] as usize;
    let len = regs.x[3] as usize;
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| {
            let b = &o.bytes_val;
            let start = loc.min(b.len());
            let end = start.saturating_add(len).min(b.len());
            b[start..end].to_vec()
        })
        .unwrap_or_default();
    let sub = alloc_nsdata(env, &bytes);
    regs.set_ret_int(sub);
}

fn hm_nsdata_write_file(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let path = resolve_nsdata_path(env, regs.x[2]);
    let mapped = crate::libc::translate_guest_path(env, &path);
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    if let Some(parent) = mapped.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let ok = std::fs::write(&mapped, &bytes).is_ok();
    regs.set_ret_int(ok as u64);
}

fn hm_nsdata_append_bytes(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let ptr = regs.x[2];
    let len = (regs.x[3] as usize).min(usize::MAX / 2);
    if ptr >= 0x1000 && len > 0 {
        let extra = unsafe { crate::guest_read(ptr, len) };
        let mut combined = crate::state(env)
            .objc
            .objects
            .get(&recv)
            .map(|o| o.bytes_val.clone())
            .unwrap_or_default();
        combined.extend_from_slice(&extra);
        populate_nsdata(env, recv, &combined);
    }
    regs.set_ret_int(0);
}

fn hm_nsdata_append_data(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    let extra = crate::state(env)
        .objc
        .objects
        .get(&other)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    if !extra.is_empty() {
        let mut combined = crate::state(env)
            .objc
            .objects
            .get(&recv)
            .map(|o| o.bytes_val.clone())
            .unwrap_or_default();
        combined.extend_from_slice(&extra);
        populate_nsdata(env, recv, &combined);
    }
    regs.set_ret_int(0);
}

fn hm_nsdata_set_length(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let new_len = (regs.x[2] as usize).min(usize::MAX / 2);
    let mut combined = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    combined.resize(new_len, 0);
    populate_nsdata(env, recv, &combined);
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// NSArray / NSMutableArray & NSDictionary / NSMutableDictionary
// ---------------------------------------------------------------------------

fn hm_nsarray_new(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    regs.set_ret_int(arr);
}

fn hm_nsarray_with_object(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let item = regs.x[2];
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if item != 0 {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
            o.array_val.push(item);
        }
    }
    regs.set_ret_int(arr);
}

fn hm_nsarray_with_objects_count(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let ptr = regs.x[2];
    let count = (regs.x[3] as usize).min(4096);
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    let mut items = Vec::with_capacity(count);
    if ptr != 0 {
        for i in 0..count {
            let v = unsafe { guest_read_u64(ptr + (i as GuestUSize) * 8) };
            items.push(v);
        }
    }
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

fn hm_nsarray_count(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let c = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.array_val.len())
        .unwrap_or(0);
    regs.set_ret_int(c as u64);
}

fn hm_nsarray_object_at(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let idx = regs.x[2] as usize;
    let val = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.array_val.get(idx).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

fn hm_nsarray_add(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let item = regs.x[2];
    if item != 0 {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.array_val.push(item);
        }
    }
    regs.set_ret_int(0);
}

fn hm_nsarray_with_objects_varargs(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    sel: &str,
) {
    let first = regs.x[2];
    let mut items = Vec::new();
    if first != 0 {
        items.push(first);
        let sp = regs.sp;
        if sp >= 0x10000 {
            for idx in 0..64u64 {
                let slot = sp + idx * 8;
                if !env.memory.is_mapped(slot, 8) {
                    break;
                }
                let val = unsafe { guest_read_u64(slot) };
                if val == 0 {
                    break;
                }
                items.push(val);
            }
        }
    }
    let obj = if sel.starts_with("init") && recv != 0 {
        recv
    } else if sel.contains("set") || sel.contains("Set") {
        crate::state(env).objc.alloc_object("NSMutableSet")
    } else {
        crate::state(env).objc.alloc_object("NSMutableArray")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
        o.array_val = items;
    }
    regs.set_ret_int(obj);
}

fn hm_nsarray_first_last(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let val = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| {
            if sel == "lastObject" {
                o.array_val.last().copied()
            } else {
                o.array_val.first().copied()
            }
        })
        .unwrap_or(0);
    regs.set_ret_int(val);
}

fn hm_nsarray_all_objects(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let items = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.array_val.clone())
        .unwrap_or_default();
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

fn hm_nsarray_contains(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let needle = regs.x[2];
    let found = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.array_val.iter().find(|&&x| x == needle).copied())
        .unwrap_or(0);
    if sel == "member:" {
        regs.set_ret_int(found);
    } else {
        regs.set_ret_int((found != 0) as u64);
    }
}

fn hm_nsarray_index_of(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let needle = regs.x[2];
    let idx = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.array_val.iter().position(|&x| x == needle))
        .map(|i| i as u64)
        .unwrap_or(0x7fff_ffff_ffff_ffff); // NSNotFound
    regs.set_ret_int(idx);
}

fn hm_nsarray_remove(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let arg = regs.x[2];
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        if sel == "removeAllObjects" {
            o.array_val.clear();
        } else if sel == "removeLastObject" {
            o.array_val.pop();
        } else if sel == "removeObjectAtIndex:" {
            let idx = arg as usize;
            if idx < o.array_val.len() {
                o.array_val.remove(idx);
            }
        } else {
            o.array_val.retain(|&x| x != arg);
        }
    }
    regs.set_ret_int(0);
}

fn hm_nsarray_with_array(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let src = regs.x[2];
    let items = crate::state(env)
        .objc
        .objects
        .get(&src)
        .map(|o| o.array_val.clone())
        .unwrap_or_default();
    if sel == "addObjectsFromArray:" || sel == "unionSet:" {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.array_val.extend(items);
        }
        regs.set_ret_int(0);
        return;
    }
    let obj = if sel.starts_with("init") && recv != 0 {
        recv
    } else if sel.contains("set") || sel.contains("Set") {
        crate::state(env).objc.alloc_object("NSMutableSet")
    } else {
        crate::state(env).objc.alloc_object("NSMutableArray")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
        o.array_val = items;
    }
    regs.set_ret_int(obj);
}

fn hm_nsfast_enum(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    // - (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state objects:(id *)stackbuf count:(NSUInteger)len
    let state_ptr = regs.x[2];
    let stackbuf = regs.x[3];
    let max_len = (regs.x[4] as usize).clamp(1, 64);
    if state_ptr < 0x1000 || stackbuf < 0x1000 {
        regs.set_ret_int(0);
        return;
    }
    let cur_idx = unsafe { guest_read_u64(state_ptr) as usize };
    let items: Vec<GuestUSize> = {
        let mut v = Vec::new();
        if let Some(o) = crate::state(env).objc.objects.get(&recv) {
            if !o.array_val.is_empty() {
                v = o.array_val.clone();
            } else if !o.dict_val.is_empty() {
                let keys: Vec<String> = o.dict_val.keys().cloned().collect();
                for k in keys {
                    v.push(crate::state(env).objc.alloc_nsstring(&k));
                }
            }
        }
        v
    };
    if cur_idx >= items.len() {
        regs.set_ret_int(0);
        return;
    }
    let batch = (items.len() - cur_idx).min(max_len);
    unsafe {
        for i in 0..batch {
            guest_write_u64(stackbuf + (i as u64) * 8, items[cur_idx + i]);
        }
        guest_write_u64(state_ptr, (cur_idx + batch) as u64);
        guest_write_u64(state_ptr + 8, stackbuf);
        guest_write_u64(state_ptr + 16, state_ptr + 24);
    }
    regs.set_ret_int(batch as u64);
}

fn hm_object_enumerator(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let items: Vec<GuestUSize> = {
        let mut v = Vec::new();
        if let Some(o) = crate::state(env).objc.objects.get(&recv) {
            if !o.array_val.is_empty() {
                v = o.array_val.clone();
            } else if !o.dict_val.is_empty() {
                if sel == "keyEnumerator" {
                    let keys: Vec<String> = o.dict_val.keys().cloned().collect();
                    for k in keys {
                        v.push(crate::state(env).objc.alloc_nsstring(&k));
                    }
                } else {
                    v = o.dict_val.values().copied().collect();
                }
            }
        }
        v
    };
    let en = crate::state(env).objc.alloc_object("NSEnumerator");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&en) {
        o.array_val = items;
        o.props.insert("idx".to_string(), 0);
    }
    regs.set_ret_int(en);
}

fn hm_nsenumerator_next(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let next = crate::state(env)
        .objc
        .objects
        .get_mut(&recv)
        .and_then(|o| {
            let idx = o.props.get("idx").copied().unwrap_or(0) as usize;
            let val = o.array_val.get(idx).copied();
            o.props.insert("idx".to_string(), (idx + 1) as u64);
            val
        })
        .unwrap_or(0);
    regs.set_ret_int(next);
}

fn hm_nsdict_new(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let d = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSMutableDictionary")
    };
    regs.set_ret_int(d);
}

fn hm_nsdict_with_object_key(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let val = regs.x[2];
    let key_ptr = regs.x[3];
    let key = crate::state(env).objc.dict_key(key_ptr);
    let d = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSMutableDictionary")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
        o.dict_val.insert(key.clone(), val);
        o.dict_key_obj.insert(key, key_ptr);
    }
    regs.set_ret_int(d);
}

fn hm_nsdict_with_objects_keys_count(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    sel: &str,
) {
    let objs_ptr = regs.x[2];
    let keys_ptr = regs.x[3];
    let count = (regs.x[4] as usize).min(4096);
    let d = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSMutableDictionary")
    };
    if objs_ptr >= 0x1000 && keys_ptr >= 0x1000 {
        for i in 0..count {
            let v = unsafe { guest_read_u64(objs_ptr + (i as u64) * 8) };
            let k_ptr = unsafe { guest_read_u64(keys_ptr + (i as u64) * 8) };
            let key = crate::state(env).objc.dict_key(k_ptr);
            if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
                o.dict_val.insert(key.clone(), v);
                o.dict_key_obj.insert(key, k_ptr);
            }
        }
    }
    regs.set_ret_int(d);
}

fn hm_nsdict_count(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let c = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .map(|o| o.dict_val.len() as u64)
        .unwrap_or(0);
    regs.set_ret_int(c);
}

fn hm_nsdict_remove(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    if sel == "removeAllObjects" {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.dict_val.clear();
            o.dict_key_obj.clear();
        }
    } else {
        let key_ptr = regs.x[2];
        let key = crate::state(env).objc.dict_key(key_ptr);
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.dict_val.remove(&key);
            o.dict_key_obj.remove(&key);
        }
    }
    regs.set_ret_int(0);
}

fn hm_nsdict_all_keys_values(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let items: Vec<GuestUSize> = if sel == "allKeys" {
        let keys: Vec<(GuestUSize, String)> = crate::state(env)
            .objc
            .objects
            .get(&recv)
            .map(|o| {
                o.dict_val
                    .keys()
                    .map(|k| (o.dict_key_obj.get(k).copied().unwrap_or(0), k.clone()))
                    .collect()
            })
            .unwrap_or_default();
        keys.into_iter()
            .map(|(key_obj, k)| {
                if key_obj != 0 {
                    key_obj
                } else {
                    crate::state(env).objc.alloc_nsstring(&k)
                }
            })
            .collect()
    } else {
        crate::state(env)
            .objc
            .objects
            .get(&recv)
            .map(|o| o.dict_val.values().copied().collect())
            .unwrap_or_default()
    };
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

fn hm_nsdict_object_for_key(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let key_ptr = regs.x[2];
    let key = crate::state(env).objc.dict_key(key_ptr);
    let val = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.dict_val.get(&key).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

fn hm_nsdict_set_object(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let val = regs.x[2];
    let key_ptr = regs.x[3];
    let key = crate::state(env).objc.dict_key(key_ptr);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.dict_val.insert(key.clone(), val);
        o.dict_key_obj.insert(key, key_ptr);
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// NSNumber
// ---------------------------------------------------------------------------

fn hm_nsnumber_bool(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let n = crate::state(env).objc.intern_nsbool(regs.x[2] != 0);
    regs.set_ret_int(n);
}

fn hm_nsnumber_int(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let val = regs.x[2];
    let n = crate::state(env)
        .objc
        .intern_nsnumber(val, (val as i64 as f64).to_bits());
    regs.set_ret_int(n);
}

fn hm_nsnumber_float(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let f = f32::from_bits(regs.v[0][0] as u32) as f64;
    let n = crate::state(env)
        .objc
        .intern_nsnumber(f as i64 as u64, f.to_bits());
    regs.set_ret_int(n);
}

fn hm_nsnumber_double(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let d = f64::from_bits(regs.v[0][0]);
    let n = crate::state(env)
        .objc
        .intern_nsnumber(d as i64 as u64, d.to_bits());
    regs.set_ret_int(n);
}

fn hm_nsnumber_get_int(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let v = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("int").copied())
        .unwrap_or(0);
    regs.set_ret_int(v);
}

fn hm_nsnumber_get_float(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let bits = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("double").copied())
        .unwrap_or(0);
    let f = f64::from_bits(bits) as f32;
    regs.set_ret_f32(f);
}

fn hm_nsnumber_get_double(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let bits = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("double").copied())
        .unwrap_or(0);
    regs.set_ret_f64(f64::from_bits(bits));
}

// ---------------------------------------------------------------------------
// NSBundle & NSFileManager & NSUserDefaults
// ---------------------------------------------------------------------------

fn hm_nsbundle_main(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let b = crate::state(env).foundation.main_bundle;
    regs.set_ret_int(b);
}

fn hm_nsbundle_with_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let path_ns = regs.x[2];
    let path = crate::state(env)
        .objc
        .read_nsstring(path_ns)
        .unwrap_or_default();
    let b = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSBundle")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&b) {
        o.str_val = Some(path);
    }
    regs.set_ret_int(b);
}

fn ensure_bundle_loaded(env: &mut Environment, recv: GuestUSize) {
    let already_loaded = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("loaded").copied())
        .unwrap_or(0)
        != 0;
    if already_loaded {
        return;
    }
    let bpath = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.str_val.clone())
        .unwrap_or_else(|| crate::state(env).foundation.bundle_path.clone());
    let dir = std::path::Path::new(&bpath);
    if dir.is_dir() {
        let stem = dir
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut candidate = dir.join(&stem);
        if !candidate.is_file() {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let fname = p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_ascii_lowercase())
                            .unwrap_or_default();
                        if !fname.ends_with(".plist")
                            && !fname.ends_with(".nib")
                            && !fname.ends_with(".png")
                            && !fname.ends_with(".car")
                        {
                            candidate = p;
                            break;
                        }
                    }
                }
            }
        }
        if candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                let opts = i2d64_core::loader::LoadOptions {
                    patch_code: true,
                    app_bundle: env.app_bundle.clone().or_else(|| Some(dir.to_path_buf())),
                };
                match i2d64_core::loader::load_dylib(env, &candidate, &bytes, &opts) {
                    Ok(idx) => {
                        crate::objc::run_pending_objc_loads(env);
                        let inits = env
                            .images
                            .get(idx)
                            .map(|i| i.init_functions.clone())
                            .unwrap_or_default();
                        if !inits.is_empty() {
                            i2d64_log::log_info!(
                                "running {} initializer(s) in {}",
                                inits.len(),
                                candidate.display()
                            );
                        }
                        for func in inits {
                            let mut iregs = Regs::new();
                            let stack_top = env.threads.current_stack_top();
                            if let Err(err) = i2d64_core::abi::call_guest_function(
                                env,
                                func,
                                &mut iregs,
                                &[],
                                stack_top,
                            ) {
                                env.stop_with_report(
                                    &format!("{} initializer failed: {err}", candidate.display()),
                                    &iregs,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        i2d64_log::log_warn!(
                            "NSBundle load of {:?} failed ({}); using HLE fallback classes",
                            candidate,
                            e
                        );
                    }
                }
            }
        }
    }
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("loaded".to_string(), 1);
    }
}

fn hm_nsbundle_load(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    ensure_bundle_loaded(env, recv);
    regs.set_ret_int(1);
}

fn hm_nsbundle_principal_class(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    ensure_bundle_loaded(env, recv);
    let bpath = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.str_val.clone())
        .unwrap_or_default();
    let stem = std::path::Path::new(&bpath)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "NSObject".to_string());
    let cls = crate::state(env).objc.ensure_class(&stem, Some("NSObject"));
    regs.set_ret_int(cls);
}

fn hm_nsbundle_class_named(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let name_ns = regs.x[2];
    let name = crate::state(env)
        .objc
        .read_nsstring(name_ns)
        .unwrap_or_else(|| "NSObject".to_string());
    let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
    regs.set_ret_int(cls);
}

fn hm_nsbundle_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let p = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.str_val.clone())
        .unwrap_or_else(|| crate::state(env).foundation.bundle_path.clone());
    let ns = crate::state(env).objc.alloc_nsstring(&p);
    regs.set_ret_int(ns);
}

fn hm_nsbundle_id(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let id = crate::state(env).foundation.bundle_id.clone();
    let ns = crate::state(env).objc.alloc_nsstring(&id);
    regs.set_ret_int(ns);
}

fn hm_nsbundle_exec_path(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let p = {
        let f = &crate::state(env).foundation;
        format!("{}/{}", f.bundle_path, f.executable_name)
    };
    let ns = crate::state(env).objc.alloc_nsstring(&p);
    regs.set_ret_int(ns);
}

fn hm_nsbundle_path_for_resource(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    sel: &str,
) {
    let name_ns = regs.x[2];
    let ext_ns = regs.x[3];
    let subdir_ns = if sel.contains("inDirectory:") {
        regs.x[4]
    } else {
        0
    };
    let name = crate::state(env)
        .objc
        .read_nsstring(name_ns)
        .unwrap_or_default();
    let ext = crate::state(env)
        .objc
        .read_nsstring(ext_ns)
        .unwrap_or_default();
    let subdir = if subdir_ns != 0 {
        crate::state(env)
            .objc
            .read_nsstring(subdir_ns)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let bundle = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.str_val.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::state(env).foundation.bundle_path.clone());
    let filename = if ext.is_empty() || name.ends_with(&format!(".{ext}")) {
        name.clone()
    } else {
        format!("{name}.{ext}")
    };
    let base_dir = if subdir.is_empty() {
        bundle.clone()
    } else {
        format!("{bundle}/{subdir}")
    };
    let full = format!("{base_dir}/{filename}");
    if std::path::Path::new(&bundle).is_dir() {
        let candidates = [
            full.clone(),
            format!("{base_dir}/{name}@2x.{ext}"),
            format!("{base_dir}/{name}@3x.{ext}"),
            format!("{base_dir}/{name}-hd.{ext}"),
            format!("{bundle}/Data/{filename}"),
            format!("{bundle}/Resources/{filename}"),
            format!("{bundle}/Base.lproj/{filename}"),
            format!("{bundle}/en.lproj/{filename}"),
        ];
        for cand in &candidates {
            if std::path::Path::new(cand).exists() {
                let ns = crate::state(env).objc.alloc_nsstring(cand);
                regs.set_ret_int(ns);
                return;
            }
        }
        // Case-insensitive search inside base_dir
        let target_lower = filename.to_ascii_lowercase();
        if let Ok(rd) = std::fs::read_dir(&base_dir) {
            for entry in rd.flatten() {
                if entry.file_name().to_string_lossy().to_ascii_lowercase() == target_lower {
                    let found = entry.path().to_string_lossy().to_string();
                    let ns = crate::state(env).objc.alloc_nsstring(&found);
                    regs.set_ret_int(ns);
                    return;
                }
            }
        }
        regs.set_ret_int(0);
        return;
    }
    let ns = crate::state(env).objc.alloc_nsstring(&full);
    regs.set_ret_int(ns);
}

fn hm_nsbundle_info_key(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    hm_nsbundle_info_dict(env, regs, recv, "infoDictionary");
    let dict = regs.x[0];
    let val = crate::state(env)
        .objc
        .objects
        .get(&dict)
        .and_then(|o| o.dict_val.get(&key).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

fn hm_nsbundle_url_for_resource(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    sel: &str,
) {
    hm_nsbundle_path_for_resource(env, regs, recv, sel);
    let path_ns = regs.x[0];
    let url = crate::state(env).objc.alloc_object("NSURL");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&url) {
        o.props.insert("path".to_string(), path_ns);
    }
    regs.set_ret_int(url);
}

fn hm_nsbundle_info_dict(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let d = crate::state(env).objc.alloc_object("NSMutableDictionary");
    let id = crate::state(env).foundation.bundle_id.clone();
    let ver = crate::state(env).foundation.bundle_version.clone();
    let exec = crate::state(env).foundation.executable_name.clone();
    let id_ns = crate::state(env).objc.alloc_nsstring(&id);
    let ver_ns = crate::state(env).objc.alloc_nsstring(&ver);
    let exec_ns = crate::state(env).objc.alloc_nsstring(&exec);
    // The forced language also overrides the bundle's development
    // region, so a game that localizes from Info.plist agrees with
    // what NSLocale reports.
    let lang = app_language(env).to_string();
    let lang_ns = crate::state(env).objc.alloc_nsstring(&lang);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
        o.dict_val.insert("CFBundleIdentifier".to_string(), id_ns);
        o.dict_val
            .insert("CFBundleShortVersionString".to_string(), ver_ns);
        o.dict_val.insert("CFBundleVersion".to_string(), ver_ns);
        o.dict_val.insert("CFBundleExecutable".to_string(), exec_ns);
        o.dict_val
            .insert("CFBundleDevelopmentRegion".to_string(), lang_ns);
    }
    regs.set_ret_int(d);
}

fn hm_nsfilemanager_default(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let fm = crate::state(env).foundation.file_manager;
    regs.set_ret_int(fm);
}

fn hm_nsfilemanager_exists(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let path_ns = regs.x[2];
    let is_dir_out = regs.x[3];
    let path = crate::state(env)
        .objc
        .read_nsstring(path_ns)
        .unwrap_or_default();
    let meta = std::fs::metadata(&path);
    if let Ok(m) = meta {
        if is_dir_out != 0 {
            unsafe { *(is_dir_out as *mut u8) = m.is_dir() as u8 };
        }
        regs.set_ret_int(1);
    } else {
        regs.set_ret_int(0);
    }
}

fn hm_nsfilemanager_create_dir(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let path_ns = regs.x[2];
    if let Some(p) = crate::state(env).objc.read_nsstring(path_ns) {
        let _ = std::fs::create_dir_all(&p);
    }
    regs.set_ret_int(1);
}

fn hm_nsfilemanager_copy(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // copyItemAtPath:toPath:error:
    let src = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let dst = crate::state(env)
        .objc
        .read_nsstring(regs.x[3])
        .unwrap_or_default();
    let err_out = regs.x[4];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let src = crate::libc::translate_guest_path(env, &src);
    let dst = crate::libc::translate_guest_path(env, &dst);
    if src.as_os_str().is_empty() || dst.as_os_str().is_empty() {
        regs.set_ret_int(0);
        return;
    }
    let ok = if src.is_dir() {
        fn copy_tree(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
            std::fs::create_dir_all(dst)?;
            for e in std::fs::read_dir(src)? {
                let e = e?;
                let to = dst.join(e.file_name());
                if e.file_type()?.is_dir() {
                    copy_tree(&e.path(), &to)?;
                } else {
                    std::fs::copy(e.path(), &to)?;
                }
            }
            Ok(())
        }
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        copy_tree(&src, &dst).is_ok()
    } else {
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::copy(&src, &dst).is_ok()
    };
    regs.set_ret_int(ok as u64);
}

fn hm_nsfilemanager_move(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // moveItemAtPath:toPath:error:
    let src = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let dst = crate::state(env)
        .objc
        .read_nsstring(regs.x[3])
        .unwrap_or_default();
    let err_out = regs.x[4];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let src = crate::libc::translate_guest_path(env, &src);
    let dst = crate::libc::translate_guest_path(env, &dst);
    if src.as_os_str().is_empty() || dst.as_os_str().is_empty() {
        regs.set_ret_int(0);
        return;
    }
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let ok = std::fs::rename(&src, &dst).is_ok();
    regs.set_ret_int(ok as u64);
}

fn hm_nsfilemanager_remove(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // removeItemAtPath:error:  (absent paths succeed — callers treat this
    // as idempotent cleanup before re-creating the file).
    let path = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let err_out = regs.x[3];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let path = crate::libc::translate_guest_path(env, &path);
    let ok = if path.is_dir() {
        std::fs::remove_dir_all(&path).is_ok()
    } else if path.exists() {
        std::fs::remove_file(&path).is_ok()
    } else {
        true
    };
    regs.set_ret_int(ok as u64);
}

fn hm_nsfilemanager_create_file(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // createFileAtPath:contents:attributes:
    let path = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let data_obj = regs.x[3];
    let path = crate::libc::translate_guest_path(env, &path);
    let bytes: Vec<u8> = if data_obj != 0 {
        crate::state(env)
            .objc
            .objects
            .get(&data_obj)
            .map(|o| o.bytes_val.clone())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let ok = if path.as_os_str().is_empty() {
        false
    } else {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, &bytes).is_ok()
    };
    regs.set_ret_int(ok as u64);
}

fn hm_nsfilemanager_contents_dir(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // contentsOfDirectoryAtPath:error: -> NSArray<NSString*>
    let path = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let err_out = regs.x[3];
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    let path = crate::libc::translate_guest_path(env, &path);
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    let mut items: Vec<GuestUSize> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&path) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "." || name == ".." {
                continue;
            }
            let s = crate::state(env).objc.alloc_object("NSString");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&s) {
                o.str_val = Some(name);
            }
            items.push(s);
        }
    }
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

fn hm_nsuserdefaults_standard(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let ud = crate::state(env).foundation.user_defaults;
    regs.set_ret_int(ud);
}

fn hm_nsuserdefaults_get(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    let val = crate::state(env)
        .foundation
        .defaults_kv
        .get(&key)
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(val);
}

/// `-[NSUserDefaults stringForKey:]`: real iOS returns the value only when
/// it is string-shaped and nil otherwise. Returning a stored NSNumber here
/// makes callers grab `UTF8String` of a non-string (empty text) and feed it
/// to parsers — keep the type discipline Apple documents.
fn hm_nsuserdefaults_get_string(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    let val = crate::state(env)
        .foundation
        .defaults_kv
        .get(&key)
        .copied()
        .unwrap_or(0);
    let ok = val != 0 && crate::state(env).objc.read_nsstring(val).is_some();
    regs.set_ret_int(if ok { val } else { 0 });
}

/// `integerForKey:` / `boolForKey:` / `doubleForKey:` / `floatForKey:`
/// read the stored value's numeric payload and return 0 for missing keys
/// or non-numeric values (Apple's documented defaults).
fn hm_nsuserdefaults_get_number(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    sel: &str,
) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    let val = crate::state(env)
        .foundation
        .defaults_kv
        .get(&key)
        .copied()
        .unwrap_or(0);
    let (int, double, is_bool) = crate::state(env)
        .objc
        .objects
        .get(&val)
        .map(|o| {
            (
                o.props.get("int").copied(),
                o.props.get("double").copied(),
                o.props.contains_key("bool"),
            )
        })
        .unwrap_or((None, None, false));
    match sel {
        "boolValue" | "boolForKey:" => {
            let v = if is_bool {
                int.unwrap_or(0) != 0
            } else {
                int.unwrap_or(0) != 0 || double.map(|b| f64::from_bits(b) != 0.0).unwrap_or(false)
            };
            regs.set_ret_int(v as u64);
        }
        "floatForKey:" => {
            regs.set_ret_f32(double.map(|b| f64::from_bits(b) as f32).unwrap_or(0.0));
        }
        "doubleForKey:" => {
            regs.set_ret_f64(double.map(f64::from_bits).unwrap_or(0.0));
        }
        _ => {
            regs.set_ret_int(int.unwrap_or(0));
        }
    }
}

/// `setInteger:/setBool:/setFloat:/setDouble:forKey:` store a real
/// `NSNumber` (interned), matching what a later `objectForKey:` expects.
fn hm_nsuserdefaults_set_number(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    sel: &str,
) {
    let key_ns = regs.x[3];
    let obj = match sel {
        "setBool:forKey:" => crate::state(env).objc.intern_nsbool(regs.x[2] != 0),
        "setFloat:forKey:" => {
            let f = f32::from_bits(regs.v[0][0] as u32) as f64;
            crate::state(env)
                .objc
                .intern_nsnumber(f as i64 as u64, f.to_bits())
        }
        "setDouble:forKey:" => {
            let d = f64::from_bits(regs.v[0][0]);
            crate::state(env)
                .objc
                .intern_nsnumber(d as i64 as u64, d.to_bits())
        }
        _ => {
            let v = regs.x[2];
            crate::state(env)
                .objc
                .intern_nsnumber(v, (v as i64 as f64).to_bits())
        }
    };
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    crate::state(env).foundation.defaults_kv.insert(key, obj);
    regs.set_ret_int(0);
}

fn hm_nsuserdefaults_remove(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    crate::state(env).foundation.defaults_kv.remove(&key);
    regs.set_ret_int(0);
}

fn hm_nsuserdefaults_set(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let val = regs.x[2];
    let key_ns = regs.x[3];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    crate::state(env).foundation.defaults_kv.insert(key, val);
    regs.set_ret_int(0);
}

fn hm_nsuserdefaults_sync(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(1);
}

fn hm_nsnotif_default(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let nc = crate::state(env).foundation.notification_center;
    regs.set_ret_int(nc);
}

fn hm_nsrunloop_main(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let rl = crate::state(env).foundation.main_run_loop;
    regs.set_ret_int(rl);
}

fn hm_nsrunloop_run_mode(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    crate::dispatch_pthread::drain_one_main_task(env);
    // Return NO (0) so `while ([[NSRunLoop currentRunLoop] runMode:... beforeDate:...])`
    // exits immediately without spinning forever.
    regs.set_ret_int(0);
}

fn hm_nsrunloop_add_timer(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let timer = regs.x[2];
    if timer != 0 {
        let already = crate::state(env)
            .foundation
            .timers
            .iter()
            .any(|t| t.timer_obj == timer);
        if !already {
            let (target, sel_name, interval, repeats) = crate::state(env)
                .objc
                .objects
                .get(&timer)
                .map(|o| {
                    let tgt = o.props.get("target").copied().unwrap_or(0);
                    let sp = o.props.get("sel").copied().unwrap_or(0);
                    let iv = f64::from_bits(o.props.get("interval").copied().unwrap_or(0));
                    let rep = o.props.get("repeats").copied().unwrap_or(0) != 0;
                    (tgt, sp, iv, rep)
                })
                .unwrap_or((0, 0, 0.016, false));
            let sel_str = crate::state(env).objc.sel_name(sel_name);
            if target != 0 && !sel_str.is_empty() {
                crate::state(env).foundation.timers.push(RegisteredTimer {
                    timer_obj: timer,
                    target,
                    selector: sel_str,
                    interval,
                    repeats,
                });
            }
        }
    }
    regs.set_ret_int(0);
}

fn hm_nstimer_scheduled(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let is_init_fire = sel.starts_with("initWithFireDate:");
    let interval = f64::from_bits(regs.v[0][0]);
    let target = if is_init_fire { regs.x[3] } else { regs.x[2] };
    let sel_ptr = if is_init_fire { regs.x[4] } else { regs.x[3] };
    let user_info = if is_init_fire { regs.x[5] } else { regs.x[4] };
    let repeats = if is_init_fire {
        regs.x[6] != 0
    } else {
        regs.x[5] != 0
    };
    let sel_name = crate::state(env).objc.sel_name(sel_ptr);
    let timer = if is_init_fire && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSTimer")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&timer) {
        o.props.insert("target".to_string(), target);
        o.props.insert("sel".to_string(), sel_ptr);
        o.props.insert("userInfo".to_string(), user_info);
        o.props.insert("interval".to_string(), interval.to_bits());
        o.props.insert("repeats".to_string(), repeats as u64);
        o.props.insert("valid".to_string(), 1);
    }
    if target != 0 && !sel_name.is_empty() {
        crate::state(env).foundation.timers.push(RegisteredTimer {
            timer_obj: timer,
            target,
            selector: sel_name,
            interval,
            repeats,
        });
    }
    regs.set_ret_int(timer);
}

fn hm_nstimer_invalidate(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    crate::state(env)
        .foundation
        .timers
        .retain(|t| t.timer_obj != recv);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
        o.props.insert("valid".to_string(), 0);
    }
    regs.set_ret_int(0);
}

fn hm_nstimer_is_valid(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let valid = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("valid").copied())
        .unwrap_or(1);
    regs.set_ret_int(valid);
}

fn hm_nstimer_fire(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let found = crate::state(env)
        .foundation
        .timers
        .iter()
        .find(|t| t.timer_obj == recv)
        .map(|t| (t.target, t.selector.clone()));
    if let Some((target, sel)) = found {
        if target != 0 && !sel.is_empty() {
            let _ = msg_send_1(env, target, &sel, recv);
        }
    }
    regs.set_ret_int(0);
}

fn hm_nsthread_main(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let t = crate::state(env).foundation.main_thread;
    regs.set_ret_int(t);
}

/// Spawn a host worker thread that performs `sel` on `target` with
/// `object` (after an optional delay). The worker self-registers its
/// guest stack through `call_guest_function`, exactly like a pthread
/// worker, so guest code (and any HLE it calls) runs with normal
/// semantics.
fn nsthread_run_selector(env: &mut Environment, sel_ptr: u64, target: u64, object: u64, delay: f64) {
    static NEXT_TID: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0x7000_0080);
    if target == 0 || sel_ptr == 0 {
        return;
    }
    if !(delay.is_finite() && delay >= 0.0) {
        return;
    }
    let delay = delay.min(3600.0);
    let Some(session) = env.worker_session() else {
        // No native worker support in this configuration: perform inline.
        if delay > 0.0 {
            std::thread::sleep(std::time::Duration::from_secs_f64(delay));
        }
        let mut call = Regs::new();
        call.x[0] = target;
        call.x[1] = sel_ptr;
        call.x[2] = object;
        let _ = crate::objc::s_objc_msgSend(env, &mut call);
        return;
    };
    let handle = NEXT_TID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match std::thread::Builder::new()
        .name("ios-nsthread".to_string())
        .spawn(move || {
            if delay > 0.0 {
                std::thread::sleep(std::time::Duration::from_secs_f64(delay));
            }
            let env_ptr = session.as_ptr();
            let lock = unsafe { (*env_ptr).lock.clone() };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let guard = lock.lock();
                let env = unsafe { &mut *env_ptr };
                let mut call = Regs::new();
                call.x[0] = target;
                call.x[1] = sel_ptr;
                call.x[2] = object;
                let _ = crate::objc::s_objc_msgSend(env, &mut call);
                drop(guard);
            }));
            if outcome.is_err() {
                i2d64_log::log_error!("NSThread worker {handle:#x} panicked");
            }
            // Same thread-exit destructors as pthread workers.
            {
                let lock = unsafe { (*env_ptr).lock.clone() };
                let _guard = lock.lock();
                let env = unsafe { &mut *env_ptr };
                crate::dispatch_pthread::run_thread_destructors(env, handle);
            }
            Ok(0u64)
        }) {
        Ok(worker) => {
            crate::dispatch_pthread::register_host_worker(env, handle, worker);
        }
        Err(_) => {
            i2d64_log::log_warn!("NSThread detach failed to spawn; running inline");
            let mut call = Regs::new();
            call.x[0] = target;
            call.x[1] = sel_ptr;
            call.x[2] = object;
            let _ = crate::objc::s_objc_msgSend(env, &mut call);
        }
    }
}

fn hm_nsthread_detach(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // detachNewThreadSelector:toTarget:withObject:
    let selector = regs.x[2];
    let target = regs.x[3];
    let object = regs.x[4];
    regs.set_ret_int(0);
    nsthread_run_selector(env, selector, target, object, 0.0);
}

fn hm_perform_selector_thread(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // performSelector:onThread:withObject:waitUntilDone:
    let selector = regs.x[2];
    let object = regs.x[4];
    let wait = regs.x[5] != 0;
    let recv = regs.x[0];
    regs.set_ret_int(0);
    if wait {
        // Blocking contract: perform it here so the work is complete
        // before returning, exactly as waitUntilDone promises.
        let mut call = Regs::new();
        call.x[0] = recv;
        call.x[1] = selector;
        call.x[2] = object;
        let _ = crate::objc::s_objc_msgSend(env, &mut call);
    } else {
        nsthread_run_selector(env, selector, recv, object, 0.0);
    }
}

fn hm_perform_selector_delay(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // performSelector:withObject:afterDelay:
    let selector = regs.x[2];
    let object = regs.x[3];
    let delay = f64::from_bits(regs.x[4]);
    let recv = regs.x[0];
    regs.set_ret_int(0);
    nsthread_run_selector(env, selector, recv, object, delay);
}

fn hm_nsthread_sleep(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // sleepForTimeInterval:
    let secs = f64::from_bits(regs.x[2]);
    if secs.is_finite() && secs > 0.0 {
        std::thread::sleep(std::time::Duration::from_secs_f64(secs.min(60.0)));
    }
    regs.set_ret_int(0);
}

fn hm_nsthread_is_main(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(1);
}

fn hm_nsprocessinfo_shared(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let pi = crate::state(env).foundation.process_info;
    regs.set_ret_int(pi);
}

fn hm_nsprocessinfo_osver(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    // NSOperatingSystemVersion is a three-word struct returned in x0, x1, x2.
    let (major, minor, patch) = crate::availability::emulated_ios_version(env);
    regs.x[0] = u64::from(major);
    regs.x[1] = u64::from(minor);
    regs.x[2] = u64::from(patch);
}

fn hm_nsprocessinfo_cores(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(6);
}

fn hm_nsprocessinfo_mem(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(env.settings.ram_limit_mb as u64 * 1024 * 1024);
}

fn hm_nsurl_file(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let path_ns = regs.x[2];
    let url = crate::state(env).objc.alloc_object("NSURL");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&url) {
        o.props.insert("path".to_string(), path_ns);
    }
    regs.set_ret_int(url);
}

fn hm_nsurl_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let p = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("path").copied())
        .unwrap_or_else(|| {
            let b = crate::state(env).foundation.bundle_path.clone();
            crate::state(env).objc.alloc_nsstring(&b)
        });
    regs.set_ret_int(p);
}

// ---------------------------------------------------------------------------
// CoreFoundation & Foundation C functions
// ---------------------------------------------------------------------------

/// Substitute the common Foundation format specifiers using Darwin ARM64
/// variadic argument slots on the caller's stack.
fn format_nslog(env: &mut Environment, regs: &Regs, fmt: &str) -> String {
    let mut slot = 0usize;
    let stack_end = env
        .memory
        .region_containing(regs.sp)
        .filter(|region| {
            region.contains(regs.sp, 1) && region.prot & i2d64_core::memory::PROT_READ != 0
        })
        .map_or(0, |region| region.end());
    let mut next = || -> u64 {
        let address = regs.sp.saturating_add(slot as u64 * 8);
        slot += 1;
        if address.saturating_add(8) <= stack_end {
            unsafe { guest_read_u64(address) }
        } else {
            0
        }
    };
    format_nslog_with(env, fmt, &mut next)
}

/// NSLog-family formatter with a pluggable argument source (register/
/// stack varargs for NSLog, a `va_list` cursor for NSLogv).
fn format_nslog_with(
    env: &mut Environment,
    fmt: &str,
    next_arg: &mut dyn FnMut() -> u64,
) -> String {
    let mut out = String::with_capacity(fmt.len() + 32);
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        // flags / width / precision / length
        let mut spec = String::from("%");
        while let Some(&c2) = chars.peek() {
            if c2.is_ascii_digit() || ".-+ #0*".contains(c2) {
                spec.push(c2);
                chars.next();
                if c2 == '*' {
                    let _ = next_arg(); // width from an arg
                }
            } else {
                break;
            }
        }
        let len = {
            let mut l = String::new();
            while let Some(&c2) = chars.peek() {
                if c2 == 'l' || c2 == 'h' || c2 == 'z' || c2 == 't' || c2 == 'q' {
                    l.push(c2);
                    chars.next();
                } else {
                    break;
                }
            }
            l
        };
        let conv = chars.next().unwrap_or('%');
        match conv {
            '%' => out.push('%'),
            's' => {
                let p = next_arg();
                out.push_str(&crate::guest_cstring(env, p).unwrap_or_default());
            }
            '@' => {
                let p = next_arg();
                let s = crate::state(env).objc.read_nsstring(p);
                out.push_str(&s.unwrap_or_else(|| format!("<{p:#x}>")));
            }
            'd' | 'i' => {
                let v = next_arg();
                let v = match len.as_str() {
                    "l" | "ll" | "z" | "t" | "q" => v as i64,
                    "h" => v as i16 as i64,
                    _ => v as i32 as i64,
                };
                out.push_str(&v.to_string());
            }
            'u' => {
                let v = next_arg();
                let v = match len.as_str() {
                    "l" | "ll" | "z" | "t" | "q" => v,
                    "h" => v as u16 as u64,
                    _ => v as u32 as u64,
                };
                out.push_str(&v.to_string());
            }
            'x' | 'X' => {
                let v = next_arg();
                if conv == 'x' {
                    out.push_str(&format!("{v:x}"));
                } else {
                    out.push_str(&format!("{v:X}"));
                }
            }
            'p' => out.push_str(&format!("{:#x}", next_arg())),
            'c' => out.push(next_arg() as u8 as char),
            'f' | 'g' | 'e' | 'G' | 'E' => {
                let v = f64::from_bits(next_arg());
                out.push_str(&format!("{v}"));
                let _ = (spec, conv);
            }
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

pub fn s_NSLog(env: &mut Environment, regs: &mut Regs) {
    let fmt_ptr = regs.arg_int(0);
    let msg = crate::state(env)
        .objc
        .read_nsstring(fmt_ptr)
        .unwrap_or_else(|| "<NSLog>".to_string());
    let msg = if msg.contains('%') {
        format_nslog(env, regs, &msg)
    } else {
        msg
    };
    log_info!("[NSLog] {}", msg);
    regs.set_ret_int(0);
}

/// `NSLogv(NSString *format, va_list args)`: the variadic-list sibling
/// of NSLog. Unity engines call this from their C logging bridge.
pub fn s_NSLogv(env: &mut Environment, regs: &mut Regs) {
    let fmt_ptr = regs.arg_int(0);
    let mut cursor = regs.arg_int(1);
    let msg = crate::state(env)
        .objc
        .read_nsstring(fmt_ptr)
        .unwrap_or_else(|| "<NSLogv>".to_string());
    let msg = if msg.contains('%') {
        let mut next = move || -> u64 {
            if cursor == 0 {
                return 0;
            }
            let v = unsafe { guest_read_u64(cursor) };
            cursor += 8;
            v
        };
        format_nslog_with(env, &msg, &mut next)
    } else {
        msg
    };
    log_info!("[NSLog] {}", msg);
    regs.set_ret_int(0);
}

pub fn s_NSSearchPathForDirectoriesInDomains(env: &mut Environment, regs: &mut Regs) {
    let directory = regs.arg_int(0);
    let home = crate::state(env).foundation.sandbox_home.clone();
    let sub = match directory {
        1 => "Documents",
        5 => "Library",
        13 => "Library/Caches",
        14 => "Library/Application Support",
        _ => "Documents",
    };
    let full = format!("{home}/{sub}");
    let _ = std::fs::create_dir_all(&full);
    let path_ns = crate::state(env).objc.alloc_nsstring(&full);
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val.push(path_ns);
    }
    regs.set_ret_int(arr);
}

pub fn s_NSHomeDirectory(env: &mut Environment, regs: &mut Regs) {
    let home = crate::state(env).foundation.sandbox_home.clone();
    let ns = crate::state(env).objc.alloc_nsstring(&home);
    regs.set_ret_int(ns);
}

pub fn s_NSTemporaryDirectory(env: &mut Environment, regs: &mut Regs) {
    let tmp = format!("{}/tmp/", crate::state(env).foundation.sandbox_home);
    let _ = std::fs::create_dir_all(&tmp);
    let ns = crate::state(env).objc.alloc_nsstring(&tmp);
    regs.set_ret_int(ns);
}

pub fn current_cfa_time() -> f64 {
    // Seconds between 1970-01-01 and 2001-01-01 = 978307200.0
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() - 978_307_200.0)
        .unwrap_or(750_000_000.0)
}

#[cfg(test)]
#[test]
fn repeated_guest_clock_reads_stay_within_host_elapsed_time() {
    let start = current_cfa_time();
    let host_start = std::time::Instant::now();
    for _ in 0..512 {
        std::hint::black_box(current_cfa_time());
    }
    let elapsed = current_cfa_time() - start;
    assert!(elapsed <= host_start.elapsed().as_secs_f64() + 0.02);
}

pub fn s_CFAbsoluteTimeGetCurrent(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_f64(current_cfa_time());
}

pub fn s_CFStringCreateWithCString(env: &mut Environment, regs: &mut Regs) {
    let cstr = regs.arg_int(1);
    let text = unsafe { guest_string(cstr) }.unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(ns);
}

pub fn s_CFStringGetCString(env: &mut Environment, regs: &mut Regs) {
    let cfstr = regs.arg_int(0);
    let buf = regs.arg_int(1);
    let buf_size = regs.arg_int(2) as usize;
    let text = crate::state(env)
        .objc
        .read_nsstring(cfstr)
        .unwrap_or_default();
    if buf != 0 && buf_size > text.len() {
        unsafe { crate::guest_write_string(buf, &text) };
        regs.set_ret_int(1);
    } else {
        regs.set_ret_int(0);
    }
}

pub fn s_CFStringGetCStringPtr(env: &mut Environment, regs: &mut Regs) {
    let cfstr = regs.arg_int(0);
    let text = crate::state(env)
        .objc
        .read_nsstring(cfstr)
        .unwrap_or_default();
    let ptr = crate::state(env).foundation.intern_cstr(&text);
    regs.set_ret_int(ptr);
}

pub fn s_CFStringGetLength(env: &mut Environment, regs: &mut Regs) {
    let cfstr = regs.arg_int(0);
    hm_nsstring_length(env, regs, cfstr, "length");
}

pub fn s_CFBundleGetMainBundle(env: &mut Environment, regs: &mut Regs) {
    let b = crate::state(env).foundation.main_bundle;
    regs.set_ret_int(b);
}

pub fn s_CFBundleCopyBundleURL(env: &mut Environment, regs: &mut Regs) {
    let p = crate::state(env).foundation.bundle_path.clone();
    let path_ns = crate::state(env).objc.alloc_nsstring(&p);
    let url = crate::state(env).objc.alloc_object("NSURL");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&url) {
        o.props.insert("path".to_string(), path_ns);
    }
    regs.set_ret_int(url);
}

pub fn s_CFURLGetFileSystemRepresentation(env: &mut Environment, regs: &mut Regs) {
    let url = regs.arg_int(0);
    let buf = regs.arg_int(2);
    let max_len = regs.arg_int(3) as usize;
    let path_ns = crate::state(env)
        .objc
        .objects
        .get(&url)
        .and_then(|o| o.props.get("path").copied())
        .unwrap_or(0);
    let path = crate::state(env)
        .objc
        .read_nsstring(path_ns)
        .unwrap_or_else(|| crate::state(env).foundation.bundle_path.clone());
    if buf != 0 && max_len > path.len() {
        unsafe { crate::guest_write_string(buf, &path) };
        regs.set_ret_int(1);
    } else {
        regs.set_ret_int(0);
    }
}

pub fn s_CFRetain(_env: &mut Environment, regs: &mut Regs) {
    let cf = regs.arg_int(0);
    regs.set_ret_int(cf);
}

pub fn s_CFRelease(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_CFRunLoopGetMain(env: &mut Environment, regs: &mut Regs) {
    let rl = crate::state(env).foundation.main_run_loop;
    regs.set_ret_int(rl);
}

pub fn s_CFRunLoopRunInMode(env: &mut Environment, regs: &mut Regs) {
    crate::dispatch_pthread::drain_one_main_task(env);
    // Return kCFRunLoopRunFinished (1) so `while (CFRunLoopRunInMode(...) == kCFRunLoopRunHandledSource (4))`
    // and `while (CFRunLoopRunInMode(...) == kCFRunLoopRunTimedOut (3))` exit immediately without hanging.
    regs.set_ret_int(1);
}

pub fn s_NSSetUncaughtExceptionHandler(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_NSGetUncaughtExceptionHandler(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_CFUUIDCreate(env: &mut Environment, regs: &mut Regs) {
    let u = crate::state(env).objc.alloc_object("NSUUID");
    regs.set_ret_int(u);
}

pub fn s_CFUUIDCreateString(env: &mut Environment, regs: &mut Regs) {
    let ns = crate::state(env)
        .objc
        .alloc_nsstring("00000000-0000-4000-8000-000000000001");
    regs.set_ret_int(ns);
}

pub fn s_CFBooleanGetValue(env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let val = if let Some(o) = crate::state(env).objc.objects.get(&ptr) {
        o.props
            .get("bool")
            .copied()
            .or_else(|| o.props.get("int").copied())
            .unwrap_or(0)
            != 0
    } else if ptr >= 0x10000 {
        // Legacy raw-cell shape: u32 value at the head of a plain blob.
        unsafe { crate::guest_read_u32(ptr) != 0 }
    } else {
        ptr != 0
    };
    regs.set_ret_int(val as u64);
}

fn hm_nsstring_float_val(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let s = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let v: f32 = s.trim().parse().unwrap_or_else(|_| {
        s.trim()
            .split(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0.0)
    });
    regs.set_ret_f32(v);
}

fn hm_nsstring_double_val(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let s = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let v: f64 = s.trim().parse().unwrap_or_else(|_| {
        s.trim()
            .split(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0.0)
    });
    regs.set_ret_f64(v);
}

fn hm_nsstring_int_val(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let s = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let v: i64 = s.trim().parse().unwrap_or_else(|_| {
        s.trim()
            .split(|c: char| !c.is_ascii_digit() && c != '-')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0)
    });
    regs.set_ret_int(v as u64);
}

fn hm_nsstring_bool_val(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let s = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let t = s.trim().to_ascii_lowercase();
    let b = t == "1" || t == "true" || t == "yes" || t == "y";
    regs.set_ret_int(b as u64);
}

fn hm_nsstring_has_prefix(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let b = crate::state(env)
        .objc
        .read_nsstring(other)
        .unwrap_or_default();
    regs.set_ret_int((!b.is_empty() && a.starts_with(&b)) as u64);
}

fn hm_nsstring_has_suffix(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let b = crate::state(env)
        .objc
        .read_nsstring(other)
        .unwrap_or_default();
    regs.set_ret_int((!b.is_empty() && a.ends_with(&b)) as u64);
}

fn hm_nsstring_lowercase(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&a.to_lowercase());
    regs.set_ret_int(ns);
}

fn hm_nsstring_uppercase(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let ns = crate::state(env).objc.alloc_nsstring(&a.to_uppercase());
    regs.set_ret_int(ns);
}

fn hm_nsstring_replace(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let target_ns = regs.x[2];
    let repl_ns = regs.x[3];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let target = crate::state(env)
        .objc
        .read_nsstring(target_ns)
        .unwrap_or_default();
    let repl = crate::state(env)
        .objc
        .read_nsstring(repl_ns)
        .unwrap_or_default();
    let out = if target.is_empty() {
        a
    } else {
        a.replace(&target, &repl)
    };
    let ns = crate::state(env).objc.alloc_nsstring(&out);
    regs.set_ret_int(ns);
}

fn hm_nsstring_components(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let sep_ns = regs.x[2];
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let sep = crate::state(env)
        .objc
        .read_nsstring(sep_ns)
        .unwrap_or_default();
    let parts: Vec<String> = if sep.is_empty() {
        vec![a]
    } else {
        a.split(&sep).map(|s| s.to_string()).collect()
    };
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    for p in parts {
        let p_ns = crate::state(env).objc.alloc_nsstring(&p);
        if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
            o.array_val.push(p_ns);
        }
    }
    regs.set_ret_int(arr);
}

/// Locale identifiers the language override can produce. The country
/// part mirrors what an actual device locale of that language reports.
fn locale_identifier(lang: &str) -> String {
    match lang {
        "en" | "" => "en-US".to_string(),
        "sk" => "sk-SK".to_string(),
        "cs" => "cs-CZ".to_string(),
        "pl" => "pl-PL".to_string(),
        "hu" => "hu-HU".to_string(),
        "de" => "de-DE".to_string(),
        "es" => "es-ES".to_string(),
        "fr" => "fr-FR".to_string(),
        "it" => "it-IT".to_string(),
        "pt" => "pt-PT".to_string(),
        "nl" => "nl-NL".to_string(),
        "ru" => "ru-RU".to_string(),
        "ja" => "ja-JP".to_string(),
        "ko" => "ko-KR".to_string(),
        "zh" => "zh-Hans-CN".to_string(),
        other => format!("{}-{}", other, other.to_ascii_uppercase()),
    }
}

/// The forced language code (`Settings::language`).
fn app_language(env: &Environment) -> &str {
    let l = env.settings.language.as_str();
    if l.is_empty() {
        "en"
    } else {
        l
    }
}

fn hm_nslocale_current(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let loc = crate::state(env).objc.alloc_object("NSLocale");
    regs.set_ret_int(loc);
}

fn hm_nslocale_preferred_langs(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    let ident = locale_identifier(app_language(env));
    let ns = crate::state(env).objc.alloc_nsstring(&ident);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val.push(ns);
    }
    regs.set_ret_int(arr);
}

fn hm_nslocale_id(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, sel: &str) {
    let ident = locale_identifier(app_language(env));
    let val = if sel == "languageCode" {
        app_language(env).to_string()
    } else if sel == "countryCode" {
        ident.rsplit('-').next().unwrap_or("US").to_string()
    } else {
        ident
    };
    let ns = crate::state(env).objc.alloc_nsstring(&val);
    regs.set_ret_int(ns);
}

fn hm_nslocale_obj_for_key(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    let ident = locale_identifier(app_language(env));
    let val = if key.contains("Country") {
        ident.rsplit('-').next().unwrap_or("US").to_string()
    } else if key.contains("Language") {
        app_language(env).to_string()
    } else {
        ident
    };
    let ns = crate::state(env).objc.alloc_nsstring(&val);
    regs.set_ret_int(ns);
}

fn hm_nsdate_new(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let now = current_cfa_time();
    let arg_dt = f64::from_bits(regs.v[0][0]);
    let ts = if sel.contains("SinceNow:") {
        now + arg_dt
    } else if sel.contains("Since1970:") {
        arg_dt - 978_307_200.0
    } else if sel.contains("SinceReferenceDate:") {
        arg_dt
    } else if sel == "distantFuture" {
        63_113_904_000.0
    } else if sel == "distantPast" {
        -63_114_076_800.0
    } else if sel == "dateByAddingTimeInterval:" {
        let base_ts = crate::state(env)
            .objc
            .objects
            .get(&recv)
            .and_then(|o| o.props.get("ts").copied())
            .map(f64::from_bits)
            .unwrap_or(now);
        base_ts + arg_dt
    } else {
        now
    };
    let d = if sel.starts_with("init") && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSDate")
    };
    if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
        o.props.insert("ts".to_string(), ts.to_bits());
    }
    regs.set_ret_int(d);
}

fn hm_nsdate_interval(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let now = current_cfa_time();
    let recv_ts = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("ts").copied())
        .map(f64::from_bits)
        .unwrap_or(now);
    if sel == "timeIntervalSinceNow" {
        regs.set_ret_f64(recv_ts - now);
    } else if sel == "timeIntervalSince1970" {
        regs.set_ret_f64(recv_ts + 978_307_200.0);
    } else if sel == "timeIntervalSinceDate:" {
        let other = regs.x[2];
        let other_ts = crate::state(env)
            .objc
            .objects
            .get(&other)
            .and_then(|o| o.props.get("ts").copied())
            .map(f64::from_bits)
            .unwrap_or(now - 0.016);
        regs.set_ret_f64(recv_ts - other_ts);
    } else {
        regs.set_ret_f64(recv_ts);
    }
}

fn hm_nsuuid_new(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let u = if sel == "init" && recv != 0 {
        recv
    } else {
        crate::state(env).objc.alloc_object("NSUUID")
    };
    regs.set_ret_int(u);
}

fn hm_nsuuid_string(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let ns = crate::state(env)
        .objc
        .alloc_nsstring("00000000-0000-4000-8000-000000000001");
    regs.set_ret_int(ns);
}

fn hm_nsuuid_bytes(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let dst = regs.x[2];
    if dst >= 0x10000 {
        unsafe { crate::guest_zero(dst, 16) };
    }
    regs.set_ret_int(0);
}

fn hm_nsprocessinfo_at_least(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    // `-[NSProcessInfo isOperatingSystemAtLeastVersion:]` takes the version
    // struct in x2..x4 (x0 is the receiver, x1 the selector).
    let asked = (regs.x[2], regs.x[3], regs.x[4]);
    let running = crate::availability::emulated_ios_version(env);
    let running = (
        u64::from(running.0),
        u64::from(running.1),
        u64::from(running.2),
    );
    regs.set_ret_int((running >= asked) as u64);
}

fn hm_nsprocessinfo_ver_str(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let text = format!(
        "Version {} (Build 21A329)",
        crate::availability::emulated_ios_version_string(env)
    );
    let ns = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(ns);
}

fn hm_nsprocessinfo_uptime(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    static START_CFA: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    let now = current_cfa_time();
    let base = *START_CFA.get_or_init(|| now);
    regs.set_ret_f64(3600.0 + (now - base).max(0.0));
}

fn hm_nsstring_with_file(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let path = resolve_nsdata_path(env, regs.x[2]);
    let err_out = if sel.contains("usedEncoding:error:") || sel.contains("encoding:error:") {
        regs.x[4]
    } else if sel.contains("error:") {
        regs.x[3]
    } else {
        0
    };
    if err_out >= 0x1000 {
        unsafe { crate::guest_write_u64(err_out, 0) };
    }
    let mapped = crate::libc::translate_guest_path(env, &path);
    let text = std::fs::read(&mapped)
        .or_else(|_| std::fs::read(&path))
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    if sel.starts_with("init") && recv != 0 {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.str_val = Some(text);
        }
        regs.set_ret_int(recv);
    } else {
        let ns = crate::state(env).objc.alloc_nsstring(&text);
        regs.set_ret_int(ns);
    }
}

fn hm_nsstring_with_data(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let data_obj = regs.x[2];
    let text = crate::state(env)
        .objc
        .objects
        .get(&data_obj)
        .map(|o| String::from_utf8_lossy(&o.bytes_val).to_string())
        .unwrap_or_default();
    if sel.starts_with("init") && recv != 0 {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&recv) {
            o.str_val = Some(text);
        }
        regs.set_ret_int(recv);
    } else {
        let ns = crate::state(env).objc.alloc_nsstring(&text);
        regs.set_ret_int(ns);
    }
}

fn hm_nsstring_get_cstring(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let buf = regs.x[2];
    let max_len = regs.x[3] as usize;
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    if buf >= 0x1000 && max_len > 0 {
        let bytes = text.as_bytes();
        let copy_len = bytes.len().min(max_len.saturating_sub(1));
        if copy_len > 0 {
            unsafe { crate::guest_write(buf, &bytes[..copy_len]) };
        }
        unsafe { crate::guest_write(buf + (copy_len as GuestUSize), &[0]) };
        regs.set_ret_int(1);
    } else {
        regs.set_ret_int(0);
    }
}

fn hm_nsstring_char_at(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let idx = regs.x[2] as usize;
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let ch = text.encode_utf16().nth(idx).unwrap_or(0);
    regs.set_ret_int(ch as u64);
}

fn hm_nsstring_substring(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let chars: Vec<char> = text.chars().collect();
    let sub: String = if sel == "substringFromIndex:" {
        let start = (regs.x[2] as usize).min(chars.len());
        chars[start..].iter().collect()
    } else if sel == "substringToIndex:" {
        let end = (regs.x[2] as usize).min(chars.len());
        chars[..end].iter().collect()
    } else {
        let start = (regs.x[2] as usize).min(chars.len());
        let len = regs.x[3] as usize;
        let end = start.saturating_add(len).min(chars.len());
        chars[start..end].iter().collect()
    };
    let ns = crate::state(env).objc.alloc_nsstring(&sub);
    regs.set_ret_int(ns);
}

fn hm_nsstring_range_of(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let needle_ns = regs.x[2];
    let hay = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let needle = crate::state(env)
        .objc
        .read_nsstring(needle_ns)
        .unwrap_or_default();
    if !needle.is_empty() {
        if let Some(pos) = hay.find(&needle) {
            regs.set_ret_int(pos as u64);
            regs.set_ret_int2(needle.len() as u64);
            return;
        }
    }
    // NSNotFound = 0x7fffffffffffffff, length = 0
    regs.set_ret_int(0x7fff_ffff_ffff_ffff);
    regs.set_ret_int2(0);
}

fn hm_nsstring_path_ext(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, sel: &str) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let out = if sel == "pathExtension" {
        std::path::Path::new(&a)
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default()
    } else if sel == "stringByDeletingPathExtension" {
        if let Some(idx) = a.rfind('.') {
            a[..idx].to_string()
        } else {
            a
        }
    } else {
        let ext = crate::state(env)
            .objc
            .read_nsstring(regs.x[2])
            .unwrap_or_default();
        if ext.is_empty() {
            a
        } else {
            format!("{a}.{ext}")
        }
    };
    let ns = crate::state(env).objc.alloc_nsstring(&out);
    regs.set_ret_int(ns);
}

// ---------------------------------------------------------------------------
// CoreFoundation toll-free bridged CFDictionary / CFArray / CFData / CFNumber
// ---------------------------------------------------------------------------

pub fn s_CFDictionaryCreateMutable(env: &mut Environment, regs: &mut Regs) {
    let d = crate::state(env).objc.alloc_object("NSMutableDictionary");
    regs.set_ret_int(d);
}

pub fn s_CFDictionaryCreate(env: &mut Environment, regs: &mut Regs) {
    let keys_ptr = regs.arg_int(1);
    let vals_ptr = regs.arg_int(2);
    let count = (regs.arg_int(3) as usize).min(4096);
    let d = crate::state(env).objc.alloc_object("NSMutableDictionary");
    if keys_ptr >= 0x1000 && vals_ptr >= 0x1000 {
        for i in 0..count {
            let k_ptr = unsafe { guest_read_u64(keys_ptr + (i as GuestUSize) * 8) };
            let v_ptr = unsafe { guest_read_u64(vals_ptr + (i as GuestUSize) * 8) };
            let key = crate::state(env)
                .objc
                .read_nsstring(k_ptr)
                .unwrap_or_else(|| format!("{k_ptr:#x}"));
            if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
                o.dict_val.insert(key, v_ptr);
            }
        }
    }
    regs.set_ret_int(d);
}

pub fn s_CFDictionarySetValue(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    let k_ptr = regs.arg_int(1);
    let v_ptr = regs.arg_int(2);
    let key = crate::state(env)
        .objc
        .read_nsstring(k_ptr)
        .unwrap_or_else(|| format!("{k_ptr:#x}"));
    if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
        o.dict_val.insert(key, v_ptr);
    }
    regs.set_ret_int(0);
}

pub fn s_CFDictionaryGetValue(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    let k_ptr = regs.arg_int(1);
    let key = crate::state(env)
        .objc
        .read_nsstring(k_ptr)
        .unwrap_or_else(|| format!("{k_ptr:#x}"));
    let val = crate::state(env)
        .objc
        .objects
        .get(&d)
        .and_then(|o| o.dict_val.get(&key).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

pub fn s_CFDictionaryGetValueIfPresent(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    let k_ptr = regs.arg_int(1);
    let val_out = regs.arg_int(2);
    let key = crate::state(env)
        .objc
        .read_nsstring(k_ptr)
        .unwrap_or_else(|| format!("{k_ptr:#x}"));
    if let Some(v) = crate::state(env)
        .objc
        .objects
        .get(&d)
        .and_then(|o| o.dict_val.get(&key).copied())
    {
        if val_out >= 0x1000 {
            unsafe { guest_write_u64(val_out, v) };
        }
        regs.set_ret_int(1);
    } else {
        if val_out >= 0x1000 {
            unsafe { guest_write_u64(val_out, 0) };
        }
        regs.set_ret_int(0);
    }
}

pub fn s_CFDictionaryGetCount(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    let c = crate::state(env)
        .objc
        .objects
        .get(&d)
        .map(|o| o.dict_val.len())
        .unwrap_or(0);
    regs.set_ret_int(c as u64);
}

pub fn s_CFArrayCreateMutable(env: &mut Environment, regs: &mut Regs) {
    let a = crate::state(env).objc.alloc_object("NSMutableArray");
    regs.set_ret_int(a);
}

pub fn s_CFArrayCreate(env: &mut Environment, regs: &mut Regs) {
    let vals_ptr = regs.arg_int(1);
    let count = (regs.arg_int(2) as usize).min(4096);
    let a = crate::state(env).objc.alloc_object("NSMutableArray");
    if vals_ptr >= 0x1000 {
        for i in 0..count {
            let v = unsafe { guest_read_u64(vals_ptr + (i as GuestUSize) * 8) };
            if let Some(o) = crate::state(env).objc.objects.get_mut(&a) {
                o.array_val.push(v);
            }
        }
    }
    regs.set_ret_int(a);
}

pub fn s_CFArrayAppendValue(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let v = regs.arg_int(1);
    if let Some(o) = crate::state(env).objc.objects.get_mut(&a) {
        o.array_val.push(v);
    }
    regs.set_ret_int(0);
}

pub fn s_CFArrayGetCount(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let c = crate::state(env)
        .objc
        .objects
        .get(&a)
        .map(|o| o.array_val.len())
        .unwrap_or(0);
    regs.set_ret_int(c as u64);
}

pub fn s_CFArrayGetValueAtIndex(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let idx = regs.arg_int(1) as usize;
    let v = crate::state(env)
        .objc
        .objects
        .get(&a)
        .and_then(|o| o.array_val.get(idx).copied())
        .unwrap_or(0);
    regs.set_ret_int(v);
}

pub fn s_CFDataCreate(env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(1);
    let len = (regs.arg_int(2) as usize).min(64 * 1024 * 1024);
    let bytes = if ptr >= 0x1000 && len > 0 {
        unsafe { crate::guest_read(ptr, len) }
    } else {
        Vec::new()
    };
    let d = alloc_nsdata(env, &bytes);
    regs.set_ret_int(d);
}

pub fn s_CFDataGetBytePtr(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    hm_nsdata_bytes(env, regs, d, "bytes");
}

pub fn s_CFDataGetLength(env: &mut Environment, regs: &mut Regs) {
    let d = regs.arg_int(0);
    hm_nsdata_length(env, regs, d, "length");
}

pub fn s_CFNumberCreate(env: &mut Environment, regs: &mut Regs) {
    let val_ptr = regs.arg_int(2);
    let val = if val_ptr >= 0x1000 {
        unsafe { guest_read_u64(val_ptr) }
    } else {
        0
    };
    let n = crate::state(env).objc.alloc_object("NSNumber");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&n) {
        o.props.insert("int".to_string(), val);
        o.props.insert("double".to_string(), val);
    }
    regs.set_ret_int(n);
}

pub fn s_CFNumberGetValue(env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(0);
    let out_ptr = regs.arg_int(2);
    let val = crate::state(env)
        .objc
        .objects
        .get(&n)
        .and_then(|o| o.props.get("int").copied())
        .unwrap_or(0);
    if out_ptr >= 0x1000 {
        unsafe { guest_write_u64(out_ptr, val) };
    }
    regs.set_ret_int(1);
}

pub fn s_CFLocaleCopyCurrent(env: &mut Environment, regs: &mut Regs) {
    hm_nslocale_current(env, regs, 0, "currentLocale");
}

pub fn s_CFLocaleCopyPreferredLanguages(env: &mut Environment, regs: &mut Regs) {
    hm_nslocale_preferred_langs(env, regs, 0, "preferredLanguages");
}

pub fn s_CFLocaleGetValue(env: &mut Environment, regs: &mut Regs) {
    regs.x[2] = regs.arg_int(1);
    hm_nslocale_obj_for_key(env, regs, 0, "objectForKey:");
}

/// `CFUUIDBytes CFUUIDGetUUIDBytes(CFUUIDRef uuid)`
/// Returns a 16-byte struct `CFUUIDBytes` directly in `x0` and `x1` (ARM64 AAPCS64 16-byte struct return).
pub fn s_CFUUIDGetUUIDBytes(_env: &mut Environment, regs: &mut Regs) {
    // 12345678-1234-4234-8234-1234567890AB
    regs.x[0] = 0x3442_3412_7856_3412;
    regs.x[1] = 0xab90_7856_3412_3482;
}

pub fn s_CFUUIDCreateFromUUIDBytes(env: &mut Environment, regs: &mut Regs) {
    s_CFUUIDCreate(env, regs);
}

pub fn s_CFBundleGetIdentifier(env: &mut Environment, regs: &mut Regs) {
    let id = crate::state(env).foundation.bundle_id.clone();
    let ns = crate::state(env).objc.alloc_nsstring(&id);
    regs.set_ret_int(ns);
}

pub fn s_CFBundleGetInfoDictionary(env: &mut Environment, regs: &mut Regs) {
    hm_nsbundle_info_dict(env, regs, 0, "infoDictionary");
}

pub fn s_CFBundleGetValueForInfoDictionaryKey(env: &mut Environment, regs: &mut Regs) {
    let key_cf = regs.arg_int(1);
    let key = crate::state(env)
        .objc
        .read_nsstring(key_cf)
        .unwrap_or_default();
    let val = match key.as_str() {
        "CFBundleIdentifier" => crate::state(env).foundation.bundle_id.clone(),
        "CFBundleExecutable" => crate::state(env).foundation.executable_name.clone(),
        _ => crate::state(env).foundation.bundle_version.clone(),
    };
    let ns = crate::state(env).objc.alloc_nsstring(&val);
    regs.set_ret_int(ns);
}

pub fn s_CFURLCreateWithFileSystemPath(env: &mut Environment, regs: &mut Regs) {
    let path_cf = regs.arg_int(1);
    let u = crate::state(env).objc.alloc_object("NSURL");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&u) {
        o.props.insert("path".to_string(), path_cf);
    }
    regs.set_ret_int(u);
}

pub fn s_CFURLCopyFileSystemPath(env: &mut Environment, regs: &mut Regs) {
    let u = regs.arg_int(0);
    hm_nsurl_path(env, regs, u, "path");
}

pub fn s_CFEqual(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let b = regs.arg_int(1);
    if a == b {
        regs.set_ret_int(1);
        return;
    }
    let sa = crate::state(env).objc.read_nsstring(a);
    let sb = crate::state(env).objc.read_nsstring(b);
    if let (Some(sa), Some(sb)) = (sa, sb) {
        regs.set_ret_int((sa == sb) as u64);
    } else {
        regs.set_ret_int(0);
    }
}

pub fn s_CFGetTypeID(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1);
}

pub fn s_CFStringCompare(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let b = regs.arg_int(1);
    let sa = crate::state(env).objc.read_nsstring(a).unwrap_or_default();
    let sb = crate::state(env).objc.read_nsstring(b).unwrap_or_default();
    let ord = match sa.cmp(&sb) {
        std::cmp::Ordering::Less => -1i64 as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    regs.set_ret_int(ord);
}

pub fn s_CFStringGetBytes(env: &mut Environment, regs: &mut Regs) {
    let cf = regs.arg_int(0);
    let range_loc = regs.arg_int(1) as usize;
    let range_len = regs.arg_int(2) as usize;
    let buf = regs.arg_int(5);
    let max_buf_len = regs.arg_int(6) as usize;
    let used_buf_len = regs.arg_int(7);
    let s = crate::state(env).objc.read_nsstring(cf).unwrap_or_default();
    let bytes = s.as_bytes();
    let start = range_loc.min(bytes.len());
    let end = start.saturating_add(range_len).min(bytes.len());
    let slice = &bytes[start..end];
    let copy_len = slice.len().min(max_buf_len);
    if buf >= 0x1000 && copy_len > 0 {
        unsafe { crate::guest_write(buf, &slice[..copy_len]) };
    }
    if used_buf_len >= 0x1000 {
        unsafe { guest_write_u64(used_buf_len, slice.len() as u64) };
    }
    regs.set_ret_int(slice.len() as u64);
}

// ---- SystemConfiguration (`SCNetworkReachability*`) ----------------------------

pub fn s_SCNetworkReachabilityCreate(env: &mut Environment, regs: &mut Regs) {
    let r = crate::state(env).objc.alloc_object("NSObject");
    regs.set_ret_int(r);
}

pub fn s_SCNetworkReachabilityGetFlags(env: &mut Environment, regs: &mut Regs) {
    let flags_out = regs.arg_int(1);
    if flags_out >= 0x1000 {
        // Honesty like airplane mode on a real device: with the Network
        // setting off, report NOT reachable. Xbox Live / libHttpClient then
        // go straight to offline instead of attempting doomed requests —
        // each attempt used to throw a guest C++ exception that killed a
        // worker thread and left the loading screen waiting on it (the
        // four-minute Minecraft load). When networking is on, report
        // Reachable | IsDirect.
        let flags = if env.settings.network_enabled {
            // kSCNetworkReachabilityFlagsReachable = 2
            // kSCNetworkReachabilityFlagsIsDirect = 0x20
            0x22
        } else {
            0
        };
        unsafe { crate::guest_write_u32(flags_out, flags) };
    }
    regs.set_ret_int(1);
}

// ---- Security (`SecItem*`, `SecRandomCopyBytes`, `SecTrust*`) ------------------

const KEYCHAIN_IDENTITY: &[&str] = &[
    "kSecClass",
    "kSecAttrAccount",
    "kSecAttrService",
    "kSecAttrAccessGroup",
    "kSecAttrApplicationTag",
    "kSecAttrKeyClass",
    "kSecAttrKeyType",
    "kSecAttrLabel",
];

fn keychain_query(env: &mut Environment, object: GuestUSize) -> HashMap<String, GuestUSize> {
    crate::state(env)
        .objc
        .objects
        .get(&object)
        .map(|object| object.dict_val.clone())
        .unwrap_or_default()
}

fn matching_keychain_items(
    env: &mut Environment,
    query: &HashMap<String, GuestUSize>,
) -> Vec<usize> {
    let state = crate::state(env);
    state
        .foundation
        .keychain
        .iter()
        .enumerate()
        .filter_map(|(index, attrs)| {
            KEYCHAIN_IDENTITY
                .iter()
                .all(|key| {
                    let Some(want) = query.get(*key) else {
                        return true;
                    };
                    let Some(have) = attrs.get(*key) else {
                        return false;
                    };
                    if want == have {
                        return true;
                    }
                    if let Some(want) = state.objc.read_nsstring(*want) {
                        return state.objc.read_nsstring(*have).as_deref() == Some(&want);
                    }
                    let data = |addr| state.objc.objects.get(addr).map(|o| o.bytes_val.as_slice());
                    data(want).is_some_and(|want| data(have) == Some(want))
                })
                .then_some(index)
        })
        .collect()
}

pub fn s_SecItemCopyMatching(env: &mut Environment, regs: &mut Regs) {
    let query = keychain_query(env, regs.x[0]);
    let mut matches = matching_keychain_items(env, &query);
    let all = query
        .get("kSecMatchLimit")
        .and_then(|value| crate::state(env).objc.read_nsstring(*value))
        .as_deref()
        == Some("kSecMatchLimitAll");
    // Xal loads its permanent device pair on a fresh install through this query.
    // Supply a session-local pair when the emulated keychain starts empty.
    if matches.is_empty()
        && all
        && query.contains_key("kSecAttrApplicationTag")
        && query
            .get("kSecClass")
            .and_then(|value| crate::state(env).objc.read_nsstring(*value))
            .as_deref()
            == Some("kSecClassKey")
        && env
            .symbolicate(regs.pc)
            .is_some_and(|caller| caller.starts_with("Xal+"))
    {
        if generate_sec_keypair(env, &query).is_some() {
            matches = matching_keychain_items(env, &query);
        }
    }
    let mut results = Vec::new();
    for &index in matches.iter().take(if all { usize::MAX } else { 1 }) {
        let attrs = crate::state(env).foundation.keychain[index].clone();
        if query.contains_key("kSecReturnAttributes") {
            let objc = &mut crate::state(env).objc;
            let result = objc.alloc_object("NSMutableDictionary");
            if let Some(object) = objc.objects.get_mut(&result) {
                object.dict_val = attrs;
            }
            results.push(result);
        } else if query.contains_key("kSecReturnData") {
            results.push(attrs.get("kSecValueData").copied().unwrap_or(0));
        } else {
            results.push(attrs.get("kSecValueRef").copied().unwrap_or(0));
        }
    }
    let result = if all && !results.is_empty() {
        let objc = &mut crate::state(env).objc;
        let array = objc.alloc_object("NSArray");
        if let Some(object) = objc.objects.get_mut(&array) {
            object.array_val = results;
        }
        array
    } else {
        results.first().copied().unwrap_or(0)
    };
    if regs.x[1] != 0 {
        unsafe { guest_write_u64(regs.x[1], result) };
    }
    regs.set_ret_i32(if matches.is_empty() { -25300 } else { 0 });
}

fn generate_sec_keypair(
    env: &mut Environment,
    query: &HashMap<String, GuestUSize>,
) -> Option<[GuestUSize; 2]> {
    let mut random = std::fs::File::open("/dev/urandom").ok()?;
    let key = loop {
        let mut secret = [0; 32];
        random.read_exact(&mut secret).ok()?;
        if let Ok(key) = SigningKey::from_slice(&secret) {
            break key;
        }
    };
    let mut id = [0u8; 16];
    random.read_exact(&mut id).ok()?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    let label = format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    let label = crate::state(env).objc.alloc_nsstring(&label);
    let mut pair = [0; 2];
    for (index, class) in ["kSecAttrKeyClassPublic", "kSecAttrKeyClassPrivate"]
        .into_iter()
        .enumerate()
    {
        let state = crate::state(env);
        let reference = state.objc.alloc_object("NSObject");
        state
            .foundation
            .sec_keys
            .insert(reference, (key.clone(), index == 1));
        pair[index] = reference;
        let mut attrs = query.clone();
        attrs.insert("kSecAttrKeyClass".into(), state.objc.alloc_nsstring(class));
        attrs.insert("kSecValueRef".into(), reference);
        attrs.insert("kSecAttrLabel".into(), label);
        state.foundation.keychain.push(attrs);
    }
    Some(pair)
}

fn s_SecKeyCopyExternalRepresentation(env: &mut Environment, regs: &mut Regs) {
    let bytes = crate::state(env)
        .foundation
        .sec_keys
        .get(&regs.x[0])
        .map(|(key, private)| {
            let mut bytes = key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            if *private {
                bytes.extend_from_slice(&key.to_bytes());
            }
            bytes
        });
    let result = bytes.map_or(0, |bytes| alloc_nsdata(env, &bytes));
    if regs.x[1] != 0 {
        unsafe { guest_write_u64(regs.x[1], 0) };
    }
    regs.set_ret_int(result);
}

fn s_SecItemAdd(env: &mut Environment, regs: &mut Regs) {
    let attrs = keychain_query(env, regs.x[0]);
    if !attrs.contains_key("kSecClass") {
        regs.set_ret_i32(-50);
        return;
    }
    if !matching_keychain_items(env, &attrs).is_empty() {
        regs.set_ret_i32(-25299);
        return;
    }
    crate::state(env).foundation.keychain.push(attrs);
    regs.set_ret_i32(0);
}

fn s_SecItemUpdate(env: &mut Environment, regs: &mut Regs) {
    let query = keychain_query(env, regs.x[0]);
    let updates = keychain_query(env, regs.x[1]);
    let matches = matching_keychain_items(env, &query);
    for &index in &matches {
        crate::state(env).foundation.keychain[index].extend(updates.clone());
    }
    regs.set_ret_i32(if matches.is_empty() { -25300 } else { 0 });
}

fn s_SecItemDelete(env: &mut Environment, regs: &mut Regs) {
    let query = keychain_query(env, regs.x[0]);
    let matches = matching_keychain_items(env, &query);
    for &index in matches.iter().rev() {
        crate::state(env).foundation.keychain.remove(index);
    }
    regs.set_ret_i32(if matches.is_empty() { -25300 } else { 0 });
}

pub fn s_SecItemOk(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(0); // errSecSuccess
}

pub fn s_SecRandomCopyBytes(_env: &mut Environment, regs: &mut Regs) {
    let count = (regs.arg_int(1) as usize).min(64 * 1024);
    let bytes_ptr = regs.arg_int(2);
    if bytes_ptr >= 0x1000 && count > 0 {
        let mut buf = vec![0u8; count];
        crate::libc::host_entropy(&mut buf);
        unsafe { crate::guest_write(bytes_ptr, &buf) };
    }
    regs.set_ret_i32(0); // errSecSuccess
}

// ---------------------------------------------------------------------------
// NSJSONSerialization (real JSON over the guest object graph)
// ---------------------------------------------------------------------------

fn json_null(env: &mut Environment) -> GuestUSize {
    crate::state(env).objc.get_or_alloc_singleton("NSNull")
}

/// Serialize one graph node. Returns false on depth overflow or a type
/// JSON cannot express.
fn json_write(
    env: &mut Environment,
    obj: GuestUSize,
    out: &mut Vec<u8>,
    pretty: bool,
    depth: usize,
) -> bool {
    if depth > 64 {
        return false;
    }
    let (class_name, is_number) = crate::state(env)
        .objc
        .objects
        .get(&obj)
        .map(|o| {
            (
                o.class_name.clone(),
                o.props.contains_key("bool")
                    || o.props.contains_key("double")
                    || o.props.contains_key("int"),
            )
        })
        .unwrap_or_default();
    // Numbers are decided by their value payload (props), not by exact
    // class-cluster names (`__NSCFNumber`, `CFBoolean`, …).
    if is_number {
        {
            let o = match crate::state(env).objc.objects.get(&obj) {
                Some(o) => o,
                None => return false,
            };
            if o.props.contains_key("bool") {
                out.extend_from_slice(if o.props.get("bool") == Some(&1) {
                    b"true"
                } else {
                    b"false"
                });
                return true;
            }
            if let Some(&bits) = o.props.get("double") {
                let d = f64::from_bits(bits);
                if !d.is_finite() {
                    return false;
                }
                if d.fract() == 0.0 && d.abs() <= 9_007_199_254_740_992.0 {
                    out.extend_from_slice((d as i64).to_string().as_bytes());
                } else {
                    out.extend_from_slice(d.to_string().as_bytes());
                }
                return true;
            }
            if let Some(&v) = o.props.get("int") {
                out.extend_from_slice((v as i64).to_string().as_bytes());
                return true;
            }
            return false;
        }
    }
    match class_name.as_str() {
        "NSNull" | "CFNull" | "__NSCFNull" => {
            out.extend_from_slice(b"null");
            true
        }
        "NSArray" | "NSMutableArray" | "CFArray" | "__NSArrayI" | "NSArrayM"
        | "__NSArrayM" | "__NSArray0" => {
            let items = crate::state(env)
                .objc
                .objects
                .get(&obj)
                .map(|o| o.array_val.clone())
                .unwrap_or_default();
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                    if pretty {
                        out.extend_from_slice(b"\n  ");
                    }
                } else if pretty {
                    out.extend_from_slice(b"\n  ");
                }
                if !json_write(env, *item, out, pretty, depth + 1) {
                    return false;
                }
            }
            if pretty && !items.is_empty() {
                out.push(b'\n');
            }
            out.push(b']');
            true
        }
        "NSDictionary" | "NSMutableDictionary" | "CFDictionary" | "__NSDictionaryI"
        | "NSDictionaryM" | "__NSDictionaryM" | "__NSDictionary0" => {
            let entries: Vec<(String, GuestUSize, GuestUSize)> = crate::state(env)
                .objc
                .objects
                .get(&obj)
                .map(|o| {
                    o.dict_val
                        .iter()
                        .map(|(k, v)| {
                            (k.clone(), o.dict_key_obj.get(k).copied().unwrap_or(0), *v)
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.push(b'{');
            let mut first = true;
            for (canon, key_obj, val) in entries {
                // JSON keys are strings: prefer the real key object's
                // text, else the canonical map form.
                let key_text = if key_obj != 0 {
                    match crate::state(env).objc.read_nsstring(key_obj) {
                        Some(t) => t,
                        None => canon.trim_start_matches('\u{1}').to_string(),
                    }
                } else {
                    canon
                };
                if !first {
                    out.push(b',');
                }
                first = false;
                if pretty {
                    out.extend_from_slice(b"\n  ");
                }
                json_string_bytes(&key_text, out);
                out.push(b':');
                if pretty {
                    out.push(b' ');
                }
                if !json_write(env, val, out, pretty, depth + 1) {
                    return false;
                }
            }
            if pretty && !first {
                out.push(b'\n');
            }
            out.push(b'}');
            true
        }
        _ => {
            // NSString (or any CFString-shaped object).
            if let Some(t) = crate::state(env).objc.read_nsstring(obj) {
                json_string_bytes(&t, out);
                return true;
            }
            false
        }
    }
}

fn json_string_bytes(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in text.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x00..=0x1f => {
                out.extend_from_slice(format!("\\u{:04x}", b).as_bytes());
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// Recursive-descent JSON parser producing guest objects.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_lit(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_value(&mut self, env: &mut Environment, depth: usize) -> Option<GuestUSize> {
        if depth > 64 {
            return None;
        }
        match self.peek()? {
            b'{' => self.parse_object(env, depth),
            b'[' => self.parse_array(env, depth),
            b'"' => self
                .parse_string()
                .map(|t| crate::state(env).objc.alloc_nsstring(&t)),
            b't' => self
                .expect_lit(b"true")
                .then(|| crate::state(env).objc.intern_nsbool(true)),
            b'f' => self
                .expect_lit(b"false")
                .then(|| crate::state(env).objc.intern_nsbool(false)),
            b'n' => self.expect_lit(b"null").then(|| json_null(env)),
            _ => self.parse_number(env),
        }
    }

    fn parse_object(&mut self, env: &mut Environment, depth: usize) -> Option<GuestUSize> {
        self.expect_lit(b"{");
        let dict = crate::state(env).objc.alloc_object("NSMutableDictionary");
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(dict);
        }
        loop {
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.parse_string()?;
            let key_obj = crate::state(env).objc.alloc_nsstring(&key);
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(env, depth + 1)?;
            let canon = crate::state(env).objc.dict_key(key_obj);
            if let Some(o) = crate::state(env).objc.objects.get_mut(&dict) {
                o.dict_val.insert(canon.clone(), val);
                o.dict_key_obj.insert(canon, key_obj);
            }
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(dict);
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, env: &mut Environment, depth: usize) -> Option<GuestUSize> {
        self.expect_lit(b"[");
        let arr = crate::state(env).objc.alloc_object("NSMutableArray");
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(arr);
        }
        loop {
            let val = self.parse_value(env, depth + 1)?;
            if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
                o.array_val.push(val);
            }
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(arr);
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.bytes.get(self.pos)? != &b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.bytes.get(self.pos)?;
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // Surrogate pair.
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    return None;
                                }
                            } else {
                                hi
                            };
                            match char::from_u32(cp) {
                                Some(c) => {
                                    let mut tmp = [0u8; 4];
                                    out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                                }
                                None => return None,
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => out.push(b),
            }
        }
        String::from_utf8(out).ok()
    }

    fn parse_hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            let b = *self.bytes.get(self.pos)?;
            self.pos += 1;
            v = v * 16
                + match b {
                    b'0'..=b'9' => (b - b'0') as u32,
                    b'a'..=b'f' => (b - b'a' + 10) as u32,
                    b'A'..=b'F' => (b - b'A' + 10) as u32,
                    _ => return None,
                };
        }
        Some(v)
    }

    fn parse_number(&mut self, env: &mut Environment) -> Option<GuestUSize> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut integral = true;
        while let Some(b) = self.bytes.get(self.pos) {
            match b {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' => {
                    integral = false;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        if text.is_empty() || text == "-" {
            return None;
        }
        if integral {
            if let Ok(v) = text.parse::<i64>() {
                return Some(crate::state(env).objc.intern_nsnumber(
                    v as u64,
                    (v as f64).to_bits(),
                ));
            }
        }
        let d: f64 = text.parse().ok()?;
        if !d.is_finite() {
            return None;
        }
        Some(crate::state(env).objc.intern_nsnumber(d as i64 as u64, d.to_bits()))
    }
}

/// `+[NSJSONSerialization isValidJSONObject:]`: top level must be an
/// array or dictionary of JSON-expressible values.
fn json_is_valid(env: &mut Environment, obj: GuestUSize, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    let (class_name, is_number) = crate::state(env)
        .objc
        .objects
        .get(&obj)
        .map(|o| {
            (
                o.class_name.clone(),
                o.props.contains_key("bool")
                    || o.props.contains_key("double")
                    || o.props.contains_key("int"),
            )
        })
        .unwrap_or_default();
    if is_number {
        return crate::state(env)
            .objc
            .objects
            .get(&obj)
            .map(|o| {
                o.props
                    .get("double")
                    .map(|b| f64::from_bits(*b).is_finite())
                    .unwrap_or_else(|| o.props.contains_key("int"))
            })
            .unwrap_or(false);
    }
    match class_name.as_str() {
        "NSNull" | "CFNull" | "__NSCFNull" => true,
        "NSArray" | "NSMutableArray" | "CFArray" | "__NSArrayI" | "NSArrayM"
        | "__NSArrayM" | "__NSArray0" => {
            let items = crate::state(env)
                .objc
                .objects
                .get(&obj)
                .map(|o| o.array_val.clone())
                .unwrap_or_default();
            items.iter().all(|i| json_is_valid(env, *i, depth + 1))
        }
        "NSDictionary" | "NSMutableDictionary" | "CFDictionary" | "__NSDictionaryI"
        | "NSDictionaryM" | "__NSDictionaryM" | "__NSDictionary0" => {
            let entries: Vec<(GuestUSize, GuestUSize)> = crate::state(env)
                .objc
                .objects
                .get(&obj)
                .map(|o| {
                    o.dict_val
                        .iter()
                        .map(|(k, v)| (o.dict_key_obj.get(k).copied().unwrap_or(0), *v))
                        .collect()
                })
                .unwrap_or_default();
            entries.iter().all(|(k, v)| {
                *k != 0
                    && crate::state(env).objc.read_nsstring(*k).is_some()
                    && json_is_valid(env, *v, depth + 1)
            })
        }
        _ => crate::state(env).objc.read_nsstring(obj).is_some(),
    }
}

fn hm_nsjson_object_with_data(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let data_obj = regs.x[2];
    let err_out = regs.x[4];
    let bytes = crate::state(env)
        .objc
        .objects
        .get(&data_obj)
        .map(|o| o.bytes_val.clone())
        .unwrap_or_default();
    let mut parser = JsonParser {
        bytes: &bytes,
        pos: 0,
    };
    let parsed = parser.parse_value(env, 0).filter(|_| {
        parser.skip_ws();
        parser.pos == bytes.len()
    });
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    regs.set_ret_int(parsed.unwrap_or(0));
}

fn hm_nsjson_data_with_object(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let obj = regs.x[2];
    let pretty = regs.x[3] & 1 != 0;
    let err_out = regs.x[4];
    let mut out = Vec::new();
    let ok = json_write(env, obj, &mut out, pretty, 0);
    if err_out >= 0x1000 {
        unsafe { guest_write_u64(err_out, 0) };
    }
    if !ok {
        regs.set_ret_int(0);
        return;
    }
    let data = crate::state(env).objc.alloc_object("NSData");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&data) {
        o.bytes_val = out;
    }
    regs.set_ret_int(data);
}

fn hm_nsjson_is_valid(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let obj = regs.x[2];
    let top = crate::state(env)
        .objc
        .objects
        .get(&obj)
        .map(|o| o.class_name.clone())
        .unwrap_or_default();
    let top_ok = top == "NSArray"
        || top == "NSMutableArray"
        || top == "NSDictionary"
        || top == "NSMutableDictionary";
    regs.set_ret_int(if top_ok && json_is_valid(env, obj, 0) {
        1
    } else {
        0
    });
}

pub fn register(tables: &mut Vec<(&'static str, HostFn)>) {
    let entries: &[(&'static str, HostFn)] = &[
        ("NSLog", s_NSLog),
        ("NSLogv", s_NSLogv),
        (
            "NSSetUncaughtExceptionHandler",
            s_NSSetUncaughtExceptionHandler,
        ),
        (
            "NSGetUncaughtExceptionHandler",
            s_NSGetUncaughtExceptionHandler,
        ),
        (
            "NSSearchPathForDirectoriesInDomains",
            s_NSSearchPathForDirectoriesInDomains,
        ),
        ("NSHomeDirectory", s_NSHomeDirectory),
        ("NSTemporaryDirectory", s_NSTemporaryDirectory),
        ("CFAbsoluteTimeGetCurrent", s_CFAbsoluteTimeGetCurrent),
        ("CFStringCreateWithCString", s_CFStringCreateWithCString),
        (
            "CFStringCreateWithCStringNoCopy",
            s_CFStringCreateWithCString,
        ),
        ("CFStringCreateCopy", s_CFRetain),
        ("CFStringCreateMutable", s_CFUUIDCreateString),
        ("CFStringCreateMutableCopy", s_CFRetain),
        ("CFStringAppend", s_CFRelease),
        ("CFStringAppendCString", s_CFRelease),
        ("CFStringCompare", s_CFStringCompare),
        ("CFStringGetBytes", s_CFStringGetBytes),
        ("CFStringGetCString", s_CFStringGetCString),
        ("CFStringGetCStringPtr", s_CFStringGetCStringPtr),
        ("CFStringGetLength", s_CFStringGetLength),
        ("CFStringGetSystemEncoding", s_CFRelease),
        ("CFStringGetFastestEncoding", s_CFRelease),
        ("CFStringGetSmallestEncoding", s_CFRelease),
        ("CFStringConvertEncodingToNSStringEncoding", s_CFGetTypeID),
        ("CFStringConvertNSStringEncodingToEncoding", s_CFRelease),
        ("CFBundleGetMainBundle", s_CFBundleGetMainBundle),
        ("CFBundleGetBundleWithIdentifier", s_CFBundleGetMainBundle),
        ("CFBundleGetIdentifier", s_CFBundleGetIdentifier),
        ("CFBundleGetInfoDictionary", s_CFBundleGetInfoDictionary),
        (
            "CFBundleGetValueForInfoDictionaryKey",
            s_CFBundleGetValueForInfoDictionaryKey,
        ),
        ("CFBundleCopyBundleURL", s_CFBundleCopyBundleURL),
        ("CFBundleCopyExecutableURL", s_CFBundleCopyBundleURL),
        ("CFBundleCopyResourcesDirectoryURL", s_CFBundleCopyBundleURL),
        ("CFBundleCopyResourceURL", s_CFBundleCopyBundleURL),
        (
            "CFBundleCopyBundleLocalizations",
            s_CFLocaleCopyPreferredLanguages,
        ),
        (
            "CFBundleCopyPreferredLocalizationsFromArray",
            s_CFLocaleCopyPreferredLanguages,
        ),
        (
            "CFURLGetFileSystemRepresentation",
            s_CFURLGetFileSystemRepresentation,
        ),
        (
            "CFURLCreateWithFileSystemPath",
            s_CFURLCreateWithFileSystemPath,
        ),
        (
            "CFURLCreateFromFileSystemRepresentation",
            s_CFURLCreateWithFileSystemPath,
        ),
        ("CFURLCreateWithString", s_CFURLCreateWithFileSystemPath),
        ("CFURLCopyFileSystemPath", s_CFURLCopyFileSystemPath),
        ("CFURLCopyLastPathComponent", s_CFURLCopyFileSystemPath),
        ("CFRetain", s_CFRetain),
        ("CFRelease", s_CFRelease),
        ("CFAutorelease", s_CFRetain),
        ("CFEqual", s_CFEqual),
        ("CFHash", s_CFGetTypeID),
        ("CFGetTypeID", s_CFGetTypeID),
        ("CFStringGetTypeID", s_CFGetTypeID),
        ("CFDictionaryGetTypeID", s_CFGetTypeID),
        ("CFArrayGetTypeID", s_CFGetTypeID),
        ("CFNumberGetTypeID", s_CFGetTypeID),
        ("CFBooleanGetTypeID", s_CFGetTypeID),
        ("CFDataGetTypeID", s_CFGetTypeID),
        ("CFDateGetTypeID", s_CFGetTypeID),
        ("CFNullGetTypeID", s_CFGetTypeID),
        ("CFCopyDescription", s_CFUUIDCreateString),
        ("CFRunLoopGetMain", s_CFRunLoopGetMain),
        ("CFRunLoopGetCurrent", s_CFRunLoopGetMain),
        ("CFRunLoopRunInMode", s_CFRunLoopRunInMode),
        ("CFRunLoopAddSource", s_CFRelease),
        ("CFRunLoopRemoveSource", s_CFRelease),
        ("CFRunLoopAddTimer", s_CFRelease),
        ("CFRunLoopRemoveTimer", s_CFRelease),
        ("CFRunLoopAddObserver", s_CFRelease),
        ("CFRunLoopRemoveObserver", s_CFRelease),
        ("CFRunLoopSourceCreate", s_CFRunLoopGetMain),
        ("CFRunLoopSourceSignal", s_CFRelease),
        ("CFRunLoopWakeUp", s_CFRelease),
        ("CFRunLoopStop", s_CFRelease),
        ("CFRunLoopTimerCreate", s_CFRunLoopGetMain),
        ("CFRunLoopObserverCreate", s_CFRunLoopGetMain),
        ("CFUUIDCreate", s_CFUUIDCreate),
        ("CFUUIDCreateWithBytes", s_CFUUIDCreate),
        ("CFUUIDCreateFromUUIDBytes", s_CFUUIDCreateFromUUIDBytes),
        ("CFUUIDCreateFromString", s_CFUUIDCreate),
        ("CFUUIDCreateString", s_CFUUIDCreateString),
        ("CFUUIDGetUUIDBytes", s_CFUUIDGetUUIDBytes),
        ("CFBooleanGetValue", s_CFBooleanGetValue),
        ("CFDictionaryCreateMutable", s_CFDictionaryCreateMutable),
        ("CFDictionaryCreateMutableCopy", s_CFDictionaryCreateMutable),
        ("CFDictionaryCreate", s_CFDictionaryCreate),
        // The guest network stack has no system proxy configuration.
        (
            "CFNetworkCopySystemProxySettings",
            s_CFDictionaryCreateMutable,
        ),
        ("CFDictionarySetValue", s_CFDictionarySetValue),
        ("CFDictionaryAddValue", s_CFDictionarySetValue),
        ("CFDictionaryReplaceValue", s_CFDictionarySetValue),
        ("CFDictionaryGetValue", s_CFDictionaryGetValue),
        (
            "CFDictionaryGetValueIfPresent",
            s_CFDictionaryGetValueIfPresent,
        ),
        ("CFDictionaryContainsKey", s_CFDictionaryGetValueIfPresent),
        ("CFDictionaryGetCount", s_CFDictionaryGetCount),
        ("CFDictionaryRemoveValue", s_CFRelease),
        ("CFDictionaryRemoveAllValues", s_CFRelease),
        ("CFArrayCreateMutable", s_CFArrayCreateMutable),
        ("CFArrayCreateMutableCopy", s_CFArrayCreateMutable),
        ("CFArrayCreate", s_CFArrayCreate),
        ("CFArrayAppendValue", s_CFArrayAppendValue),
        ("CFArrayGetCount", s_CFArrayGetCount),
        ("CFArrayGetValueAtIndex", s_CFArrayGetValueAtIndex),
        ("CFArrayRemoveValueAtIndex", s_CFRelease),
        ("CFArrayRemoveAllValues", s_CFRelease),
        ("CFSetCreateMutable", s_CFArrayCreateMutable),
        ("CFSetCreate", s_CFArrayCreate),
        ("CFSetAddValue", s_CFArrayAppendValue),
        ("CFSetGetCount", s_CFArrayGetCount),
        ("CFDataCreate", s_CFDataCreate),
        ("CFDataCreateCopy", s_CFRetain),
        ("CFDataCreateWithBytesNoCopy", s_CFDataCreate),
        ("CFDataCreateMutable", s_CFDataCreate),
        ("CFDataGetBytePtr", s_CFDataGetBytePtr),
        ("CFDataGetMutableBytePtr", s_CFDataGetBytePtr),
        ("CFDataGetLength", s_CFDataGetLength),
        ("CFNumberCreate", s_CFNumberCreate),
        ("CFNumberGetValue", s_CFNumberGetValue),
        ("CFLocaleCopyCurrent", s_CFLocaleCopyCurrent),
        ("CFLocaleGetSystem", s_CFLocaleCopyCurrent),
        (
            "CFLocaleCopyPreferredLanguages",
            s_CFLocaleCopyPreferredLanguages,
        ),
        ("CFLocaleGetValue", s_CFLocaleGetValue),
        ("CFLocaleGetIdentifier", s_CFLocaleGetValue),
        ("CFTimeZoneCopySystem", s_CFLocaleCopyCurrent),
        ("CFTimeZoneCopyDefault", s_CFLocaleCopyCurrent),
        ("CFPreferencesCopyAppValue", s_CFRelease),
        ("CFPreferencesSetAppValue", s_CFRelease),
        ("CFPreferencesAppSynchronize", s_CFBooleanGetValue),
        // SystemConfiguration
        (
            "SCNetworkReachabilityCreateWithName",
            s_SCNetworkReachabilityCreate,
        ),
        (
            "SCNetworkReachabilityCreateWithAddress",
            s_SCNetworkReachabilityCreate,
        ),
        (
            "SCNetworkReachabilityCreateWithAddressPair",
            s_SCNetworkReachabilityCreate,
        ),
        (
            "SCNetworkReachabilityGetFlags",
            s_SCNetworkReachabilityGetFlags,
        ),
        ("SCNetworkReachabilitySetCallback", s_CFBooleanGetValue),
        (
            "SCNetworkReachabilityScheduleWithRunLoop",
            s_CFBooleanGetValue,
        ),
        (
            "SCNetworkReachabilityUnscheduleFromRunLoop",
            s_CFBooleanGetValue,
        ),
        ("SCNetworkReachabilitySetDispatchQueue", s_CFBooleanGetValue),
        // Security / Keychain
        ("SecItemCopyMatching", s_SecItemCopyMatching),
        (
            "SecKeyCopyExternalRepresentation",
            s_SecKeyCopyExternalRepresentation,
        ),
        ("SecItemAdd", s_SecItemAdd),
        ("SecItemUpdate", s_SecItemUpdate),
        ("SecItemDelete", s_SecItemDelete),
        ("SecRandomCopyBytes", s_SecRandomCopyBytes),
        ("SecTrustEvaluate", s_SecItemOk),
        ("SecTrustEvaluateWithError", s_CFBooleanGetValue),
    ];
    tables.extend_from_slice(entries);
}

pub fn init(env: &mut Environment) {
    for name in KEYCHAIN_IDENTITY.iter().copied().chain([
        "kSecClassGenericPassword",
        "kSecClassInternetPassword",
        "kSecClassKey",
        "kSecAttrAccessible",
        "kSecAttrAccessibleAlwaysThisDeviceOnly",
        "kSecAttrIsPermanent",
        "kSecAttrKeyClassPrivate",
        "kSecAttrKeyClassPublic",
        "kSecAttrKeySizeInBits",
        "kSecAttrKeyTypeEC",
        "kSecAttrSynchronizable",
        "kSecMatchLimit",
        "kSecMatchLimitAll",
        "kSecReturnAttributes",
        "kSecReturnData",
        "kSecReturnRef",
        "kSecValueData",
        "kSecValueRef",
    ]) {
        let value = crate::state(env).objc.alloc_nsstring(name);
        let cell = guest_malloc(8).to_bits();
        unsafe { guest_write_u64(cell, value) };
        env.register_hle_variable(&format!("_{name}"), cell);
    }
    let classes = [
        "NSString",
        "NSMutableString",
        "NSArray",
        "NSMutableArray",
        "NSDictionary",
        "NSMutableDictionary",
        "NSSet",
        "NSMutableSet",
        "NSData",
        "NSMutableData",
        "NSNumber",
        "NSValue",
        "NSBundle",
        "NSFileManager",
        "NSUserDefaults",
        "NSNotificationCenter",
        "NSRunLoop",
        "NSTimer",
        "NSThread",
        "NSProcessInfo",
        "NSDate",
        "NSURL",
        "NSUUID",
        "NSLocale",
        "NSTimeZone",
        "NSError",
        "NSAutoreleasePool",
    ];
    for c in classes {
        let cls = crate::state(env).objc.ensure_class(c, Some("NSObject"));
        let meta = crate::state(env).objc.classes.get(c).unwrap().metaclass_ptr;
        env.register_hle_variable(&format!("_OBJC_CLASS_$_{c}"), cls);
        env.register_hle_variable(&format!("_OBJC_METACLASS_$_{c}"), meta);
    }

    // __CFConstantStringClassReference points to NSString's class record.
    let nsstr_cls = crate::state(env)
        .objc
        .ensure_class("NSString", Some("NSObject"));
    env.register_hle_variable("___CFConstantStringClassReference", nsstr_cls);
    env.register_hle_variable("__CFConstantStringClassReference", nsstr_cls);

    // CoreFoundation constants: each `extern const CFTypeRef` / `NSString * const`
    // symbol in ARM64 Mach-O is a global pointer slot dereferenced via `ldr x0, [x8]`.
    // Real CFBoolean objects (tagged like iOS CFBoolean/NSNumber): they
    // must behave as objects in containers and serialize as JSON true/false.
    let k_true = crate::state(env).objc.intern_nsbool(true);
    let k_false = crate::state(env).objc.intern_nsbool(false);
    let k_default_mode = crate::state(env)
        .objc
        .alloc_nsstring("kCFRunLoopDefaultMode");
    let k_true_cell = guest_malloc(8).to_bits();
    let k_false_cell = guest_malloc(8).to_bits();
    let k_null_cell = guest_malloc(8).to_bits();
    let k_mode_cell = guest_malloc(8).to_bits();
    unsafe {
        guest_write_u64(k_true_cell, k_true);
        guest_write_u64(k_false_cell, k_false);
        guest_write_u64(k_null_cell, 0);
        guest_write_u64(k_mode_cell, k_default_mode);
    }
    crate::state(env)
        .objc
        .cf_constant_strings
        .insert(k_mode_cell, "kCFRunLoopDefaultMode".to_string());
    env.register_hle_variable("_kCFBooleanTrue", k_true_cell);
    env.register_hle_variable("_kCFBooleanFalse", k_false_cell);
    env.register_hle_variable("_kCFAllocatorDefault", k_null_cell);
    env.register_hle_variable("_kCFAllocatorSystemDefault", k_null_cell);
    env.register_hle_variable("_kCFAllocatorMalloc", k_null_cell);
    env.register_hle_variable("_kCFAllocatorNull", k_null_cell);
    env.register_hle_variable("_kCFRunLoopDefaultMode", k_mode_cell);
    env.register_hle_variable("_kCFRunLoopCommonModes", k_mode_cell);
    env.register_hle_variable("_NSDefaultRunLoopMode", k_mode_cell);
    env.register_hle_variable("_NSRunLoopCommonModes", k_mode_cell);

    // Register NSString methods
    let objc = &mut crate::state(env).objc;
    for cls in ["NSString", "NSMutableString"] {
        objc.add_class_method(
            cls,
            "stringWithUTF8String:",
            MethodImp::Host(hm_nsstring_with_utf8),
        );
        objc.add_class_method(
            cls,
            "stringWithCString:encoding:",
            MethodImp::Host(hm_nsstring_with_utf8),
        );
        objc.add_class_method(cls, "string", MethodImp::Host(hm_nsstring_empty));
        objc.add_class_method(
            cls,
            "stringWithFormat:",
            MethodImp::Host(hm_nsstring_with_format),
        );
        objc.add_instance_method(
            cls,
            "initWithUTF8String:",
            MethodImp::Host(hm_nsstring_with_utf8),
        );
        objc.add_instance_method(
            cls,
            "initWithCString:encoding:",
            MethodImp::Host(hm_nsstring_with_utf8),
        );
        objc.add_instance_method(
            cls,
            "initWithFormat:",
            MethodImp::Host(hm_nsstring_with_format),
        );
        objc.add_instance_method(cls, "UTF8String", MethodImp::Host(hm_nsstring_utf8));
        objc.add_instance_method(
            cls,
            "cStringUsingEncoding:",
            MethodImp::Host(hm_nsstring_utf8),
        );
        objc.add_instance_method(cls, "length", MethodImp::Host(hm_nsstring_length));
        objc.add_instance_method(
            cls,
            "isEqualToString:",
            MethodImp::Host(hm_nsstring_is_equal),
        );
        objc.add_instance_method(
            cls,
            "stringByAppendingString:",
            MethodImp::Host(hm_nsstring_append),
        );
        objc.add_instance_method(
            cls,
            "stringByAppendingFormat:",
            MethodImp::Host(hm_nsstring_append),
        );
        objc.add_instance_method(
            cls,
            "stringByAppendingPathComponent:",
            MethodImp::Host(hm_nsstring_append_path),
        );
        objc.add_instance_method(
            cls,
            "stringByDeletingLastPathComponent",
            MethodImp::Host(hm_nsstring_delete_last_path),
        );
        objc.add_instance_method(
            cls,
            "lastPathComponent",
            MethodImp::Host(hm_nsstring_last_path),
        );
        objc.add_instance_method(
            cls,
            "dataUsingEncoding:",
            MethodImp::Host(hm_nsstring_data_using_encoding),
        );
        objc.add_instance_method(cls, "floatValue", MethodImp::Host(hm_nsstring_float_val));
        objc.add_instance_method(cls, "doubleValue", MethodImp::Host(hm_nsstring_double_val));
        objc.add_instance_method(cls, "intValue", MethodImp::Host(hm_nsstring_int_val));
        objc.add_instance_method(cls, "integerValue", MethodImp::Host(hm_nsstring_int_val));
        objc.add_instance_method(cls, "longLongValue", MethodImp::Host(hm_nsstring_int_val));
        objc.add_instance_method(cls, "boolValue", MethodImp::Host(hm_nsstring_bool_val));
        objc.add_instance_method(cls, "hasPrefix:", MethodImp::Host(hm_nsstring_has_prefix));
        objc.add_instance_method(cls, "hasSuffix:", MethodImp::Host(hm_nsstring_has_suffix));
        objc.add_instance_method(
            cls,
            "lowercaseString",
            MethodImp::Host(hm_nsstring_lowercase),
        );
        objc.add_instance_method(
            cls,
            "uppercaseString",
            MethodImp::Host(hm_nsstring_uppercase),
        );
        objc.add_instance_method(
            cls,
            "stringByReplacingOccurrencesOfString:withString:",
            MethodImp::Host(hm_nsstring_replace),
        );
        objc.add_instance_method(
            cls,
            "componentsSeparatedByString:",
            MethodImp::Host(hm_nsstring_components),
        );
        objc.add_class_method(
            cls,
            "stringWithContentsOfFile:encoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_class_method(
            cls,
            "stringWithContentsOfFile:usedEncoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_class_method(
            cls,
            "stringWithContentsOfURL:encoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_instance_method(
            cls,
            "initWithContentsOfFile:encoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_instance_method(
            cls,
            "initWithContentsOfFile:usedEncoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_instance_method(
            cls,
            "initWithContentsOfURL:encoding:error:",
            MethodImp::Host(hm_nsstring_with_file),
        );
        objc.add_instance_method(
            cls,
            "initWithData:encoding:",
            MethodImp::Host(hm_nsstring_with_data),
        );
        objc.add_instance_method(
            cls,
            "getCString:maxLength:encoding:",
            MethodImp::Host(hm_nsstring_get_cstring),
        );
        objc.add_instance_method(
            cls,
            "characterAtIndex:",
            MethodImp::Host(hm_nsstring_char_at),
        );
        objc.add_instance_method(
            cls,
            "substringFromIndex:",
            MethodImp::Host(hm_nsstring_substring),
        );
        objc.add_instance_method(
            cls,
            "substringToIndex:",
            MethodImp::Host(hm_nsstring_substring),
        );
        objc.add_instance_method(
            cls,
            "substringWithRange:",
            MethodImp::Host(hm_nsstring_substring),
        );
        objc.add_instance_method(cls, "rangeOfString:", MethodImp::Host(hm_nsstring_range_of));
        objc.add_instance_method(
            cls,
            "rangeOfString:options:",
            MethodImp::Host(hm_nsstring_range_of),
        );
        objc.add_instance_method(cls, "pathExtension", MethodImp::Host(hm_nsstring_path_ext));
        objc.add_instance_method(
            cls,
            "stringByDeletingPathExtension",
            MethodImp::Host(hm_nsstring_path_ext),
        );
        objc.add_instance_method(
            cls,
            "stringByAppendingPathExtension:",
            MethodImp::Host(hm_nsstring_path_ext),
        );
    }

    // NSData
    for cls in ["NSData", "NSMutableData"] {
        objc.add_class_method(cls, "data", MethodImp::Host(hm_nsdata_empty));
        objc.add_instance_method(cls, "init", MethodImp::Host(hm_nsdata_empty));
        objc.add_class_method(
            cls,
            "dataWithLength:",
            MethodImp::Host(hm_nsdata_with_length),
        );
        objc.add_instance_method(
            cls,
            "initWithLength:",
            MethodImp::Host(hm_nsdata_with_length),
        );
        objc.add_class_method(cls, "dataWithCapacity:", MethodImp::Host(hm_nsdata_empty));
        objc.add_instance_method(cls, "initWithCapacity:", MethodImp::Host(hm_nsdata_empty));
        objc.add_class_method(
            cls,
            "dataWithBytes:length:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_class_method(
            cls,
            "dataWithBytesNoCopy:length:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_class_method(
            cls,
            "dataWithBytesNoCopy:length:freeWhenDone:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_instance_method(
            cls,
            "initWithBytes:length:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_instance_method(
            cls,
            "initWithBytesNoCopy:length:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_instance_method(
            cls,
            "initWithBytesNoCopy:length:freeWhenDone:",
            MethodImp::Host(hm_nsdata_with_bytes),
        );
        objc.add_class_method(cls, "dataWithData:", MethodImp::Host(hm_nsdata_with_data));
        objc.add_instance_method(cls, "initWithData:", MethodImp::Host(hm_nsdata_with_data));
        for sel in [
            "dataWithContentsOfFile:",
            "dataWithContentsOfFile:options:error:",
            "dataWithContentsOfMappedFile:",
            "dataWithContentsOfURL:",
            "dataWithContentsOfURL:options:error:",
        ] {
            objc.add_class_method(cls, sel, MethodImp::Host(hm_nsdata_with_file));
        }
        for sel in [
            "initWithContentsOfFile:",
            "initWithContentsOfFile:options:error:",
            "initWithContentsOfMappedFile:",
            "initWithContentsOfURL:",
            "initWithContentsOfURL:options:error:",
        ] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsdata_with_file));
        }
        objc.add_instance_method(cls, "bytes", MethodImp::Host(hm_nsdata_bytes));
        objc.add_instance_method(cls, "mutableBytes", MethodImp::Host(hm_nsdata_bytes));
        objc.add_instance_method(cls, "length", MethodImp::Host(hm_nsdata_length));
        objc.add_instance_method(cls, "getBytes:", MethodImp::Host(hm_nsdata_get_bytes));
        objc.add_instance_method(
            cls,
            "getBytes:length:",
            MethodImp::Host(hm_nsdata_get_bytes),
        );
        objc.add_instance_method(cls, "getBytes:range:", MethodImp::Host(hm_nsdata_get_bytes));
        objc.add_instance_method(cls, "subdataWithRange:", MethodImp::Host(hm_nsdata_subdata));
        objc.add_instance_method(
            cls,
            "writeToFile:atomically:",
            MethodImp::Host(hm_nsdata_write_file),
        );
        objc.add_instance_method(
            cls,
            "writeToFile:options:error:",
            MethodImp::Host(hm_nsdata_write_file),
        );
        objc.add_instance_method(
            cls,
            "writeToURL:atomically:",
            MethodImp::Host(hm_nsdata_write_file),
        );
        objc.add_instance_method(
            cls,
            "writeToURL:options:error:",
            MethodImp::Host(hm_nsdata_write_file),
        );
        objc.add_instance_method(
            cls,
            "appendBytes:length:",
            MethodImp::Host(hm_nsdata_append_bytes),
        );
        objc.add_instance_method(cls, "appendData:", MethodImp::Host(hm_nsdata_append_data));
        objc.add_instance_method(cls, "setLength:", MethodImp::Host(hm_nsdata_set_length));
    }

    // NSArray & NSSet
    let _ = objc.ensure_class("NSEnumerator", Some("NSObject"));
    objc.add_instance_method(
        "NSEnumerator",
        "nextObject",
        MethodImp::Host(hm_nsenumerator_next),
    );
    objc.add_instance_method(
        "NSEnumerator",
        "allObjects",
        MethodImp::Host(hm_nsarray_all_objects),
    );
    objc.add_instance_method(
        "NSEnumerator",
        "countByEnumeratingWithState:objects:count:",
        MethodImp::Host(hm_nsfast_enum),
    );
    for cls in ["NSArray", "NSMutableArray", "NSSet", "NSMutableSet"] {
        objc.add_class_method(cls, "array", MethodImp::Host(hm_nsarray_new));
        objc.add_class_method(cls, "set", MethodImp::Host(hm_nsarray_new));
        objc.add_class_method(cls, "arrayWithCapacity:", MethodImp::Host(hm_nsarray_new));
        objc.add_class_method(cls, "setWithCapacity:", MethodImp::Host(hm_nsarray_new));
        objc.add_instance_method(cls, "init", MethodImp::Host(hm_nsdict_new));
        objc.add_instance_method(cls, "initWithCapacity:", MethodImp::Host(hm_nsdict_new));
        objc.add_class_method(
            cls,
            "arrayWithObject:",
            MethodImp::Host(hm_nsarray_with_object),
        );
        objc.add_class_method(
            cls,
            "setWithObject:",
            MethodImp::Host(hm_nsarray_with_object),
        );
        for sel in ["arrayWithObjects:", "setWithObjects:"] {
            objc.add_class_method(cls, sel, MethodImp::Host(hm_nsarray_with_objects_varargs));
        }
        objc.add_instance_method(
            cls,
            "initWithObjects:",
            MethodImp::Host(hm_nsarray_with_objects_varargs),
        );
        for sel in ["arrayWithObjects:count:", "setWithObjects:count:"] {
            objc.add_class_method(cls, sel, MethodImp::Host(hm_nsarray_with_objects_count));
        }
        objc.add_instance_method(
            cls,
            "initWithObjects:count:",
            MethodImp::Host(hm_nsarray_with_objects_count),
        );
        for sel in ["arrayWithArray:", "setWithArray:", "setWithSet:"] {
            objc.add_class_method(cls, sel, MethodImp::Host(hm_nsarray_with_array));
        }
        for sel in [
            "initWithArray:",
            "initWithSet:",
            "addObjectsFromArray:",
            "unionSet:",
        ] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsarray_with_array));
        }
        objc.add_instance_method(cls, "count", MethodImp::Host(hm_nsarray_count));
        objc.add_instance_method(cls, "objectAtIndex:", MethodImp::Host(hm_nsarray_object_at));
        objc.add_instance_method(
            cls,
            "objectAtIndexedSubscript:",
            MethodImp::Host(hm_nsarray_object_at),
        );
        for sel in ["firstObject", "lastObject", "anyObject"] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsarray_first_last));
        }
        objc.add_instance_method(cls, "allObjects", MethodImp::Host(hm_nsarray_all_objects));
        for sel in ["containsObject:", "member:"] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsarray_contains));
        }
        objc.add_instance_method(cls, "indexOfObject:", MethodImp::Host(hm_nsarray_index_of));
        objc.add_instance_method(cls, "addObject:", MethodImp::Host(hm_nsarray_add));
        for sel in [
            "removeObject:",
            "removeObjectAtIndex:",
            "removeLastObject",
            "removeAllObjects",
        ] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsarray_remove));
        }
        objc.add_instance_method(
            cls,
            "objectEnumerator",
            MethodImp::Host(hm_object_enumerator),
        );
        objc.add_instance_method(
            cls,
            "countByEnumeratingWithState:objects:count:",
            MethodImp::Host(hm_nsfast_enum),
        );
    }

// ---------------------------------------------------------------------------
// Missing NSString / NSDictionary / NSValue / NSObject selectors named by the
// dispatch log. Real implementations: games froze at splash screens when these
// silently returned nil.
// ---------------------------------------------------------------------------

/// `+[NSDictionary dictionaryWithObjectsAndKeys:]` - varargs, nil-terminated
/// (Darwin passes the variadic tail on the stack).
fn hm_nsdict_with_objects_and_keys(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    sel: &str,
) {
    let d = if sel.starts_with("init") && regs.x[0] >= 0x10000 {
        regs.x[0]
    } else {
        crate::state(env).objc.alloc_object("NSMutableDictionary")
    };
    // Darwin: self/_cmd take x0/x1; the variadic words fill x2..x7 and
    // overflow to the stack.
    let mut words: Vec<u64> = regs.x[2..8].to_vec();
    words.extend((0..64u64).map(|_| {
        let _ = 0;
        0u64
    }));
    let mut va = i2d64_core::abi::VariadicArgs::after_named(
        regs,
        i2d64_core::abi::named_stack_slots(8, 0, 0),
    );
    for i in 6..words.len() {
        words[i] = va.next_int();
    }
    let mut it = words.into_iter();
    for _ in 0..256 {
        let Some(obj) = it.next() else { break };
        if obj == 0 {
            break;
        }
        let Some(key_ptr) = it.next() else { break };
        if key_ptr == 0 {
            break;
        }
        let key = crate::state(env).objc.dict_key(key_ptr);
        if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
            o.dict_val.insert(key.clone(), obj);
            o.dict_key_obj.insert(key, key_ptr);
        }
    }
    regs.set_ret_int(d);
}

/// Convert a parsed plist value into the matching Foundation object tree.
fn plist_value_to_objc(env: &mut Environment, v: &i2d64_ipa::plist::Value) -> GuestUSize {
    use i2d64_ipa::plist::Value;
    match v {
        Value::String(t) => crate::state(env).objc.alloc_nsstring(t),
        Value::Integer(i) => {
            let obj = crate::state(env).objc.alloc_object("NSNumber");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
                o.props.insert("int_value".to_string(), *i as u64);
            }
            obj
        }
        Value::Real(f) => {
            let obj = crate::state(env).objc.alloc_object("NSNumber");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
                o.props.insert("double_value".to_string(), f.to_bits());
            }
            obj
        }
        Value::Bool(b) => {
            let obj = crate::state(env).objc.alloc_object("NSNumber");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
                o.props.insert("int_value".to_string(), *b as u64);
            }
            obj
        }
        Value::Date(t) => crate::state(env).objc.alloc_nsstring(t),
        Value::Data(bytes) => {
            let obj = crate::state(env).objc.alloc_object("NSData");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
                o.bytes_val = bytes.clone();
            }
            obj
        }
        Value::Array(items) => {
            let arr = crate::state(env).objc.alloc_object("NSMutableArray");
            let items: Vec<GuestUSize> = items
                .iter()
                .map(|it| plist_value_to_objc(env, it))
                .collect();
            if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
                o.array_val = items;
            }
            arr
        }
        Value::Dict(pairs) => {
            let d = crate::state(env).objc.alloc_object("NSMutableDictionary");
            for (k, val) in pairs {
                let v_obj = plist_value_to_objc(env, val);
                let k_obj = crate::state(env).objc.alloc_nsstring(k);
                if let Some(o) = crate::state(env).objc.objects.get_mut(&d) {
                    o.dict_val.insert(k.clone(), v_obj);
                    o.dict_key_obj.insert(k.clone(), k_obj);
                }
            }
            d
        }
    }
}



// ---------------------------------------------------------------------------
// NSRegularExpression - real matching over the compact regex engine
// ---------------------------------------------------------------------------

fn regex_store() -> &'static std::sync::Mutex<std::collections::HashMap<u64, std::sync::Arc<crate::regex_lite::Regex>>>
{
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, std::sync::Arc<crate::regex_lite::Regex>>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// `+[NSRegularExpression regularExpressionWithPattern:options:error:]`.
fn hm_nsregex_new(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let Some(pattern) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let options = regs.x[3] as u32;
    match crate::regex_lite::Regex::new(&pattern, options) {
        Ok(re) => {
            let obj = crate::state(env).objc.alloc_object("NSRegularExpression");
            if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
                o.props.insert("pattern_len".to_string(), pattern.len() as u64);
            }
            regex_store()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(obj, std::sync::Arc::new(re));
            regs.set_ret_int(obj);
        }
        Err(_) => {
            regs.set_ret_int(0);
        }
    }
}

fn regex_of(env: &Environment, obj: GuestUSize) -> Option<std::sync::Arc<crate::regex_lite::Regex>> {
    regex_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&obj)
        .cloned()
}

fn text_checking_result(env: &mut Environment, m: &crate::regex_lite::Match) -> GuestUSize {
    let obj = crate::state(env).objc.alloc_object("NSTextCheckingResult");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
        o.props.insert("range_loc".to_string(), m.start as u64);
        o.props.insert("range_len".to_string(), (m.end - m.start) as u64);
        o.props.insert("group_count".to_string(), m.groups.len() as u64);
        for (i, g) in m.groups.iter().enumerate() {
            let (loc, len) = match g {
                Some((a, b)) => (*a as u64, (b - a) as u64),
                None => (u64::MAX, 0),
            };
            o.props.insert(format!("g{i}_loc"), loc);
            o.props.insert(format!("g{i}_len"), len);
        }
    }
    obj
}

/// `-[NSTextCheckingResult range]` (NSRange: loc in x0, len in x1).
fn hm_nstcr_range(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let (loc, len) = match crate::state(env).objc.objects.get(&recv) {
        Some(o) => (
            o.props.get("range_loc").copied().unwrap_or(0),
            o.props.get("range_len").copied().unwrap_or(0),
        ),
        None => (0, 0),
    };
    regs.x[0] = loc;
    regs.x[1] = len;
}

/// `-[NSTextCheckingResult rangeAtIndex:]`.
fn hm_nstcr_range_at(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let idx = regs.x[2];
    let (loc, len) = match crate::state(env).objc.objects.get(&recv) {
        Some(o) => (
            o.props.get(&format!("g{idx}_loc")).copied().unwrap_or(u64::MAX),
            o.props.get(&format!("g{idx}_len")).copied().unwrap_or(0),
        ),
        None => (u64::MAX, 0),
    };
    regs.x[0] = loc;
    regs.x[1] = len;
}

/// `-[NSTextCheckingResult numberOfRanges]`.
fn hm_nstcr_number_of_ranges(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let n = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("group_count").copied())
        .unwrap_or(1);
    regs.set_ret_int(n);
}

fn regex_text_range(env: &Environment, text: &str, loc: u64, len: u64) -> (usize, usize) {
    let total = text.chars().count();
    let start = (loc as usize).min(total);
    let end = if len == u64::MAX {
        total
    } else {
        (loc as usize + len as usize).min(total)
    };
    (start, end.max(start))
}

/// `-[NSRegularExpression numberOfMatchesInString:options:range:]`.
fn hm_nsregex_count(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let Some(re) = regex_of(env, recv) else {
        regs.set_ret_int(0);
        return;
    };
    let Some(text) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let (start, end) = regex_text_range(env, &text, regs.x[4], regs.x[5]);
    let chars: Vec<char> = text.chars().skip(start).take(end - start).collect();
    let n = re.find_iter(&chars, 0).len();
    regs.set_ret_int(n as u64);
}

/// `-[NSRegularExpression firstMatchInString:options:range:]`.
fn hm_nsregex_first(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let Some(re) = regex_of(env, recv) else {
        regs.set_ret_int(0);
        return;
    };
    let Some(text) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let (start, end) = regex_text_range(env, &text, regs.x[4], regs.x[5]);
    let chars: Vec<char> = text.chars().collect();
    let window: Vec<char> = chars.iter().skip(start).take(end - start).copied().collect();
    match re.find_at(&window, 0) {
        Some(m) => {
            // Rebase to full-string indices.
            let mut m = m;
            m.start += start;
            m.end += start;
            for g in m.groups.iter_mut() {
                if let Some((a, b)) = g {
                    *a += start;
                    *b += start;
                }
            }
            regs.set_ret_int(text_checking_result(env, &m));
        }
        None => regs.set_ret_int(0),
    }
}

/// `-[NSRegularExpression matchesInString:options:range:]`.
fn hm_nsregex_matches(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let Some(re) = regex_of(env, recv) else {
        regs.set_ret_int(0);
        return;
    };
    let Some(text) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let (start, end) = regex_text_range(env, &text, regs.x[4], regs.x[5]);
    let chars: Vec<char> = text.chars().collect();
    let window: Vec<char> = chars.iter().skip(start).take(end - start).copied().collect();
    let mut items = Vec::new();
    for mut m in re.find_iter(&window, 0) {
        m.start += start;
        m.end += start;
        for g in m.groups.iter_mut() {
            if let Some((a, b)) = g {
                *a += start;
                *b += start;
            }
        }
        items.push(text_checking_result(env, &m));
    }
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

/// `-[NSRegularExpression stringByReplacingMatchesInString:options:range:withTemplate:]`
/// - `$0`..`$9` and `\\N` group references.
fn hm_nsregex_replace(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let Some(re) = regex_of(env, recv) else {
        regs.set_ret_int(regs.x[2]);
        return;
    };
    let Some(text) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let Some(tmpl) = crate::state(env).objc.read_nsstring(regs.x[6]) else {
        regs.set_ret_int(regs.x[2]);
        return;
    };
    let (start, end) = regex_text_range(env, &text, regs.x[4], regs.x[5]);
    let chars: Vec<char> = text.chars().collect();
    let window: Vec<char> = chars.iter().skip(start).take(end - start).copied().collect();
    let matches = re.find_iter(&window, 0);
    let mut out = String::new();
    out.extend(chars.iter().take(start));
    let mut at = 0usize;
    for m in &matches {
        out.extend(window.iter().take(m.start).skip(at));
        // Expand the template.
        let mut tchars = tmpl.chars().peekable();
        while let Some(c) = tchars.next() {
            if (c == '$' && tchars.peek().is_some_and(|p| p.is_ascii_digit()))
                || (c == '\\' && tchars.peek().is_some_and(|p| p.is_ascii_digit()))
            {
                let idx = tchars.next().unwrap_or('0') as usize - '0' as usize;
                if let Some(Some((a, b))) = m.groups.get(idx) {
                    out.extend(window.iter().take(*b).skip(*a));
                }
            } else {
                out.push(c);
            }
        }
        at = m.end;
    }
    out.extend(window.iter().skip(at));
    out.extend(chars.iter().skip(end));
    let s = crate::state(env).objc.alloc_nsstring(&out);
    regs.set_ret_int(s);
}

// ---------------------------------------------------------------------------
// Compatibility: small Foundation APIs games hit in startup paths
// ---------------------------------------------------------------------------

/// `-[NSFileManager URLsForDirectory:inDomains:]` - real sandbox URLs for
/// the standard directories (NSDocumentDirectory=9, NSLibraryDirectory=5,
/// NSCachesDirectory=13, NSApplicationSupportDirectory=14).
fn hm_nsfilemanager_urls_for_directory(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let dir = regs.x[2];
    let sub = match dir {
        9 => "Documents",
        5 => "Library",
        13 => "Library/Caches",
        14 => "Library/Application Support",
        1 => "Documents", // NSApplicationDirectory
        _ => "",
    };
    let sandbox = env.sandbox_root.clone();
    let mut items = Vec::new();
    if !sub.is_empty() {
        let full = format!("{}/{sub}", sandbox.display());
        let _ = std::fs::create_dir_all(&full);
        let path_obj = crate::state(env).objc.alloc_nsstring(&full);
        let url = crate::state(env).objc.alloc_object("NSURL");
        if let Some(o) = crate::state(env).objc.objects.get_mut(&url) {
            o.props.insert("path".to_string(), path_obj);
        }
        items.push(url);
    }
    let arr = crate::state(env).objc.alloc_object("NSMutableArray");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&arr) {
        o.array_val = items;
    }
    regs.set_ret_int(arr);
}

/// `-[NSLocale displayNameForKey:value:]` - the display name of a value is
/// the value itself for the identifiers games query.
fn hm_nslocale_display_name(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let value = crate::state(env)
        .objc
        .read_nsstring(regs.x[3])
        .unwrap_or_default();
    let obj = crate::state(env).objc.alloc_nsstring(&value);
    regs.set_ret_int(obj);
}

/// `-[NSURL setResourceValue:forKey:error:]` - file attribute writes
/// (NSFileProtectionKey and friends) succeed without side effects.
fn hm_nsurl_set_resource_value(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let err = regs.x[4];
    if err != 0 {
        unsafe { crate::guest_write_u64(err, 0) };
    }
    regs.set_ret_int(1);
}

// ---------------------------------------------------------------------------
// NSKeyedUnarchiver - real keyed-archive decoding (NSKeyedArchiver format)
// ---------------------------------------------------------------------------

/// Resolve one keyed-archive object reference into a plain plist value. The
/// plist reader maps UID objects to `Value::Integer`, so a reference at any
/// graph position is an index into the `$objects` table; scalars are read
/// from the Foundation record fields (NS.string / NS.intval / NS.data ...).
fn resolve_keyed(
    objects: &[i2d64_ipa::plist::Value],
    idx: i64,
    depth: u32,
) -> i2d64_ipa::plist::Value {
    use i2d64_ipa::plist::Value;
    if depth > 64 {
        return Value::String(String::new());
    }
    let Some(rec) = objects.get(usize::try_from(idx).unwrap_or(usize::MAX)) else {
        return Value::String(String::new());
    };
    let Value::Dict(fields) = rec else {
        return rec.clone();
    };
    let classname = fields
        .iter()
        .find(|(k, _)| k == "$class")
        .and_then(|(_, v)| match v {
            Value::Integer(ci) => objects.get(*ci as usize),
            _ => None,
        })
        .and_then(|c| match c {
            Value::Dict(cd) => cd.iter().find(|(k, _)| k == "$classname").map(|(_, v)| v),
            _ => None,
        })
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let get = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let mut refs = |key: &str| -> Vec<Value> {
        match get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|it| match it {
                    Value::Integer(r) => resolve_keyed(objects, *r, depth + 1),
                    other => other.clone(),
                })
                .collect(),
            _ => Vec::new(),
        }
    };
    match classname {
        "NSDictionary" | "NSMutableDictionary" => {
            let keys = refs("NS.keys");
            let vals = refs("NS.objects");
            Value::Dict(
                keys.into_iter()
                    .zip(vals)
                    .filter_map(|(k, v)| match k {
                        Value::String(sv) => Some((sv, v)),
                        Value::Integer(i) => Some((i.to_string(), v)),
                        Value::Real(f) => Some((f.to_string(), v)),
                        _ => None,
                    })
                    .collect(),
            )
        }
        "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" => Value::Array(refs("NS.objects")),
        "NSString" | "NSMutableString" => match get("NS.string") {
            Some(Value::String(sv)) => Value::String(sv.clone()),
            _ => Value::String(String::new()),
        },
        "NSNumber" | "NSDecimalNumber" => {
            if let Some(Value::Real(f)) = get("NS.dblval") {
                Value::Real(*f)
            } else if let Some(Value::Integer(i)) = get("NS.intval") {
                Value::Integer(*i)
            } else if let Some(Value::Integer(b)) = get("NS.boolval") {
                Value::Bool(*b != 0)
            } else {
                Value::Integer(0)
            }
        }
        "NSData" | "NSMutableData" => match get("NS.data") {
            Some(Value::Data(d)) => Value::Data(d.clone()),
            _ => Value::Data(Vec::new()),
        },
        "NSDate" | "NSMutableDate" => match get("NS.time") {
            Some(Value::Real(f)) => Value::Real(*f),
            _ => Value::Real(0.0),
        },
        "NSURL" => match get("NS.string").or_else(|| get("NS.base")) {
            Some(Value::String(sv)) => Value::String(sv.clone()),
            _ => Value::String(String::new()),
        },
        "NSNull" => Value::Integer(0),
        // Class records themselves are not values.
        _ if fields.iter().any(|(k, _)| k == "$classname") => Value::String(String::new()),
        // Plain record (no class info): resolve its graph values.
        _ => Value::Dict(
            fields
                .iter()
                .filter(|(k, _)| !k.starts_with('$'))
                .map(|(k, v)| {
                    let resolved = match v {
                        Value::Integer(r) => resolve_keyed(objects, *r, depth + 1),
                        other => other.clone(),
                    };
                    (k.clone(), resolved)
                })
                .collect(),
        ),
    }
}

/// Decode keyed-archive (or plain plist) bytes into a guest object graph.
fn decode_keyed_archive(env: &mut Environment, bytes: &[u8]) -> GuestUSize {
    use i2d64_ipa::plist::Value;
    let Ok(v) = i2d64_ipa::plist::parse(bytes) else {
        return 0;
    };
    let Value::Dict(top) = &v else {
        return plist_value_to_objc(env, &v);
    };
    if !top.iter().any(|(k, _)| k == "$archiver") {
        // Plain plist: already a plain value graph.
        return plist_value_to_objc(env, &v);
    }
    let objects = match top.iter().find(|(k, _)| k == "$objects").map(|(_, v)| v) {
        Some(Value::Array(a)) => a.clone(),
        _ => return 0,
    };
    let root_idx = top
        .iter()
        .find(|(k, _)| k == "$top")
        .and_then(|(_, v)| match v {
            Value::Dict(t) => t.iter().find(|(k, _)| k == "root").and_then(|(_, r)| match r {
                Value::Integer(i) => Some(*i),
                _ => None,
            }),
            _ => None,
        });
    let Some(root) = root_idx else {
        return 0;
    };
    let resolved = resolve_keyed(&objects, root, 0);
    plist_value_to_objc(env, &resolved)
}

/// `+[NSKeyedUnarchiver unarchiveObjectWithFile:]` - real keyed-archive
/// decoding; the resolved Foundation value graph is materialized as guest
/// objects. GD restores saved state through this during startup.
fn hm_nskeyedunarchiver_file(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let Some(path) = crate::state(env).objc.read_nsstring(regs.x[2]) else {
        regs.set_ret_int(0);
        return;
    };
    let sandbox = env.sandbox_root.clone();
    let host_path = crate::state(env).libc.resolve_path(&sandbox, &path);
    let bytes = std::fs::read(host_path).unwrap_or_default();
    if bytes.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    regs.set_ret_int(decode_keyed_archive(env, &bytes));
}

/// `+[NSKeyedUnarchiver unarchiveObjectWithData:]` - the same decoding from
/// an in-memory `NSData`.
fn hm_nskeyedunarchiver_data(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let data_ptr = regs.x[2];
    let (ptr, len) = match crate::state(env).objc.objects.get(&data_ptr) {
        Some(o) => (
            o.props.get("bytes_ptr").copied().unwrap_or(0),
            o.props.get("length").copied().unwrap_or(0),
        ),
        None => (0, 0),
    };
    if ptr == 0 || len == 0 || len > 32 * 1024 * 1024 {
        regs.set_ret_int(0);
        return;
    }
    let bytes = unsafe { crate::guest_read(ptr, len as usize) };
    regs.set_ret_int(decode_keyed_archive(env, &bytes));
}

/// `+[NSDictionary dictionaryWithContentsOfFile:]` - real plist reading
/// (XML and binary) through the IPA crate's parser.
fn hm_nsdict_with_contents_of_file(
    env: &mut Environment,
    regs: &mut Regs,
    _recv: GuestUSize,
    _sel: &str,
) {
    let path_ptr = regs.x[2];
    let Some(path) = crate::state(env).objc.read_nsstring(path_ptr) else {
        regs.set_ret_int(0);
        return;
    };
    let sandbox = env.sandbox_root.clone();
    let host_path = {
        let s = crate::state(env);
        s.libc.resolve_path(&sandbox, &path)
    };
    let bytes = std::fs::read(host_path).unwrap_or_default();
    if bytes.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    match i2d64_ipa::plist::parse(&bytes) {
        Ok(v) => {
            let obj = plist_value_to_objc(env, &v);
            regs.set_ret_int(obj);
        }
        Err(_) => {
            i2d64_log::log_info!("NSDictionary: unreadable plist at {path}");
            regs.set_ret_int(0);
        }
    }
}

/// `+[NSString stringWithString:]` - a real copy.
fn hm_nsstring_string_with_string(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let src = crate::state(env).objc.read_nsstring(regs.x[2]).unwrap_or_default();
    let obj = crate::state(env).objc.alloc_nsstring(&src);
    regs.set_ret_int(obj);
}

/// `-[NSString compare:options:]` (NSComparisonResult). Options honoured:
/// NSCaseInsensitiveSearch = 1, NSNumericSearch = 64 (digit runs compare
/// numerically), NSLiteralSearch = 2 (byte order - same as default here).
fn hm_nsstring_compare_options(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let a = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default()
        .into_bytes();
    let b = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default()
        .into_bytes();
    let opts = regs.x[3] as u32;
    let ci = opts & 1 != 0;
    let numeric = opts & 64 != 0;
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        let mut x = *a.get(i).unwrap_or(&0);
        let mut y = *b.get(j).unwrap_or(&0);
        if ci {
            x = x.to_ascii_lowercase();
            y = y.to_ascii_lowercase();
        }
        if numeric && x.is_ascii_digit() && y.is_ascii_digit() {
            let (nx, ax) = take_digits(&a[i..]);
            let (ny, ay) = take_digits(&b[j..]);
            if nx != ny {
                regs.set_ret_i64(if nx < ny { -1 } else { 1 });
                return;
            }
            i += ax;
            j += ay;
            continue;
        }
        if x != y {
            regs.set_ret_i64(if x < y { -1 } else { 1 });
            return;
        }
        if x == 0 {
            regs.set_ret_i64(0);
            return;
        }
        i += 1;
        j += 1;
    }
}

fn take_digits(bytes: &[u8]) -> (u64, usize) {
    let mut n = 0u64;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add((bytes[i] - b'0') as u64);
        i += 1;
    }
    (n, i)
}

/// `-[NSString stringByReplacingOccurrencesOfString:withString:]` and the
/// options/range variant. Options honoured: NSCaseInsensitiveSearch = 1.
fn hm_nsstring_replace_occurrences(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let hay = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let needle = crate::state(env)
        .objc
        .read_nsstring(regs.x[2])
        .unwrap_or_default();
    let repl = crate::state(env)
        .objc
        .read_nsstring(regs.x[3])
        .unwrap_or_default();
    let opts = regs.x[4] as u32;
    let (start, len) = if _sel.contains("range:") {
        (regs.x[5] as usize, regs.x[6] as usize)
    } else {
        (0, usize::MAX)
    };
    if needle.is_empty() || start > hay.len() {
        let obj = crate::state(env).objc.alloc_nsstring(&hay);
        regs.set_ret_int(obj);
        return;
    }
    let end = start.saturating_add(len).min(hay.len());
    let (before, rest) = hay.split_at(start);
    let (mid, after) = rest.split_at(end - start);
    let ci = opts & 1 != 0;
    let out = if ci {
        replace_ascii_ci(mid, &needle, &repl)
    } else {
        mid.replace(&needle, &repl)
    };
    let obj = crate::state(env)
        .objc
        .alloc_nsstring(&format!("{before}{out}{after}"));
    regs.set_ret_int(obj);
}

fn replace_ascii_ci(hay: &str, needle: &str, repl: &str) -> String {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    let mut out = String::with_capacity(hay.len());
    let mut i = 0;
    while i < h.len() {
        if i + n.len() <= h.len()
            && h[i..i + n.len()]
                .eq_ignore_ascii_case(n)
        {
            out.push_str(repl);
            i += n.len();
        } else {
            out.push(h[i] as char);
            i += 1;
        }
    }
    out
}

/// `-[NSString isAbsolutePath]`
fn hm_nsstring_is_absolute_path(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let t = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    regs.set_ret_bool(t.starts_with('/') || t.starts_with('~'));
}

/// 5x7 stroke font for `drawInRect:withFont:...` (uppercase + digits +
/// punctuation; lowercase maps to uppercase). Rows top-to-bottom, each byte
/// holds the 5 leftmost pixels with bit 4 = leftmost.
const GLYPH_W: usize = 5;
const GLYPH_H: usize = 7;
fn glyph_rows(c: u8) -> [u8; 7] {
    let c = c.to_ascii_uppercase();
    match c {
        b' ' => [0,0,0,0,0,0,0],
        b'!' => [0x04,0x04,0x04,0x04,0x04,0x00,0x04],
        b'"' => [0x0A,0x0A,0x00,0x00,0x00,0x00,0x00],
        b'#' => [0x0A,0x1F,0x0A,0x0A,0x0A,0x1F,0x0A],
        b'$' => [0x04,0x0F,0x14,0x0E,0x05,0x1E,0x04],
        b'%' => [0x18,0x19,0x02,0x04,0x08,0x13,0x03],
        b'&' => [0x08,0x14,0x14,0x08,0x15,0x12,0x0D],
        b'\'' => [0x04,0x04,0x08,0x00,0x00,0x00,0x00],
        b'(' => [0x02,0x04,0x08,0x08,0x08,0x04,0x02],
        b')' => [0x08,0x04,0x02,0x02,0x02,0x04,0x08],
        b'*' => [0x00,0x0A,0x04,0x1F,0x04,0x0A,0x00],
        b'+' => [0x00,0x04,0x04,0x1F,0x04,0x04,0x00],
        b',' => [0x00,0x00,0x00,0x00,0x00,0x04,0x08],
        b'-' => [0x00,0x00,0x00,0x1F,0x00,0x00,0x00],
        b'.' => [0x00,0x00,0x00,0x00,0x00,0x0C,0x0C],
        b'/' => [0x01,0x02,0x02,0x04,0x08,0x08,0x10],
        b'0' => [0x0E,0x11,0x13,0x15,0x19,0x11,0x0E],
        b'1' => [0x04,0x0C,0x04,0x04,0x04,0x04,0x0E],
        b'2' => [0x0E,0x11,0x01,0x02,0x04,0x08,0x1F],
        b'3' => [0x1F,0x02,0x04,0x02,0x01,0x11,0x0E],
        b'4' => [0x02,0x06,0x0A,0x12,0x1F,0x02,0x02],
        b'5' => [0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E],
        b'6' => [0x06,0x08,0x10,0x1E,0x11,0x11,0x0E],
        b'7' => [0x1F,0x01,0x02,0x04,0x08,0x08,0x08],
        b'8' => [0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E],
        b'9' => [0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C],
        b':' => [0x00,0x0C,0x0C,0x00,0x0C,0x0C,0x00],
        b';' => [0x00,0x0C,0x0C,0x00,0x0C,0x04,0x08],
        b'<' => [0x02,0x04,0x08,0x10,0x08,0x04,0x02],
        b'=' => [0x00,0x00,0x1F,0x00,0x1F,0x00,0x00],
        b'>' => [0x08,0x04,0x02,0x01,0x02,0x04,0x08],
        b'?' => [0x0E,0x11,0x01,0x02,0x04,0x00,0x04],
        b'@' => [0x0E,0x11,0x17,0x15,0x17,0x10,0x0E],
        b'A' => [0x0E,0x11,0x11,0x1F,0x11,0x11,0x11],
        b'B' => [0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E],
        b'C' => [0x0E,0x11,0x10,0x10,0x10,0x11,0x0E],
        b'D' => [0x1C,0x12,0x11,0x11,0x11,0x12,0x1C],
        b'E' => [0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F],
        b'F' => [0x1F,0x10,0x10,0x1E,0x10,0x10,0x10],
        b'G' => [0x0E,0x11,0x10,0x17,0x11,0x11,0x0F],
        b'H' => [0x11,0x11,0x11,0x1F,0x11,0x11,0x11],
        b'I' => [0x0E,0x04,0x04,0x04,0x04,0x04,0x0E],
        b'J' => [0x07,0x02,0x02,0x02,0x02,0x12,0x0C],
        b'K' => [0x11,0x12,0x14,0x18,0x14,0x12,0x11],
        b'L' => [0x10,0x10,0x10,0x10,0x10,0x10,0x1F],
        b'M' => [0x11,0x1B,0x15,0x15,0x11,0x11,0x11],
        b'N' => [0x11,0x19,0x15,0x13,0x11,0x11,0x11],
        b'O' => [0x0E,0x11,0x11,0x11,0x11,0x11,0x0E],
        b'P' => [0x1E,0x11,0x11,0x1E,0x10,0x10,0x10],
        b'Q' => [0x0E,0x11,0x11,0x11,0x15,0x12,0x0D],
        b'R' => [0x1E,0x11,0x11,0x1E,0x14,0x12,0x11],
        b'S' => [0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E],
        b'T' => [0x1F,0x04,0x04,0x04,0x04,0x04,0x04],
        b'U' => [0x11,0x11,0x11,0x11,0x11,0x11,0x0E],
        b'V' => [0x11,0x11,0x11,0x11,0x11,0x0A,0x04],
        b'W' => [0x11,0x11,0x11,0x15,0x15,0x1B,0x11],
        b'X' => [0x11,0x11,0x0A,0x04,0x0A,0x11,0x11],
        b'Y' => [0x11,0x11,0x0A,0x04,0x04,0x04,0x04],
        b'Z' => [0x1F,0x01,0x02,0x04,0x08,0x10,0x1F],
        b'[' => [0x0E,0x08,0x08,0x08,0x08,0x08,0x0E],
        b'\\' => [0x10,0x08,0x08,0x04,0x02,0x02,0x01],
        b']' => [0x0E,0x02,0x02,0x02,0x02,0x02,0x0E],
        b'^' => [0x04,0x0A,0x11,0x00,0x00,0x00,0x00],
        b'_' => [0x00,0x00,0x00,0x00,0x00,0x00,0x1F],
        b'|' => [0x04,0x04,0x04,0x04,0x04,0x04,0x04],
        _ => [0x1F,0x11,0x11,0x11,0x11,0x11,0x1F],
    }
}

/// `-[NSString drawInRect:withFont:lineBreakMode:alignment:]` - rasterize
/// text into the current image context with the stroke font. Line break
/// modes: 0 wrap, 1 clip tail, 2-3 head/middle treated as clip. Alignment
/// 0 left, 1 center, 2 right.
fn hm_nsstring_draw_in_rect(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let rect_x = regs.arg_f64(0);
    let rect_y = regs.arg_f64(1);
    let rect_w = regs.arg_f64(2);
    let rect_h = regs.arg_f64(3);
    let font_obj = regs.x[2];
    let mode = regs.x[3] as u32;
    let align = regs.x[4] as u32;
    let pt = crate::state(env)
        .objc
        .objects
        .get(&font_obj)
        .and_then(|o| o.props.get("point_size").copied())
        .map(|v| v as f64)
        .filter(|v| *v > 0.0)
        .unwrap_or(17.0);
    let scale = (pt / 8.0).clamp(1.0, 8.0);
    let adv = (GLYPH_W as f64 + 1.0) * scale;
    let line_h = (GLYPH_H as f64 + 2.0) * scale;
    // Resolve the destination: the current image context, else the display.
    let ctx = crate::state(env).graphics.current_cg_context;
    let (dst_ptr, dst_w, dst_h, dst_bpr) = {
        let objs = &crate::state(env).objc.objects;
        if let Some(o) = objs.get(&ctx) {
            let data = o.props.get("data").copied().unwrap_or(0);
            let w = o.props.get("width").copied().unwrap_or(0) as usize;
            let h = o.props.get("height").copied().unwrap_or(0) as usize;
            let bpr = o.props.get("bpr").copied().unwrap_or(0) as usize;
            if data != 0 && w > 0 && h > 0 {
                (data, w, h, bpr)
            } else {
                (0, 0, 0, 0)
            }
        } else {
            (0, 0, 0, 0)
        }
    };
    if dst_ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    let max_chars = ((rect_w / adv).max(0.0) as usize).max(1);
    let mut line_no = 0usize;
    let mut col = 0usize;
    for ch in text.bytes() {
        if ch == b'\n' {
            line_no += 1;
            col = 0;
            continue;
        }
        if col >= max_chars {
            if mode == 0 {
                line_no += 1;
                col = 0;
            } else {
                break;
            }
        }
        if rect_y + (line_no as f64 + 1.0) * line_h > rect_y + rect_h {
            break;
        }
        let line_chars = if mode == 0 {
            max_chars.min(text.len())
        } else {
            max_chars
        };
        let align_dx = match align {
            1 => ((line_chars as f64 * adv) - (text.len().min(max_chars) as f64 * adv)) * 0.5,
            2 => (line_chars as f64 * adv) - (text.len().min(max_chars) as f64 * adv),
            _ => 0.0,
        };
        let gx = rect_x + align_dx + col as f64 * adv;
        let gy = rect_y + line_no as f64 * line_h;
        let rows = glyph_rows(ch);
        for (ry, row) in rows.iter().enumerate() {
            for rx in 0..GLYPH_W {
                if row & (0x10 >> rx) == 0 {
                    continue;
                }
                let px0 = (gx + rx as f64 * scale) as i64;
                let py0 = (gy + ry as f64 * scale) as i64;
                for sy in 0..(scale.ceil() as i64) {
                    for sx in 0..(scale.ceil() as i64) {
                        let x = px0 + sx;
                        let y = py0 + sy;
                        if x < 0 || y < 0 || x as usize >= dst_w || y as usize >= dst_h {
                            continue;
                        }
                        let off = y as usize * dst_bpr + x as usize * 4;
                        unsafe {
                            let p = (dst_ptr + off as u64) as *mut u8;
                            *p = 255;
                            *p.add(1) = 255;
                            *p.add(2) = 255;
                            *p.add(3) = 255;
                        }
                    }
                }
            }
        }
        col += 1;
    }
    regs.set_ret_int(0);
}

/// `+[NSValue valueWithPointer:]` / `-pointerValue`
fn hm_nsvalue_value_with_pointer(env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    let ptr = regs.x[2];
    let obj = crate::state(env).objc.alloc_object("NSValue");
    if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
        o.props.insert("pointer_value".to_string(), ptr);
    }
    regs.set_ret_int(obj);
}

fn hm_nsvalue_pointer_value(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let v = crate::state(env)
        .objc
        .objects
        .get(&recv)
        .and_then(|o| o.props.get("pointer_value").copied())
        .unwrap_or(0);
    regs.set_ret_int(v);
}

/// `-[UIApplication applicationState]` - always active while a session runs.
fn hm_uiapp_application_state(_env: &mut Environment, regs: &mut Regs, _recv: GuestUSize, _sel: &str) {
    regs.set_ret_int(0); // UIApplicationStateActive
}

/// `-[NSObject performSelectorInBackground:withObject:]` - run the selector
/// on a spawned guest worker (the NSThread machinery).
fn hm_perform_selector_in_background(
    env: &mut Environment,
    regs: &mut Regs,
    recv: GuestUSize,
    _sel: &str,
) {
    nsthread_run_selector(env, regs.x[2], recv, regs.x[3], 0.0);
    regs.set_ret_int(0);
}

/// `-[NSString sizeWithFont:constrainedToSize:]` - real text metrics:
/// 0.55 em average advance, 1.2 em line height, word wrap at the width
/// constraint. CGSize return follows the codebase convention.
fn hm_nsstring_size_with_font(env: &mut Environment, regs: &mut Regs, recv: GuestUSize, _sel: &str) {
    let text = crate::state(env)
        .objc
        .read_nsstring(recv)
        .unwrap_or_default();
    let font_obj = regs.x[2];
    let pt = crate::state(env)
        .objc
        .objects
        .get(&font_obj)
        .and_then(|o| o.props.get("point_size").copied())
        .map(|v| v as f64)
        .filter(|v| *v > 0.0)
        .unwrap_or(17.0);
    let max_w = regs.arg_f64(0);
    let line_h = pt * 1.2;
    let advance = pt * 0.55;
    let wrap_w = if max_w > 1.0 { max_w } else { f64::MAX };
    let mut lines = 1usize;
    let mut x = 0.0f64;
    for word in text.split_inclusive(' ') {
        let w_len = word.trim_end_matches(['\n', '\r']).chars().count() as f64 * advance;
        if word.contains('\n') {
            lines += word.matches('\n').count();
            x = 0.0;
            continue;
        }
        if x + w_len > wrap_w && x > 0.0 {
            lines += 1;
            x = w_len;
        } else {
            x += w_len;
        }
    }
    let width = (x.max(1.0)).min(wrap_w);
    let height = lines as f64 * line_h;
    regs.v[0] = [width.to_bits(), 0];
    regs.v[1] = [height.to_bits(), 0];
}

    // Missing-selector round: real implementations named by the dispatch log.
    for cls in ["NSString", "NSMutableString"] {
        objc.add_class_method(
            cls,
            "stringWithString:",
            MethodImp::Host(hm_nsstring_string_with_string),
        );
        objc.add_instance_method(
            cls,
            "compare:options:",
            MethodImp::Host(hm_nsstring_compare_options),
        );
        objc.add_instance_method(
            cls,
            "compare:options:range:",
            MethodImp::Host(hm_nsstring_compare_options),
        );
        objc.add_instance_method(
            cls,
            "stringByReplacingOccurrencesOfString:withString:",
            MethodImp::Host(hm_nsstring_replace_occurrences),
        );
        objc.add_instance_method(
            cls,
            "stringByReplacingOccurrencesOfString:withString:options:range:",
            MethodImp::Host(hm_nsstring_replace_occurrences),
        );
        objc.add_instance_method(
            cls,
            "isAbsolutePath",
            MethodImp::Host(hm_nsstring_is_absolute_path),
        );
        objc.add_instance_method(
            cls,
            "sizeWithFont:constrainedToSize:",
            MethodImp::Host(hm_nsstring_size_with_font),
        );
        objc.add_instance_method(
            cls,
            "drawInRect:withFont:lineBreakMode:alignment:",
            MethodImp::Host(hm_nsstring_draw_in_rect),
        );
    }
    for cls in ["NSValue", "NSConcreteValue"] {
        objc.add_class_method(
            cls,
            "valueWithPointer:",
            MethodImp::Host(hm_nsvalue_value_with_pointer),
        );
        objc.add_instance_method(
            cls,
            "pointerValue",
            MethodImp::Host(hm_nsvalue_pointer_value),
        );
    }
    objc.add_instance_method(
        "NSObject",
        "performSelectorInBackground:withObject:",
        MethodImp::Host(hm_perform_selector_in_background),
    );
    objc.add_instance_method(
        "UIApplication",
        "applicationState",
        MethodImp::Host(hm_uiapp_application_state),
    );

    // NSDictionary
    for cls in ["NSDictionary", "NSMutableDictionary"] {
        objc.add_class_method(cls, "dictionary", MethodImp::Host(hm_nsdict_new));
        objc.add_class_method(
            cls,
            "dictionaryWithCapacity:",
            MethodImp::Host(hm_nsdict_new),
        );
        objc.add_instance_method(cls, "init", MethodImp::Host(hm_nsdict_new));
        objc.add_instance_method(cls, "initWithCapacity:", MethodImp::Host(hm_nsdict_new));
        objc.add_class_method(
            cls,
            "dictionaryWithObject:forKey:",
            MethodImp::Host(hm_nsdict_with_object_key),
        );
        objc.add_class_method(
            cls,
            "dictionaryWithObjects:forKeys:count:",
            MethodImp::Host(hm_nsdict_with_objects_keys_count),
        );
        objc.add_class_method(
            cls,
            "dictionaryWithObjectsAndKeys:",
            MethodImp::Host(hm_nsdict_with_objects_and_keys),
        );
        objc.add_instance_method(
            cls,
            "initWithObjectsAndKeys:",
            MethodImp::Host(hm_nsdict_with_objects_and_keys),
        );
        objc.add_class_method(
            cls,
            "dictionaryWithContentsOfFile:",
            MethodImp::Host(hm_nsdict_with_contents_of_file),
        );
        objc.add_instance_method(
            cls,
            "initWithContentsOfFile:",
            MethodImp::Host(hm_nsdict_with_contents_of_file),
        );
        objc.add_instance_method(
            cls,
            "initWithObjects:forKeys:count:",
            MethodImp::Host(hm_nsdict_with_objects_keys_count),
        );
        objc.add_instance_method(cls, "count", MethodImp::Host(hm_nsdict_count));
        objc.add_instance_method(
            cls,
            "objectForKey:",
            MethodImp::Host(hm_nsdict_object_for_key),
        );
        objc.add_instance_method(
            cls,
            "objectForKeyedSubscript:",
            MethodImp::Host(hm_nsdict_object_for_key),
        );
        objc.add_instance_method(
            cls,
            "valueForKey:",
            MethodImp::Host(hm_nsdict_object_for_key),
        );
        for sel in [
            "setObject:forKey:",
            "setObject:forKeyedSubscript:",
            "setValue:forKey:",
        ] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsdict_set_object));
        }
        for sel in ["removeObjectForKey:", "removeAllObjects"] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsdict_remove));
        }
        for sel in ["allKeys", "allValues"] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_nsdict_all_keys_values));
        }
        for sel in ["keyEnumerator", "objectEnumerator"] {
            objc.add_instance_method(cls, sel, MethodImp::Host(hm_object_enumerator));
        }
        objc.add_instance_method(
            cls,
            "countByEnumeratingWithState:objects:count:",
            MethodImp::Host(hm_nsfast_enum),
        );
    }

    // NSNumber
    objc.add_class_method(
        "NSNumber",
        "numberWithBool:",
        MethodImp::Host(hm_nsnumber_bool),
    );
    for sel in [
        "numberWithInt:",
        "numberWithInteger:",
        "numberWithUnsignedInt:",
        "numberWithUnsignedInteger:",
        "numberWithLong:",
        "numberWithLongLong:",
    ] {
        objc.add_class_method("NSNumber", sel, MethodImp::Host(hm_nsnumber_int));
    }
    objc.add_class_method(
        "NSNumber",
        "numberWithFloat:",
        MethodImp::Host(hm_nsnumber_float),
    );
    objc.add_class_method(
        "NSNumber",
        "numberWithDouble:",
        MethodImp::Host(hm_nsnumber_double),
    );
    for sel in [
        "boolValue",
        "intValue",
        "integerValue",
        "unsignedIntValue",
        "unsignedIntegerValue",
        "longLongValue",
    ] {
        objc.add_instance_method("NSNumber", sel, MethodImp::Host(hm_nsnumber_get_int));
    }
    objc.add_instance_method(
        "NSNumber",
        "floatValue",
        MethodImp::Host(hm_nsnumber_get_float),
    );
    objc.add_instance_method(
        "NSNumber",
        "doubleValue",
        MethodImp::Host(hm_nsnumber_get_double),
    );

    // NSJSONSerialization (real JSON parse/serialize)
    objc.add_class_method(
        "NSJSONSerialization",
        "JSONObjectWithData:options:error:",
        MethodImp::Host(hm_nsjson_object_with_data),
    );
    objc.add_class_method(
        "NSJSONSerialization",
        "dataWithJSONObject:options:error:",
        MethodImp::Host(hm_nsjson_data_with_object),
    );
    objc.add_class_method(
        "NSJSONSerialization",
        "isValidJSONObject:",
        MethodImp::Host(hm_nsjson_is_valid),
    );

    // NSBundle
    objc.add_class_method("NSBundle", "mainBundle", MethodImp::Host(hm_nsbundle_main));
    objc.add_class_method(
        "NSBundle",
        "bundleForClass:",
        MethodImp::Host(hm_nsbundle_main),
    );
    objc.add_class_method(
        "NSBundle",
        "bundleWithIdentifier:",
        MethodImp::Host(hm_nsbundle_main),
    );
    objc.add_class_method(
        "NSBundle",
        "bundleWithPath:",
        MethodImp::Host(hm_nsbundle_with_path),
    );
    objc.add_instance_method(
        "NSBundle",
        "initWithPath:",
        MethodImp::Host(hm_nsbundle_with_path),
    );
    objc.add_class_method(
        "NSBundle",
        "bundleWithURL:",
        MethodImp::Host(hm_nsbundle_with_path),
    );
    objc.add_instance_method(
        "NSBundle",
        "initWithURL:",
        MethodImp::Host(hm_nsbundle_with_path),
    );
    objc.add_instance_method("NSBundle", "load", MethodImp::Host(hm_nsbundle_load));
    objc.add_instance_method(
        "NSBundle",
        "loadAndReturnError:",
        MethodImp::Host(hm_nsbundle_load),
    );
    objc.add_instance_method("NSBundle", "isLoaded", MethodImp::Host(hm_nsbundle_load));
    objc.add_instance_method(
        "NSBundle",
        "principalClass",
        MethodImp::Host(hm_nsbundle_principal_class),
    );
    objc.add_instance_method(
        "NSBundle",
        "classNamed:",
        MethodImp::Host(hm_nsbundle_class_named),
    );
    objc.add_instance_method("NSBundle", "bundlePath", MethodImp::Host(hm_nsbundle_path));
    objc.add_instance_method(
        "NSBundle",
        "resourcePath",
        MethodImp::Host(hm_nsbundle_path),
    );
    objc.add_instance_method(
        "NSBundle",
        "executablePath",
        MethodImp::Host(hm_nsbundle_exec_path),
    );
    objc.add_instance_method(
        "NSBundle",
        "bundleIdentifier",
        MethodImp::Host(hm_nsbundle_id),
    );
    objc.add_instance_method(
        "NSBundle",
        "infoDictionary",
        MethodImp::Host(hm_nsbundle_info_dict),
    );
    objc.add_instance_method(
        "NSBundle",
        "localizedInfoDictionary",
        MethodImp::Host(hm_nsbundle_info_dict),
    );
    objc.add_instance_method(
        "NSBundle",
        "objectForInfoDictionaryKey:",
        MethodImp::Host(hm_nsbundle_info_key),
    );
    objc.add_instance_method(
        "NSBundle",
        "pathForResource:ofType:",
        MethodImp::Host(hm_nsbundle_path_for_resource),
    );
    objc.add_instance_method(
        "NSBundle",
        "pathForResource:ofType:inDirectory:",
        MethodImp::Host(hm_nsbundle_path_for_resource),
    );
    objc.add_instance_method(
        "NSBundle",
        "URLForResource:withExtension:",
        MethodImp::Host(hm_nsbundle_url_for_resource),
    );

    // NSFileManager
    objc.add_class_method(
        "NSFileManager",
        "defaultManager",
        MethodImp::Host(hm_nsfilemanager_default),
    );
    objc.add_instance_method(
        "NSFileManager",
        "fileExistsAtPath:",
        MethodImp::Host(hm_nsfilemanager_exists),
    );
    objc.add_instance_method(
        "NSFileManager",
        "fileExistsAtPath:isDirectory:",
        MethodImp::Host(hm_nsfilemanager_exists),
    );
    objc.add_instance_method(
        "NSFileManager",
        "createDirectoryAtPath:withIntermediateDirectories:attributes:error:",
        MethodImp::Host(hm_nsfilemanager_create_dir),
    );
    objc.add_instance_method(
        "NSFileManager",
        "copyItemAtPath:toPath:error:",
        MethodImp::Host(hm_nsfilemanager_copy),
    );
    objc.add_instance_method(
        "NSFileManager",
        "moveItemAtPath:toPath:error:",
        MethodImp::Host(hm_nsfilemanager_move),
    );
    objc.add_instance_method(
        "NSFileManager",
        "removeItemAtPath:error:",
        MethodImp::Host(hm_nsfilemanager_remove),
    );
    objc.add_instance_method(
        "NSFileManager",
        "removeFileAtPath:handler:",
        MethodImp::Host(hm_nsfilemanager_remove),
    );
    objc.add_instance_method(
        "NSFileManager",
        "createFileAtPath:contents:attributes:",
        MethodImp::Host(hm_nsfilemanager_create_file),
    );
    objc.add_instance_method(
        "NSFileManager",
        "contentsOfDirectoryAtPath:error:",
        MethodImp::Host(hm_nsfilemanager_contents_dir),
    );

    // NSUserDefaults
    objc.add_class_method(
        "NSUserDefaults",
        "standardUserDefaults",
        MethodImp::Host(hm_nsuserdefaults_standard),
    );
    for sel in ["objectForKey:", "objectForKeyedSubscript:"] {
        objc.add_instance_method(
            "NSUserDefaults",
            sel,
            MethodImp::Host(hm_nsuserdefaults_get),
        );
    }
    objc.add_instance_method(
        "NSUserDefaults",
        "stringForKey:",
        MethodImp::Host(hm_nsuserdefaults_get_string),
    );
    for sel in [
        "integerForKey:",
        "boolForKey:",
        "floatForKey:",
        "doubleForKey:",
    ] {
        objc.add_instance_method(
            "NSUserDefaults",
            sel,
            MethodImp::Host(hm_nsuserdefaults_get_number),
        );
    }
    objc.add_instance_method(
        "NSUserDefaults",
        "setObject:forKey:",
        MethodImp::Host(hm_nsuserdefaults_set),
    );
    for sel in [
        "setInteger:forKey:",
        "setBool:forKey:",
        "setFloat:forKey:",
        "setDouble:forKey:",
    ] {
        objc.add_instance_method(
            "NSUserDefaults",
            sel,
            MethodImp::Host(hm_nsuserdefaults_set_number),
        );
    }
    objc.add_instance_method(
        "NSUserDefaults",
        "removeObjectForKey:",
        MethodImp::Host(hm_nsuserdefaults_remove),
    );
    objc.add_instance_method(
        "NSUserDefaults",
        "synchronize",
        MethodImp::Host(hm_nsuserdefaults_sync),
    );

    // NSNotificationCenter / NSRunLoop / NSTimer / NSThread / NSProcessInfo / NSURL
    objc.add_class_method(
        "NSNotificationCenter",
        "defaultCenter",
        MethodImp::Host(hm_nsnotif_default),
    );
    objc.add_class_method(
        "NSRunLoop",
        "mainRunLoop",
        MethodImp::Host(hm_nsrunloop_main),
    );
    objc.add_class_method(
        "NSRunLoop",
        "currentRunLoop",
        MethodImp::Host(hm_nsrunloop_main),
    );
    objc.add_instance_method(
        "NSRunLoop",
        "getCFRunLoop",
        MethodImp::Host(hm_nsrunloop_main),
    );
    objc.add_instance_method(
        "NSRunLoop",
        "addTimer:forMode:",
        MethodImp::Host(hm_nsrunloop_add_timer),
    );
    for sel in [
        "runMode:beforeDate:",
        "runUntilDate:",
        "acceptInputForMode:beforeDate:",
        "run",
    ] {
        objc.add_instance_method("NSRunLoop", sel, MethodImp::Host(hm_nsrunloop_run_mode));
    }
    objc.add_class_method(
        "NSTimer",
        "scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:",
        MethodImp::Host(hm_nstimer_scheduled),
    );
    objc.add_class_method(
        "NSTimer",
        "timerWithTimeInterval:target:selector:userInfo:repeats:",
        MethodImp::Host(hm_nstimer_scheduled),
    );
    objc.add_instance_method(
        "NSTimer",
        "initWithFireDate:interval:target:selector:userInfo:repeats:",
        MethodImp::Host(hm_nstimer_scheduled),
    );
    objc.add_instance_method(
        "NSTimer",
        "invalidate",
        MethodImp::Host(hm_nstimer_invalidate),
    );
    objc.add_instance_method("NSTimer", "isValid", MethodImp::Host(hm_nstimer_is_valid));
    objc.add_instance_method("NSTimer", "fire", MethodImp::Host(hm_nstimer_fire));
    objc.add_class_method("NSThread", "mainThread", MethodImp::Host(hm_nsthread_main));
    objc.add_class_method(
        "NSThread",
        "currentThread",
        MethodImp::Host(hm_nsthread_main),
    );
    objc.add_class_method(
        "NSThread",
        "isMainThread",
        MethodImp::Host(hm_nsthread_is_main),
    );
    objc.add_class_method(
        "NSThread",
        "detachNewThreadSelector:toTarget:withObject:",
        MethodImp::Host(hm_nsthread_detach),
    );
    objc.add_class_method(
        "NSThread",
        "sleepForTimeInterval:",
        MethodImp::Host(hm_nsthread_sleep),
    );
    objc.add_instance_method(
        "NSObject",
        "performSelector:onThread:withObject:waitUntilDone:",
        MethodImp::Host(hm_perform_selector_thread),
    );
    objc.add_instance_method(
        "NSObject",
        "performSelector:withObject:afterDelay:",
        MethodImp::Host(hm_perform_selector_delay),
    );
    objc.add_class_method(
        "NSProcessInfo",
        "processInfo",
        MethodImp::Host(hm_nsprocessinfo_shared),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "operatingSystemVersion",
        MethodImp::Host(hm_nsprocessinfo_osver),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "processorCount",
        MethodImp::Host(hm_nsprocessinfo_cores),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "activeProcessorCount",
        MethodImp::Host(hm_nsprocessinfo_cores),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "physicalMemory",
        MethodImp::Host(hm_nsprocessinfo_mem),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "isOperatingSystemAtLeastVersion:",
        MethodImp::Host(hm_nsprocessinfo_at_least),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "operatingSystemVersionString",
        MethodImp::Host(hm_nsprocessinfo_ver_str),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "processName",
        MethodImp::Host(hm_nsprocessinfo_ver_str),
    );
    objc.add_instance_method(
        "NSProcessInfo",
        "systemUptime",
        MethodImp::Host(hm_nsprocessinfo_uptime),
    );

    // NSLocale
    for sel in [
        "currentLocale",
        "systemLocale",
        "autoupdatingCurrentLocale",
        "localeWithLocaleIdentifier:",
    ] {
        objc.add_class_method("NSLocale", sel, MethodImp::Host(hm_nslocale_current));
    }
    objc.add_class_method(
        "NSLocale",
        "preferredLanguages",
        MethodImp::Host(hm_nslocale_preferred_langs),
    );
    for sel in ["localeIdentifier", "languageCode", "countryCode"] {
        objc.add_instance_method("NSLocale", sel, MethodImp::Host(hm_nslocale_id));
    }
    objc.add_instance_method(
        "NSLocale",
        "objectForKey:",
        MethodImp::Host(hm_nslocale_obj_for_key),
    );

    // NSDate
    for sel in [
        "date",
        "dateWithTimeIntervalSinceNow:",
        "dateWithTimeIntervalSince1970:",
        "dateWithTimeIntervalSinceReferenceDate:",
        "distantFuture",
        "distantPast",
    ] {
        objc.add_class_method("NSDate", sel, MethodImp::Host(hm_nsdate_new));
    }
    objc.add_class_method(
        "NSDate",
        "timeIntervalSinceReferenceDate",
        MethodImp::Host(hm_nsdate_interval),
    );
    for sel in [
        "init",
        "initWithTimeIntervalSinceNow:",
        "initWithTimeIntervalSince1970:",
        "initWithTimeIntervalSinceReferenceDate:",
        "dateByAddingTimeInterval:",
    ] {
        objc.add_instance_method("NSDate", sel, MethodImp::Host(hm_nsdate_new));
    }
    for sel in [
        "timeIntervalSince1970",
        "timeIntervalSinceReferenceDate",
        "timeIntervalSinceNow",
        "timeIntervalSinceDate:",
    ] {
        objc.add_instance_method("NSDate", sel, MethodImp::Host(hm_nsdate_interval));
    }

    // NSUUID
    // NSKeyedUnarchiver - keyed-archive state restoration (GD startup).
    objc.add_class_method(
        "NSKeyedUnarchiver",
        "unarchiveObjectWithFile:",
        MethodImp::Host(hm_nskeyedunarchiver_file),
    );
    objc.add_class_method(
        "NSKeyedUnarchiver",
        "unarchiveObjectWithData:",
        MethodImp::Host(hm_nskeyedunarchiver_data),
    );
    // NSRegularExpression - real matching (the compact engine).
    objc.add_class_method(
        "NSRegularExpression",
        "regularExpressionWithPattern:options:error:",
        MethodImp::Host(hm_nsregex_new),
    );
    for sel in [
        "numberOfMatchesInString:options:range:",
        "firstMatchInString:options:range:",
        "matchesInString:options:range:",
    ] {
        let imp = match sel {
            "numberOfMatchesInString:options:range:" => hm_nsregex_count,
            "firstMatchInString:options:range:" => hm_nsregex_first,
            _ => hm_nsregex_matches,
        };
        objc.add_instance_method("NSRegularExpression", sel, MethodImp::Host(imp));
    }
    objc.add_instance_method(
        "NSRegularExpression",
        "stringByReplacingMatchesInString:options:range:withTemplate:",
        MethodImp::Host(hm_nsregex_replace),
    );
    for cls in ["NSTextCheckingResult", "NSTextCheckingResult"] {
        objc.add_instance_method(cls, "range", MethodImp::Host(hm_nstcr_range));
        objc.add_instance_method(cls, "rangeAtIndex:", MethodImp::Host(hm_nstcr_range_at));
        objc.add_instance_method(
            cls,
            "numberOfRanges",
            MethodImp::Host(hm_nstcr_number_of_ranges),
        );
    }
    objc.add_instance_method(
        "NSFileManager",
        "URLsForDirectory:inDomains:",
        MethodImp::Host(hm_nsfilemanager_urls_for_directory),
    );
    objc.add_instance_method(
        "NSLocale",
        "displayNameForKey:value:",
        MethodImp::Host(hm_nslocale_display_name),
    );
    objc.add_instance_method(
        "NSURL",
        "setResourceValue:forKey:error:",
        MethodImp::Host(hm_nsurl_set_resource_value),
    );
    objc.add_class_method("NSUUID", "UUID", MethodImp::Host(hm_nsuuid_new));
    objc.add_instance_method("NSUUID", "init", MethodImp::Host(hm_nsuuid_new));
    objc.add_instance_method("NSUUID", "UUIDString", MethodImp::Host(hm_nsuuid_string));
    objc.add_instance_method("NSUUID", "getUUIDBytes:", MethodImp::Host(hm_nsuuid_bytes));

    // NSURL
    for sel in [
        "fileURLWithPath:",
        "fileURLWithPath:isDirectory:",
        "URLWithString:",
    ] {
        objc.add_class_method("NSURL", sel, MethodImp::Host(hm_nsurl_file));
    }
    for sel in ["initFileURLWithPath:", "initWithString:"] {
        objc.add_instance_method("NSURL", sel, MethodImp::Host(hm_nsurl_file));
    }
    for sel in ["path", "relativePath", "absoluteString"] {
        objc.add_instance_method("NSURL", sel, MethodImp::Host(hm_nsurl_path));
    }

    let mb = crate::state(env).objc.alloc_object("NSBundle");
    let fm = crate::state(env).objc.alloc_object("NSFileManager");
    let ud = crate::state(env).objc.alloc_object("NSUserDefaults");
    let nc = crate::state(env).objc.alloc_object("NSNotificationCenter");
    let rl = crate::state(env).objc.alloc_object("NSRunLoop");
    let pi = crate::state(env).objc.alloc_object("NSProcessInfo");
    let mt = crate::state(env).objc.alloc_object("NSThread");
    let f = &mut crate::state(env).foundation;
    f.main_bundle = mb;
    f.file_manager = fm;
    f.user_defaults = ud;
    f.notification_center = nc;
    f.main_run_loop = rl;
    f.process_info = pi;
    f.main_thread = mt;
}

#[cfg(test)]
mod locale_tests {
    use super::*;

    #[test]
    fn locale_identifier_maps_languages() {
        assert_eq!(locale_identifier("en"), "en-US");
        assert_eq!(locale_identifier(""), "en-US");
        assert_eq!(locale_identifier("sk"), "sk-SK");
        assert_eq!(locale_identifier("ja"), "ja-JP");
        assert_eq!(locale_identifier("xx"), "xx-XX");
    }
}

#[cfg(test)]
mod nsjson_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    #[test]
    fn json_round_trips_escaped_strings_bools_and_numbers() {
        let mut env = Environment::new(Settings::default());
        // {"k": ["a\"b", true, 1, 2.5, null]} built as a graph.
        let arr = crate::state(&mut env).objc.alloc_object("NSMutableArray");
        let s = crate::state(&mut env).objc.alloc_nsstring("a\"b");
        let t = crate::state(&mut env).objc.intern_nsbool(true);
        let one = crate::state(&mut env)
            .objc
            .intern_nsnumber(1, (1i64 as f64).to_bits());
        let half = crate::state(&mut env)
            .objc
            .intern_nsnumber(0, 2.5f64.to_bits());
        let nul = json_null(&mut env);
        if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&arr) {
            o.array_val = vec![s, t, one, half, nul];
        }
        let dict = crate::state(&mut env)
            .objc
            .alloc_object("NSMutableDictionary");
        let key = crate::state(&mut env).objc.alloc_nsstring("k");
        let canon = crate::state(&mut env).objc.dict_key(key);
        if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&dict) {
            o.dict_val.insert(canon.clone(), arr);
            o.dict_key_obj.insert(canon, key);
        }
        // Serialize (bools must write as true/false, strings must escape).
        let mut regs = Regs::new();
        regs.x[2] = dict;
        hm_nsjson_data_with_object(&mut env, &mut regs, 0, "dataWithJSONObject:options:error:");
        let data = regs.x[0];
        assert_ne!(data, 0);
        let text = String::from_utf8(
            crate::state(&mut env)
                .objc
                .objects
                .get(&data)
                .map(|o| o.bytes_val.clone())
                .unwrap_or_default(),
        )
        .unwrap();
        assert!(text.contains("true"), "{text}");
        assert!(text.contains("\\\""), "{text}");
        assert!(text.contains("2.5"), "{text}");
        assert!(text.contains("null"), "{text}");
        // Parse it back and walk the graph.
        let mut regs = Regs::new();
        regs.x[2] = data;
        hm_nsjson_object_with_data(&mut env, &mut regs, 0, "JSONObjectWithData:options:error:");
        let parsed = regs.x[0];
        assert_ne!(parsed, 0);
        let mut regs = Regs::new();
        regs.x[2] = crate::state(&mut env).objc.alloc_nsstring("k");
        hm_nsdict_object_for_key(&mut env, &mut regs, parsed, "objectForKey:");
        let arr2 = regs.x[0];
        let items = crate::state(&mut env)
            .objc
            .objects
            .get(&arr2)
            .map(|o| o.array_val.clone())
            .unwrap_or_default();
        assert_eq!(items.len(), 5);
        let text2 = crate::state(&mut env)
            .objc
            .read_nsstring(items[0])
            .unwrap_or_default();
        assert_eq!(text2, "a\"b");
        let t2 = crate::state(&mut env).objc.objects.get(&items[1]).unwrap();
        assert_eq!(t2.props.get("bool"), Some(&1));
    }

    #[test]
    fn json_parse_rejects_trailing_garbage() {
        let mut env = Environment::new(Settings::default());
        let data = crate::state(&mut env).objc.alloc_object("NSData");
        crate::state(&mut env)
            .objc
            .objects
            .get_mut(&data)
            .unwrap()
            .bytes_val = b"[1] junk".to_vec();
        let mut regs = Regs::new();
        regs.x[2] = data;
        hm_nsjson_object_with_data(&mut env, &mut regs, 0, "JSONObjectWithData:options:error:");
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn bool_numbers_keep_apple_key_semantics() {
        // `@YES` and `@1` are one dictionary key (real NSNumber isEqual:).
        let mut env = Environment::new(Settings::default());
        let yes = crate::state(&mut env).objc.intern_nsbool(true);
        let one = crate::state(&mut env)
            .objc
            .intern_nsnumber(1, (1i64 as f64).to_bits());
        assert_ne!(yes, one);
        assert_eq!(
            crate::state(&mut env).objc.dict_key(yes),
            crate::state(&mut env).objc.dict_key(one)
        );
    }

    #[test]
    fn sec_random_is_not_the_old_deterministic_pattern() {
        let mut env = Environment::new(Settings::default());
        let buf = guest_malloc(32).to_bits();
        let mut regs = Regs::new();
        regs.x[1] = 32;
        regs.x[2] = buf;
        s_SecRandomCopyBytes(&mut env, &mut regs);
        let a = unsafe { crate::guest_read_u64(buf) };
        let mut regs = Regs::new();
        regs.x[1] = 32;
        regs.x[2] = buf;
        s_SecRandomCopyBytes(&mut env, &mut regs);
        let b = unsafe { crate::guest_read_u64(buf) };
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod nsdict_semantics_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// Equal numbers must intern to one object and agree as dictionary
    /// keys (`@5` and `@5.0` are `isEqual:` on real iOS).
    #[test]
    fn nsnumber_interning_and_value_key_semantics() {
        let mut env = Environment::new(Settings::default());
        let a = crate::state(&mut env)
            .objc
            .intern_nsnumber(5, (5i64 as f64).to_bits());
        let b = crate::state(&mut env)
            .objc
            .intern_nsnumber(5, (5i64 as f64).to_bits());
        assert_eq!(a, b);
        let c = crate::state(&mut env)
            .objc
            .intern_nsnumber(9, (9i64 as f64).to_bits());
        assert_ne!(a, c);
        // `@5` and `@5.0` share one key form.
        let five_oh = crate::state(&mut env)
            .objc
            .intern_nsnumber(5, 5.0f64.to_bits());
        assert_eq!(
            crate::state(&mut env).objc.dict_key(a),
            crate::state(&mut env).objc.dict_key(five_oh)
        );
        // A number key never collides with a plain string key of the same text.
        let s5 = crate::state(&mut env).objc.alloc_nsstring("5");
        assert_ne!(
            crate::state(&mut env).objc.dict_key(a),
            crate::state(&mut env).objc.dict_key(s5)
        );
    }

    /// The historical dict-key regression: a cache keyed by a freshly
    /// created `NSNumber` missed every lookup (keys compared by object
    /// address), forcing games to rebuild and re-decompress per frame.
    /// A fresh equal number must hit the stored entry.
    #[test]
    fn dict_lookup_hits_with_a_fresh_equal_number_key() {
        let mut env = Environment::new(Settings::default());
        let d = crate::state(&mut env)
            .objc
            .alloc_object("NSMutableDictionary");
        let val = crate::state(&mut env).objc.alloc_object("NSObject");
        // Store with one NSNumber(7).
        let mut regs = Regs::new();
        regs.x[2] = val;
        regs.x[3] = crate::state(&mut env)
            .objc
            .intern_nsnumber(7, (7i64 as f64).to_bits());
        hm_nsdict_set_object(&mut env, &mut regs, d, "setObject:forKey:");
        // Look up with a *different* NSNumber(7) built like a game would.
        let mut regs = Regs::new();
        regs.x[2] = crate::state(&mut env)
            .objc
            .intern_nsnumber(7, (7i64 as f64).to_bits());
        hm_nsdict_object_for_key(&mut env, &mut regs, d, "objectForKey:");
        assert_eq!(regs.x[0], val);
    }

    /// String keys keep the historical plain form (internal literal-key
    /// inserts must keep matching) and `allKeys` hands back the real key
    /// objects so `objectForKey:` round-trips.
    #[test]
    fn dict_string_keys_and_allkeys_round_trip() {
        let mut env = Environment::new(Settings::default());
        let d = crate::state(&mut env)
            .objc
            .alloc_object("NSMutableDictionary");
        let val = crate::state(&mut env).objc.alloc_object("NSObject");
        let key = crate::state(&mut env).objc.alloc_nsstring("CFBundleIdentifier");
        let mut regs = Regs::new();
        regs.x[2] = val;
        regs.x[3] = key;
        hm_nsdict_set_object(&mut env, &mut regs, d, "setObject:forKey:");
        // Plain-form compatibility with internal literal inserts.
        if let Some(o) = crate::state(&mut env).objc.objects.get(&d) {
            assert_eq!(o.dict_val.get("CFBundleIdentifier"), Some(&val));
        } else {
            panic!("dictionary missing");
        }
        // allKeys returns the original key object.
        let mut regs = Regs::new();
        hm_nsdict_all_keys_values(&mut env, &mut regs, d, "allKeys");
        let arr = regs.x[0];
        let keys = crate::state(&mut env)
            .objc
            .objects
            .get(&arr)
            .map(|o| o.array_val.clone())
            .unwrap_or_default();
        assert_eq!(keys, vec![key]);
    }
}

#[cfg(test)]
mod nsuserdefaults_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// Typed accessors follow Apple's types: numbers store and read back as
    /// `NSNumber` values, and `stringForKey:` returns nil for non-strings
    /// instead of leaking an object whose `UTF8String` is empty text.
    #[test]
    fn typed_accessors_and_string_type_discipline() {
        let mut env = Environment::new(Settings::default());
        let ud = crate::state(&mut env).foundation.user_defaults;
        let key = crate::state(&mut env).objc.alloc_nsstring("volume");
        let mut regs = Regs::new();
        regs.x[2] = 7;
        regs.x[3] = key;
        hm_nsuserdefaults_set_number(&mut env, &mut regs, ud, "setInteger:forKey:");
        let mut regs = Regs::new();
        regs.x[2] = key;
        hm_nsuserdefaults_get_number(&mut env, &mut regs, ud, "integerForKey:");
        assert_eq!(regs.x[0], 7);
        let mut regs = Regs::new();
        regs.x[2] = key;
        hm_nsuserdefaults_get_string(&mut env, &mut regs, ud, "stringForKey:");
        assert_eq!(regs.x[0], 0, "stringForKey: must not return a number");
        let sval = crate::state(&mut env).objc.alloc_nsstring("hello");
        let key2 = crate::state(&mut env).objc.alloc_nsstring("name");
        let mut regs = Regs::new();
        regs.x[2] = sval;
        regs.x[3] = key2;
        hm_nsuserdefaults_set(&mut env, &mut regs, ud, "setObject:forKey:");
        let mut regs = Regs::new();
        regs.x[2] = key2;
        hm_nsuserdefaults_get_string(&mut env, &mut regs, ud, "stringForKey:");
        assert_eq!(regs.x[0], sval);
    }

    /// CFBoolean values are real objects now, and the legacy raw-cell
    /// shape keeps reading correctly.
    #[test]
    fn cfbooleans_are_real_objects() {
        let mut env = Environment::new(Settings::default());
        let t = crate::state(&mut env).objc.intern_nsbool(true);
        let f = crate::state(&mut env).objc.intern_nsbool(false);
        let mut regs = Regs::new();
        regs.x[0] = t;
        s_CFBooleanGetValue(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
        let mut regs = Regs::new();
        regs.x[0] = f;
        s_CFBooleanGetValue(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        let blob = guest_malloc(16).to_bits();
        unsafe { crate::guest_write_u32(blob, 1) };
        let mut regs = Regs::new();
        regs.x[0] = blob;
        s_CFBooleanGetValue(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
        let mut out = Vec::new();
        assert!(json_write(&mut env, t, &mut out, false, 0));
        assert_eq!(out, b"true");
    }

    /// Class-cluster names (`__NSCFNumber`, `__NSArrayM`, `__NSDictionaryM`)
    /// must serialize and key dictionaries by value like their canonical
    /// names do — the exact-name matching used to refuse them (a nil
    /// `dataWithJSONObject:` result) and key them by pointer.
    #[test]
    fn class_cluster_shapes_serialize_and_key_by_value() {
        let mut env = Environment::new(Settings::default());
        let num = crate::state(&mut env).objc.alloc_object("__NSCFNumber");
        if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&num) {
            o.props.insert("int".to_string(), 5);
            o.props.insert("double".to_string(), (5i64 as f64).to_bits());
        }
        let num2 = crate::state(&mut env).objc.alloc_object("__NSCFNumber");
        if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&num2) {
            o.props.insert("int".to_string(), 5);
            o.props.insert("double".to_string(), (5i64 as f64).to_bits());
        }
        assert_ne!(num, num2);
        assert_eq!(
            crate::state(&mut env).objc.dict_key(num),
            crate::state(&mut env).objc.dict_key(num2),
            "cluster numbers must key dictionaries by value"
        );
        let mut out = Vec::new();
        assert!(json_write(&mut env, num, &mut out, false, 0));
        assert_eq!(out, b"5");
        let arr = crate::state(&mut env).objc.alloc_object("__NSArrayM");
        if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&arr) {
            o.array_val = vec![num];
        }
        let mut out = Vec::new();
        assert!(json_write(&mut env, arr, &mut out, false, 0));
        assert_eq!(out, b"[5]");
    }
}
