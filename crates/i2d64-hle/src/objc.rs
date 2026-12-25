/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Objective-C runtime (`libobjc.A.dylib`) high-level emulation.
//!
//! Responsibilities:
//! - Interning selectors (`SEL`) as real guest C strings so guest code
//!   that dereferences a `SEL` as `const char *` works natively.
//! - Managing both host-defined HLE classes (`NSObject`, `NSString`,
//!   `UIApplication`, `UIWindow`, `CAMetalLayer`, `MTLDevice`, ...)
//!   and guest-defined classes parsed from Mach-O `__objc_classlist`,
//!   `__objc_classrefs`, `__objc_superrefs`, and `__objc_selrefs`.
//! -Allocating Objective-C instances in guest memory with an `isa`
//!   header at offset `0` so guest ivar accesses (`*(obj + ivar_off)`)
//!   and `object_getClass` work directly.
//! - Dispatching `objc_msgSend`, `objc_msgSendSuper`, and
//!   `objc_msgSendSuper2` across host HLE methods and guest IMPs.

use crate::{guest_read_u32, guest_read_u64, guest_strdup, guest_string, guest_write_u64};
use i2d64_core::abi::{self, HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::guest_malloc;
use i2d64_log::{log_dbg, log_warn};
use std::collections::HashMap;

/// Host method implementation signature: receives `(env, regs, self_ptr, sel_name)`.
pub type HostMethod = fn(&mut Environment, &mut Regs, GuestUSize, &str);

#[derive(Clone, Copy)]
pub enum MethodImp {
    Host(HostMethod),
    Guest(GuestUSize),
}

#[derive(Default)]
pub struct ClassInfo {
    pub name: String,
    pub class_ptr: GuestUSize,
    pub metaclass_ptr: GuestUSize,
    pub superclass: Option<String>,
    pub instance_size: usize,
    pub instance_methods: HashMap<String, MethodImp>,
    pub class_methods: HashMap<String, MethodImp>,
    /// Protocol names from the class's `class_ro_t.baseProtocols`.
    /// Empty for HLE-synthesised classes and for guest classes whose
    /// metadata could not be read.
    pub protocols: Vec<String>,
    /// The same list as [`Self::protocols`] as guest pointers, so a
    /// `conformsToProtocol:` check can follow protocol inheritance
    /// (`protocol_t.protocols`, offset 16) without re-reading the class
    /// metadata.
    pub protocol_addrs: Vec<GuestUSize>,
    /// True when the class came from a guest image, so `protocols`
    /// reflects real metadata rather than an empty HLE class.
    pub from_guest_image: bool,
}

pub struct ObjCHeapObject {
    pub class_name: String,
    pub ref_count: u32,
    allocation_size: usize,
    pub props: HashMap<String, u64>,
    pub str_val: Option<String>,
    pub bytes_val: Vec<u8>,
    pub array_val: Vec<GuestUSize>,
    pub dict_val: HashMap<String, GuestUSize>,
    /// Canonical dict key -> original key object, so `allKeys` can hand
    /// back the real key objects NSDictionary's contract promises.
    pub dict_key_obj: HashMap<String, GuestUSize>,
    pub associated: HashMap<GuestUSize, GuestUSize>,
}

impl ObjCHeapObject {
    fn new(class_name: &str, allocation_size: usize) -> Self {
        Self {
            class_name: class_name.to_string(),
            ref_count: 1,
            allocation_size,
            props: HashMap::new(),
            str_val: None,
            bytes_val: Vec::new(),
            array_val: Vec::new(),
            dict_val: HashMap::new(),
            dict_key_obj: HashMap::new(),
            associated: HashMap::new(),
        }
    }
}

#[derive(Clone)]
pub struct MethodHandle {
    pub class_name: String,
    pub sel_name: String,
    pub is_class_method: bool,
    pub imp_addr: GuestUSize,
}

pub struct ObjCState {
    /// Selector name -> guest C-string address (`SEL`).
    pub sel_to_addr: HashMap<String, GuestUSize>,
    /// Leaked selector names by pointer (see `sel_name_ref`).
    /// Guest `SEL` address -> selector name.
    pub addr_to_sel: HashMap<GuestUSize, String>,
    /// Leaked (`'static`) selector names keyed by selector pointer: the hot
    /// msgSend path hands names to host IMPs on every call and cloning
    /// Strings there cost more than many IMP bodies. Names are interned
    /// for the process lifetime anyway.
    pub sel_names_static: HashMap<GuestUSize, &'static str>,
    /// Class name -> ClassInfo.
    pub classes: HashMap<String, ClassInfo>,
    /// Guest class/metaclass pointer ->(class_name, is_metaclass).
    pub ptr_to_class: HashMap<GuestUSize, (String, bool)>,
    /// Live Objective-C instances keyed by guest pointer.
    pub objects: HashMap<GuestUSize, ObjCHeapObject>,
    /// CFConstantString addresses initialized in guest images.
    pub cf_constant_strings: HashMap<GuestUSize, String>,
    /// Classes whose `+initialize` method has already been checked/invoked.
    pub initialized_classes: std::collections::HashSet<String>,
    /// Classes from `__objc_nlclslist` whose `+load` should run before `__mod_init_func`.
    pub pending_load_classes: Vec<String>,
    /// Block-backed IMPs created via `imp_implementationWithBlock`: stub symbol -> block ptr.
    pub imp_blocks: HashMap<String, GuestUSize>,
    /// `NSNotificationCenter` observers (selector-style registration).
    pub notif_observers: Vec<NotifObserver>,
    /// Singleton `[NSNotificationCenter defaultCenter]` object.
    pub notif_center: GuestUSize,
    /// Minted `NSNotification` objects -> payload.
    pub notif_data: HashMap<GuestUSize, NotifData>,
    /// NSNotification name text (kept for `[note name]` matching).
    pub notif_name_strings: HashMap<GuestUSize, String>,
    /// Reverse lookup for `imp_getBlock` / `imp_removeBlock`: IMP address -> block ptr.
    pub imp_addr_to_block: HashMap<GuestUSize, GuestUSize>,
    /// `Method` (`struct objc_method *`) pointers returned by `class_getInstanceMethod` / `class_getClassMethod`.
    pub methods: HashMap<GuestUSize, MethodHandle>,
    /// Host-stub IMPs synthesized for HLE methods when queried via `method_getImplementation`: stub symbol -> (class, sel, is_class).
    pub host_imp_stubs: HashMap<String, (String, String, bool)>,
    /// Active `(receiver, imp_addr)` guest calls on the current stack to break infinite swizzle cycles.
    pub active_guest_dispatches: Vec<(GuestUSize, GuestUSize)>,
    /// Cached singleton instances per class name for `+shared*` / `+default*` / `+current*` / `+main*`.
    pub singletons: HashMap<String, GuestUSize>,
    /// Interned `NSNumber` values keyed by canonical numeric form. Real iOS
    /// tags small NSNumbers so equal values are literally the same object;
    /// intermatching that keeps per-frame cache probing from minting a fresh
    /// heap object for every number a game touches.
    pub nsnumbers: HashMap<String, GuestUSize>,
    /// Resolved-method memo: `(class_ptr, sel_ptr, is_class_method)` -> imp.
    /// The superclass walk costs several string hashes per message send, and
    /// games send millions of them per second.
    pub imp_cache: HashMap<(GuestUSize, GuestUSize, bool), Option<MethodImp>>,
    /// Method-map generation the memo was built against.
    pub imp_cache_gen: u64,
    /// Bumped on every method registration; drops the memo.
    pub method_gen: u64,
}

/// Strip Mach-O PAC / chained-fixup upper 16-bit tags while preserving
/// Android Scudo's `0xb4` top-byte tag on host heap pointers.
#[inline]
pub fn strip_pac_preserve_scudo(ptr: GuestUSize) -> GuestUSize {
    if (ptr >> 56) == 0xb4 {
        ptr
    } else {
        ptr & 0x0000_7fff_ffff_ffff
    }
}

/// Two-entry thread-local inline cache, modelled on GNUstep libobjc2's
/// `objc_msgSend` fast path (a tiny per-thread probe before any hash
/// lookup). Entries carry the method generation, so the registration-time
/// invalidation that fixed the stale-IMP crash keeps working.
#[derive(Clone, Copy, Default)]
struct InlineCacheEntry {
    valid: bool,
    class_ptr: GuestUSize,
    sel_ptr: GuestUSize,
    is_class: bool,
    gen: u64,
    imp: Option<MethodImp>,
}

impl InlineCacheEntry {
    fn matches(&self, class_ptr: GuestUSize, sel_ptr: GuestUSize, is_class: bool, gen: u64) -> bool {
        self.valid
            && self.gen == gen
            && self.class_ptr == class_ptr
            && self.sel_ptr == sel_ptr
            && self.is_class == is_class
    }
}

thread_local! {
    static INLINE_A: std::cell::Cell<InlineCacheEntry> =
        std::cell::Cell::new(InlineCacheEntry::default());
    static INLINE_B: std::cell::Cell<InlineCacheEntry> =
        std::cell::Cell::new(InlineCacheEntry::default());
}

impl Default for ObjCState {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjCState {
    pub fn new() -> Self {
        let mut initialized_classes = std::collections::HashSet::new();
        initialized_classes.insert("NSObject".to_string());
        Self {
            sel_to_addr: HashMap::new(),
            addr_to_sel: HashMap::new(),
            sel_names_static: HashMap::new(),
            classes: HashMap::new(),
            ptr_to_class: HashMap::new(),
            objects: HashMap::new(),
            cf_constant_strings: HashMap::new(),
            initialized_classes,
            pending_load_classes: Vec::new(),
            imp_blocks: HashMap::new(),
            notif_observers: Vec::new(),
            notif_center: 0,
            notif_data: HashMap::new(),
            notif_name_strings: HashMap::new(),
            imp_addr_to_block: HashMap::new(),
            methods: HashMap::new(),
            host_imp_stubs: HashMap::new(),
            active_guest_dispatches: Vec::new(),
            singletons: HashMap::new(),
            nsnumbers: HashMap::new(),
            imp_cache: HashMap::new(),
            imp_cache_gen: 0,
            method_gen: 0,
        }
    }

    pub fn get_or_alloc_singleton(&mut self, class_name: &str) -> GuestUSize {
        if let Some(&existing) = self.singletons.get(class_name) {
            if existing != 0 {
                return existing;
            }
        }
        let obj = self.alloc_object(class_name);
        self.singletons.insert(class_name.to_string(), obj);
        obj
    }

    /// Intern a selector name and return its guest `SEL` pointer.
    pub fn intern_sel(&mut self, name: &str) -> GuestUSize {
        if let Some(&addr) = self.sel_to_addr.get(name) {
            return addr;
        }
        let addr = guest_strdup(name);
        self.sel_to_addr.insert(name.to_string(), addr);
        self.addr_to_sel.insert(addr, name.to_string());
        self.sel_names_static.insert(addr, Box::leak(name.to_string().into_boxed_str()));
        addr
    }

    /// Resolve a `SEL` pointer to its selector string. If the guest
    /// passed an un-interned C string pointer directly, read and intern it.
    /// Zero-alloc selector name (process-lifetime string). Used by the
    /// msgSend fast path when a host IMP needs the name.
    pub fn sel_name_ref(&mut self, sel: GuestUSize) -> &'static str {
        if sel == 0 {
            return "";
        }
        if let Some(&s) = self.sel_names_static.get(&sel) {
            return s;
        }
        let s = self.sel_name(sel);
        let leaked: &'static str = Box::leak(s.into_boxed_str());
        self.sel_names_static.insert(sel, leaked);
        leaked
    }

    pub fn sel_name(&mut self, sel: GuestUSize) -> String {
        if sel == 0 {
            return String::new();
        }
        if let Some(s) = self.addr_to_sel.get(&sel) {
            return s.clone();
        }
        let s = unsafe { guest_string(sel) }.unwrap_or_default();
        if !s.is_empty() {
            self.sel_to_addr.entry(s.clone()).or_insert(sel);
            self.addr_to_sel.insert(sel, s.clone());
        }
        s
    }

    /// Ensure a class exists (allocating 64-byte class + metaclass records
    /// in guest memory if needed) and return its guest `Class` pointer.
    pub fn ensure_class(&mut self, name: &str, superclass: Option<&str>) -> GuestUSize {
        if let Some(info) = self.classes.get(name) {
            return info.class_ptr;
        }
        // Creating a class changes what walks find; drop the memo. Only the
        // creation path bumps (this fn also runs per object allocation).
        self.method_gen = self.method_gen.wrapping_add(1);
        let class_mem = guest_malloc(128).to_bits();
        let meta_mem = guest_malloc(128).to_bits();
        unsafe {
            crate::guest_zero(class_mem, 128);
            crate::guest_zero(meta_mem, 128);
            // isa of class points to metaclass.
            guest_write_u64(class_mem, meta_mem);
            guest_write_u64(meta_mem, meta_mem);
        }
        let info = ClassInfo {
            name: name.to_string(),
            class_ptr: class_mem,
            metaclass_ptr: meta_mem,
            superclass: superclass.map(|s| s.to_string()),
            instance_size: 128,
            instance_methods: HashMap::new(),
            class_methods: HashMap::new(),
            protocols: Vec::new(),
            protocol_addrs: Vec::new(),
            from_guest_image: false,
        };
        self.ptr_to_class
            .insert(class_mem, (name.to_string(), false));
        self.ptr_to_class.insert(meta_mem, (name.to_string(), true));
        self.classes.insert(name.to_string(), info);
        class_mem
    }

    pub fn add_instance_method(&mut self, class_name: &str, sel: &str, imp: MethodImp) {
        self.method_gen = self.method_gen.wrapping_add(1);
        self.ensure_class(class_name, Some("NSObject"));
        let _ = self.intern_sel(sel);
        if let Some(cls) = self.classes.get_mut(class_name) {
            cls.instance_methods.insert(sel.to_string(), imp);
        }
    }

    pub fn add_class_method(&mut self, class_name: &str, sel: &str, imp: MethodImp) {
        self.method_gen = self.method_gen.wrapping_add(1);
        self.ensure_class(class_name, Some("NSObject"));
        let _ = self.intern_sel(sel);
        if let Some(cls) = self.classes.get_mut(class_name) {
            cls.class_methods.insert(sel.to_string(), imp);
        }
    }

    /// Allocate a new Objective-C object of `class_name` in guest memory.
    pub fn alloc_object(&mut self, class_name: &str) -> GuestUSize {
        let class_ptr = self.ensure_class(class_name, Some("NSObject"));
        let size = self
            .classes
            .get(class_name)
            .map(|c| c.instance_size.max(128))
            .unwrap_or(128);
        let obj = guest_malloc(size as GuestUSize).to_bits();
        if obj == 0 {
            return 0;
        }
        unsafe {
            crate::guest_zero(obj, size);
            guest_write_u64(obj, class_ptr);
        }
        self.objects
            .insert(obj, ObjCHeapObject::new(class_name, size));
        obj
    }

    /// Allocate an `NSString` in guest memory holding `text`, writing a
    /// `CFConstantString`-compatible header (`+16 = cstr_ptr`, `+24 = len`)
    /// so both HLE methods and inline guest CFString macros work.
    pub fn alloc_nsstring(&mut self, text: &str) -> GuestUSize {
        let obj = self.alloc_object("NSString");
        if obj != 0 {
            let cstr = guest_strdup(text);
            unsafe {
                guest_write_u64(obj + 16, cstr);
                guest_write_u64(obj + 24, text.len() as u64);
            }
        }
        if let Some(entry) = self.objects.get_mut(&obj) {
            entry.str_val = Some(text.to_string());
        }
        obj
    }

    /// Read the Rust `String` value of an `NSString` or `CFConstantString`.
    pub fn read_nsstring(&self, ptr: GuestUSize) -> Option<String> {
        if ptr < 0x10000 {
            return None;
        }
        if let Some(obj) = self.objects.get(&ptr) {
            if let Some(s) = &obj.str_val {
                return Some(s.clone());
            }
        }
        if let Some(s) = self.cf_constant_strings.get(&ptr) {
            return Some(s.clone());
        }
        // Validate that `ptr` is a canonical user-space address (with optional
        // Android Scudo `0xb4` top-byte tag) before dereferencing it.
        let top_byte = ptr >> 56;
        let untagged = ptr & 0x00ff_ffff_ffff_ffff;
        if (top_byte != 0 && top_byte != 0xb4) || untagged >= (1u64 << 48) || (untagged & 0x7) != 0
        {
            return None;
        }
        // Check if `ptr` is an inline Darwin CFConstantString struct:
        // { isa: u64, flags: u32, _pad: u32, cstr_ptr: u64, length: u64 }
        unsafe {
            let cstr_ptr = guest_read_u64(ptr + 16);
            let len = guest_read_u64(ptr + 24) as usize;
            let cstr_top = cstr_ptr >> 56;
            let cstr_untagged = cstr_ptr & 0x00ff_ffff_ffff_ffff;
            if (0x10000..(1u64 << 48)).contains(&cstr_untagged)
                && (cstr_top == 0 || cstr_top == 0xb4)
                && len < 65536
            {
                if let Some(s) = guest_string(cstr_ptr) {
                    return Some(s);
                }
            }
        }
        None
    }

    /// Value key for one `NSNumber` payload. Integral values share a key
    /// with their exact double equivalents (`@5` and `@5.0` are `isEqual:`
    /// on real iOS), fractional doubles key by round-trip decimal, and
    /// NaN/inf key by bits. The `\u{1}` prefix keeps number keys from ever
    /// colliding with a plain string key in the same dictionary.
    pub fn nsnumber_key(int: Option<u64>, double: Option<u64>) -> String {
        if let Some(bits) = double {
            let d = f64::from_bits(bits);
            if d.is_finite() {
                if d.fract() == 0.0 && d.abs() <= 9_007_199_254_740_992.0 {
                    return format!("\u{1}n:{}", d as i64);
                }
                return format!("\u{1}n:{:?}", d);
            }
            return format!("\u{1}n:b{}", bits);
        }
        match int {
            Some(v) => format!("\u{1}n:i{}", v as i64),
            None => "\u{1}n:?".to_string(),
        }
    }

    /// Canonical NSDictionary key for `key_ptr`, mirroring the `isEqual:` /
    /// `hash` contract NSDictionary actually uses: NSString keys compare by
    /// value, NSNumber keys by numeric value (see `nsnumber_key`), and
    /// anything else falls back to pointer identity (NSObject `isEqual:`).
    /// The plain-string and pointer forms stay exactly as historical builds
    /// produced them, so dictionaries filled by internal literal keys keep
    /// matching.
    pub fn dict_key(&self, key_ptr: GuestUSize) -> String {
        if let Some(o) = self.objects.get(&key_ptr) {
            // Any object carrying an NSNumber value payload compares by
            // value (covers class-cluster names like `__NSCFNumber`).
            if o.props.contains_key("int") || o.props.contains_key("double") {
                let int = o.props.get("int").copied();
                let double = o.props.get("double").copied();
                return Self::nsnumber_key(int, double);
            }
        }
        if let Some(s) = self.read_nsstring(key_ptr) {
            return s;
        }
        format!("{:#x}", key_ptr)
    }

    /// `NSNumber` for a `BOOL` value. Bool numbers intern separately from
    /// the equal integer so JSON can round-trip `true`/`false`, while
    /// `dict_key` still treats `@YES` and `@1` as one key (real
    /// `NSNumber` `isEqual:` semantics).
    pub fn intern_nsbool(&mut self, v: bool) -> GuestUSize {
        let canonical = format!("\u{1}n:B{}", v);
        if let Some(&existing) = self.nsnumbers.get(&canonical) {
            return existing;
        }
        let obj = self.alloc_object("NSNumber");
        if obj != 0 {
            if let Some(o) = self.objects.get_mut(&obj) {
                o.props.insert("int".to_string(), v as u64);
                o.props
                    .insert("double".to_string(), (v as i64 as f64).to_bits());
                o.props.insert("bool".to_string(), v as u64);
            }
            self.nsnumbers.insert(canonical, obj);
        }
        obj
    }

    /// Allocate (or reuse) an `NSNumber` holding one value. Equal values
    /// return the same object, matching iOS tagged-pointer NSNumbers: cache
    /// lookups keyed by freshly created equal numbers now hit, and the heap
    /// stops growing one dead object per number touched per frame.
    pub fn intern_nsnumber(&mut self, int: u64, double: u64) -> GuestUSize {
        let canonical = Self::nsnumber_key(Some(int), Some(double));
        if let Some(&existing) = self.nsnumbers.get(&canonical) {
            return existing;
        }
        let obj = self.alloc_object("NSNumber");
        if obj != 0 {
            if let Some(o) = self.objects.get_mut(&obj) {
                o.props.insert("int".to_string(), int);
                o.props.insert("double".to_string(), double);
            }
            self.nsnumbers.insert(canonical, obj);
        }
        obj
    }

    /// Resolve a method along the class hierarchy.
    pub fn lookup_method(
        &self,
        start_class: &str,
        sel: &str,
        is_class_method: bool,
    ) -> Option<MethodImp> {
        let mut cur: &str = start_class;
        for _ in 0..33 {
            match self.classes.get(cur) {
                Some(cls) => {
                    let table = if is_class_method {
                        &cls.class_methods
                    } else {
                        &cls.instance_methods
                    };
                    if let Some(&imp) = table.get(sel) {
                        return Some(imp);
                    }
                    match cls.superclass.as_deref() {
                        Some(sup) if !sup.is_empty() => cur = sup,
                        _ => break,
                    }
                }
                None => break,
            }
        }
        // Fallback to NSObject methods if not yet tried.
        if start_class != "NSObject" {
            if let Some(ns) = self.classes.get("NSObject") {
                let table = if is_class_method {
                    &ns.class_methods
                } else {
                    &ns.instance_methods
                };
                if let Some(&imp) = table.get(sel) {
                    return Some(imp);
                }
            }
        }
        None
    }

    /// [Self::lookup_method] with a memo keyed by the guest class pointer and
    /// SEL pointer, so a repeated send skips the superclass walk. Any method
    /// registration bumps [Self::method_gen] and drops the memo.
    pub fn lookup_method_cached(
        &mut self,
        class_ptr: GuestUSize,
        sel_ptr: GuestUSize,
        class_name: &str,
        sel: &str,
        is_class_method: bool,
    ) -> Option<MethodImp> {
        if class_ptr < 0x10000 {
            return self.lookup_method(class_name, sel, is_class_method);
        }
        let gen = self.method_gen;
        // Fast path: the thread-local inline pair, before any hash lookup.
        let inline_hit = INLINE_A.with(|a| {
            let ea = a.get();
            if ea.matches(class_ptr, sel_ptr, is_class_method, gen) {
                return Some(ea.imp);
            }
            INLINE_B.with(|b| {
                let eb = b.get();
                if eb.matches(class_ptr, sel_ptr, is_class_method, gen) {
                    return Some(eb.imp);
                }
                None
            })
        });
        if let Some(hit) = inline_hit {
            return hit;
        }
        let key = (class_ptr, sel_ptr, is_class_method);
        if self.imp_cache_gen == self.method_gen {
            if let Some(&hit) = self.imp_cache.get(&key) {
                self.inline_store(class_ptr, sel_ptr, is_class_method, gen, hit);
                return hit;
            }
        } else {
            self.imp_cache.clear();
            self.imp_cache_gen = self.method_gen;
        }
        let imp = self.lookup_method(class_name, sel, is_class_method);
        self.imp_cache.insert(key, imp);
        self.inline_store(class_ptr, sel_ptr, is_class_method, gen, imp);
        imp
    }

    /// Cache-only half of [Self::lookup_method_cached]: `Some(hit)` when the
    /// inline pair or the memo already answers `(class_ptr, sel_ptr,
    /// is_class_method)`, `None` on a miss. No strings are built - the
    /// msgSend fast path uses this before any selector/class resolution.
    pub fn lookup_method_keys(
        &mut self,
        class_ptr: GuestUSize,
        sel_ptr: GuestUSize,
        is_class_method: bool,
    ) -> Option<Option<MethodImp>> {
        if class_ptr < 0x10000 {
            return None;
        }
        let gen = self.method_gen;
        let inline_hit = INLINE_A.with(|a| {
            let ea = a.get();
            if ea.matches(class_ptr, sel_ptr, is_class_method, gen) {
                return Some(ea.imp);
            }
            INLINE_B.with(|b| {
                let eb = b.get();
                if eb.matches(class_ptr, sel_ptr, is_class_method, gen) {
                    return Some(eb.imp);
                }
                None
            })
        });
        if let Some(hit) = inline_hit {
            return Some(hit);
        }
        if self.imp_cache_gen == self.method_gen {
            let key = (class_ptr, sel_ptr, is_class_method);
            if let Some(&hit) = self.imp_cache.get(&key) {
                self.inline_store(class_ptr, sel_ptr, is_class_method, gen, hit);
                return Some(hit);
            }
        }
        None
    }

    /// Rotate the inline pair (B ages out, A is the newest).
    fn inline_store(
        &self,
        class_ptr: GuestUSize,
        sel_ptr: GuestUSize,
        is_class: bool,
        gen: u64,
        imp: Option<MethodImp>,
    ) {
        let entry = InlineCacheEntry {
            valid: true,
            class_ptr,
            sel_ptr,
            is_class,
            gen,
            imp,
        };
        let _ = INLINE_A.try_with(|a| {
            let old = a.get();
            if old.valid {
                let _ = INLINE_B.try_with(|b| b.set(old));
            }
            a.set(entry);
        });
    }
}

/// Callback invoked by `i2d64_core::loader` whenever a Mach-O image finishes
/// mapping & fixups: binds `__objc_selrefs`, registers `__objc_classlist`,
/// and populates `__objc_classrefs` / `__objc_superrefs`.
/// Dynamically synthesize HLE class/metaclass or constant NSString symbols
/// requested during Mach-O binding (`_OBJC_CLASS_$_*`, `_OBJC_METACLASS_$_*`, `_NS*`, `_UI*`, `_kCF*`).
pub fn resolve_dynamic_hle_variable(env: &mut Environment, symbol: &str) -> Option<GuestUSize> {
    let clean = symbol.strip_prefix('_').unwrap_or(symbol);
    if let Some(cls_name) = clean.strip_prefix("OBJC_CLASS_$_") {
        if cls_name.is_empty() {
            return None;
        }
        let sup = if cls_name.ends_with("ViewController") || cls_name == "UINavigationController" {
            "UIViewController"
        } else if cls_name.ends_with("View")
            || cls_name == "UIWindow"
            || cls_name == "UIControl"
            || cls_name == "UIButton"
            || cls_name == "UILabel"
        {
            "UIView"
        } else if cls_name.ends_with("Layer") {
            "CALayer"
        } else {
            "NSObject"
        };
        let cls_ptr = crate::state(env).objc.ensure_class(cls_name, Some(sup));
        let meta_ptr = crate::state(env)
            .objc
            .classes
            .get(cls_name)
            .map(|c| c.metaclass_ptr)
            .unwrap_or(cls_ptr);
        env.hle_variables
            .insert(format!("_OBJC_CLASS_$_{cls_name}"), cls_ptr);
        env.hle_variables
            .insert(format!("_OBJC_METACLASS_$_{cls_name}"), meta_ptr);
        return Some(cls_ptr);
    }
    if let Some(cls_name) = clean.strip_prefix("OBJC_METACLASS_$_") {
        if cls_name.is_empty() {
            return None;
        }
        let cls_ptr = crate::state(env)
            .objc
            .ensure_class(cls_name, Some("NSObject"));
        let meta_ptr = crate::state(env)
            .objc
            .classes
            .get(cls_name)
            .map(|c| c.metaclass_ptr)
            .unwrap_or(cls_ptr);
        env.hle_variables
            .insert(format!("_OBJC_CLASS_$_{cls_name}"), cls_ptr);
        env.hle_variables
            .insert(format!("_OBJC_METACLASS_$_{cls_name}"), meta_ptr);
        return Some(meta_ptr);
    }
    // Objective-C non-fragile ivar offset slot (`_OBJC_IVAR_$_ClassName.ivarName`).
    if clean.starts_with("OBJC_IVAR_$_") {
        let slot = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u32(slot, 32) };
        env.hle_variables.insert(symbol.to_string(), slot);
        env.hle_variables.insert(format!("_{clean}"), slot);
        return Some(slot);
    }
    if symbol == crate::dispatch_pthread::future::VTABLE
        || clean == &crate::dispatch_pthread::future::VTABLE[1..]
    {
        return Some(crate::dispatch_pthread::future::vtable(
            env,
            &mut Regs::new(),
        ));
    }
    // Itanium C++ ABI vtables (`__ZTV*` / `_ZTV*`).
    // Guest code adds `+16` to point past `[offset_to_top, rtti_ptr]` and then
    // indexes 64-bit function pointers `vptr[0..N]` for virtual calls.
    if clean.starts_with("_ZTV") || symbol.starts_with("__ZTV") {
        let vtable = guest_malloc(64 * 8).to_bits();
        let noop_fn = env
            .host_stub_for_symbol("__cxa_pure_virtual")
            .or_else(|| env.host_stub_for_symbol("free"))
            .unwrap_or(0);
        let rtti_dummy = guest_malloc(32).to_bits();
        let type_name = guest_strdup(clean);
        unsafe {
            guest_write_u64(rtti_dummy, vtable + 16);
            guest_write_u64(rtti_dummy + 8, type_name);
            guest_write_u64(vtable, 0);
            guest_write_u64(vtable + 8, rtti_dummy);
            for idx in 2..64 {
                guest_write_u64(vtable + (idx as GuestUSize) * 8, noop_fn);
            }
        }
        env.hle_variables.insert(symbol.to_string(), vtable);
        env.hle_variables.insert(format!("_{clean}"), vtable);
        return Some(vtable);
    }
    // Itanium C++ ABI RTTI type_info descriptors (`__ZTI*`, `__ZTS*`, `__ZTT*`).
    if clean.starts_with("_ZTI") || clean.starts_with("_ZTS") || clean.starts_with("_ZTT") {
        let ti = guest_malloc(64).to_bits();
        let vtable = resolve_dynamic_hle_variable(env, "__ZTVN10__cxxabiv117__class_type_infoE")
            .unwrap_or(0);
        let name_cstr = guest_strdup(clean);
        unsafe {
            crate::guest_zero(ti, 64);
            guest_write_u64(ti, if vtable != 0 { vtable + 16 } else { 0 });
            guest_write_u64(ti + 8, name_cstr);
        }
        env.hle_variables.insert(symbol.to_string(), ti);
        env.hle_variables.insert(format!("_{clean}"), ti);
        return Some(ti);
    }
    // C++ standard library global objects (`std::cout`, `std::cerr`, `std::cin`, `std::clog`, `locale::id`).
    if clean.starts_with("_ZNSt3__14coutE")
        || clean.starts_with("_ZNSt3__14cerrE")
        || clean.starts_with("_ZNSt3__13cinE")
        || clean.starts_with("_ZNSt3__14clogE")
        || clean.starts_with("_ZNSt3__15wcoutE")
        || clean.starts_with("_ZNSt3__15wcerrE")
        || clean.ends_with("2idE")
        || clean.starts_with("_swift_FORCE_LOAD_$_")
    {
        let obj = guest_malloc(256).to_bits();
        let vtable = resolve_dynamic_hle_variable(env, "__ZTVN10__cxxabiv117__class_type_infoE")
            .unwrap_or(0);
        unsafe {
            crate::guest_zero(obj, 256);
            if vtable != 0 && !clean.ends_with("2idE") {
                guest_write_u64(obj, vtable + 16);
            }
        }
        env.hle_variables.insert(symbol.to_string(), obj);
        env.hle_variables.insert(format!("_{clean}"), obj);
        return Some(obj);
    }
    // Global NSString / CFStringRef constant symbols (e.g. _NSDefaultRunLoopMode,
    // _NSLocaleCountryCode, _UIApplicationDidBecomeActiveNotification, _kCF*).
    let has_k_prefix = clean.starts_with("kCF")
        || clean.starts_with("kCA")
        || clean.starts_with("kCG")
        || clean.starts_with("kCT")
        || clean.starts_with("kCI")
        || clean.starts_with("kCV")
        || clean.starts_with("kCM")
        || clean.starts_with("kVT")
        || clean.starts_with("kSec")
        || clean.starts_with("kUT")
        || clean.starts_with("kAudio")
        || clean.starts_with("kEAGL")
        || clean.starts_with("kMTL")
        || clean.starts_with("kAB")
        || clean.starts_with("kSC")
        || clean.starts_with("kAL");
    let has_framework_prefix = clean.starts_with("NS")
        || clean.starts_with("UI")
        || clean.starts_with("AV")
        || clean.starts_with("GC")
        || clean.starts_with("GK")
        || clean.starts_with("SK")
        || clean.starts_with("MP")
        || clean.starts_with("MF")
        || clean.starts_with("SL")
        || clean.starts_with("AD")
        || clean.starts_with("CB")
        || clean.starts_with("CL")
        || clean.starts_with("CM")
        || clean.starts_with("CT")
        || clean.starts_with("EA")
        || clean.starts_with("GLK")
        || clean.starts_with("MK")
        || clean.starts_with("SC")
        || clean.starts_with("SS")
        || clean.starts_with("UT")
        || clean.starts_with("WK");
    let has_const_suffix = clean.ends_with("Notification")
        || clean.ends_with("Key")
        || clean.ends_with("Keys")
        || clean.ends_with("Mode")
        || clean.ends_with("Modes")
        || clean.ends_with("Exception")
        || clean.ends_with("ErrorDomain")
        || clean.ends_with("Domain")
        || clean.ends_with("Category")
        || clean.ends_with("Attribute")
        || clean.ends_with("AttributeName")
        || clean.ends_with("Option")
        || clean.ends_with("Options")
        || clean.ends_with("Preset")
        || clean.ends_with("Identifier")
        || clean.ends_with("Code")
        || clean.ends_with("Symbol")
        || clean.ends_with("Separator")
        || clean.ends_with("System")
        || clean.ends_with("Calendar")
        || clean.ends_with("CharacterSet")
        || clean.ends_with("Direction")
        || clean.ends_with("Type")
        || clean.ends_with("Name")
        || clean.ends_with("Value")
        || clean.ends_with("Level")
        || clean.ends_with("Format")
        || clean.ends_with("Reason")
        || clean.ends_with("Description")
        || clean.ends_with("Scheme")
        || clean.ends_with("Loop")
        || clean.starts_with("NSLocale")
        || clean.starts_with("NSCalendar")
        || clean.starts_with("NSFile")
        || clean.starts_with("NSURL")
        || clean.starts_with("NSFont")
        || clean.starts_with("NSForeground")
        || clean.starts_with("NSBackground")
        || clean.starts_with("NSParagraph")
        || clean.starts_with("NSUnderline")
        || clean.starts_with("NSStrikethrough")
        || clean.starts_with("NSStroke")
        || clean.starts_with("NSShadow")
        || clean.starts_with("NSKern")
        || clean.starts_with("NSLigature")
        || clean.starts_with("NSBaseline")
        || clean.starts_with("NSText")
        || clean.starts_with("UIApplication")
        || clean.starts_with("UIWindow")
        || clean.starts_with("UIKeyboard")
        || clean.starts_with("UIFont")
        || clean.starts_with("UIContentSizeCategory")
        || clean.starts_with("UIAccessibility");
    let is_const_key = has_k_prefix || (has_framework_prefix && has_const_suffix);
    if is_const_key && !clean.contains('(')
        && env.host_stub_for_symbol(symbol).is_none() {
            let ns = crate::state(env).objc.alloc_nsstring(clean);
            let cell = guest_malloc(8).to_bits();
            if cell != 0 {
                unsafe { guest_write_u64(cell, ns) };
                crate::state(env)
                    .objc
                    .cf_constant_strings
                    .insert(cell, clean.to_string());
                env.hle_variables.insert(symbol.to_string(), cell);
                env.hle_variables.insert(format!("_{clean}"), cell);
                return Some(cell);
            }
            env.hle_variables.insert(format!("_{clean}"), ns);
            return Some(ns);
        }
    None
}

pub fn on_image_loaded(env: &mut Environment, image_index: usize) {
    // Register the image's DWARF EH frames with the host unwinder so guest
    // C++ exceptions can unwind through this image's frames into guest
    // catch blocks (see `eh.rs`). One call per image; missing section is
    // normal for data-only images.
    if let Some(img) = env.images.get(image_index) {
        let slide = img.slide as u64;
        let mut saw_unwind_info = false;
        for sect in img.macho.all_sections() {
            if sect.name == "__eh_frame" && sect.segment == "__TEXT" && sect.size > 0 {
                crate::eh::register_eh_frame(sect.addr.wrapping_add(slide), sect.size);
            }
            if sect.name == "__unwind_info" && sect.segment == "__TEXT" && sect.size > 0 {
                saw_unwind_info = true;
                // Compact-unwind entries: synthesize FDEs so throws from
                // functions the linker covered only here can unwind (see
                // `eh.rs`).
                crate::eh::register_compact_unwind(
                    sect.addr.wrapping_add(slide),
                    sect.size,
                    img.macho.preferred_base().wrapping_add(slide),
                );
            }
        }
        if !saw_unwind_info {
            i2d64_log::log_info!(
                "unwind_info: no __TEXT,__unwind_info section in this image (compact unwind unavailable)"
            );
        }
    }
    let (slide, macho_clone) = {
        let Some(img) = env.images.get(image_index) else {
            return;
        };
        (img.slide, img.macho.clone())
    };

    // 0. Register __cfstring constants so CFConstantString literals resolve cleanly.
    for seg_name in ["__DATA", "__DATA_CONST", "__AUTH"] {
        if let Some(sec) = macho_clone.section(seg_name, "__cfstring") {
            let base = sec.addr.wrapping_add(slide as u64);
            let count = (sec.size / 32) as usize;
            for i in 0..count {
                let cf_addr = base + (i as GuestUSize) * 32;
                if !env.memory.is_mapped(cf_addr, 32) {
                    continue;
                }
                let cstr_ptr = unsafe { guest_read_u64(cf_addr + 16) };
                if let Some(text) = crate::guest_string_checked(env, cstr_ptr) {
                    crate::state(env)
                        .objc
                        .cf_constant_strings
                        .insert(cf_addr, text);
                }
            }
        }
    }

    // 1. Bind __objc_selrefs: each 8-byte slot points to a selector C string;
    //    replace the slot with the canonical interned SEL address.
    for seg_name in ["__DATA", "__DATA_CONST", "__AUTH"] {
        if let Some(sec) = macho_clone.section(seg_name, "__objc_selrefs") {
            let base = sec.addr.wrapping_add(slide as u64);
            let count = (sec.size / 8) as usize;
            for i in 0..count {
                let slot = base + (i as GuestUSize) * 8;
                if !env.memory.is_mapped(slot, 8) {
                    continue;
                }
                let raw_ptr = unsafe { guest_read_u64(slot) };
                if let Some(sel_str) = crate::guest_string_checked(env, raw_ptr) {
                    let interned = crate::state(env).objc.intern_sel(&sel_str);
                    unsafe { guest_write_u64(slot, interned) };
                }
            }
        }
    }

    // 2. Parse __objc_classlist & __objc_nlclslist: register guest classes and their method lists.
    for seg_name in ["__DATA", "__DATA_CONST", "__AUTH"] {
        if let Some(sec) = macho_clone.section(seg_name, "__objc_classlist") {
            let base = sec.addr.wrapping_add(slide as u64);
            let count = (sec.size / 8) as usize;
            for i in 0..count {
                let slot = base + (i as GuestUSize) * 8;
                if !env.memory.is_mapped(slot, 8) {
                    continue;
                }
                let cls_ptr = unsafe { guest_read_u64(slot) };
                if cls_ptr != 0 {
                    register_guest_objc_class(env, cls_ptr, slide);
                }
            }
        }
        if let Some(sec) = macho_clone.section(seg_name, "__objc_nlclslist") {
            let base = sec.addr.wrapping_add(slide as u64);
            let count = (sec.size / 8) as usize;
            for i in 0..count {
                let slot = base + (i as GuestUSize) * 8;
                if !env.memory.is_mapped(slot, 8) {
                    continue;
                }
                let cls_ptr = unsafe { guest_read_u64(slot) };
                if cls_ptr != 0 {
                    register_guest_objc_class(env, cls_ptr, slide);
                    if let Some((cls_name, _)) =
                        crate::state(env).objc.ptr_to_class.get(&cls_ptr).cloned()
                    {
                        if !crate::state(env)
                            .objc
                            .pending_load_classes
                            .contains(&cls_name)
                        {
                            crate::state(env).objc.pending_load_classes.push(cls_name);
                        }
                    }
                }
            }
        }
    }

    // 3. Parse __objc_catlist & __objc_nlcatlist: attach guest categories to classes.
    for seg_name in ["__DATA", "__DATA_CONST", "__AUTH"] {
        for sec_name in ["__objc_catlist", "__objc_nlcatlist"] {
            if let Some(sec) = macho_clone.section(seg_name, sec_name) {
                let base = sec.addr.wrapping_add(slide as u64);
                let count = (sec.size / 8) as usize;
                for i in 0..count {
                    let slot = base + (i as GuestUSize) * 8;
                    if !env.memory.is_mapped(slot, 8) {
                        continue;
                    }
                    let cat_ptr = unsafe { guest_read_u64(slot) };
                    if cat_ptr != 0 {
                        register_guest_objc_category(env, cat_ptr, slide);
                    }
                }
            }
        }
    }

    // 4. Populate __objc_classrefs & __objc_superrefs for any guest classes not yet registered.
    for seg_name in ["__DATA", "__DATA_CONST", "__AUTH"] {
        for sec_name in ["__objc_classrefs", "__objc_superrefs"] {
            if let Some(sec) = macho_clone.section(seg_name, sec_name) {
                let base = sec.addr.wrapping_add(slide as u64);
                let count = (sec.size / 8) as usize;
                for i in 0..count {
                    let slot = base + (i as GuestUSize) * 8;
                    if !env.memory.is_mapped(slot, 8) {
                        continue;
                    }
                    let val = unsafe { guest_read_u64(slot) };
                    if val != 0
                        && env.host_stub_index(val).is_none()
                        && !crate::state(env).objc.ptr_to_class.contains_key(&val)
                    {
                        register_guest_objc_class(env, val, slide);
                    }
                }
            }
        }
    }
}

/// Invoke `+load` on any non-lazy guest classes registered via `__objc_nlclslist`.
pub fn run_pending_objc_loads(env: &mut Environment) {
    let classes: Vec<String> = std::mem::take(&mut crate::state(env).objc.pending_load_classes);
    for cls_name in classes {
        // Skip Xcode's static `libarclite_iphoneos.a` helper (`__ARCLite__`),
        // which swizzles internal libobjc tables that HLE already provides.
        if cls_name.contains("ARCLite") {
            continue;
        }
        let Some((cls_ptr, load_imp)) = ({
            let objc = &crate::state(env).objc;
            objc.classes.get(&cls_name).and_then(|c| {
                c.class_methods
                    .get("load")
                    .copied()
                    .map(|imp| (c.class_ptr, imp))
            })
        }) else {
            continue;
        };
        if let MethodImp::Guest(addr) = load_imp {
            let sel = crate::state(env).objc.intern_sel("load");
            let mut regs = Regs::new();
            regs.x[0] = cls_ptr;
            regs.x[1] = sel;
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, addr, &mut regs, &[], stack_top);
        }
    }
}

/// Parse an Objective-C 2.0 `category_t` in guest memory and attach its methods.
fn register_guest_objc_category(env: &mut Environment, cat_ptr: GuestUSize, slide: i64) {
    {
        let objc = &mut crate::state(env).objc;
        objc.method_gen = objc.method_gen.wrapping_add(1);
    }
    if cat_ptr < 0x10000 || !env.memory.is_mapped(cat_ptr, 32) {
        return;
    }
    let (cls_ptr, inst_methods, cls_methods) = unsafe {
        (
            guest_read_u64(cat_ptr + 8),
            guest_read_u64(cat_ptr + 16),
            guest_read_u64(cat_ptr + 24),
        )
    };
    if cls_ptr == 0 {
        return;
    }
    if !crate::state(env).objc.ptr_to_class.contains_key(&cls_ptr) {
        register_guest_objc_class(env, cls_ptr, slide);
    }
    let Some((class_name, _)) = crate::state(env).objc.ptr_to_class.get(&cls_ptr).cloned() else {
        return;
    };
    if inst_methods != 0 {
        parse_guest_method_list(env, &class_name, inst_methods, false);
    }
    if cls_methods != 0 {
        parse_guest_method_list(env, &class_name, cls_methods, true);
    }
}

/// Parse an Objective-C 2.0 `objc_class` + `class_ro_t` structure in guest memory.
fn register_guest_objc_class(env: &mut Environment, cls_ptr: GuestUSize, slide: i64) {
    if cls_ptr < 0x10000 || !env.memory.is_mapped(cls_ptr, 40) {
        return;
    }
    // Class entries below mutate superclass/class_ptr without going through
    // add_*_method; drop the method memo now so nothing resolved through the
    // old chain can survive this registration (a stale imp here executes the
    // wrong guest function and takes the whole process down).
    {
        let objc = &mut crate::state(env).objc;
        objc.method_gen = objc.method_gen.wrapping_add(1);
    }
    let (raw_meta_ptr, raw_super_ptr, bits) = unsafe {
        (
            guest_read_u64(cls_ptr),
            guest_read_u64(cls_ptr + 8),
            guest_read_u64(cls_ptr + 32),
        )
    };
    let meta_ptr = strip_pac_preserve_scudo(raw_meta_ptr) & !7;
    let super_ptr = strip_pac_preserve_scudo(raw_super_ptr) & !7;
    let ro_ptr = strip_pac_preserve_scudo(bits) & !7;
    if ro_ptr < 0x10000 || !env.memory.is_mapped(ro_ptr, 40) {
        return;
    }
    let (instance_size, raw_name_ptr, raw_method_list_ptr) = unsafe {
        (
            guest_read_u32(ro_ptr + 8) as usize,
            guest_read_u64(ro_ptr + 24),
            guest_read_u64(ro_ptr + 32),
        )
    };
    let name_ptr = strip_pac_preserve_scudo(raw_name_ptr);
    let method_list_ptr = strip_pac_preserve_scudo(raw_method_list_ptr);
    let Some(class_name) = crate::guest_string_checked(env, name_ptr) else {
        return;
    };
    if class_name.is_empty() {
        return;
    }

    // Recursively register superclass first if it is an unregistered guest class.
    if super_ptr >= 0x10000
        && !crate::state(env).objc.ptr_to_class.contains_key(&super_ptr)
        && !crate::state(env)
            .objc
            .ptr_to_class
            .contains_key(&raw_super_ptr)
        && env.host_stub_index(super_ptr).is_none()
    {
        register_guest_objc_class(env, super_ptr, slide);
    }

    let super_name = if super_ptr != 0 {
        let objc = &crate::state(env).objc;
        objc.ptr_to_class
            .get(&super_ptr)
            .or_else(|| objc.ptr_to_class.get(&raw_super_ptr))
            .map(|(n, _)| n.clone())
            .or_else(|| Some("NSObject".to_string()))
    } else {
        Some("NSObject".to_string())
    };

    // Reconcile non-fragile ivar offsets (`ro_ptr + 48` = `ivar_list_t *`).
    let mut computed_instance_size = instance_size.clamp(64, 65536);
    if env.memory.is_mapped(ro_ptr + 48, 8) {
        let ivar_list_ptr = unsafe { guest_read_u64(ro_ptr + 48) };
        if ivar_list_ptr >= 0x10000 && env.memory.is_mapped(ivar_list_ptr, 8) {
            let (ivar_entsize, ivar_count) = unsafe {
                (
                    guest_read_u32(ivar_list_ptr).max(32) as GuestUSize,
                    guest_read_u32(ivar_list_ptr + 4) as GuestUSize,
                )
            };
            if ivar_count <= 2048 {
                let mut next_ivar_off: u32 = 32;
                for idx in 0..ivar_count {
                    let ivar_entry = ivar_list_ptr + 8 + idx * ivar_entsize;
                    if !env.memory.is_mapped(ivar_entry, 32) {
                        break;
                    }
                    let offset_ptr = unsafe { guest_read_u64(ivar_entry) };
                    let ivar_sz = unsafe { guest_read_u32(ivar_entry + 28).clamp(8, 4096) };
                    if offset_ptr >= 0x10000 && env.memory.is_mapped(offset_ptr, 4) {
                        let cur_off = unsafe { guest_read_u32(offset_ptr) };
                        let final_off = if cur_off < 8 {
                            let aligned = (next_ivar_off + 7) & !7;
                            unsafe { crate::guest_write_u32(offset_ptr, aligned) };
                            aligned
                        } else {
                            cur_off
                        };
                        next_ivar_off = next_ivar_off.max(final_off.saturating_add(ivar_sz));
                        computed_instance_size =
                            computed_instance_size.max((next_ivar_off as usize) + 64);
                    }
                }
            }
        }
    }

    let protocol_addrs = guest_protocol_list_ptrs(env, ro_ptr + 40);
    let protocols = guest_protocol_list(env, ro_ptr + 40);
    {
        let objc = &mut crate::state(env).objc;
        objc.ptr_to_class
            .insert(cls_ptr, (class_name.clone(), false));
        if meta_ptr != 0 {
            objc.ptr_to_class
                .insert(meta_ptr, (class_name.clone(), true));
        }
        let entry = objc
            .classes
            .entry(class_name.clone())
            .or_insert_with(|| ClassInfo {
                name: class_name.clone(),
                class_ptr: cls_ptr,
                metaclass_ptr: meta_ptr,
                superclass: super_name.clone(),
                instance_size: computed_instance_size,
                instance_methods: HashMap::new(),
                class_methods: HashMap::new(),
                protocols: protocols.clone(),
                protocol_addrs: protocol_addrs.clone(),
                from_guest_image: true,
            });
        entry.protocols = protocols;
        entry.protocol_addrs = protocol_addrs;
        entry.from_guest_image = true;
        entry.class_ptr = cls_ptr;
        if meta_ptr != 0 {
            entry.metaclass_ptr = meta_ptr;
        }
        entry.superclass = super_name;
        entry.instance_size = computed_instance_size.clamp(64, 65536);
    }

    // Parse instance method_list_t at `method_list_ptr`.
    parse_guest_method_list(env, &class_name, method_list_ptr, false);

    // Also parse class methods from metaclass's class_ro_t if present.
    if meta_ptr >= 0x10000 && env.memory.is_mapped(meta_ptr, 40) {
        let meta_bits = unsafe { guest_read_u64(meta_ptr + 32) };
        let meta_ro = strip_pac_preserve_scudo(meta_bits) & !7;
        if meta_ro >= 0x10000 && env.memory.is_mapped(meta_ro, 40) {
            let meta_methods = strip_pac_preserve_scudo(unsafe { guest_read_u64(meta_ro + 32) });
            parse_guest_method_list(env, &class_name, meta_methods, true);
        }
    }

    log_dbg!(
        "registered guest ObjC class {} ({:#x}, size={})",
        class_name,
        cls_ptr,
        computed_instance_size
    );
}

fn parse_guest_method_list(
    env: &mut Environment,
    class_name: &str,
    list_ptr: GuestUSize,
    is_class_methods: bool,
) {
    if list_ptr < 0x10000 || !env.memory.is_mapped(list_ptr, 8) {
        return;
    }
    // Executable ranges of loaded images: a guest method list read from a
    // misaligned or truncated section can hand us arbitrary "IMP" values,
    // and dispatching to one is a wild jump - the crash class that takes
    // the whole process down with empty logs. A real IMP lands in some
    // image's executable segment (host-side IMPs bypass this reader).
    let mut text_ranges: Vec<(u64, u64)> = Vec::new();
    for img in &env.images {
        for seg in &img.macho.segments {
            if seg.is_executable() && seg.vmsize > 0 {
                let base = seg.vmaddr.wrapping_add(img.slide as u64);
                text_ranges.push((base, base.wrapping_add(seg.vmsize)));
            }
        }
    }
    let (entsize_and_flags, count) =
        unsafe { (guest_read_u32(list_ptr), guest_read_u32(list_ptr + 4)) };
    if count == 0 || count > 8192 {
        return;
    }
    let is_relative = (entsize_and_flags & 0x8000_0000) != 0;
    let is_direct_sel = (entsize_and_flags & 0x4000_0000) != 0;
    let entsize =
        (entsize_and_flags & 0x0000_fffc).max(if is_relative { 12 } else { 24 }) as GuestUSize;
    for i in 0..count as GuestUSize {
        let entry = list_ptr + 8 + i * entsize;
        if !env.memory.is_mapped(entry, entsize) {
            break;
        }
        let (sel_str, imp_addr) = if is_relative {
            let name_off = unsafe { guest_read_u32(entry) as i32 as i64 };
            let imp_off = unsafe { guest_read_u32(entry + 8) as i32 as i64 };
            let name_target = (entry as i64 + name_off) as GuestUSize;
            let imp_target = (entry as i64 + 8 + imp_off) as GuestUSize;
            let s = if is_direct_sel {
                crate::guest_string_checked(env, name_target)
            } else if env.memory.is_mapped(name_target, 8) {
                let maybe_ptr = unsafe { guest_read_u64(name_target) };
                if let Some(s) = crate::state(env).objc.addr_to_sel.get(&maybe_ptr).cloned() {
                    Some(s)
                } else if env.memory.is_mapped(maybe_ptr, 2) {
                    crate::guest_string_checked(env, maybe_ptr)
                        .or_else(|| crate::guest_string_checked(env, name_target))
                } else {
                    crate::guest_string_checked(env, name_target)
                }
            } else {
                crate::guest_string_checked(env, name_target)
            };
            (s, imp_target)
        } else {
            let raw_name = unsafe { guest_read_u64(entry) };
            let raw_imp = unsafe { guest_read_u64(entry + 16) };
            // `name` is a 1-byte-aligned C string / SEL pointer; `imp` is a 4-byte-aligned ARM64 code address.
            let name_ptr = strip_pac_preserve_scudo(raw_name);
            let imp_ptr = strip_pac_preserve_scudo(raw_imp) & !3;
            let s = {
                let objc = &crate::state(env).objc;
                objc.addr_to_sel
                    .get(&raw_name)
                    .or_else(|| objc.addr_to_sel.get(&name_ptr))
                    .cloned()
            }
            .or_else(|| crate::guest_string_checked(env, name_ptr));
            (s, imp_ptr)
        };
        if let Some(sel) = sel_str {
            let imp_in_text = text_ranges.iter().any(|&(s, e)| imp_addr >= s && imp_addr < e);
            if !sel.is_empty() && imp_addr >= 0x10000 && imp_in_text {
                let objc = &mut crate::state(env).objc;
                // A guest image (lazy framework, static lib, or category)
                // must never shadow a host implementation: the host table
                // IS the framework being emulated. Losing `presentRenderbuffer:`
                // to a real-framework stub made presents silently vanish
                // after the first frame (GD froze at the splash).
                let existing = if is_class_methods {
                    objc.classes
                        .get(class_name)
                        .and_then(|c| c.class_methods.get(&sel))
                } else {
                    objc.classes
                        .get(class_name)
                        .and_then(|c| c.instance_methods.get(&sel))
                };
                let shadows_host = matches!(existing, Some(MethodImp::Host(_)));
                if shadows_host {
                    log_dbg!(
                        "objc: guest method -[{class_name} {sel}] ignored; host imp kept"
                    );
                    continue;
                }
                if is_class_methods {
                    objc.add_class_method(class_name, &sel, MethodImp::Guest(imp_addr));
                } else {
                    objc.add_instance_method(class_name, &sel, MethodImp::Guest(imp_addr));
                }
            }
        }
    }
}

/// Invoke an Objective-C message from Rust host code (`[receiver sel]` with up to 2 args).
pub fn msg_send_0(env: &mut Environment, receiver: GuestUSize, sel_name: &str) -> u64 {
    let mut regs = Regs::new();
    regs.x[0] = receiver;
    regs.x[1] = crate::state(env).objc.intern_sel(sel_name);
    s_objc_msgSend(env, &mut regs);
    regs.x[0]
}

pub fn msg_send_1(env: &mut Environment, receiver: GuestUSize, sel_name: &str, arg0: u64) -> u64 {
    let mut regs = Regs::new();
    regs.x[0] = receiver;
    regs.x[1] = crate::state(env).objc.intern_sel(sel_name);
    regs.x[2] = arg0;
    s_objc_msgSend(env, &mut regs);
    regs.x[0]
}

pub fn msg_send_2(
    env: &mut Environment,
    receiver: GuestUSize,
    sel_name: &str,
    arg0: u64,
    arg1: u64,
) -> u64 {
    let mut regs = Regs::new();
    regs.x[0] = receiver;
    regs.x[1] = crate::state(env).objc.intern_sel(sel_name);
    regs.x[2] = arg0;
    regs.x[3] = arg1;
    s_objc_msgSend(env, &mut regs);
    regs.x[0]
}

// ---------------------------------------------------------------------------
// Core libobjc C entry points
// ---------------------------------------------------------------------------

pub fn s_sel_registerName(env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let name = unsafe { guest_string(ptr) }.unwrap_or_default();
    let sel = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(sel);
}

pub fn s_sel_getName(env: &mut Environment, regs: &mut Regs) {
    let sel = regs.arg_int(0);
    let name = crate::state(env).objc.sel_name(sel);
    let addr = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(addr);
}

pub fn s_sel_isEqual(env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let b = regs.arg_int(1);
    if a == b {
        regs.set_ret_int(1);
        return;
    }
    let na = crate::state(env).objc.sel_name(a);
    let nb = crate::state(env).objc.sel_name(b);
    regs.set_ret_int((!na.is_empty() && na == nb) as u64);
}

pub fn s_objc_getClass(env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let name = unsafe { guest_string(ptr) }.unwrap_or_default();
    if name.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
    regs.set_ret_int(cls);
}

pub fn s_objc_getMetaClass(env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let name = unsafe { guest_string(ptr) }.unwrap_or_default();
    let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
    let meta = crate::state(env)
        .objc
        .classes
        .get(&name)
        .map(|c| c.metaclass_ptr)
        .unwrap_or(cls);
    regs.set_ret_int(meta);
}

pub fn s_objc_allocateClassPair(env: &mut Environment, regs: &mut Regs) {
    let super_ptr = regs.arg_int(0);
    let name_ptr = regs.arg_int(1);
    let name = unsafe { guest_string(name_ptr) }.unwrap_or_else(|| "AnonClass".to_string());
    let super_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&super_ptr)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let cls = crate::state(env)
        .objc
        .ensure_class(&name, Some(&super_name));
    regs.set_ret_int(cls);
}

pub fn s_objc_registerClassPair(_env: &mut Environment, _regs: &mut Regs) {}

fn s_host_imp_trampoline(env: &mut Environment, regs: &mut Regs) {
    let Some(sym) = env.current_dispatch_symbol().map(str::to_string) else {
        regs.set_ret_int(0);
        return;
    };
    let clean = sym.strip_prefix('_').unwrap_or(&sym);
    let Some((cls_name, sel_name, is_cls)) =
        crate::state(env).objc.host_imp_stubs.get(clean).cloned()
    else {
        let self_obj = regs.x[0];
        regs.set_ret_int(self_obj);
        return;
    };
    let receiver = regs.x[0];
    if let Some(MethodImp::Host(func)) = crate::state(env)
        .objc
        .lookup_method(&cls_name, &sel_name, is_cls)
    {
        func(env, regs, receiver, &sel_name);
    } else {
        regs.set_ret_int(if sel_name.starts_with("init") {
            receiver
        } else {
            0
        });
    }
}

fn ensure_callable_imp(
    env: &mut Environment,
    class_name: &str,
    sel_name: &str,
    is_class_method: bool,
) -> GuestUSize {
    if let Some(imp) = crate::state(env)
        .objc
        .lookup_method(class_name, sel_name, is_class_method)
    {
        match imp {
            MethodImp::Guest(addr) => return addr,
            MethodImp::Host(_) => {}
        }
    }
    let sym = format!(
        "__objc_host_imp_{}_{}_{}",
        class_name, sel_name, is_class_method as u8
    );
    crate::state(env).objc.host_imp_stubs.insert(
        sym.clone(),
        (
            class_name.to_string(),
            sel_name.to_string(),
            is_class_method,
        ),
    );
    let idx = env.dyld.register(&sym, s_host_imp_trampoline);
    env.host_stub_for_index(idx).unwrap_or(0)
}

pub fn s_class_addMethod(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let sel_ptr = regs.arg_int(1);
    let imp_ptr = regs.arg_int(2);
    let sel = crate::state(env).objc.sel_name(sel_ptr);
    if sel.is_empty() || imp_ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    if let Some((class_name, is_meta)) = crate::state(env).objc.ptr_to_class.get(&cls_ptr).cloned()
    {
        let already_exists = crate::state(env)
            .objc
            .classes
            .get(&class_name)
            .is_some_and(|c| {
                if is_meta {
                    c.class_methods.contains_key(&sel)
                } else {
                    c.instance_methods.contains_key(&sel)
                }
            });
        if already_exists {
            // `class_addMethod` returns NO (0) if the class itself already defines `sel`.
            regs.set_ret_int(0);
            return;
        }
        if is_meta {
            crate::state(env)
                .objc
                .add_class_method(&class_name, &sel, MethodImp::Guest(imp_ptr));
        } else {
            crate::state(env).objc.add_instance_method(
                &class_name,
                &sel,
                MethodImp::Guest(imp_ptr),
            );
        }
        regs.set_ret_int(1);
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_class_replaceMethod(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let sel_ptr = regs.arg_int(1);
    let imp_ptr = regs.arg_int(2);
    let sel = crate::state(env).objc.sel_name(sel_ptr);
    if sel.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    if let Some((class_name, is_meta)) = crate::state(env).objc.ptr_to_class.get(&cls_ptr).cloned()
    {
        let prev_imp = ensure_callable_imp(env, &class_name, &sel, is_meta);
        if imp_ptr != 0 {
            if is_meta {
                crate::state(env).objc.add_class_method(
                    &class_name,
                    &sel,
                    MethodImp::Guest(imp_ptr),
                );
            } else {
                crate::state(env).objc.add_instance_method(
                    &class_name,
                    &sel,
                    MethodImp::Guest(imp_ptr),
                );
            }
        }
        regs.set_ret_int(prev_imp);
        return;
    }
    regs.set_ret_int(0);
}

fn alloc_method_handle(
    env: &mut Environment,
    cls_ptr: GuestUSize,
    sel_ptr: GuestUSize,
    force_class_method: Option<bool>,
) -> GuestUSize {
    let sel = crate::state(env).objc.sel_name(sel_ptr);
    if cls_ptr == 0 || sel.is_empty() {
        return 0;
    }
    let (class_name, is_meta) = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .cloned()
        .unwrap_or_else(|| ("NSObject".to_string(), false));
    let is_class_method = force_class_method.unwrap_or(is_meta);
    let imp_addr = ensure_callable_imp(env, &class_name, &sel, is_class_method);
    let m_ptr = guest_malloc(32).to_bits();
    if m_ptr != 0 {
        let sel_addr = crate::state(env).objc.intern_sel(&sel);
        let types_addr = crate::state(env).objc.intern_sel("v16@0:8");
        unsafe {
            guest_write_u64(m_ptr, sel_addr);
            guest_write_u64(m_ptr + 8, types_addr);
            guest_write_u64(m_ptr + 16, imp_addr);
        }
        crate::state(env).objc.methods.insert(
            m_ptr,
            MethodHandle {
                class_name,
                sel_name: sel,
                is_class_method,
                imp_addr,
            },
        );
    }
    m_ptr
}

pub fn s_class_getInstanceMethod(env: &mut Environment, regs: &mut Regs) {
    let m = alloc_method_handle(env, regs.arg_int(0), regs.arg_int(1), Some(false));
    regs.set_ret_int(m);
}

pub fn s_class_getClassMethod(env: &mut Environment, regs: &mut Regs) {
    let m = alloc_method_handle(env, regs.arg_int(0), regs.arg_int(1), Some(true));
    regs.set_ret_int(m);
}

pub fn s_class_getMethodImplementation(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let sel_ptr = regs.arg_int(1);
    let sel = crate::state(env).objc.sel_name(sel_ptr);
    let (class_name, is_meta) = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .cloned()
        .unwrap_or_else(|| ("NSObject".to_string(), false));
    let imp = ensure_callable_imp(env, &class_name, &sel, is_meta);
    regs.set_ret_int(imp);
}

pub fn s_method_getImplementation(env: &mut Environment, regs: &mut Regs) {
    let m = regs.arg_int(0);
    if let Some(h) = crate::state(env).objc.methods.get(&m) {
        regs.set_ret_int(h.imp_addr);
        return;
    }
    if m >= 0x10000 && env.memory.is_mapped(m + 16, 8) {
        regs.set_ret_int(unsafe { guest_read_u64(m + 16) });
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_method_setImplementation(env: &mut Environment, regs: &mut Regs) {
    let m = regs.arg_int(0);
    let new_imp = regs.arg_int(1);
    if let Some(h) = crate::state(env).objc.methods.get_mut(&m).cloned() {
        let old = h.imp_addr;
        if let Some(entry) = crate::state(env).objc.methods.get_mut(&m) {
            entry.imp_addr = new_imp;
        }
        unsafe { guest_write_u64(m + 16, new_imp) };
        if new_imp != 0 {
            if h.is_class_method {
                crate::state(env).objc.add_class_method(
                    &h.class_name,
                    &h.sel_name,
                    MethodImp::Guest(new_imp),
                );
            } else {
                crate::state(env).objc.add_instance_method(
                    &h.class_name,
                    &h.sel_name,
                    MethodImp::Guest(new_imp),
                );
            }
        }
        regs.set_ret_int(old);
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_method_exchangeImplementations(env: &mut Environment, regs: &mut Regs) {
    let m1 = regs.arg_int(0);
    let m2 = regs.arg_int(1);
    if m1 == 0 || m2 == 0 || m1 == m2 {
        regs.set_ret_int(0);
        return;
    }
    let (h1_opt, h2_opt) = {
        let objc = &crate::state(env).objc;
        (
            objc.methods.get(&m1).cloned(),
            objc.methods.get(&m2).cloned(),
        )
    };
    if let (Some(h1), Some(h2)) = (h1_opt, h2_opt) {
        let objc = &mut crate::state(env).objc;
        if let Some(e1) = objc.methods.get_mut(&m1) {
            e1.imp_addr = h2.imp_addr;
        }
        if let Some(e2) = objc.methods.get_mut(&m2) {
            e2.imp_addr = h1.imp_addr;
        }
        unsafe {
            guest_write_u64(m1 + 16, h2.imp_addr);
            guest_write_u64(m2 + 16, h1.imp_addr);
        }
        if h2.imp_addr != 0 {
            if h1.is_class_method {
                objc.add_class_method(&h1.class_name, &h1.sel_name, MethodImp::Guest(h2.imp_addr));
            } else {
                objc.add_instance_method(
                    &h1.class_name,
                    &h1.sel_name,
                    MethodImp::Guest(h2.imp_addr),
                );
            }
        }
        if h1.imp_addr != 0 {
            if h2.is_class_method {
                objc.add_class_method(&h2.class_name, &h2.sel_name, MethodImp::Guest(h1.imp_addr));
            } else {
                objc.add_instance_method(
                    &h2.class_name,
                    &h2.sel_name,
                    MethodImp::Guest(h1.imp_addr),
                );
            }
        }
    }
    regs.set_ret_int(0);
}

pub fn s_method_getName(env: &mut Environment, regs: &mut Regs) {
    let m = regs.arg_int(0);
    if let Some(h) = crate::state(env).objc.methods.get(&m).cloned() {
        let sel = crate::state(env).objc.intern_sel(&h.sel_name);
        regs.set_ret_int(sel);
        return;
    }
    if m >= 0x10000 && env.memory.is_mapped(m, 8) {
        regs.set_ret_int(unsafe { guest_read_u64(m) });
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_method_getTypeEncoding(env: &mut Environment, regs: &mut Regs) {
    let t = crate::state(env).objc.intern_sel("v16@0:8");
    regs.set_ret_int(t);
}

pub fn s_class_getName(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let cstr = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(cstr);
}

pub fn s_class_getSuperclass(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let super_name = {
        let objc = &crate::state(env).objc;
        objc.ptr_to_class
            .get(&cls_ptr)
            .and_then(|(n, _)| objc.classes.get(n))
            .and_then(|c| c.superclass.clone())
    };
    if let Some(sn) = super_name {
        let sptr = crate::state(env).objc.ensure_class(&sn, None);
        regs.set_ret_int(sptr);
    } else {
        regs.set_ret_int(0);
    }
}

pub fn s_class_getInstanceSize(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let size = {
        let objc = &crate::state(env).objc;
        objc.ptr_to_class
            .get(&cls_ptr)
            .and_then(|(n, _)| objc.classes.get(n))
            .map(|c| c.instance_size)
            .unwrap_or(128)
    };
    regs.set_ret_int(size as u64);
}

pub fn s_class_conformsToProtocol(env: &mut Environment, regs: &mut Regs) {
    // BOOL class_conformsToProtocol(Class cls, Protocol *protocol)
    let cls_ptr = strip_pac_preserve_scudo(regs.arg_int(0));
    let protocol = regs.arg_int(1);
    if cls_ptr == 0 || protocol == 0 {
        regs.set_ret_int(0);
        return;
    }
    let class_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .map(|(name, _)| name.clone());
    let Some(class_name) = class_name else {
        regs.set_ret_int(0);
        return;
    };
    let conforms = class_conforms_to_protocol(env, &class_name, protocol);
    regs.set_ret_int(conforms as u64);
}

pub fn s_protocol_getName(env: &mut Environment, regs: &mut Regs) {
    let protocol = regs.arg_int(0);
    let name = guest_protocol_name(env, protocol).unwrap_or_else(|| "?".to_string());
    let cstr = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(cstr);
}

pub fn s_protocol_conformsToProtocol(env: &mut Environment, regs: &mut Regs) {
    // BOOL protocol_conformsToProtocol(Protocol *proto, Protocol *other)
    let proto = guest_protocol_name(env, regs.arg_int(0));
    let other = guest_protocol_name(env, regs.arg_int(1));
    let conforms = match (proto, other) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    regs.set_ret_int(conforms as u64);
}

pub fn s_class_respondsToSelector(_env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    regs.set_ret_int((cls_ptr != 0) as u64);
}

/// Construct native ivars for guest classes after the object has an isa.
pub(crate) fn alloc_constructed_object(env: &mut Environment, class_name: &str) -> GuestUSize {
    let object = crate::state(env).objc.alloc_object(class_name);
    if object == 0 {
        return 0;
    }
    let mut constructors = Vec::new();
    let objc = &mut crate::state(env).objc;
    let mut current = objc.classes.get(class_name);
    while let Some(class) = current {
        let constructor = class.instance_methods.get(".cxx_construct");
        let destructor = class.instance_methods.get(".cxx_destruct");
        if let Some(MethodImp::Guest(construct)) = constructor {
            let destruct = match destructor {
                Some(MethodImp::Guest(address)) => Some(*address),
                _ => None,
            };
            constructors.push((*construct, destruct));
        }
        current = class
            .superclass
            .as_ref()
            .and_then(|name| objc.classes.get(name));
    }
    if constructors.is_empty() {
        return object;
    }
    let ctor_sel = objc.intern_sel(".cxx_construct");
    let dtor_sel = objc.intern_sel(".cxx_destruct");
    let mut initialized = Vec::new();
    for (construct, destruct) in constructors.into_iter().rev() {
        let mut call = Regs::new();
        call.x[0] = object;
        call.x[1] = ctor_sel;
        match abi::call_guest_function(env, construct, &mut call, &[], 0) {
            Ok(_) if call.x[0] != 0 => {
                initialized.extend(destruct);
                continue;
            }
            Err(error) => env.stop_with_report(
                &format!("-[{class_name} .cxx_construct] failed: {error}"),
                &call,
            ),
            Ok(_) => {}
        }
        for destruct in initialized.into_iter().rev() {
            let mut call = Regs::new();
            call.x[0] = object;
            call.x[1] = dtor_sel;
            let _ = abi::call_guest_function(env, destruct, &mut call, &[], 0);
        }
        crate::state(env).objc.objects.remove(&object);
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(object));
        return 0;
    }
    object
}

pub fn s_class_createInstance(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let class_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let obj = alloc_constructed_object(env, &class_name);
    regs.set_ret_int(obj);
}

pub fn s_object_getClass(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    if let Some((name, is_meta)) = crate::state(env).objc.ptr_to_class.get(&obj).cloned() {
        if !is_meta {
            let meta = crate::state(env)
                .objc
                .classes
                .get(&name)
                .map(|c| c.metaclass_ptr)
                .unwrap_or(obj);
            regs.set_ret_int(meta);
            return;
        }
    }
    if let Some(heap_obj) = crate::state(env).objc.objects.get(&obj) {
        let name = heap_obj.class_name.clone();
        let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
        regs.set_ret_int(cls);
        return;
    }
    let isa = unsafe { guest_read_u64(obj) };
    regs.set_ret_int(isa);
}

pub fn s_object_getClassName(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let name = if let Some(h) = crate::state(env).objc.objects.get(&obj) {
        h.class_name.clone()
    } else if let Some((n, _)) = crate::state(env).objc.ptr_to_class.get(&obj) {
        n.clone()
    } else {
        "NSObject".to_string()
    };
    let cstr = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(cstr);
}

pub fn s_objc_alloc(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    if cls_ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    let class_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let obj = alloc_constructed_object(env, &class_name);
    regs.set_ret_int(obj);
}

pub fn s_objc_alloc_init(env: &mut Environment, regs: &mut Regs) {
    s_objc_alloc(env, regs);
    let obj = regs.x[0];
    if obj != 0 {
        let initialized = msg_send_0(env, obj, "init");
        regs.set_ret_int(if initialized != 0 { initialized } else { obj });
    }
}

pub fn s_objc_opt_new(env: &mut Environment, regs: &mut Regs) {
    s_objc_alloc_init(env, regs);
}

pub fn s_objc_opt_self(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    regs.set_ret_int(obj);
}

pub fn s_objc_opt_class(env: &mut Environment, regs: &mut Regs) {
    s_object_getClass(env, regs);
}

pub fn s_objc_opt_isKindOfClass(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    regs.set_ret_int((obj != 0) as u64);
}

pub fn s_objc_opt_respondsToSelector(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let sel = regs.arg_int(1);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    regs.x[2] = sel;
    hm_nsobject_responds_to_selector(env, regs, obj, "respondsToSelector:");
}

pub fn s_objc_retain(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
        entry.ref_count = entry.ref_count.saturating_add(1);
    }
    regs.set_ret_int(obj);
}

pub fn s_objc_release(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
        entry.ref_count = entry.ref_count.saturating_sub(1);
    }
    regs.set_ret_int(0);
}

pub fn s_objc_autorelease(_env: &mut Environment, regs: &mut Regs) {
    b_objc_autorelease(regs);
}

/// Bare twin of [s_objc_autorelease].
pub fn b_objc_autorelease(regs: &mut Regs) {
    let obj = regs.arg_int(0);
    regs.set_ret_int(obj);
}

pub fn s_objc_storeStrong(_env: &mut Environment, regs: &mut Regs) {
    b_objc_storeStrong(regs);
}

/// Bare twin of [s_objc_storeStrong].
pub fn b_objc_storeStrong(regs: &mut Regs) {
    let slot = regs.arg_int(0);
    let val = regs.arg_int(1);
    if slot != 0 {
        unsafe { guest_write_u64(slot, val) };
    }
    regs.set_ret_int(0);
}

/// Bare handlers contributed by this module (ARC traffic that touches no
/// object tables).
pub fn bare_table() -> Vec<(&'static str, i2d64_core::dyld::BareFn, i2d64_core::abi::HostFn)> {
    vec![
        ("objc_autorelease", b_objc_autorelease, s_objc_autorelease),
        ("objc_storeStrong", b_objc_storeStrong, s_objc_storeStrong),
    ]
}

pub fn s_objc_storeWeak(_env: &mut Environment, regs: &mut Regs) {
    let slot = regs.arg_int(0);
    let val = regs.arg_int(1);
    if slot != 0 {
        unsafe { guest_write_u64(slot, val) };
    }
    regs.set_ret_int(val);
}

pub fn s_objc_loadWeakRetained(_env: &mut Environment, regs: &mut Regs) {
    let slot = regs.arg_int(0);
    let val = if slot != 0 {
        unsafe { guest_read_u64(slot) }
    } else {
        0
    };
    regs.set_ret_int(val);
}

pub fn s_objc_destroyWeak(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_objc_copyWeak(_env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let src = regs.arg_int(1);
    if dst != 0 && src != 0 {
        let val = unsafe { guest_read_u64(src) };
        unsafe { guest_write_u64(dst, val) };
    }
    regs.set_ret_int(0);
}

pub fn s_objc_moveWeak(env: &mut Environment, regs: &mut Regs) {
    s_objc_copyWeak(env, regs);
}

pub fn s_objc_autoreleasePoolPush(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0xdead_beef);
}

pub fn s_objc_autoreleasePoolPop(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_objc_sync_enter(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_objc_sync_exit(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_objc_setAssociatedObject(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let key = regs.arg_int(1);
    let val = regs.arg_int(2);
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
        entry.associated.insert(key, val);
    }
    regs.set_ret_int(0);
}

pub fn s_objc_getAssociatedObject(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let key = regs.arg_int(1);
    let val = crate::state(env)
        .objc
        .objects
        .get(&obj)
        .and_then(|e| e.associated.get(&key).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

pub fn s_objc_removeAssociatedObjects(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
        entry.associated.clear();
    }
    regs.set_ret_int(0);
}

pub fn s_objc_enumerationMutation(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_ivar_getOffset(_env: &mut Environment, regs: &mut Regs) {
    let ivar = regs.arg_int(0);
    if ivar == 0 {
        regs.set_ret_int(0);
        return;
    }
    // ivar_t first field is `int32_t *offset`
    let off_ptr = unsafe { guest_read_u64(ivar) };
    let off = if off_ptr >= 0x10000 {
        unsafe { guest_read_u32(off_ptr) as u64 }
    } else {
        32
    };
    regs.set_ret_int(off);
}

pub fn s_NSStringFromClass(env: &mut Environment, regs: &mut Regs) {
    let cls_ptr = regs.arg_int(0);
    let name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&cls_ptr)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let ns = crate::state(env).objc.alloc_nsstring(&name);
    regs.set_ret_int(ns);
}

pub fn s_NSClassFromString(env: &mut Environment, regs: &mut Regs) {
    let ns_ptr = regs.arg_int(0);
    let name = crate::state(env)
        .objc
        .read_nsstring(ns_ptr)
        .unwrap_or_else(|| "NSObject".to_string());
    let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
    regs.set_ret_int(cls);
}

pub fn s_NSStringFromSelector(env: &mut Environment, regs: &mut Regs) {
    let sel = regs.arg_int(0);
    let name = crate::state(env).objc.sel_name(sel);
    let ns = crate::state(env).objc.alloc_nsstring(&name);
    regs.set_ret_int(ns);
}

pub fn s_NSSelectorFromString(env: &mut Environment, regs: &mut Regs) {
    let ns_ptr = regs.arg_int(0);
    let name = crate::state(env)
        .objc
        .read_nsstring(ns_ptr)
        .unwrap_or_default();
    let sel = crate::state(env).objc.intern_sel(&name);
    regs.set_ret_int(sel);
}

/// `objc_msgSend(id self, SEL _cmd, ...)`
pub fn s_objc_msgSend(env: &mut Environment, regs: &mut Regs) {
    let receiver = regs.x[0];
    let mut sel_ptr = regs.x[1];
    // The stub form carries the selector in its name ("objc_msgSend$…").
    // Copy the suffix through a stack buffer: the old per-call String
    // clone showed up hot at Minecraft-class msgSend rates.
    let mut stub_sel_buf = [0u8; 96];
    let mut stub_sel_len = 0usize;
    if let Some(sym) = env.current_dispatch_symbol() {
        let clean = sym.strip_prefix('_').unwrap_or(sym);
        if let Some(rest) = clean.strip_prefix("objc_msgSend$") {
            let take = rest.len().min(stub_sel_buf.len());
            stub_sel_buf[..take].copy_from_slice(&rest.as_bytes()[..take]);
            stub_sel_len = take;
        }
    }
    if stub_sel_len > 0 {
        let sel_str = std::str::from_utf8(&stub_sel_buf[..stub_sel_len]).unwrap_or("");
        sel_ptr = crate::state(env).objc.intern_sel(sel_str);
        regs.x[1] = sel_ptr;
    }
    if receiver == 0 {
        regs.x[0] = 0;
        regs.x[1] = 0;
        regs.x[2] = 0;
        regs.x[3] = 0;
        regs.v[0] = [0, 0];
        regs.v[1] = [0, 0];
        regs.v[2] = [0, 0];
        regs.v[3] = [0, 0];
        return;
    }

    // Zero-allocation fast path: the method caches answer from raw keys.
    // Only a host IMP pays for the selector name; guest IMPs call straight
    // through. Cached "method not found" falls through so the KVC /
    // property-accessor fallbacks below still run.
    if let Some((cp, is_cls, initialized)) = fast_dispatch_key(env, receiver) {
        if initialized {
            match crate::state(env).objc.lookup_method_keys(cp, sel_ptr, is_cls) {
                Some(Some(MethodImp::Guest(addr))) => {
                    let depth = crate::state(env)
                        .objc
                        .active_guest_dispatches
                        .iter()
                        .filter(|&&(r, a)| r == receiver && a == addr)
                        .count();
                    if depth >= 6 {
                        let init = crate::state(env).objc.sel_name(sel_ptr).starts_with("init");
                        regs.x[0] = if init { receiver } else { 0 };
                        return;
                    }
                    crate::state(env)
                        .objc
                        .active_guest_dispatches
                        .push((receiver, addr));
                    let stack_top = env.threads.current_stack_top();
                    let _ = abi::call_guest_function(env, addr, regs, &[], stack_top);
                    crate::state(env).objc.active_guest_dispatches.pop();
                    return;
                }
                Some(Some(MethodImp::Host(func))) => {
                    let sel_name = crate::state(env).objc.sel_name_ref(sel_ptr);
                    func(env, regs, receiver, sel_name);
                    return;
                }
                _ => {}
            }
        }
    }
    let sel_name = crate::state(env).objc.sel_name(sel_ptr);
    let (class_name, is_class_method) = resolve_receiver_class(env, receiver);

    // objc_msgSend is flood noise at the dispatch level (thousands per
    // second); the trace ring intentionally does not record it. The tiny
    // last-sends ring is coalesced and shows what a silent hang was doing.
    i2d64_log::record_objc_send(&class_name, &sel_name);
    let sign = if is_class_method { "+" } else { "-" };
    log_dbg!("objc_msgSend: {sign}[{class_name} {sel_name}] (self={receiver:#x})");

    let class_ptr = crate::state(env)
        .objc
        .classes
        .get(&class_name)
        .map(|c| c.class_ptr);
    dispatch_method(
        env,
        regs,
        receiver,
        &class_name,
        &sel_name,
        is_class_method,
        class_ptr,
    );
}

/// `objc_msgSendSuper(objc_super *super, SEL _cmd, ...)`
pub fn s_objc_msgSendSuper(env: &mut Environment, regs: &mut Regs) {
    let super_struct = regs.x[0];
    let sel_ptr = regs.x[1];
    if super_struct == 0 {
        regs.x[0] = 0;
        return;
    }
    let receiver = unsafe { guest_read_u64(super_struct) };
    let raw_cls_ptr = unsafe { guest_read_u64(super_struct + 8) };
    let cls_ptr = strip_pac_preserve_scudo(raw_cls_ptr) & !7;
    regs.x[0] = receiver;
    let sel_name = crate::state(env).objc.sel_name(sel_ptr);
    if cls_ptr >= 0x10000
        && !crate::state(env).objc.ptr_to_class.contains_key(&cls_ptr)
        && !crate::state(env)
            .objc
            .ptr_to_class
            .contains_key(&raw_cls_ptr)
    {
        register_guest_objc_class(env, cls_ptr, 0);
    }
    let recv_is_class = crate::state(env).objc.ptr_to_class.contains_key(&receiver);
    let (super_name, is_meta) = {
        let objc = &crate::state(env).objc;
        objc.ptr_to_class
            .get(&cls_ptr)
            .or_else(|| objc.ptr_to_class.get(&raw_cls_ptr))
            .cloned()
            .unwrap_or_else(|| ("NSObject".to_string(), recv_is_class))
    };
    let sup_ptr = crate::state(env).objc.classes.get(&super_name).map(|c| c.class_ptr);
    dispatch_method(
        env,
        regs,
        receiver,
        &super_name,
        &sel_name,
        is_meta || recv_is_class,
        sup_ptr,
    );
}

/// `objc_msgSendSuper2(objc_super *super, SEL _cmd, ...)` — `super->super_class`
/// is the *current* class; dispatch starts at its superclass.
pub fn s_objc_msgSendSuper2(env: &mut Environment, regs: &mut Regs) {
    let super_struct = regs.x[0];
    let mut sel_ptr = regs.x[1];
    let stub_sel = env.current_dispatch_symbol().and_then(|sym| {
        let clean = sym.strip_prefix('_').unwrap_or(sym);
        clean.strip_prefix("objc_msgSendSuper2$").map(str::to_string)
    });
    if let Some(sel_str) = stub_sel {
        sel_ptr = crate::state(env).objc.intern_sel(&sel_str);
        regs.x[1] = sel_ptr;
    }
    if super_struct == 0 {
        regs.x[0] = 0;
        return;
    }
    let receiver = unsafe { guest_read_u64(super_struct) };
    let raw_cls_ptr = unsafe { guest_read_u64(super_struct + 8) };
    let cls_ptr = strip_pac_preserve_scudo(raw_cls_ptr) & !7;
    regs.x[0] = receiver;
    let sel_name = crate::state(env).objc.sel_name(sel_ptr);
    if cls_ptr >= 0x10000
        && !crate::state(env).objc.ptr_to_class.contains_key(&cls_ptr)
        && !crate::state(env)
            .objc
            .ptr_to_class
            .contains_key(&raw_cls_ptr)
    {
        register_guest_objc_class(env, cls_ptr, 0);
    }
    let recv_is_class = crate::state(env).objc.ptr_to_class.contains_key(&receiver);
    let (cur_name, is_meta) = {
        let objc = &crate::state(env).objc;
        objc.ptr_to_class
            .get(&cls_ptr)
            .or_else(|| objc.ptr_to_class.get(&raw_cls_ptr))
            .cloned()
            .unwrap_or_else(|| ("NSObject".to_string(), recv_is_class))
    };
    let mut parent_name = crate::state(env)
        .objc
        .classes
        .get(&cur_name)
        .and_then(|c| c.superclass.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    if parent_name == cur_name && cur_name != "NSObject" {
        parent_name = "NSObject".to_string();
    }
    let parent_ptr = crate::state(env)
        .objc
        .classes
        .get(&parent_name)
        .map(|c| c.class_ptr);
    dispatch_method(
        env,
        regs,
        receiver,
        &parent_name,
        &sel_name,
        is_meta || recv_is_class,
        parent_ptr,
    );
}

/// Allocation-free class resolution for the msgSend fast path: the memo
/// key `(class_ptr, is_class_method)` plus whether `+initialize` has run
/// (the fast path may only dispatch for initialized classes - first
/// messages must take the full path through [dispatch_method]).
fn fast_dispatch_key(
    env: &mut Environment,
    receiver: GuestUSize,
) -> Option<(GuestUSize, bool, bool)> {
    // Thread-local two-entry receiver cache: the same receivers (views,
    // delegates, singletons) repeat constantly, so this skips up to five
    // hash lookups per send. Entries are only stored for initialized
    // classes; a stale class pointer degrades to a miss (the method
    // caches then fall through to the full path, which re-resolves).
    type RecvEntry = std::cell::Cell<(GuestUSize, GuestUSize, u8)>;
    thread_local! {
        static RECV_A: RecvEntry = const { std::cell::Cell::new((0, 0, 0)) };
        static RECV_B: RecvEntry = const { std::cell::Cell::new((0, 0, 0)) };
    }
    let cached = RECV_A.with(|a| {
        let v = a.get();
        if v.0 == receiver {
            return Some(v);
        }
        RECV_B.with(|b| {
            let w = b.get();
            if w.0 == receiver {
                Some(w)
            } else {
                None
            }
        })
    });
    if let Some(v) = cached {
        if v.2 & 2 != 0 {
            return Some((v.1, v.2 & 1 != 0, true));
        }
    }
    let result = fast_dispatch_key_slow(env, receiver);
    if let Some((cp, is_cls, true)) = result {
        let entry = (receiver, cp, (1u8 << 1) | if is_cls { 1 } else { 0 });
        RECV_A.with(|a| {
            let old = a.replace(entry);
            RECV_B.with(|b| b.set(old));
        });
    }
    result
}

fn fast_dispatch_key_slow(
    env: &mut Environment,
    receiver: GuestUSize,
) -> Option<(GuestUSize, bool, bool)> {
    let objc = &crate::state(env).objc;
    let clean = strip_pac_preserve_scudo(receiver);
    if let Some((name, _)) = objc
        .ptr_to_class
        .get(&receiver)
        .or_else(|| objc.ptr_to_class.get(&clean))
    {
        let cls = objc.classes.get(name)?;
        return Some((cls.class_ptr, true, objc.initialized_classes.contains(name)));
    }
    if let Some(obj) = objc
        .objects
        .get(&receiver)
        .or_else(|| objc.objects.get(&clean))
    {
        let cls = objc.classes.get(&obj.class_name)?;
        return Some((
            cls.class_ptr,
            false,
            objc.initialized_classes.contains(&obj.class_name),
        ));
    }
    let top_byte = receiver >> 56;
    let untagged = receiver & 0x00ff_ffff_ffff_ffff;
    if (0x10000..(1u64 << 48)).contains(&untagged)
        && (top_byte == 0 || top_byte == 0xb4)
        && (untagged & 0x7) == 0
    {
        let raw_isa = unsafe { guest_read_u64(receiver) };
        let isa = strip_pac_preserve_scudo(raw_isa) & !7;
        let (name, is_meta) = objc
            .ptr_to_class
            .get(&isa)
            .or_else(|| objc.ptr_to_class.get(&raw_isa))?;
        let cls = objc.classes.get(name)?;
        return Some((cls.class_ptr, *is_meta, objc.initialized_classes.contains(name)));
    }
    None
}

fn resolve_receiver_class(env: &mut Environment, receiver: GuestUSize) -> (String, bool) {
    let objc = &mut crate::state(env).objc;
    let clean_recv = strip_pac_preserve_scudo(receiver);
    if let Some((name, is_meta)) = objc
        .ptr_to_class
        .get(&receiver)
        .or_else(|| objc.ptr_to_class.get(&clean_recv))
    {
        return (name.clone(), !*is_meta || true);
    }
    if let Some(obj) = objc
        .objects
        .get(&receiver)
        .or_else(|| objc.objects.get(&clean_recv))
    {
        return (obj.class_name.clone(), false);
    }
    if objc.cf_constant_strings.contains_key(&receiver)
        || objc.cf_constant_strings.contains_key(&clean_recv)
    {
        return ("NSString".to_string(), false);
    }
    // Inspect isa pointer at offset 0 of the guest object.
    let top_byte = receiver >> 56;
    let untagged = receiver & 0x00ff_ffff_ffff_ffff;
    if (0x10000..(1u64 << 48)).contains(&untagged)
        && (top_byte == 0 || top_byte == 0xb4)
        && (untagged & 0x7) == 0
    {
        let raw_isa = unsafe { guest_read_u64(receiver) };
        let isa = strip_pac_preserve_scudo(raw_isa) & !7;
        if let Some((name, is_meta)) = objc
            .ptr_to_class
            .get(&isa)
            .or_else(|| objc.ptr_to_class.get(&raw_isa))
        {
            return (name.clone(), *is_meta);
        }
    }
    ("NSObject".to_string(), false)
}

fn ensure_class_initialized(env: &mut Environment, class_name: &str) {
    if class_name.is_empty()
        || crate::state(env)
            .objc
            .initialized_classes
            .contains(class_name)
    {
        return;
    }
    crate::state(env)
        .objc
        .initialized_classes
        .insert(class_name.to_string());

    let (super_name, cls_ptr, init_imp) = {
        let objc = &crate::state(env).objc;
        match objc.classes.get(class_name) {
            Some(c) => (
                c.superclass.clone(),
                c.class_ptr,
                c.class_methods.get("initialize").copied(),
            ),
            None => return,
        }
    };
    if let Some(sup) = super_name {
        ensure_class_initialized(env, &sup);
    }
    if let Some(MethodImp::Guest(addr)) = init_imp {
        if cls_ptr != 0 {
            let sel = crate::state(env).objc.intern_sel("initialize");
            let mut init_regs = Regs::new();
            init_regs.x[0] = cls_ptr;
            init_regs.x[1] = sel;
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, addr, &mut init_regs, &[], stack_top);
        }
    }
}

fn dispatch_method(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    class_name: &str,
    sel_name: &str,
    is_class_method: bool,
    class_ptr: Option<GuestUSize>,
) {
    ensure_class_initialized(env, class_name);
    let sel_ptr = regs.x[1];
    let imp = match class_ptr {
        Some(cp) => crate::state(env).objc.lookup_method_cached(
            cp,
            sel_ptr,
            class_name,
            sel_name,
            is_class_method,
        ),
        None => crate::state(env)
            .objc
            .lookup_method(class_name, sel_name, is_class_method),
    };
    match imp {
        Some(MethodImp::Host(func)) => {
            func(env, regs, receiver, sel_name);
        }
        Some(MethodImp::Guest(addr)) => {
            let depth = crate::state(env)
                .objc
                .active_guest_dispatches
                .iter()
                .filter(|&&(r, a)| r == receiver && a == addr)
                .count();
            if depth >= 6 {
                regs.x[0] = if sel_name.starts_with("init") {
                    receiver
                } else {
                    0
                };
                return;
            }
            crate::state(env)
                .objc
                .active_guest_dispatches
                .push((receiver, addr));
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, addr, regs, &[], stack_top);
            crate::state(env).objc.active_guest_dispatches.pop();
        }
        None => {
            // Dynamic KVC / property accessor fallback for unknown selectors:
            // `setFoo:` stores `x[2]` under property `foo`; `foo` reads it back.
            if let Some(rest) = sel_name.strip_prefix("set") {
                if let Some(prop) = rest.strip_suffix(':') {
                    if !prop.is_empty() && !prop.contains(':') {
                        let key = format!("{}{}", prop[..1].to_ascii_lowercase(), &prop[1..]);
                        let val = regs.x[2];
                        if let Some(obj) = crate::state(env).objc.objects.get_mut(&receiver) {
                            obj.props.insert(key, val);
                        }
                        regs.x[0] = 0;
                        return;
                    }
                }
            }
            if !sel_name.contains(':') {
                if let Some(val) = crate::state(env)
                    .objc
                    .objects
                    .get(&receiver)
                    .and_then(|o| o.props.get(sel_name).copied())
                {
                    regs.x[0] = val;
                    return;
                }
            }
            if sel_name.starts_with("init") {
                regs.x[0] = receiver;
                return;
            }
            if is_class_method
                && (sel_name.starts_with("shared")
                    || sel_name.starts_with("default")
                    || sel_name.starts_with("current")
                    || sel_name.starts_with("main"))
            {
                let singleton = crate::state(env).objc.get_or_alloc_singleton(class_name);
                regs.x[0] = singleton;
                return;
            }
            i2d64_log::log_missing_objc_method(class_name, sel_name, is_class_method);
            regs.x[0] = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in NSObject methods
// ---------------------------------------------------------------------------

/// A registered `-[NSNotificationCenter addObserver:selector:name:object:]`.
#[derive(Clone)]
pub struct NotifObserver {
    pub observer: GuestUSize,
    pub selector: String,
    /// Block-style observer (`addObserverForName:...usingBlock:`): the
    /// block is invoked with the NSNotification instead of a selector.
    pub block: GuestUSize,
    /// Notification-name filter (`None` = observe everything).
    pub name: Option<String>,
    /// Object filter (`None` = observe every object).
    pub object: Option<GuestUSize>,
}

/// Payload of a minted `NSNotification`.
#[derive(Clone)]
pub struct NotifData {
    pub name: GuestUSize,
    pub name_text: String,
    pub object: GuestUSize,
    pub user_info: GuestUSize,
}

/// Post a local notification to every matching selector-based observer.
/// Used for the UIApplication lifecycle notifications so engines and SDKs
/// that observe them (instead of delegate callbacks) actually boot.
pub fn post_local_notification(
    env: &mut Environment,
    name: &str,
    object: GuestUSize,
    user_info: GuestUSize,
) {
    let notif = {
        let objc = &mut crate::state(env).objc;
        let notif = objc.alloc_object("NSNotification");
        if notif == 0 {
            return;
        }
        let name_str = objc.alloc_nsstring(name);
        objc.notif_data.insert(
            notif,
            NotifData {
                name: name_str,
                name_text: name.to_string(),
                object,
                user_info,
            },
        );
        notif
    };
    let targets: Vec<(GuestUSize, String, GuestUSize)> = crate::state(env)
        .objc
        .notif_observers
        .iter()
        .filter(|o| o.observer != 0 && (!o.selector.is_empty() || o.block != 0))
        .filter(|o| o.name.as_deref().is_none_or(|n| n == name))
        .filter(|o| o.object.is_none_or(|ob| ob == object))
        .map(|o| (o.observer, o.selector.clone(), o.block))
        .collect();
    for (observer, selector, block) in targets {
        if !selector.is_empty() {
            msg_send_1(env, observer, &selector, notif);
        } else {
            invoke_block_with_arg(env, block, notif);
        }
    }
}

/// Invoke a guest Objective-C block with one object argument.
fn invoke_block_with_arg(env: &mut Environment, block: GuestUSize, arg: GuestUSize) {
    if block < 0x10000 {
        return;
    }
    let invoke_fn = unsafe { guest_read_u64(block + 16) };
    if invoke_fn >= 0x10000 {
        let mut regs = Regs::new();
        regs.x[0] = block;
        regs.x[1] = arg;
        let stack_top = env.threads.current_stack_top();
        let _ = i2d64_core::abi::call_guest_function(env, invoke_fn, &mut regs, &[], stack_top);
    }
}

fn hm_notif_default_center(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    let center = {
        let objc = &mut crate::state(env).objc;
        if objc.notif_center == 0 {
            objc.notif_center = objc.alloc_object("NSNotificationCenter");
        }
        objc.notif_center
    };
    regs.set_ret_int(center);
}

fn hm_notif_add_observer(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    let (observer, sel_ptr, name_ptr, object) = (regs.x[2], regs.x[3], regs.x[4], regs.x[5]);
    let selector = crate::state(env).objc.sel_name(sel_ptr);
    let name = if name_ptr != 0 {
        crate::state(env).objc.read_nsstring(name_ptr)
    } else {
        None
    };
    crate::state(env).objc.notif_observers.push(NotifObserver {
        observer,
        selector,
        block: 0,
        name,
        object: if object != 0 { Some(object) } else { None },
    });
    regs.set_ret_int(0);
}

fn hm_notif_add_observer_block(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    // -[NSNotificationCenter addObserverForName:object:queue:usingBlock:]
    // returns an opaque token used with removeObserver:.
    let (name_ptr, object, block) = (regs.x[2], regs.x[3], regs.x[5]);
    let name = if name_ptr != 0 {
        crate::state(env).objc.read_nsstring(name_ptr)
    } else {
        None
    };
    let token = crate::state(env).objc.alloc_object("NSObject");
    crate::state(env).objc.notif_observers.push(NotifObserver {
        observer: token,
        selector: String::new(),
        block,
        name,
        object: if object != 0 { Some(object) } else { None },
    });
    regs.set_ret_int(token);
}

fn hm_notif_remove_observer(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    sel: &str,
) {
    let observer = regs.x[2];
    let (name, object) = if sel.starts_with("removeObserver:name:object:") {
        let n = if regs.x[3] != 0 {
            crate::state(env).objc.read_nsstring(regs.x[3])
        } else {
            None
        };
        (
            n,
            if regs.x[4] != 0 {
                Some(regs.x[4])
            } else {
                None
            },
        )
    } else {
        (None, None)
    };
    let objc = &mut crate::state(env).objc;
    objc.notif_observers.retain(|o| {
        !(o.observer == observer
            && name.as_deref().is_none_or(|n| o.name.as_deref() == Some(n))
            && object.is_none_or(|ob| o.object == Some(ob)))
    });
    regs.set_ret_int(0);
}

fn hm_notif_post(env: &mut Environment, regs: &mut Regs, _receiver: GuestUSize, sel: &str) {
    if sel.starts_with("postNotification:") {
        let notif = regs.x[2];
        let data = crate::state(env).objc.notif_data.get(&notif).cloned();
        if let Some(data) = data {
            post_local_notification(env, &data.name_text, data.object, data.user_info);
        }
        regs.set_ret_int(0);
        return;
    }
    let name = if regs.x[2] != 0 {
        crate::state(env)
            .objc
            .read_nsstring(regs.x[2])
            .unwrap_or_default()
    } else {
        String::new()
    };
    let object = regs.x[3];
    let user_info = regs.x[4];
    post_local_notification(env, &name, object, user_info);
    regs.set_ret_int(0);
}

fn hm_notif_name(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let name = crate::state(env)
        .objc
        .notif_data
        .get(&receiver)
        .map(|d| d.name)
        .unwrap_or(0);
    regs.set_ret_int(name);
}

fn hm_notif_object(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let obj = crate::state(env)
        .objc
        .notif_data
        .get(&receiver)
        .map(|d| d.object)
        .unwrap_or(0);
    regs.set_ret_int(obj);
}

fn hm_notif_user_info(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let info = crate::state(env)
        .objc
        .notif_data
        .get(&receiver)
        .map(|d| d.user_info)
        .unwrap_or(0);
    regs.set_ret_int(info);
}

fn hm_notif_description(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let text = crate::state(env)
        .objc
        .notif_data
        .get(&receiver)
        .map(|d| format!("<NSNotification: {}>", d.name_text))
        .unwrap_or_else(|| "<NSNotification>".to_string());
    let s = crate::state(env).objc.alloc_nsstring(&text);
    regs.set_ret_int(s);
}

fn hm_nsobject_alloc(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let class_name = crate::state(env)
        .objc
        .ptr_to_class
        .get(&receiver)
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "NSObject".to_string());
    let obj = alloc_constructed_object(env, &class_name);
    regs.set_ret_int(obj);
}

fn hm_nsobject_new(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, sel: &str) {
    hm_nsobject_alloc(env, regs, receiver, sel);
    let obj = regs.x[0];
    if obj != 0 {
        let initialized = msg_send_0(env, obj, "init");
        regs.set_ret_int(if initialized != 0 { initialized } else { obj });
    }
}

fn hm_nsobject_init(_env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    regs.set_ret_int(receiver);
}

fn hm_nsobject_self(_env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    regs.set_ret_int(receiver);
}

fn hm_nsobject_class(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    regs.x[0] = receiver;
    s_object_getClass(env, regs);
}

fn hm_nsobject_is_kind_of_class(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    _sel: &str,
) {
    let (class, _) = resolve_receiver_class(env, receiver);
    let objc = &crate::state(env).objc;
    let expected = objc
        .ptr_to_class
        .get(&regs.x[2])
        .map(|(name, _)| name.as_str());
    let mut current = Some(class.as_str());
    for _ in 0..64 {
        let Some(name) = current else { break };
        if Some(name) == expected {
            regs.set_ret_bool(true);
            return;
        }
        current = objc
            .classes
            .get(name)
            .and_then(|cls| cls.superclass.as_deref());
    }
    regs.set_ret_bool(false);
}

fn hm_nsobject_responds_to_selector(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    _sel: &str,
) {
    let target_sel = regs.x[2];
    let sel_name = crate::state(env).objc.sel_name(target_sel);
    let (class_name, is_class_method) = resolve_receiver_class(env, receiver);
    let found = crate::state(env)
        .objc
        .lookup_method(&class_name, &sel_name, is_class_method)
        .is_some();
    // For guest classes (e.g., AppDelegate), report true Only when actually defined;
    // for HLE system classes, report true for common methods.
    regs.set_ret_int(found as u64);
}

/// Read a guest `protocol_t`'s name (`mangledName` at offset 8).
fn guest_protocol_name(env: &Environment, protocol: GuestUSize) -> Option<String> {
    let protocol = strip_pac_preserve_scudo(protocol) & !7;
    if protocol < 0x10000 || !env.memory.is_mapped(protocol + 16, 1) {
        return None;
    }
    // SAFETY: the protocol object is mapped for at least the first three
    // words, which is where `isa` and `mangledName` live.
    let name_ptr = strip_pac_preserve_scudo(unsafe { guest_read_u64(protocol + 8) });
    crate::guest_string_checked(env, name_ptr)
}

/// Protocol pointers from a `protocol_list_t` (`count` + pointers)
/// stored in a class `class_ro_t` (`baseProtocols`, offset 40) or in
/// another protocol. Missing/unmapped lists yield an empty vector.
fn guest_protocol_list_ptrs(env: &Environment, field: GuestUSize) -> Vec<GuestUSize> {
    if field < 0x10000 || !env.memory.is_mapped(field, 8) {
        return Vec::new();
    }
    // SAFETY: `field` is the mapped pointer slot named above.
    let list = strip_pac_preserve_scudo(unsafe { guest_read_u64(field) }) & !7;
    if list < 0x10000 || !env.memory.is_mapped(list, 8) {
        return Vec::new();
    }
    // SAFETY: a `protocol_list_t` starts with its entry count.
    let count = unsafe { guest_read_u64(list) }.min(256) as GuestUSize;
    let mut protocols: Vec<GuestUSize> = Vec::new();
    for i in 0..count {
        let slot = list + 8 + i * 8;
        if !env.memory.is_mapped(slot, 8) {
            break;
        }
        // SAFETY: `slot` is a mapped protocol pointer slot.
        let protocol = strip_pac_preserve_scudo(unsafe { guest_read_u64(slot) });
        if protocol != 0 && !protocols.contains(&protocol) {
            protocols.push(protocol);
        }
    }
    protocols
}

/// Protocol names from the same list, deduplicated and in metadata order.
fn guest_protocol_list(env: &Environment, field: GuestUSize) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for protocol in guest_protocol_list_ptrs(env, field) {
        if let Some(name) = guest_protocol_name(env, protocol) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// How deep a protocol may refine other protocols before the walk gives
/// up. Real chains (`P1 <P2, P3>`) are one or two levels deep.
const MAX_PROTOCOL_DEPTH: usize = 6;

/// True when `protocol` is `wanted` or refines a protocol that is:
/// `protocol_t.protocols` (offset 16) lists the protocols a protocol
/// inherits, and `conformsToProtocol:` follows those links.
fn protocol_inherits(env: &Environment, protocol: GuestUSize, wanted: &str, depth: usize) -> bool {
    let Some(name) = guest_protocol_name(env, protocol) else {
        return false;
    };
    if name == wanted {
        return true;
    }
    if depth >= MAX_PROTOCOL_DEPTH {
        return false;
    }
    guest_protocol_list_ptrs(env, protocol + 16)
        .into_iter()
        .any(|parent| protocol_inherits(env, parent, wanted, depth + 1))
}

/// `conformsToProtocol:` for a named class: walk the superclass chain
/// and check every guest `class_ro_t` protocol list.
///
/// Classes synthesised by the HLE layer carry no protocol metadata, so
/// they answer YES; a guest class answers NO only when some class in
/// its chain exposed a protocol list and none of them lists the
/// protocol. That keeps framework init code (Firebase checks
/// `[cls conformsToProtocol:@protocol(FIRLibrary)]` before
/// registering) from raising spurious exceptions on metadata the HLE
/// cannot see yet.
fn class_conforms_to_protocol(
    env: &mut Environment,
    class_name: &str,
    protocol: GuestUSize,
) -> bool {
    let Some(proto_name) = guest_protocol_name(env, protocol) else {
        // Nil protocol, or one the guest never materialised: stay
        // permissive rather than break the caller.
        return protocol != 0;
    };
    if proto_name == "NSObject" {
        return true;
    }
    let mut chain_revealed_protocols = false;
    let mut cur = Some(class_name.to_string());
    let mut depth = 0;
    while let Some(name) = cur {
        if depth > 32 {
            break;
        }
        depth += 1;
        let (listed_directly, addrs, protocols_known, superclass) = {
            let objc = &crate::state(env).objc;
            match objc.classes.get(&name) {
                Some(info) => (
                    info.protocols.iter().any(|p| p == &proto_name),
                    info.protocol_addrs.clone(),
                    !info.protocols.is_empty() || !info.protocol_addrs.is_empty(),
                    info.superclass.clone(),
                ),
                None => break,
            }
        };
        let listed = listed_directly
            || addrs
                .into_iter()
                .any(|addr| protocol_inherits(env, addr, &proto_name, 0));
        if listed {
            return true;
        }
        chain_revealed_protocols |= protocols_known;
        cur = superclass;
    }
    !chain_revealed_protocols
}

fn hm_nsobject_conforms_to_protocol(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    _sel: &str,
) {
    let protocol = regs.x[2];
    if protocol == 0 {
        regs.set_ret_int(0);
        return;
    }
    let (class_name, _) = resolve_receiver_class(env, receiver);
    let conforms = class_conforms_to_protocol(env, &class_name, protocol);
    regs.set_ret_int(conforms as u64);
}

/// `format` plus its variadic arguments, the way the guest passed them.
/// Text of an `NSString` argument (literals, HLE-allocated strings) or,
/// failing that, of a plain C string. Exception names and formats are
/// object pointers, so treating them as `char *` would print garbage.
pub fn nsstring_or_cstring(env: &mut Environment, ptr: GuestUSize) -> Option<String> {
    if ptr < 0x10000 {
        return None;
    }
    if let Some(text) = crate::state(env).objc.read_nsstring(ptr) {
        return Some(text);
    }
    crate::guest_cstring(env, ptr)
}

fn format_guest_message(
    env: &mut Environment,
    regs: &Regs,
    fmt_ptr: GuestUSize,
    extra_named_slots: usize,
) -> String {
    let Some(fmt) = nsstring_or_cstring(env, fmt_ptr) else {
        return String::new();
    };
    let mut va = i2d64_core::abi::VariadicArgs::after_named(regs, extra_named_slots);
    let bytes = crate::libc::format_bytes(fmt.as_bytes(), &mut va);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `+[NSException raise:format:]`. The HLE has no Objective-C unwinder,
/// so the exception cannot propagate: log it loudly (name + formatted
/// reason) and return control to the caller.
fn hm_nsexception_raise_format(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    let name = nsstring_or_cstring(env, regs.x[2]).unwrap_or_else(|| "NSException".to_string());
    let reason = format_guest_message(env, regs, regs.x[3], 0);
    log_warn!("[objc] guest raised {name}: {reason} (no unwinder; returning to the caller)");
    regs.set_ret_int(0);
}

/// `+[NSException raise:format:arguments:]` — same as
/// [hm_nsexception_raise_format], with a guest `va_list`.
fn hm_nsexception_raise_format_arguments(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    let name = nsstring_or_cstring(env, regs.x[2]).unwrap_or_else(|| "NSException".to_string());
    let fmt = nsstring_or_cstring(env, regs.x[3]).unwrap_or_default();
    let mut va = i2d64_core::abi::VariadicArgs::from_pointer(regs.x[4]);
    let bytes = crate::libc::format_bytes(fmt.as_bytes(), &mut va);
    let reason = String::from_utf8_lossy(&bytes);
    log_warn!("[objc] guest raised {name}: {reason} (no unwinder; returning to the caller)");
    regs.set_ret_int(0);
}

/// `+[NSException exceptionWithName:reason:userInfo:]`: build a real
/// exception object so the guest can store and inspect it.
fn hm_nsexception_exception_with_name(
    env: &mut Environment,
    regs: &mut Regs,
    _receiver: GuestUSize,
    _sel: &str,
) {
    let object = crate::state(env).objc.alloc_object("NSException");
    if let Some(entry) = crate::state(env).objc.objects.get_mut(&object) {
        entry.props.insert("name".to_string(), regs.x[2]);
        entry.props.insert("reason".to_string(), regs.x[3]);
        entry.props.insert("userInfo".to_string(), regs.x[4]);
    }
    regs.set_ret_int(object);
}

/// `-[NSException raise]`: same one-way report as the class method.
fn hm_nsexception_raise(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let is_exception = crate::state(env)
        .objc
        .objects
        .get(&receiver)
        .is_some_and(|entry| entry.class_name == "NSException");
    let (name, reason) = if is_exception {
        let entry = &crate::state(env).objc.objects[&receiver];
        (
            entry.props.get("name").copied().unwrap_or(0),
            entry.props.get("reason").copied().unwrap_or(0),
        )
    } else {
        (0, 0)
    };
    let name = nsstring_or_cstring(env, name).unwrap_or_else(|| "NSException".to_string());
    let reason = nsstring_or_cstring(env, reason).unwrap_or_default();
    log_warn!("[objc] guest raised {name}: {reason} (no unwinder; returning to the caller)");
    regs.set_ret_int(0);
}

/// `-[NSException name]` / `-reason` / `-userInfo`.
fn hm_nsexception_property(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    sel: &str,
) {
    let key = sel.trim_end_matches(':');
    let value = crate::state(env)
        .objc
        .objects
        .get(&receiver)
        .and_then(|entry| entry.props.get(key).copied())
        .unwrap_or(0);
    regs.set_ret_int(value);
}

fn hm_nsobject_is_equal(_env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let other = regs.x[2];
    regs.set_ret_int((receiver == other) as u64);
}

fn hm_nsobject_hash(_env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    regs.set_ret_int(receiver);
}

fn hm_nsobject_description(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    _sel: &str,
) {
    let (cls, _) = resolve_receiver_class(env, receiver);
    let desc = format!("<{}: {:#x}>", cls, receiver);
    let ns = crate::state(env).objc.alloc_nsstring(&desc);
    regs.set_ret_int(ns);
}

fn hm_nsobject_perform_selector(
    env: &mut Environment,
    regs: &mut Regs,
    receiver: GuestUSize,
    sel: &str,
) {
    let target_sel_ptr = regs.x[2];
    let arg_obj = regs.x[3];
    let target_sel = crate::state(env).objc.sel_name(target_sel_ptr);
    if target_sel.is_empty() || receiver == 0 {
        regs.set_ret_int(0);
        return;
    }
    if sel.starts_with("performSelectorOnMainThread:") {
        let res = msg_send_1(env, receiver, &target_sel, arg_obj);
        regs.set_ret_int(res);
    } else if sel.starts_with("performSelector:withObject:afterDelay:") {
        let delay = f64::from_bits(regs.v[0][0]).max(0.0);
        // Schedule as a one-shot runloop timer so both `afterDelay: 0`
        // (e.g. UnityAppController's `startUnity:`) and `afterDelay: 1.5`
        // (splash screen transitions) execute cleanly on the runloop.
        crate::state(env)
            .foundation
            .timers
            .push(crate::foundation::RegisteredTimer {
                timer_obj: arg_obj,
                target: receiver,
                selector: target_sel,
                interval: delay,
                repeats: false,
            });
        regs.set_ret_int(0);
    } else {
        let res = msg_send_1(env, receiver, &target_sel, arg_obj);
        regs.set_ret_int(res);
    }
}

fn hm_nsobject_kvc_get(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let key_ns = regs.x[2];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    let val = crate::state(env)
        .objc
        .objects
        .get(&receiver)
        .and_then(|o| o.props.get(&key).copied())
        .unwrap_or(0);
    regs.set_ret_int(val);
}

fn hm_nsobject_kvc_set(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
    let val = regs.x[2];
    let key_ns = regs.x[3];
    let key = crate::state(env)
        .objc
        .read_nsstring(key_ns)
        .unwrap_or_default();
    if !key.is_empty() {
        if let Some(o) = crate::state(env).objc.objects.get_mut(&receiver) {
            o.props.insert(key, val);
        }
    }
    regs.set_ret_int(0);
}

fn property_has_backing_storage(
    env: &mut Environment,
    object: GuestUSize,
    offset: GuestUSize,
    slot: GuestUSize,
) -> bool {
    // Objective-C instances are allocated on the guest heap. They are
    // tracked by ObjCState rather than the Mach-O/mmap memory index.
    env.memory.is_mapped(slot, 8)
        || crate::state(env)
            .objc
            .objects
            .get(&object)
            .is_some_and(|entry| offset + 8 <= entry.allocation_size as GuestUSize)
}

pub fn s_objc_getProperty(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let offset = regs.arg_int(2) as i64;
    if obj >= 0x10000 && (0..65536).contains(&offset) {
        let slot = (obj as i64 + offset) as GuestUSize;
        if property_has_backing_storage(env, obj, offset as u64, slot) {
            let val = unsafe { guest_read_u64(slot) };
            regs.set_ret_int(val);
            return;
        }
        if let Some(val) = crate::state(env)
            .objc
            .objects
            .get(&obj)
            .and_then(|o| o.props.get(&format!("ivar_{offset}")).copied())
        {
            regs.set_ret_int(val);
            return;
        }
    }
    regs.set_ret_int(0);
}

pub fn s_objc_setProperty(env: &mut Environment, regs: &mut Regs) {
    // void objc_setProperty(id self, SEL _cmd, ptrdiff_t offset, id newValue, BOOL atomic, signed char shouldCopy)
    let obj = regs.arg_int(0);
    let offset = regs.arg_int(2) as i64;
    let new_val = regs.arg_int(3);
    if obj >= 0x10000 && (0..65536).contains(&offset) {
        let slot = (obj as i64 + offset) as GuestUSize;
        if property_has_backing_storage(env, obj, offset as u64, slot) {
            unsafe { guest_write_u64(slot, new_val) };
        }
        if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
            o.props.insert(format!("ivar_{offset}"), new_val);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_objc_setProperty_specialized(env: &mut Environment, regs: &mut Regs) {
    // void objc_setProperty_nonatomic(id self, SEL _cmd, id newValue, ptrdiff_t offset)
    let obj = regs.arg_int(0);
    let new_val = regs.arg_int(2);
    let offset = regs.arg_int(3) as i64;
    if obj >= 0x10000 && (0..65536).contains(&offset) {
        let slot = (obj as i64 + offset) as GuestUSize;
        if property_has_backing_storage(env, obj, offset as u64, slot) {
            unsafe { guest_write_u64(slot, new_val) };
        }
        if let Some(o) = crate::state(env).objc.objects.get_mut(&obj) {
            o.props.insert(format!("ivar_{offset}"), new_val);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_objc_copyStruct(env: &mut Environment, regs: &mut Regs) {
    // void objc_copyStruct(void *dest, const void *src, ptrdiff_t size, BOOL atomic, BOOL hasStrong)
    let dst = regs.arg_int(0);
    let src = regs.arg_int(1);
    let size = (regs.arg_int(2) as usize).min(65536);
    if dst >= 0x10000
        && src >= 0x10000
        && size > 0
        && env.memory.is_mapped(dst, size as GuestUSize)
        && env.memory.is_mapped(src, size as GuestUSize)
    {
        unsafe {
            let bytes = crate::guest_read(src, size);
            crate::guest_write(dst, &bytes);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_objc_getProtocol(env: &mut Environment, regs: &mut Regs) {
    let name_ptr = regs.arg_int(0);
    let name = unsafe { guest_string(name_ptr) }.unwrap_or_else(|| "NSObject".to_string());
    let cls = crate::state(env).objc.ensure_class(&name, Some("NSObject"));
    regs.set_ret_int(cls);
}

pub fn s_objc_copyListEmpty(_env: &mut Environment, regs: &mut Regs) {
    let out_count = regs.arg_int(1);
    if out_count != 0 {
        unsafe { crate::guest_write_u32(out_count, 0) };
    }
    regs.set_ret_int(0);
}

pub fn s_object_getIndexedIvars(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    regs.set_ret_int(if obj != 0 { obj + 64 } else { 0 });
}

pub fn s_object_setClass(env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    let cls = regs.arg_int(1);
    if obj != 0 && cls != 0 {
        unsafe { guest_write_u64(obj, cls) };
        if let Some((cls_name, _)) = crate::state(env).objc.ptr_to_class.get(&cls).cloned() {
            if let Some(entry) = crate::state(env).objc.objects.get_mut(&obj) {
                entry.class_name = cls_name;
            }
        }
    }
    regs.set_ret_int(cls);
}

fn s_imp_block_trampoline(env: &mut Environment, regs: &mut Regs) {
    let Some(sym) = env.current_dispatch_symbol().map(str::to_string) else {
        regs.set_ret_int(0);
        return;
    };
    let clean = sym.strip_prefix('_').unwrap_or(&sym);
    let block_ptr = crate::state(env)
        .objc
        .imp_blocks
        .get(clean)
        .copied()
        .unwrap_or(0);
    if block_ptr < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    let invoke_fn = unsafe { guest_read_u64(block_ptr + 16) };
    if invoke_fn < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    // ObjC IMP receives (self, _cmd, arg0, arg1, arg2, arg3, arg4, arg5);
    // Block invoke receives (block, self, arg0, arg1, arg2, arg3, arg4, arg5).
    let self_obj = regs.x[0];
    let arg0 = regs.x[2];
    let arg1 = regs.x[3];
    let arg2 = regs.x[4];
    let arg3 = regs.x[5];
    let arg4 = regs.x[6];
    let arg5 = regs.x[7];
    regs.x[0] = block_ptr;
    regs.x[1] = self_obj;
    regs.x[2] = arg0;
    regs.x[3] = arg1;
    regs.x[4] = arg2;
    regs.x[5] = arg3;
    regs.x[6] = arg4;
    regs.x[7] = arg5;
    let stack_top = env.threads.current_stack_top();
    // A GuestStop from this nested invoke must not unwind through the
    // msgSend fast path; the caller sees whatever the callee left in x0.
    let _ = abi::call_guest_function(env, invoke_fn, regs, &[], stack_top);
}

pub fn s_imp_implementationWithBlock(env: &mut Environment, regs: &mut Regs) {
    let block_ptr = regs.arg_int(0);
    if block_ptr < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    let sym = format!("__imp_block_{block_ptr:#x}");
    crate::state(env)
        .objc
        .imp_blocks
        .insert(sym.clone(), block_ptr);
    let idx = env.dyld.register(&sym, s_imp_block_trampoline);
    let imp_addr = env.host_stub_for_index(idx).unwrap_or(0);
    if imp_addr != 0 {
        crate::state(env)
            .objc
            .imp_addr_to_block
            .insert(imp_addr, block_ptr);
    }
    regs.set_ret_int(imp_addr);
}

pub fn s_imp_getBlock(env: &mut Environment, regs: &mut Regs) {
    let imp_addr = regs.arg_int(0);
    let block_ptr = crate::state(env)
        .objc
        .imp_addr_to_block
        .get(&imp_addr)
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(block_ptr);
}

pub fn s_imp_removeBlock(env: &mut Environment, regs: &mut Regs) {
    let imp_addr = regs.arg_int(0);
    let removed = crate::state(env)
        .objc
        .imp_addr_to_block
        .remove(&imp_addr)
        .is_some();
    regs.set_ret_int(removed as u64);
}

pub fn register(tables: &mut Vec<(&'static str, HostFn)>) {
    let entries: &[(&'static str, HostFn)] = &[
        ("objc_msgSend", s_objc_msgSend),
        ("objc_msgSend_stret", s_objc_msgSend),
        ("objc_msgSendSuper", s_objc_msgSendSuper),
        ("objc_msgSendSuper2", s_objc_msgSendSuper2),
        ("objc_msgSendSuper2_stret", s_objc_msgSendSuper2),
        ("sel_registerName", s_sel_registerName),
        ("sel_getUid", s_sel_registerName),
        ("sel_getName", s_sel_getName),
        ("sel_isEqual", s_sel_isEqual),
        ("objc_getClass", s_objc_getClass),
        ("objc_lookUpClass", s_objc_getClass),
        ("objc_getRequiredClass", s_objc_getClass),
        ("objc_getMetaClass", s_objc_getMetaClass),
        ("objc_getProtocol", s_objc_getProtocol),
        ("objc_allocateClassPair", s_objc_allocateClassPair),
        ("objc_registerClassPair", s_objc_registerClassPair),
        ("objc_disposeClassPair", s_objc_registerClassPair),
        ("class_addMethod", s_class_addMethod),
        ("class_replaceMethod", s_class_replaceMethod),
        ("class_addIvar", s_class_respondsToSelector),
        ("class_addProtocol", s_class_respondsToSelector),
        ("class_addProperty", s_class_respondsToSelector),
        ("class_conformsToProtocol", s_class_conformsToProtocol),
        ("class_isMetaClass", s_objc_destroyWeak),
        ("class_getName", s_class_getName),
        ("class_getSuperclass", s_class_getSuperclass),
        ("class_getInstanceSize", s_class_getInstanceSize),
        ("class_respondsToSelector", s_class_respondsToSelector),
        ("class_createInstance", s_class_createInstance),
        ("class_getInstanceMethod", s_class_getInstanceMethod),
        ("class_getClassMethod", s_class_getClassMethod),
        ("class_getInstanceVariable", s_objc_destroyWeak),
        ("class_getClassVariable", s_objc_destroyWeak),
        ("class_getProperty", s_objc_destroyWeak),
        (
            "class_getMethodImplementation",
            s_class_getMethodImplementation,
        ),
        (
            "class_getMethodImplementation_stret",
            s_class_getMethodImplementation,
        ),
        ("class_copyMethodList", s_objc_copyListEmpty),
        ("class_copyPropertyList", s_objc_copyListEmpty),
        ("class_copyIvarList", s_objc_copyListEmpty),
        ("class_copyProtocolList", s_objc_copyListEmpty),
        ("objc_copyClassList", s_objc_copyListEmpty),
        ("objc_getClassList", s_objc_destroyWeak),
        (
            "method_exchangeImplementations",
            s_method_exchangeImplementations,
        ),
        ("method_getImplementation", s_method_getImplementation),
        ("method_setImplementation", s_method_setImplementation),
        ("method_getName", s_method_getName),
        ("method_getTypeEncoding", s_method_getTypeEncoding),
        ("property_getName", s_class_getName),
        ("property_getAttributes", s_class_getName),
        ("protocol_getName", s_protocol_getName),
        ("protocol_conformsToProtocol", s_protocol_conformsToProtocol),
        ("ivar_getName", s_class_getName),
        ("ivar_getTypeEncoding", s_class_getName),
        ("object_getClass", s_object_getClass),
        ("object_setClass", s_object_setClass),
        ("object_getClassName", s_object_getClassName),
        ("object_getIndexedIvars", s_object_getIndexedIvars),
        ("object_getIvar", s_objc_destroyWeak),
        ("object_setIvar", s_objc_destroyWeak),
        ("objc_alloc", s_objc_alloc),
        ("objc_allocWithZone", s_objc_alloc),
        ("objc_alloc_init", s_objc_alloc_init),
        ("objc_opt_new", s_objc_opt_new),
        ("objc_opt_self", s_objc_opt_self),
        ("objc_opt_class", s_objc_opt_class),
        ("objc_opt_isKindOfClass", s_objc_opt_isKindOfClass),
        ("objc_opt_respondsToSelector", s_objc_opt_respondsToSelector),
        ("objc_retain", s_objc_retain),
        ("objc_release", s_objc_release),
        ("objc_autorelease", s_objc_autorelease),
        ("objc_autoreleaseReturnValue", s_objc_autorelease),
        ("objc_retainAutoreleasedReturnValue", s_objc_retain),
        (
            "objc_unsafeClaimAutoreleasedReturnValue",
            s_objc_autorelease,
        ),
        ("objc_retainAutorelease", s_objc_retain),
        ("objc_retainAutoreleaseReturnValue", s_objc_retain),
        ("objc_retainBlock", s_objc_retain),
        ("objc_storeStrong", s_objc_storeStrong),
        ("objc_storeWeak", s_objc_storeWeak),
        ("objc_initWeak", s_objc_storeWeak),
        ("objc_loadWeakRetained", s_objc_loadWeakRetained),
        ("objc_loadWeak", s_objc_loadWeakRetained),
        ("objc_destroyWeak", s_objc_destroyWeak),
        ("objc_copyWeak", s_objc_copyWeak),
        ("objc_moveWeak", s_objc_moveWeak),
        ("objc_autoreleasePoolPush", s_objc_autoreleasePoolPush),
        ("objc_autoreleasePoolPop", s_objc_autoreleasePoolPop),
        ("objc_sync_enter", s_objc_sync_enter),
        ("objc_sync_exit", s_objc_sync_exit),
        ("objc_setAssociatedObject", s_objc_setAssociatedObject),
        ("objc_getAssociatedObject", s_objc_getAssociatedObject),
        (
            "objc_removeAssociatedObjects",
            s_objc_removeAssociatedObjects,
        ),
        ("objc_enumerationMutation", s_objc_enumerationMutation),
        ("objc_exception_throw", s_objc_destroyWeak),
        ("objc_begin_catch", s_objc_opt_self),
        ("objc_end_catch", s_objc_destroyWeak),
        ("objc_terminate", s_objc_destroyWeak),
        ("objc_setProperty", s_objc_setProperty),
        ("objc_setProperty_nonatomic", s_objc_setProperty_specialized),
        (
            "objc_setProperty_nonatomic_copy",
            s_objc_setProperty_specialized,
        ),
        ("objc_setProperty_atomic", s_objc_setProperty_specialized),
        (
            "objc_setProperty_atomic_copy",
            s_objc_setProperty_specialized,
        ),
        ("objc_getProperty", s_objc_getProperty),
        ("objc_copyStruct", s_objc_copyStruct),
        ("imp_implementationWithBlock", s_imp_implementationWithBlock),
        ("imp_getBlock", s_imp_getBlock),
        ("imp_removeBlock", s_imp_removeBlock),
        ("objc_constructInstance", s_class_createInstance),
        ("objc_destructInstance", s_objc_opt_self),
        ("objc_setUncaughtExceptionHandler", s_objc_destroyWeak),
        ("objc_exception_rethrow", s_objc_destroyWeak),
        ("objc_objc_sync_enter", s_objc_sync_enter),
        ("objc_objc_sync_exit", s_objc_sync_exit),
        ("ivar_getOffset", s_ivar_getOffset),
        ("NSStringFromClass", s_NSStringFromClass),
        ("NSClassFromString", s_NSClassFromString),
        ("NSStringFromSelector", s_NSStringFromSelector),
        ("NSSelectorFromString", s_NSSelectorFromString),
        ("NSProtocolFromString", s_NSClassFromString),
        ("NSStringFromProtocol", s_NSStringFromClass),
    ];
    tables.extend_from_slice(entries);
}

pub fn init(env: &mut Environment) {
    env.on_image_loaded = Some(on_image_loaded);
    env.on_resolve_hle_variable = Some(resolve_dynamic_hle_variable);

    // Register base NSObject class & methods, plus exported OBJC_CLASS_$_* symbols.
    let objc = &mut crate::state(env).objc;
    let nsobj_cls = objc.ensure_class("NSObject", None);
    let nsobj_meta = objc.classes.get("NSObject").unwrap().metaclass_ptr;
    objc.add_class_method("NSObject", "alloc", MethodImp::Host(hm_nsobject_alloc));
    objc.add_class_method(
        "NSObject",
        "allocWithZone:",
        MethodImp::Host(hm_nsobject_alloc),
    );
    objc.add_class_method("NSObject", "new", MethodImp::Host(hm_nsobject_new));
    objc.add_class_method("NSObject", "class", MethodImp::Host(hm_nsobject_self));
    objc.add_class_method("NSObject", "self", MethodImp::Host(hm_nsobject_self));
    // NSNotificationCenter: selector-based observation + posting. Engine
    // boot gates (Unity, Cocos, ad/analytics SDKs) commonly wait on
    // UIApplication lifecycle *notifications*, not delegate callbacks.
    objc.add_class_method(
        "NSNotificationCenter",
        "defaultCenter",
        MethodImp::Host(hm_notif_default_center),
    );
    for sel in [
        "addObserver:selector:name:object:",
        "addObserverForName:object:queue:usingBlock:",
        "removeObserver:",
        "removeObserver:name:object:",
        "postNotificationName:object:",
        "postNotificationName:object:userInfo:",
        "postNotification:",
    ] {
        let imp = if sel.starts_with("addObserverForName") {
            hm_notif_add_observer_block as HostMethod
        } else if sel.starts_with("addObserver") {
            hm_notif_add_observer as HostMethod
        } else if sel.starts_with("removeObserver") {
            hm_notif_remove_observer as HostMethod
        } else {
            hm_notif_post as HostMethod
        };
        objc.add_instance_method("NSNotificationCenter", sel, MethodImp::Host(imp));
    }
    for (sel, imp) in [
        ("name", hm_notif_name as HostMethod),
        ("object", hm_notif_object as HostMethod),
        ("userInfo", hm_notif_user_info as HostMethod),
        ("description", hm_notif_description as HostMethod),
    ] {
        objc.add_instance_method("NSNotification", sel, MethodImp::Host(imp));
    }
    objc.add_instance_method("NSObject", "init", MethodImp::Host(hm_nsobject_init));
    objc.add_instance_method("NSObject", "self", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method("NSObject", "class", MethodImp::Host(hm_nsobject_class));
    objc.add_instance_method(
        "NSObject",
        "isKindOfClass:",
        MethodImp::Host(hm_nsobject_is_kind_of_class),
    );
    objc.add_instance_method("NSObject", "retain", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method("NSObject", "release", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method("NSObject", "autorelease", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method("NSObject", "copy", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method("NSObject", "mutableCopy", MethodImp::Host(hm_nsobject_self));
    objc.add_instance_method(
        "NSObject",
        "respondsToSelector:",
        MethodImp::Host(hm_nsobject_responds_to_selector),
    );
    objc.add_instance_method(
        "NSObject",
        "conformsToProtocol:",
        MethodImp::Host(hm_nsobject_conforms_to_protocol),
    );
    objc.add_class_method(
        "NSObject",
        "conformsToProtocol:",
        MethodImp::Host(hm_nsobject_conforms_to_protocol),
    );
    // NSException: the HLE cannot unwind, so a raise is reported once and
    // returns; exception objects still carry name/reason/userInfo.
    for sel in ["raise:format:", "raise:format:arguments:"] {
        let imp = if sel.ends_with("arguments:") {
            MethodImp::Host(hm_nsexception_raise_format_arguments)
        } else {
            MethodImp::Host(hm_nsexception_raise_format)
        };
        objc.add_class_method("NSException", sel, imp);
    }
    objc.add_class_method(
        "NSException",
        "exceptionWithName:reason:userInfo:",
        MethodImp::Host(hm_nsexception_exception_with_name),
    );
    objc.add_instance_method(
        "NSException",
        "raise",
        MethodImp::Host(hm_nsexception_raise),
    );
    for sel in ["name", "reason", "userInfo"] {
        objc.add_instance_method("NSException", sel, MethodImp::Host(hm_nsexception_property));
    }
    objc.add_instance_method(
        "NSObject",
        "isEqual:",
        MethodImp::Host(hm_nsobject_is_equal),
    );
    objc.add_instance_method("NSObject", "hash", MethodImp::Host(hm_nsobject_hash));
    objc.add_instance_method(
        "NSObject",
        "description",
        MethodImp::Host(hm_nsobject_description),
    );
    for sel in [
        "performSelector:",
        "performSelector:withObject:",
        "performSelector:withObject:withObject:",
        "performSelectorOnMainThread:withObject:waitUntilDone:",
        "performSelectorOnMainThread:withObject:waitUntilDone:modes:",
        "performSelector:onThread:withObject:waitUntilDone:",
        "performSelector:onThread:withObject:waitUntilDone:modes:",
        "performSelector:withObject:afterDelay:",
        "performSelector:withObject:afterDelay:inModes:",
    ] {
        objc.add_instance_method(
            "NSObject",
            sel,
            MethodImp::Host(hm_nsobject_perform_selector),
        );
        objc.add_class_method(
            "NSObject",
            sel,
            MethodImp::Host(hm_nsobject_perform_selector),
        );
    }
    objc.add_instance_method(
        "NSObject",
        "valueForKey:",
        MethodImp::Host(hm_nsobject_kvc_get),
    );
    objc.add_instance_method(
        "NSObject",
        "valueForKeyPath:",
        MethodImp::Host(hm_nsobject_kvc_get),
    );
    objc.add_instance_method(
        "NSObject",
        "valueForUndefinedKey:",
        MethodImp::Host(hm_nsobject_kvc_get),
    );
    objc.add_instance_method(
        "NSObject",
        "setValue:forKey:",
        MethodImp::Host(hm_nsobject_kvc_set),
    );
    objc.add_instance_method(
        "NSObject",
        "setValue:forKeyPath:",
        MethodImp::Host(hm_nsobject_kvc_set),
    );
    objc.add_class_method(
        "NSObject",
        "cancelPreviousPerformRequestsWithTarget:",
        MethodImp::Host(hm_nsobject_init),
    );
    objc.add_class_method(
        "NSObject",
        "cancelPreviousPerformRequestsWithTarget:selector:object:",
        MethodImp::Host(hm_nsobject_init),
    );

    env.register_hle_variable("_OBJC_CLASS_$_NSObject", nsobj_cls);
    env.register_hle_variable("_OBJC_METACLASS_$_NSObject", nsobj_meta);
    let empty_cache = guest_malloc(32).to_bits();
    unsafe { crate::guest_zero(empty_cache, 32) };
    env.register_hle_variable("__objc_empty_cache", empty_cache);
    env.register_hle_variable("__objc_empty_vtable", empty_cache);
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use crate::state;
    use i2d64_core::memory::{PROT_READ, PROT_WRITE};

    /// Reserve a fresh two-page guest region and make it writable. The
    /// reservation never clobbers an existing host mapping (it is placed
    /// with MAP_FIXED_NOREPLACE and walks to a free stride if the hint is
    /// taken), which keeps the test safe on busy runners.
    fn scratch_region(env: &mut Environment) -> GuestUSize {
        let base = env
            .memory
            .reserve(0x2000, 0x1000, 0x2000_0000, "protocol-test")
            .expect("reserve scratch region");
        env.memory
            .protect(base, 0x2000, PROT_READ | PROT_WRITE)
            .expect("make scratch region writable");
        base
    }

    /// Plant a `protocol_t` whose `mangledName` (offset 8) is `name` in a
    /// freshly reserved region. Real protocol objects live in the image's
    /// `__objc_protolist`, so the strings they point at are in mapped guest
    /// memory — the test mirrors that.
    fn fake_protocol(env: &mut Environment, name: &str) -> GuestUSize {
        let base = scratch_region(env);
        let name_ptr = base;
        let mut text = name.as_bytes().to_vec();
        text.push(0);
        unsafe { crate::guest_write(name_ptr, &text) };
        let protocol = base + 0x1000;
        unsafe { guest_write_u64(protocol + 8, name_ptr) };
        protocol
    }

    #[test]
    fn protocol_name_reads_the_mangled_name_field() {
        let mut env = Environment::new(Default::default());
        let protocol = fake_protocol(&mut env, "FIRLibrary");
        assert_eq!(
            guest_protocol_name(&env, protocol).as_deref(),
            Some("FIRLibrary")
        );
        assert_eq!(guest_protocol_name(&env, 0), None);
    }

    #[test]
    fn conforms_to_protocol_follows_the_class_metadata() {
        let mut env = Environment::new(Default::default());
        let protocol = fake_protocol(&mut env, "FIRLibrary");
        let other = fake_protocol(&mut env, "NSCopying");

        // A guest class that lists FIRLibrary in its `class_ro_t` protocols.
        let instance = state(&mut env).objc.alloc_object("FIRExperimentController");
        {
            let record = state(&mut env)
                .objc
                .classes
                .get_mut("FIRExperimentController")
                .expect("class registered by alloc_object");
            record.protocols = vec!["FIRLibrary".to_string()];
            record.from_guest_image = true;
        }

        let mut regs = Regs::new();
        regs.x[2] = protocol;
        hm_nsobject_conforms_to_protocol(&mut env, &mut regs, instance, "conformsToProtocol:");
        assert_eq!(
            regs.x[0], 1,
            "FIRExperimentController conforms to FIRLibrary"
        );

        regs.x[2] = other;
        hm_nsobject_conforms_to_protocol(&mut env, &mut regs, instance, "conformsToProtocol:");
        assert_eq!(regs.x[0], 0, "FIRLibrary does not imply NSCopying");

        // HLE-synthesised classes expose no metadata: stay permissive so
        // framework precondition checks do not raise spurious exceptions.
        let nsstring = state(&mut env).objc.alloc_object("NSString");
        regs.x[2] = other;
        hm_nsobject_conforms_to_protocol(&mut env, &mut regs, nsstring, "conformsToProtocol:");
        assert_eq!(regs.x[0], 1);
    }

    #[test]
    fn class_conforms_to_protocol_reports_for_class_objects() {
        let mut env = Environment::new(Default::default());
        let protocol = fake_protocol(&mut env, "FIRLibrary");
        let cls_ptr = state(&mut env)
            .objc
            .ensure_class("FIRExperimentController2", Some("NSObject"));
        {
            let record = state(&mut env)
                .objc
                .classes
                .get_mut("FIRExperimentController2")
                .expect("class registered");
            record.protocols = vec!["FIRLibrary".to_string()];
            record.from_guest_image = true;
        }
        let mut regs = Regs::new();
        regs.x[0] = cls_ptr;
        regs.x[1] = protocol;
        s_class_conformsToProtocol(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
    }
}

#[cfg(test)]
mod notif_tests {
    use super::*;
    use i2d64_core::settings::Settings;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Per-test counters: the module statics are process-wide and the tests
    // run in parallel threads.
    static PINGED_A: AtomicU32 = AtomicU32::new(0);
    static SEEN_NAME_A: AtomicU32 = AtomicU32::new(0);
    static PINGED_B: AtomicU32 = AtomicU32::new(0);

    fn ping_into(
        counter: &AtomicU32,
        seen: Option<&AtomicU32>,
        env: &mut Environment,
        regs: &Regs,
    ) {
        let note = regs.x[2];
        let name = crate::state(env)
            .objc
            .notif_data
            .get(&note)
            .map(|d| d.name_text.clone())
            .unwrap_or_default();
        if name == "UIApplicationDidBecomeActiveNotification" {
            if let Some(s) = seen {
                s.store(1, Ordering::SeqCst);
            }
        }
        counter.fetch_add(1, Ordering::SeqCst);
    }

    fn hm_test_ping_a(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
        ping_into(&PINGED_A, Some(&SEEN_NAME_A), env, regs);
        let _ = receiver;
        regs.set_ret_int(0);
    }

    fn hm_test_ping_b(env: &mut Environment, regs: &mut Regs, receiver: GuestUSize, _sel: &str) {
        ping_into(&PINGED_B, None, env, regs);
        let _ = receiver;
        regs.set_ret_int(0);
    }

    #[test]
    fn lifecycle_notification_reaches_selector_observer() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);

        PINGED_A.store(0, Ordering::SeqCst);
        SEEN_NAME_A.store(0, Ordering::SeqCst);

        // Observer target with a host "ping:" method.
        crate::state(&mut env).objc.add_instance_method(
            "TestTarget",
            "ping:",
            MethodImp::Host(hm_test_ping_a),
        );
        let target = crate::state(&mut env).objc.alloc_object("TestTarget");

        // addObserver:selector:name:object: through the real handler.
        let sel_ptr = crate::state(&mut env).objc.intern_sel("ping:");
        let name = crate::state(&mut env)
            .objc
            .alloc_nsstring("UIApplicationDidBecomeActiveNotification");
        let mut regs = Regs::new();
        regs.x[2] = target;
        regs.x[3] = sel_ptr;
        regs.x[4] = name;
        regs.x[5] = 0;
        hm_notif_add_observer(&mut env, &mut regs, 0, "");
        assert_eq!(crate::state(&mut env).objc.notif_observers.len(), 1);

        // A different notification must NOT reach this observer.
        post_local_notification(
            &mut env,
            "UIApplicationDidEnterBackgroundNotification",
            0,
            0,
        );
        assert_eq!(PINGED_A.load(Ordering::SeqCst), 0);

        // The observed notification must.
        post_local_notification(&mut env, "UIApplicationDidBecomeActiveNotification", 0, 0);
        assert_eq!(PINGED_A.load(Ordering::SeqCst), 1);
        assert_eq!(SEEN_NAME_A.load(Ordering::SeqCst), 1);

        // removeObserver: clears it.
        let mut regs = Regs::new();
        regs.x[2] = target;
        hm_notif_remove_observer(&mut env, &mut regs, 0, "removeObserver:");
        post_local_notification(&mut env, "UIApplicationDidBecomeActiveNotification", 0, 0);
        assert_eq!(PINGED_A.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn default_center_singleton_and_post_via_handler() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);

        let mut regs = Regs::new();
        hm_notif_default_center(&mut env, &mut regs, 0, "defaultCenter");
        let center_a = regs.x[0];
        assert!(center_a != 0);
        let mut regs = Regs::new();
        hm_notif_default_center(&mut env, &mut regs, 0, "defaultCenter");
        assert_eq!(regs.x[0], center_a);

        // postNotificationName:object: through the handler drives observers.
        PINGED_B.store(0, Ordering::SeqCst);
        crate::state(&mut env).objc.add_instance_method(
            "TestTarget",
            "ping:",
            MethodImp::Host(hm_test_ping_b),
        );
        let target = crate::state(&mut env).objc.alloc_object("TestTarget");
        let sel_ptr = crate::state(&mut env).objc.intern_sel("ping:");
        let mut regs = Regs::new();
        regs.x[2] = target;
        regs.x[3] = sel_ptr;
        regs.x[4] = 0;
        regs.x[5] = 0;
        hm_notif_add_observer(&mut env, &mut regs, 0, "");

        let name = crate::state(&mut env)
            .objc
            .alloc_nsstring("UIApplicationDidBecomeActiveNotification");
        let mut regs = Regs::new();
        regs.x[2] = name;
        regs.x[3] = 0;
        regs.x[4] = 0;
        hm_notif_post(
            &mut env,
            &mut regs,
            center_a,
            "postNotificationName:object:",
        );
        assert_eq!(PINGED_B.load(Ordering::SeqCst), 1);
    }
}
