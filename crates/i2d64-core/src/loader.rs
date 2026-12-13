/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Mach-O loading: mapping segments at their preferred addresses
//! (with a slide when busy), applying fixups, resolving binds against
//! guest dylibs and the HLE registry, patching `svc`/`mrs` sites, and
//! running initializers + the entry point.
//!
//! Dependencies are loaded recursively first (depth-first, like
//! dyld). A dependency found in the app bundle is loaded as a real
//! Mach-O; a system library is satisfied by HLE; anything else is a
//! hard error naming the missing library. Lazy binds are resolved
//! eagerly through the same stubs (semantically identical for every
//! call the guest makes; see LIMITATIONS.md).

use crate::abi::{self, GuestCallBuilder, Regs};
use crate::dyld::{is_hle_library, lookup_symbol};
use crate::env::{Environment, GuestStop, RunOutcome};
use crate::fixups::{
    apply_bind, apply_bind_with_slide, apply_chained, apply_rebase, parse_chained_fixups,
    BindResolver, ChainedImport, FixupError, ImportResolver, MemoryAccess,
};
use crate::macho::{
    export_trie_lookup, MachO, MachOError, S_INIT_FUNC_OFFSETS, S_LAZY_SYMBOL_POINTERS,
    S_MOD_INIT_FUNC_POINTERS, S_NON_LAZY_SYMBOL_POINTERS, S_THREAD_LOCAL_REGULAR,
    S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL,
};
use crate::mem::{align_up, GuestUSize};
use crate::memory::{MemError, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::patcher::{encode_patch_branch, scan_sites, PatchKind, TrampolinePool, PATCH_INDEX_TAG};
use i2d64_log::{log_dbg, log_info, log_warn};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibKind {
    /// Loaded guest image (index into `env.images` at resolve time;
    /// filled in after the dependency load returns).
    Guest(usize),
    /// Provided by the HLE layer.
    Hle,
    /// Weak library that was not found anywhere.
    MissingWeak,
}

#[derive(Debug)]
pub struct LoadedImage {
    pub name: String,
    pub install_name: String,
    pub path: String,
    pub preferred_base: GuestUSize,
    pub runtime_base: GuestUSize,
    pub slide: i64,
    pub size: GuestUSize,
    /// Runtime vmaddr per Mach-O segment index (for fixups).
    pub segments_runtime: Vec<GuestUSize>,
    pub macho: MachO,
    /// Runtime entry address, if the image has one.
    pub entry_point: Option<GuestUSize>,
    /// `__mod_init_func` pointers (runtime addresses), in order.
    pub init_functions: Vec<GuestUSize>,
    pub is_main: bool,
    /// Kind per `LC_LOAD_DYLIB` ordinal (index = ordinal - 1).
    pub lib_kinds: Vec<LibKind>,
    /// Exported symbols of this image (name -> runtime address).
    pub exports: HashMap<String, GuestUSize>,
    pub tls_offset: GuestUSize,
    pub tls_size: GuestUSize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    MachO(String),
    Io(String),
    Mem(String),
    Fixup(String),
    /// A required dylib was neither in the bundle nor in HLE.
    MissingDylib {
        name: String,
        required_by: String,
    },
    /// FairPlay-encrypted executable (cryptid != 0).
    Encrypted,
    /// Swift app: clear unsupported message.
    Swift(String),
    UnsupportedArch(String),
    /// A patch site is more than 128MB from the trampoline pool.
    PatchOutOfRange(GuestUSize),
    /// Guest execution is not possible on this host.
    CannotExecute(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::MachO(e) => write!(f, "Mach-O error: {e}"),
            LoadError::Io(e) => write!(f, "I/O error: {e}"),
            LoadError::Mem(e) => write!(f, "memory error: {e}"),
            LoadError::Fixup(e) => write!(f, "fixup error: {e}"),
            LoadError::MissingDylib { name, required_by } => write!(
                f,
                "missing dynamic library {name} (required by {required_by}); \
                 it is not in the app bundle and i2D64 does not provide it in HLE"
            ),
            LoadError::Encrypted => {
                write!(f, "this app is encrypted and needs a decrypted IPA")
            }
            LoadError::Swift(msg) => write!(f, "{msg}"),
            LoadError::UnsupportedArch(msg) => write!(f, "{msg}"),
            LoadError::PatchOutOfRange(addr) => write!(
                f,
                "patch site at {addr:#x} is out of branch range of the trampoline pool"
            ),
            LoadError::CannotExecute(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LoadError {}

impl From<MachOError> for LoadError {
    fn from(e: MachOError) -> LoadError {
        LoadError::MachO(e.to_string())
    }
}

impl From<FixupError> for LoadError {
    fn from(e: FixupError) -> LoadError {
        LoadError::Fixup(e.to_string())
    }
}

impl From<MemError> for LoadError {
    fn from(e: MemError) -> LoadError {
        LoadError::Mem(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct LoadOptions {
    /// Rewrite `svc`/`mrs` sites into host trampolines (always true
    /// for execution; false only for inspection-style loads).
    pub patch_code: bool,
    /// .app bundle directory (for @executable_path and Frameworks).
    pub app_bundle: Option<PathBuf>,
}

impl Default for LoadOptions {
    fn default() -> LoadOptions {
        LoadOptions {
            patch_code: true,
            app_bundle: None,
        }
    }
}

/// Pick the arm64 slice out of fat/thin `data`. Returns
/// `(offset, size)` of the slice within `data`.
pub fn select_arm64_slice(data: &[u8]) -> Result<(usize, usize), LoadError> {
    let slices =
        crate::macho::parse_fat_slices(data).map_err(|e| LoadError::MachO(e.to_string()))?;
    match slices.iter().find(|s| s.is_arm64()) {
        Some(slice) => Ok((slice.offset as usize, slice.size as usize)),
        None => {
            let badge = crate::macho::ArchReport { slices }.badge();
            Err(LoadError::UnsupportedArch(format!(
                "no arm64 slice in this Mach-O (found: {badge}); \
                 32-bit (armv7) apps cannot run in this build"
            )))
        }
    }
}

/// Memory access over real mapped guest memory (loader use).
struct MappedAccess;

impl MemoryAccess for MappedAccess {
    fn read_u64(&mut self, addr: GuestUSize) -> Result<u64, FixupError> {
        // SAFETY: fixup locations are inside segments this loader
        // just mapped; the Mach-O was bounds-checked during parsing.
        Ok(unsafe { (addr as *const u64).read_unaligned() })
    }
    fn write_u64(&mut self, addr: GuestUSize, value: u64) -> Result<(), FixupError> {
        // SAFETY: same contract as read_u64; segments are mapped
        // writable during loading.
        unsafe { (addr as *mut u64).write_unaligned(value) };
        Ok(())
    }
    fn read_u32(&mut self, addr: GuestUSize) -> Result<u32, FixupError> {
        // SAFETY: same contract as read_u64.
        Ok(unsafe { (addr as *const u32).read_unaligned() })
    }
    fn write_u32(&mut self, addr: GuestUSize, value: u32) -> Result<(), FixupError> {
        // SAFETY: same contract as write_u64.
        unsafe { (addr as *mut u32).write_unaligned(value) };
        Ok(())
    }
}

/// Host function used for eagerly-resolved missing lazy/weak symbols.
/// The symbol name is recovered from the registry entry name.
fn missing_symbol_host_fn(env: &mut Environment, regs: &mut Regs) {
    let index = env.current_dispatch_index;
    let name = env
        .dyld
        .name_of(index)
        .map(|n| n.trim_start_matches('\0').to_string())
        .unwrap_or_else(|| "<missing symbol>".to_string());
    env.unimplemented(&name, regs);
}

struct LoaderResolver<'a> {
    env: &'a mut Environment,
    image_index: usize,
    weak_stream: bool,
}

impl LoaderResolver<'_> {
    fn resolve_symbol(
        &mut self,
        lib_ordinal: i64,
        symbol: &str,
        _weak: bool,
    ) -> Result<GuestUSize, FixupError> {
        // Guest-defined symbol in the target library (or flat fallback)?
        if let Some(addr) = self.guest_lookup(lib_ordinal, symbol) {
            return Ok(addr);
        }
        // Explicitly registered HLE data symbol (variable address, not a code stub)?
        if let Some(addr) = lookup_symbol(&self.env.hle_variables, symbol).copied() {
            return Ok(addr);
        }
        // HLE function registry — must be checked BEFORE dynamic variable
        // synthesis so functions starting with NS/UI/AV/etc. (such as
        // `NSSetUncaughtExceptionHandler`) resolve to executable host stubs.
        if let Some(stub) = self.env.host_stub_for_symbol(symbol) {
            return Ok(stub);
        }
        // Symbol-family resolver: the HLE layer can map whole families of
        // mangled names (every `std::string` operator+ overload, for
        // example) onto one real implementation before anything becomes a
        // dead return-0 stub.
        if let Some(hook) = self.env.on_missing_symbol_fn {
            if let Some(handler) = hook(symbol) {
                let index = self.env.dyld.register(symbol, handler);
                if let Some(stub) = self.env.host_stub_for_index(index) {
                    return Ok(stub);
                }
            }
        }
        // Dynamic HLE data symbols (_OBJC_CLASS_$_*, _OBJC_METACLASS_$_*,
        // _OBJC_IVAR_$_*, C++ vtables/typeinfo, and constant NSString keys).
        if let Some(hook) = self.env.on_resolve_hle_variable {
            if let Some(addr) = hook(self.env, symbol) {
                return Ok(addr);
            }
        }
        // Route any remaining unresolved symbol through the missing-symbol
        // handler stub so loading never aborts on an unimplemented import
        // and the exact symbol + caller are reported if called at runtime.
        let stub_name = format!("\0missing:{symbol}");
        let index = self.env.dyld.register(&stub_name, missing_symbol_host_fn);
        if let Some(stub) = self.env.host_stub_for_index(index) {
            return Ok(stub);
        }
        Err(FixupError::UnresolvedSymbol(symbol.to_string()))
    }

    fn guest_lookup(&self, lib_ordinal: i64, symbol: &str) -> Option<GuestUSize> {
        if lib_ordinal > 0 {
            let image = self.env.images.get(self.image_index)?;
            if let Some(LibKind::Guest(idx)) = image.lib_kinds.get((lib_ordinal - 1) as usize) {
                if let Some(target) = self.env.images.get(*idx) {
                    if let Some(&addr) = lookup_symbol(&target.exports, symbol) {
                        return Some(addr);
                    }
                }
            }
            lookup_symbol(&self.env.defined_symbols, symbol).copied()
        } else if lib_ordinal == 0 {
            let image = self.env.images.get(self.image_index)?;
            lookup_symbol(&image.exports, symbol)
                .copied()
                .or_else(|| lookup_symbol(&self.env.defined_symbols, symbol).copied())
        } else {
            // Flat namespace (-1, -2, ...): any loaded image, then
            // the flat defined-symbol table.
            lookup_symbol(&self.env.defined_symbols, symbol).copied()
        }
    }
}

impl BindResolver for LoaderResolver<'_> {
    fn resolve(
        &mut self,
        lib_ordinal: i64,
        symbol: &str,
        _addend: i64,
        _bind_type: u8,
    ) -> Result<u64, FixupError> {
        self.resolve_symbol(lib_ordinal, symbol, self.weak_stream)
            .map(|a| a)
    }
}

impl ImportResolver for LoaderResolver<'_> {
    fn resolve_import(&mut self, import: &ChainedImport) -> Result<u64, FixupError> {
        self.resolve_symbol(import.lib_ordinal, &import.name, import.weak)
            .map(|a| a)
    }
}

/// Load the main executable at `path` from in-memory Mach-O `data`
/// (fat or thin; the arm64 slice is selected). Returns the main
/// image's index in `env.images`.
pub fn load_main(
    env: &mut Environment,
    path: &Path,
    data: &[u8],
    opts: &LoadOptions,
) -> Result<usize, LoadError> {
    let (off, size) = select_arm64_slice(data)?;
    let slice = data
        .get(off..off + size)
        .ok_or_else(|| LoadError::MachO("slice out of range".to_string()))?;
    load_image(env, path, slice, opts, true)
}

/// Load a secondary dynamic library or framework at `path` (e.g. via
/// `dlopen` or `[NSBundle load]`) without replacing `env.main_macho`.
pub fn load_dylib(
    env: &mut Environment,
    path: &Path,
    data: &[u8],
    opts: &LoadOptions,
) -> Result<usize, LoadError> {
    let (off, size) = select_arm64_slice(data)?;
    let slice = data
        .get(off..off + size)
        .ok_or_else(|| LoadError::MachO("slice out of range".to_string()))?;
    load_image(env, path, slice, opts, false)
}

fn load_image(
    env: &mut Environment,
    path: &Path,
    data: &[u8],
    opts: &LoadOptions,
    is_main: bool,
) -> Result<usize, LoadError> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if env.loaded_paths.contains(&canonical) {
        if let Some((idx, _)) = env
            .images
            .iter()
            .enumerate()
            .find(|(_, img)| img.path == canonical.to_string_lossy())
        {
            return Ok(idx);
        }
    }

    let macho = MachO::parse(data)?;
    if macho.cputype != crate::macho::CPU_TYPE_ARM64 {
        return Err(LoadError::UnsupportedArch(format!(
            "expected an arm64 Mach-O, found {}",
            crate::macho::arch_name(macho.cputype, macho.cpusubtype)
        )));
    }
    if macho.encryption.is_encrypted() {
        return Err(LoadError::Encrypted);
    }
    if macho.looks_like_swift(data) && !env.settings.auto_stub {
        log_warn!(
            "Swift sections detected in {:?}; continuing with HLE runtime stubs",
            path
        );
    }

    let image_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());

    // --- dependencies first -------------------------------------------
    let bundle_dir: Option<PathBuf> = opts
        .app_bundle
        .clone()
        .or_else(|| path.parent().map(|p| p.to_path_buf()));
    let mut lib_kinds: Vec<LibKind> = Vec::with_capacity(macho.dylibs.len());
    for dylib in &macho.dylibs {
        if dylib.name.contains("libswift") {
            log_info!("routing Swift runtime library {} to HLE", dylib.name);
            lib_kinds.push(LibKind::Hle);
            continue;
        }
        match resolve_dependency(env, &macho, dylib, path, bundle_dir.as_deref(), opts) {
            Ok(kind) => lib_kinds.push(kind),
            Err(e) => {
                if dylib.weak {
                    log_warn!(
                        "weak library {} not found; continuing without it",
                        dylib.name
                    );
                    lib_kinds.push(LibKind::MissingWeak);
                } else {
                    return Err(e);
                }
            }
        }
    }

    // --- map the image --------------------------------------------------
    let preferred_base = macho.preferred_base();
    let span = macho.mapped_span();
    if span == 0 {
        return Err(LoadError::MachO(
            "image has no mappable segments".to_string(),
        ));
    }
    let reserve_hint = if preferred_base < 0x1_0000_0000 {
        0x1_2000_0000u64.wrapping_add((env.images.len() as u64) * 0x0800_0000)
    } else {
        preferred_base
    };
    let runtime_base = env
        .memory
        .reserve(span, 0x4000, reserve_hint, &image_name)?;
    let slide = (runtime_base as i64).wrapping_sub(preferred_base as i64);
    log_info!(
        "loading {image_name} at {runtime_base:#x} (preferred {preferred_base:#x}, slide {slide:#x})"
    );

    // Ensure the shared host-stub pool exists near this image.
    env.ensure_host_pool(runtime_base + span + 0x100000)?;

    let mut segments_runtime: Vec<GuestUSize> = Vec::with_capacity(macho.segments.len());
    for segment in &macho.segments {
        segments_runtime.push(segment.vmaddr.wrapping_add(slide as u64));
    }

    for (i, segment) in macho.segments.iter().enumerate() {
        if segment.name == "__PAGEZERO" || segment.vmsize == 0 {
            continue;
        }
        let runtime_addr = segments_runtime[i];
        let page = crate::memory::page_size();
        let map_addr = crate::mem::align_down(runtime_addr, page);
        let map_size = align_up(segment.vmsize, page);
        // Map writable for now (copy + fixups + patching); executable
        // permission is applied after I-cache flush below so strict
        // Android SELinux W^X rules are satisfied.
        env.memory.map_fixed(
            map_addr,
            map_size,
            PROT_READ | PROT_WRITE,
            &format!("{}:{}", image_name, segment.name),
        )?;
        if segment.filesize > 0 {
            let src_start = segment.fileoff as usize;
            let src_end = src_start + segment.filesize as usize;
            let src = data.get(src_start..src_end).ok_or_else(|| {
                LoadError::MachO(format!("segment {} file range out of bounds", segment.name))
            })?;
            // SAFETY: runtime_addr was just mapped with room for the
            // whole segment (vmsize >= filesize by Mach-O contract;
            // clamp defensively anyway).
            unsafe {
                let len = src.len().min(segment.vmsize as usize);
                std::ptr::copy_nonoverlapping(src.as_ptr(), runtime_addr as *mut u8, len);
            }
        }
    }

    // --- defined symbols ------------------------------------------------
    let mut exports: HashMap<String, GuestUSize> = HashMap::new();
    collect_exports(&macho, data, runtime_base, slide, &mut exports);
    for (name, addr) in &exports {
        env.defined_symbols.insert(name.clone(), *addr);
    }

    let entry_point = macho.entry_point.map(|entry| {
        if macho.entry_is_unixthread {
            // Preferred vmaddr.
            entry.wrapping_add(slide as u64)
        } else {
            // LC_MAIN: offset from the image base.
            runtime_base.wrapping_add(entry)
        }
    });

    // Push the image now so the resolver can see it (and its deps).
    let image_index = env.images.len();
    env.images.push(LoadedImage {
        name: image_name.clone(),
        install_name: macho
            .id_name
            .clone()
            .unwrap_or_else(|| path.to_string_lossy().into_owned()),
        path: canonical.to_string_lossy().into_owned(),
        preferred_base,
        runtime_base,
        slide,
        size: align_up(span, 0x4000),
        segments_runtime: segments_runtime.clone(),
        macho: macho.clone(),
        entry_point,
        init_functions: Vec::new(),
        is_main,
        lib_kinds: lib_kinds.clone(),
        exports: exports.clone(),
        tls_offset: 0,
        tls_size: 0,
    });
    env.loaded_paths.insert(canonical.clone());
    if is_main {
        env.main_macho = Some(macho.clone());
        env.app_name = image_name.clone();
        env.app_arch = "arm64".to_string();
    }

    // --- fixups -----------------------------------------------------------
    {
        let mut access = MappedAccess;
        if let Some(chained_data) = macho.chained_fixups {
            let bytes = macho.linkedit_bytes(data, chained_data);
            let fixups = parse_chained_fixups(bytes)?;
            let mut resolver = LoaderResolver {
                env,
                image_index,
                weak_stream: false,
            };
            apply_chained(
                &mut access,
                &segments_runtime,
                runtime_base,
                slide,
                &fixups,
                &mut resolver,
            )?;
        } else if let Some(info) = macho.dyld_info {
            if info.rebase_size > 0 {
                let stream = data
                    .get(info.rebase_off as usize..(info.rebase_off + info.rebase_size) as usize)
                    .ok_or_else(|| LoadError::MachO("rebase stream out of range".into()))?;
                apply_rebase(&mut access, &segments_runtime, stream, slide)?;
            }
            let streams: [(u32, u32, bool); 3] = [
                (info.bind_off, info.bind_size, false),
                (info.weak_bind_off, info.weak_bind_size, true),
                (info.lazy_bind_off, info.lazy_bind_size, true),
            ];
            for (off, size, weak) in streams {
                if size == 0 {
                    continue;
                }
                let stream = data
                    .get(off as usize..(off + size) as usize)
                    .ok_or_else(|| LoadError::MachO("bind stream out of range".into()))?;
                let mut resolver = LoaderResolver {
                    env,
                    image_index,
                    weak_stream: weak,
                };
                apply_bind_with_slide(
                    &mut access,
                    &segments_runtime,
                    stream,
                    &mut resolver,
                    weak,
                    slide,
                )?;
            }
        }
        // Fallback / supplemental pass over LC_DYSYMTAB indirect symbol
        // pointer tables (`__got`, `__nl_symbol_ptr`, `__la_symbol_ptr`):
        // if any slot was not bound by chained_fixups/dyld_info (or still
        // points at 0 or inside `__stub_helper`), bind it eagerly now.
        let stub_helper_range = macho.section("__TEXT", "__stub_helper").map(|s| {
            let start = s.addr.wrapping_add(slide as u64);
            start..start.wrapping_add(s.size)
        });
        for section in macho.all_sections() {
            let st = section.sect_type();
            if st != S_NON_LAZY_SYMBOL_POINTERS && st != S_LAZY_SYMBOL_POINTERS {
                continue;
            }
            let base = section.addr.wrapping_add(slide as u64);
            let count = (section.size / 8) as u32;
            let is_lazy = st == S_LAZY_SYMBOL_POINTERS;
            for i in 0..count {
                let slot = base.wrapping_add((i as u64) * 8);
                let current = access.read_u64(slot).unwrap_or(0);
                let points_to_stub_helper = stub_helper_range
                    .as_ref()
                    .is_some_and(|r| r.contains(&current))
                    || macho
                        .section("__TEXT", "__stub_helper")
                        .is_some_and(|s| current >= s.addr && current < s.addr + s.size);
                let in_unslid_image = slide != 0
                    && current >= preferred_base
                    && current < preferred_base.saturating_add(span);
                let already_bound = current != 0
                    && !points_to_stub_helper
                    && !in_unslid_image
                    && (macho.chained_fixups.is_some()
                        || macho.dyld_info.is_some()
                        || env.host_stub_index(current).is_some());
                if already_bound {
                    continue;
                }
                let indirect_idx = section.reserved1.wrapping_add(i);
                if let Some((sym_name, lib_ordinal, is_weak)) =
                    macho.indirect_symbol_entry(data, indirect_idx)
                {
                    let mut resolver = LoaderResolver {
                        env,
                        image_index,
                        weak_stream: is_lazy || is_weak,
                    };
                    if let Ok(resolved) =
                        resolver.resolve_symbol(lib_ordinal, &sym_name, is_lazy || is_weak)
                    {
                        let _ = access.write_u64(slot, resolved);
                    }
                }
            }
        }
    }

    // --- TLS areas ---------------------------------------------------------
    let (tls_offset, tls_size) = setup_tls(env, &macho, data, image_index);
    env.images[image_index].tls_offset = tls_offset;
    env.images[image_index].tls_size = tls_size;

    // --- init functions -----------------------------------------------------
    let init_functions = collect_init_functions(env, &macho, image_index);
    env.images[image_index].init_functions = init_functions;

    // --- patching -----------------------------------------------------------
    if opts.patch_code {
        patch_image(env, &macho, image_index)?;
    }

    // --- HLE notification (ObjC image registration) -------------------------
    if let Some(callback) = env.on_image_loaded {
        callback(env, image_index);
    }

    // --- final protections & I-cache flush ----------------------------------
    for (i, segment) in macho.segments.iter().enumerate() {
        if segment.name == "__PAGEZERO" || segment.vmsize == 0 {
            continue;
        }
        let runtime_addr = segments_runtime[i];
        if segment.is_executable() {
            crate::memory::flush_icache(runtime_addr, segment.vmsize);
        }
        let prot = if segment.is_executable() {
            segment.initprot | PROT_READ | PROT_EXEC
        } else {
            // Keep data segments (including __DATA_CONST / __AUTH) writable so
            // lazy selector/class realization and C++ initializers never fault.
            segment.initprot | PROT_READ | PROT_WRITE
        };
        let _ = env.memory.protect(runtime_addr, segment.vmsize, prot);
    }

    // Register the image's DWARF .eh_frame with the host unwinder so C++
    // exceptions thrown in guest code can find guest catch handlers.
    if let Some(eh) = macho.section("__TEXT", "__eh_frame") {
        if eh.size > 0 {
            crate::abi::register_eh_frame(eh.addr.wrapping_add(slide as u64), eh.size);
        }
    }

    log_info!("loaded {image_name} ({} segments)", macho.segments.len());
    Ok(image_index)
}

fn resolve_dependency(
    env: &mut Environment,
    macho: &MachO,
    dylib: &crate::macho::DylibRef,
    image_path: &Path,
    bundle_dir: Option<&Path>,
    opts: &LoadOptions,
) -> Result<LibKind, LoadError> {
    let name = &dylib.name;
    // Candidate locations, in dyld order.
    let mut candidates: Vec<PathBuf> = Vec::new();
    let image_dir = image_path.parent().map(|p| p.to_path_buf());
    let bundle = bundle_dir.map(|p| p.to_path_buf());
    let expand = |template: &str| -> Option<PathBuf> {
        if template.starts_with("@rpath/") {
            None // handled by caller loop below
        } else if let Some(rest) = template.strip_prefix("@executable_path/") {
            bundle.as_ref().map(|b| b.join(rest))
        } else if let Some(rest) = template.strip_prefix("@loader_path/") {
            image_dir.as_ref().map(|b| b.join(rest))
        } else {
            None
        }
    };
    if let Some(rest) = name.strip_prefix("@rpath/") {
        for rpath in &macho.rpaths {
            let expanded = rpath
                .replace(
                    "@executable_path",
                    bundle
                        .as_ref()
                        .map(|b| b.to_string_lossy())
                        .unwrap_or_default()
                        .as_ref(),
                )
                .replace(
                    "@loader_path",
                    image_dir
                        .as_ref()
                        .map(|b| b.to_string_lossy())
                        .unwrap_or_default()
                        .as_ref(),
                );
            candidates.push(PathBuf::from(format!("{expanded}/{rest}")));
        }
        if let Some(b) = &bundle {
            candidates.push(b.join("Frameworks").join(rest));
        }
    } else if let Some(p) = expand(name) {
        candidates.push(p);
    } else if name.starts_with('/') {
        // System path: look in the bundle's Frameworks by file name,
        // otherwise it is an HLE library (or missing).
        if let Some(b) = &bundle {
            if let Some(file) = Path::new(name).file_name() {
                candidates.push(b.join("Frameworks").join(file));
                candidates.push(b.join(file));
            }
        }
    } else {
        if let Some(b) = &bundle {
            candidates.push(b.join("Frameworks").join(name));
            candidates.push(b.join(name));
        }
        if let Some(d) = &image_dir {
            candidates.push(d.join(name));
        }
    }

    for candidate in &candidates {
        if candidate == image_path {
            continue;
        }
        if candidate.is_file() {
            let data = std::fs::read(candidate)
                .map_err(|e| LoadError::Io(format!("reading {candidate:?}: {e}")))?;
            let (off, size) = select_arm64_slice(&data)?;
            let slice = data
                .get(off..off + size)
                .ok_or_else(|| LoadError::MachO("slice out of range".into()))?;
            match load_image(env, candidate, slice, opts, false) {
                Ok(idx) => return Ok(LibKind::Guest(idx)),
                Err(e) => {
                    log_warn!(
                        "failed to load bundled dependency {candidate:?} ({e}); falling back to HLE"
                    );
                    return Ok(LibKind::Hle);
                }
            }
        }
    }

    if is_hle_library(name)
        || name.starts_with("/System/Library/")
        || name.starts_with("/usr/lib/")
        || name.starts_with("@rpath/")
        || name.starts_with("@executable_path/")
        || name.starts_with("@loader_path/")
        || env.settings.auto_stub
    {
        if !is_hle_library(name)
            && !name.starts_with("/System/Library/")
            && !name.starts_with("/usr/lib/")
        {
            log_warn!(
                "dynamic library {} (required by {:?}) not found on disk; routing to HLE",
                name,
                image_path
            );
        }
        return Ok(LibKind::Hle);
    }
    Err(LoadError::MissingDylib {
        name: name.clone(),
        required_by: image_path.to_string_lossy().into_owned(),
    })
}

/// Collect exported symbols (export trie first, then external symtab
/// entries) as runtime addresses.
fn collect_exports(
    macho: &MachO,
    data: &[u8],
    runtime_base: GuestUSize,
    slide: i64,
    out: &mut HashMap<String, GuestUSize>,
) {
    // Export trie (LC_DYLD_EXPORTS_TRIE or dyld_info export range).
    let trie_range = macho
        .exports_trie
        .map(|l| (l.dataoff, l.datasize))
        .or_else(|| {
            macho.dyld_info.and_then(|info| {
                if info.export_size > 0 {
                    Some((info.export_off, info.export_size))
                } else {
                    None
                }
            })
        });
    if let Some((off, size)) = trie_range {
        if let Some(trie) = data.get(off as usize..(off + size) as usize) {
            collect_trie_exports(trie, runtime_base, out);
        }
    }
    // External defined symbols from the symtab.
    if let Some(symtab) = macho.symtab {
        for i in 0..symtab.nsyms {
            let entry_off = symtab.symoff as usize + (i as usize) * 16;
            let Some(entry) = data.get(entry_off..entry_off + 16) else {
                break;
            };
            let n_type = entry[4];
            // N_TYPE == N_SECT (0xe), N_EXT set, value present.
            if n_type & 0x0e != 0x0e || n_type & 0x01 == 0 {
                continue;
            }
            let value = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            if value == 0 {
                continue;
            }
            let strx = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
            let Some(name_bytes) = data.get(symtab.stroff as usize + strx..) else {
                continue;
            };
            let end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
            if !name.is_empty() {
                out.entry(name).or_insert(value.wrapping_add(slide as u64));
            }
        }
    }
}

fn collect_trie_exports(
    trie: &[u8],
    runtime_base: GuestUSize,
    out: &mut HashMap<String, GuestUSize>,
) {
    fn read_uleb(data: &[u8], pos: &mut usize) -> Option<u64> {
        crate::fixups::read_uleb128(data, pos).ok()
    }
    fn walk(
        trie: &[u8],
        node: usize,
        prefix: &mut Vec<u8>,
        runtime_base: GuestUSize,
        out: &mut HashMap<String, GuestUSize>,
        depth: usize,
    ) {
        if depth > 64 {
            return;
        }
        let mut pos = node;
        let Some(terminal_size) = read_uleb(trie, &mut pos) else {
            return;
        };
        if terminal_size > 0 {
            let end = pos.saturating_add(terminal_size as usize);
            let Some(terminal) = trie.get(pos..end) else {
                return;
            };
            let mut offset = 0;
            const REEXPORT: u64 = 0x08;
            const KIND_MASK: u64 = 0x03;
            const KIND_ABSOLUTE: u64 = 0x02;
            if let Some(flags) = read_uleb(terminal, &mut offset) {
                if flags & REEXPORT == 0 {
                    if let Some(value) = read_uleb(terminal, &mut offset) {
                        let addr = if flags & KIND_MASK == KIND_ABSOLUTE {
                            value
                        } else {
                            runtime_base.wrapping_add(value)
                        };
                        out.entry(String::from_utf8_lossy(prefix).into_owned())
                            .or_insert(addr);
                    }
                }
            }
            pos = end;
        }
        let Some(child_count) = read_uleb(trie, &mut pos) else {
            return;
        };
        for _ in 0..child_count {
            let label_start = pos;
            let Some(rel_end) = trie[label_start..].iter().position(|&b| b == 0) else {
                return;
            };
            let label = &trie[label_start..label_start + rel_end];
            pos = label_start + rel_end + 1;
            let Some(child_offset) = read_uleb(trie, &mut pos) else {
                return;
            };
            let saved = prefix.len();
            prefix.extend_from_slice(label);
            walk(
                trie,
                child_offset as usize,
                prefix,
                runtime_base,
                out,
                depth + 1,
            );
            prefix.truncate(saved);
        }
    }
    walk(trie, 0, &mut Vec::new(), runtime_base, out, 0);
}

fn setup_tls(
    env: &mut Environment,
    macho: &MachO,
    data: &[u8],
    image_index: usize,
) -> (GuestUSize, GuestUSize) {
    let tls_sections: Vec<_> = macho
        .all_sections()
        .filter(|s| {
            matches!(
                s.sect_type(),
                S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
            )
        })
        .collect();
    if tls_sections.is_empty() {
        return (0, 0);
    }
    let area_base = tls_sections.iter().map(|s| s.addr).min().unwrap_or(0);
    let area_end = tls_sections
        .iter()
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(area_base);
    let area_size = area_end.saturating_sub(area_base);
    let mut init_copies: Vec<(GuestUSize, Vec<u8>)> = Vec::new();
    for section in &tls_sections {
        if section.sect_type() == S_THREAD_LOCAL_ZEROFILL {
            continue; // zero-initialised
        }
        let bytes = section.file_bytes(data);
        if !bytes.is_empty() {
            init_copies.push((section.addr - area_base, bytes.to_vec()));
        }
    }
    let template_offset = env.threads.add_tls_area(area_size, init_copies);

    // Darwin uses three pointers per TLV descriptor: thunk, key and offset.
    for section in macho
        .all_sections()
        .filter(|s| s.sect_type() == S_THREAD_LOCAL_VARIABLES)
    {
        let runtime = section
            .addr
            .wrapping_add(env.images[image_index].slide as u64);
        let count = (section.size / 24) as usize;
        for i in 0..count {
            let desc = runtime + (i as GuestUSize) * 24;
            // SAFETY: descriptor is inside the mapped __DATA segment.
            unsafe {
                let offset_ptr = (desc + 16) as *mut i64;
                let old = offset_ptr.read_unaligned();
                offset_ptr.write_unaligned(old + template_offset as i64);
                // key (offset +8) is unused by our single-block TLS
                // model; zero it so guest code does not mistake it
                // for a dyld-assigned key.
                ((desc + 8) as *mut u64).write_unaligned(0);
            }
        }
    }
    (template_offset, area_size)
}

fn collect_init_functions(env: &Environment, macho: &MachO, image_index: usize) -> Vec<GuestUSize> {
    let mut fns = Vec::new();
    let slide = env.images[image_index].slide;
    for section in macho.all_sections() {
        let runtime = section.addr.wrapping_add(slide as u64);
        match section.sect_type() {
            S_MOD_INIT_FUNC_POINTERS => {
                let count = (section.size / 8) as usize;
                for i in 0..count {
                    // SAFETY: section is inside mapped memory; fixups
                    // have already bound these pointers.
                    let value = unsafe {
                        ((runtime + (i as GuestUSize) * 8) as *const u64).read_unaligned()
                    };
                    if value != 0 {
                        fns.push(value);
                    }
                }
            }
            S_INIT_FUNC_OFFSETS => {
                // dyld stores each initializer as a 32-bit image-relative offset.
                let image_base = env.images[image_index].runtime_base;
                let count = (section.size / 4) as usize;
                for i in 0..count {
                    // SAFETY: same mapped-memory contract as above.
                    let off = unsafe {
                        ((runtime + (i as GuestUSize) * 4) as *const u32).read_unaligned()
                    };
                    fns.push(image_base + off as GuestUSize);
                }
            }
            _ => {}
        }
    }
    fns
}

fn patch_image(env: &mut Environment, macho: &MachO, image_index: usize) -> Result<(), LoadError> {
    let slide = env.images[image_index].slide;
    // Scan executable segments from mapped memory.
    let mut all_sites: Vec<(GuestUSize, PatchKind)> = Vec::new();
    for segment in macho.mappable_segments() {
        if !segment.is_executable() || segment.vmsize == 0 {
            continue;
        }
        let runtime = segment.vmaddr.wrapping_add(slide as u64);
        // SAFETY: the segment is mapped (vmsize bytes) by the loader.
        let code =
            unsafe { std::slice::from_raw_parts(runtime as *const u8, segment.vmsize as usize) };
        for site in scan_sites(code, runtime) {
            all_sites.push((site.addr, site.kind));
        }
    }
    if all_sites.is_empty() {
        return Ok(());
    }
    // Allocate a per-image trampoline pool close to `__TEXT` (preferring just
    // before `runtime_base` when available, plus a fallback pool after `image_end`
    // for >128MB frameworks like UnityFramework) so every `b` patch is in range.
    let image_base = env.images[image_index].runtime_base;
    let image_end = image_base + env.images[image_index].size;
    let pool_bytes = align_up(
        (all_sites.len() as GuestUSize) * crate::patcher::PATCH_STUB_SIZE as GuestUSize + 0x1000,
        0x1000,
    );
    let low_hint = image_base
        .saturating_sub(pool_bytes + 0x10_0000)
        .max(0x1000_0000);
    let pool_base = env
        .memory
        .reserve(pool_bytes, 0x1000, low_hint, "patch trampolines")
        .or_else(|_| {
            env.memory.reserve(
                pool_bytes,
                0x1000,
                image_end + 0x10_0000,
                "patch trampolines",
            )
        })?;
    env.memory.map_fixed(
        pool_base,
        pool_bytes,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        "patch trampolines",
    )?;
    let mut pool = TrampolinePool::new(
        pool_base,
        pool_bytes as usize,
        abi::host_entry_call_addr(),
        abi::host_entry_patch_addr(),
    );

    let mut high_pool: Option<(GuestUSize, TrampolinePool)> = None;
    let mut tls_count = 0usize;
    let mut counter_count = 0usize;
    let mut syscall_count = 0usize;

    for (addr, kind) in all_sites {
        let site_id = env.patch_sites.len() as u32;
        env.patch_sites
            .push(crate::patcher::PatchSite { addr, kind });
        let index = PATCH_INDEX_TAG | site_id;
        let stub = match pool.alloc_patch_stub(index, addr) {
            Some(s) if encode_patch_branch(addr, s).is_some() => Some(s),
            _ => {
                if high_pool.is_none() {
                    if let Ok(hb) = env.memory.reserve(
                        pool_bytes,
                        0x1000,
                        image_end + 0x10_0000,
                        "patch trampolines high",
                    ) {
                        if env
                            .memory
                            .map_fixed(
                                hb,
                                pool_bytes,
                                PROT_READ | PROT_WRITE | PROT_EXEC,
                                "patch trampolines high",
                            )
                            .is_ok()
                        {
                            high_pool = Some((
                                hb,
                                TrampolinePool::new(
                                    hb,
                                    pool_bytes as usize,
                                    abi::host_entry_call_addr(),
                                    abi::host_entry_patch_addr(),
                                ),
                            ));
                        }
                    }
                }
                high_pool
                    .as_mut()
                    .and_then(|(_, hp)| hp.alloc_patch_stub(index, addr))
            }
        };
        let Some(stub) = stub else {
            return Err(LoadError::MachO(
                "trampoline pool too small for patch sites".to_string(),
            ));
        };
        let Some(branch) = encode_patch_branch(addr, stub) else {
            log_warn!("patch site at {addr:#x} out of 128MB range of stub {stub:#x}; skipping");
            continue;
        };
        // SAFETY: addr is inside a mapped executable segment.
        unsafe {
            (addr as *mut u32).write_unaligned(branch);
        }
        match kind {
            PatchKind::TlsRead { .. } => tls_count += 1,
            PatchKind::CounterRead { .. } => counter_count += 1,
            PatchKind::Syscall => syscall_count += 1,
        }
    }
    log_info!(
        "patched {} sites ({tls_count} TLS, {counter_count} counter, {syscall_count} syscall) in {}",
        tls_count + counter_count + syscall_count,
        env.images[image_index].name
    );
    pool.flush();
    env.memory
        .protect(pool_base, pool_bytes, PROT_READ | PROT_EXEC)?;
    if let Some((hb, hp)) = high_pool {
        hp.flush();
        let _ = env.memory.protect(hb, pool_bytes, PROT_READ | PROT_EXEC);
    }
    Ok(())
}

/// Run initializers and the main entry point. The main thread's TLS
/// and stack are registered here. `args`/`env_vars` become the
/// `argc/argv/envp` stack image for `LC_MAIN` entries.
pub fn run_main(
    env: &mut Environment,
    args: &[String],
    env_vars: &[String],
) -> Result<RunOutcome, LoadError> {
    let main_index = env
        .images
        .iter()
        .position(|img| img.is_main)
        .ok_or_else(|| LoadError::CannotExecute("no main image loaded".to_string()))?;
    let entry = env.images[main_index]
        .entry_point
        .ok_or_else(|| LoadError::CannotExecute("main image has no entry point".to_string()))?;

    abi::set_current_env(env as *mut Environment);
    {
        let Environment {
            threads, memory, ..
        } = env;
        threads.register_current(memory, true, entry, 0)?;
    }

    // Build guest argc / argv[] / envp[] / apple[] / ProgramVars in guest memory
    // BEFORE running __mod_init_func initializers, since both initializers and
    // LC_MAIN entry expect (argc, argv, envp, apple, vars) in x0..x4.
    let mut stack_image: Vec<u8> = Vec::new();
    let mut push_u64 = |v: u64, image: &mut Vec<u8>| image.extend_from_slice(&v.to_le_bytes());
    let alloc_cstr = |s: &str| -> GuestUSize {
        let ptr = crate::memory::guest_malloc(s.len() as GuestUSize + 1);
        if !ptr.is_null() {
            unsafe {
                crate::mem::write_c_string(ptr, s.as_bytes());
            }
        }
        ptr.to_bits()
    };
    let alloc_ptr_array = |items: &[GuestUSize]| -> GuestUSize {
        let bytes = ((items.len() + 1) * 8) as GuestUSize;
        let ptr = crate::memory::guest_malloc(bytes).to_bits();
        if ptr != 0 {
            unsafe {
                for (i, &val) in items.iter().enumerate() {
                    ((ptr + (i as u64) * 8) as *mut u64).write_unaligned(val);
                }
                ((ptr + (items.len() as u64) * 8) as *mut u64).write_unaligned(0);
            }
        }
        ptr
    };
    let argv_addrs: Vec<GuestUSize> = if args.is_empty() {
        vec![alloc_cstr("app")]
    } else {
        args.iter().map(|a| alloc_cstr(a)).collect()
    };
    let envp_addrs: Vec<GuestUSize> = env_vars.iter().map(|a| alloc_cstr(a)).collect();
    let bundle = env
        .app_bundle
        .as_ref()
        .map(|b| b.to_string_lossy().into_owned())
        .unwrap_or_default();
    let apple_cstr = alloc_cstr(&bundle);
    let argc = argv_addrs.len() as u64;
    let argv_ptr = alloc_ptr_array(&argv_addrs);
    let envp_ptr = alloc_ptr_array(&envp_addrs);
    let apple_ptr = alloc_ptr_array(&[apple_cstr]);

    // Allocate ProgramVars { mh, NXArgcPtr, NXArgvPtr, environPtr, __prognamePtr }
    let prog_vars = crate::memory::guest_malloc(64).to_bits();
    if prog_vars != 0 {
        let main_base = env.images[main_index].runtime_base;
        let argc_slot = prog_vars + 40;
        let argv_slot = prog_vars + 48;
        let envp_slot = prog_vars + 56;
        unsafe {
            (argc_slot as *mut u64).write_unaligned(argc);
            (argv_slot as *mut u64).write_unaligned(argv_ptr);
            (envp_slot as *mut u64).write_unaligned(envp_ptr);
            (prog_vars as *mut u64).write_unaligned(main_base);
            ((prog_vars + 8) as *mut u64).write_unaligned(argc_slot);
            ((prog_vars + 16) as *mut u64).write_unaligned(argv_slot);
            ((prog_vars + 24) as *mut u64).write_unaligned(envp_slot);
            ((prog_vars + 32) as *mut u64).write_unaligned(argv_ptr);
        }
    }

    push_u64(argc, &mut stack_image);
    for a in &argv_addrs {
        push_u64(*a, &mut stack_image);
    }
    push_u64(0, &mut stack_image);
    for e in &envp_addrs {
        push_u64(*e, &mut stack_image);
    }
    push_u64(0, &mut stack_image);
    push_u64(apple_cstr, &mut stack_image);
    push_u64(0, &mut stack_image);

    // Initializers, dependencies first (env.images is in load order).
    let init_fns: Vec<GuestUSize> = env
        .images
        .iter()
        .flat_map(|img| img.init_functions.iter().copied())
        .collect();
    if !init_fns.is_empty() {
        log_info!(
            "running {} C++ static initializer(s) ({:#x}..{:#x})",
            init_fns.len(),
            init_fns.first().copied().unwrap_or(0),
            init_fns.last().copied().unwrap_or(0)
        );
    }
    for (_i, func) in init_fns.iter().enumerate() {
        let mut regs = Regs::new();
        regs.x[0] = argc;
        regs.x[1] = argv_ptr;
        regs.x[2] = envp_ptr;
        regs.x[3] = apple_ptr;
        regs.x[4] = prog_vars;
        let stack_top = env.threads.current_stack_top();
        match call_catching(env, *func, &mut regs, &[], stack_top) {
            Ok(()) => {}
            Err(outcome) => return Ok(outcome),
        }
    }

    let mut regs = Regs::new();
    regs.x[0] = argc;
    regs.x[1] = argv_ptr;
    regs.x[2] = envp_ptr;
    regs.x[3] = apple_ptr;
    regs.x[4] = prog_vars;
    let stack_top = env.threads.current_stack_top();
    match call_catching(env, entry, &mut regs, &stack_image, stack_top) {
        Ok(()) => Ok(RunOutcome::Exited(regs.x[0] as i32)),
        Err(outcome) => Ok(outcome),
    }
}

fn call_catching(
    env: &mut Environment,
    addr: GuestUSize,
    regs: &mut Regs,
    stack_args: &[u8],
    stack_top: GuestUSize,
) -> Result<(), RunOutcome> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        abi::call_guest_function(env, addr, regs, stack_args, stack_top)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(RunOutcome::Stopped(e.to_string())),
        Err(payload) => {
            if let Some(stop) = payload.downcast_ref::<GuestStop>() {
                match stop.exit_code {
                    Some(code) => Err(RunOutcome::GuestExit(code)),
                    None => Err(RunOutcome::Stopped(stop.reason.clone())),
                }
            } else {
                Err(RunOutcome::Stopped(
                    "guest panicked (host panic unwound through guest call)".to_string(),
                ))
            }
        }
    }
}

/// Convenience builder for a host->guest call with no stack arguments.
pub fn call_guest_simple(
    env: &mut Environment,
    addr: GuestUSize,
    builder: GuestCallBuilder,
) -> Result<Regs, LoadError> {
    let (mut regs, stack) = builder.finish();
    let stack_top = env.threads.current_stack_top();
    abi::call_guest_function(env, addr, &mut regs, &stack, stack_top)
        .map_err(|e| LoadError::CannotExecute(e.to_string()))?;
    Ok(regs)
}

/// Look up an exported symbol by name in the export trie of an image
/// file's bytes (used by the inspector and tests).
pub fn lookup_export(macho: &MachO, data: &[u8], name: &str) -> Option<GuestUSize> {
    let trie_range = macho
        .exports_trie
        .map(|l| (l.dataoff, l.datasize))
        .or_else(|| {
            macho.dyld_info.and_then(|info| {
                if info.export_size > 0 {
                    Some((info.export_off, info.export_size))
                } else {
                    None
                }
            })
        })?;
    let trie = data.get(trie_range.0 as usize..(trie_range.0 + trie_range.1) as usize)?;
    export_trie_lookup(trie, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    #[test]
    fn arm64_slice_selection() {
        // Thin arm64 header is its own slice.
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&crate::macho::MH_MAGIC_64.to_le_bytes());
        data[4..8].copy_from_slice(&crate::macho::CPU_TYPE_ARM64.to_le_bytes());
        let (off, _size) = select_arm64_slice(&data).unwrap();
        assert_eq!(off, 0);

        // Fat with only armv7: clear error.
        let mut fat = vec![0u8; 28];
        fat[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&crate::macho::CPU_TYPE_ARM.to_be_bytes());
        let err = select_arm64_slice(&fat).unwrap_err();
        assert!(err.to_string().contains("no arm64 slice"));
    }

    #[test]
    fn missing_dylib_error_is_clear() {
        let err = LoadError::MissingDylib {
            name: "@rpath/libNope.dylib".to_string(),
            required_by: "MyApp".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("libNope"));
        assert!(text.contains("MyApp"));
    }

    #[test]
    fn load_error_messages() {
        assert!(LoadError::Encrypted.to_string().contains("decrypted"));
        assert!(LoadError::Swift("x".into()).to_string() == "x");
        let mut env = Environment::new(Settings::default());
        // No main image: run_main reports it instead of panicking.
        assert!(run_main(&mut env, &[], &[]).is_err());
    }
}
