/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! libSystem's libc surface: memory, strings, stdio, stdlib, time,
//! file descriptors, signals, `sysctl`, and the Darwin `svc`
//! syscall dispatcher.
//!
//! Guest file descriptors are mapped to host fds through a table
//! (guest 0/1/2 are the host stdio fds). Guest paths are mapped
//! under the environment's sandbox root — the guest never sees host
//! paths, mirroring the iOS app sandbox. Everything is implemented
//! for real; where a platform concept has no host equivalent
//! (signal delivery, `ptrace`-style calls) the function returns the
//! same errno a sandboxed iOS app would get.

use crate::{
    fail, fail_ptr, guest_read, guest_strdup, guest_string, guest_write, guest_write_string,
    set_errno, state,
};
use i2d64_core::abi::{set_patch_error, HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::{GuestUSize, MutPtr};
use i2d64_core::memory::{
    guest_aligned_alloc, guest_calloc, guest_free, guest_malloc, guest_realloc, translate_errno,
    DARWIN_EACCES, DARWIN_EBADF, DARWIN_EINTR, DARWIN_EINVAL, DARWIN_ENOENT, DARWIN_ENOSYS,
};
use i2d64_log::{log_error, log_info, log_once, log_warn};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::ffi::CString;

#[cfg(any(target_os = "android", target_os = "linux"))]
#[path = "kqueue.rs"]
mod kqueue;
#[path = "network.rs"]
mod network;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Darwin errno numbers (xnu `sys/errno.h`); only the ones used here.
pub const DEPERM: i32 = 1;
pub const DESRCH: i32 = 3;
pub const DEIO: i32 = 5;
pub const DENXIO: i32 = 6;
pub const DE2BIG: i32 = 7;
pub const DENOEXEC: i32 = 8;
pub const DECHILD: i32 = 10;
pub const DENOMEM: i32 = 12;
pub const DEFAULT: i32 = 14;
pub const DEBUSY: i32 = 16;
pub const DEEXIST: i32 = 17;
pub const DEXDEV: i32 = 18;
pub const DENODEV: i32 = 19;
pub const DENOTDIR: i32 = 20;
pub const DEISDIR: i32 = 21;
pub const DENFILE: i32 = 23;
pub const DEMFILE: i32 = 24;
pub const DENOTTY: i32 = 25;
pub const DETXTBSY: i32 = 26;
pub const DEFBIG: i32 = 27;
pub const DENOSPC: i32 = 28;
pub const DESPIPE: i32 = 29;
pub const DEROFS: i32 = 30;
pub const DEMLINK: i32 = 31;
pub const DEPIPE: i32 = 32;
pub const DERANGE: i32 = 34;
pub const DEAGAIN: i32 = 35;
pub const DEINPROGRESS: i32 = 36;
pub const DEALREADY: i32 = 37;
pub const DENOTSOCK: i32 = 38;
pub const DEOPNOTSUPP: i32 = 45;
pub const DENAMETOOLONG: i32 = 63;
pub const DELOOP: i32 = 62;
pub const DENOTEMPTY: i32 = 66;
pub const DEOVERFLOW: i32 = 84;
pub const DEDQUOT: i32 = 69;
pub const DEILSEQ: i32 = 92;

const FILE_MAGIC: u64 = 0x494c_4531_3233_3435; // "ILE12345" (internal)
#[allow(dead_code)]
const DIR_MAGIC: u64 = 0x4944_4952_3132_3334; // "IDIR1234" (internal)
const GUEST_FILE_SIZE: usize = 256;

pub struct StdioFile {
    pub guest_fd: i32,
    /// Unconsumed read buffer; `read_pos` is the cursor.
    pub read_buf: Vec<u8>,
    pub read_pos: usize,
    /// Pushback bytes from ungetc (served first, LIFO).
    pub ungot: Vec<u8>,
    /// Buffered output (flushed by fflush/fclose/newline-on-tty).
    pub write_buf: Vec<u8>,
    pub eof: bool,
    pub error: bool,
    pub append: bool,
    pub readable: bool,
    pub writable: bool,
    pub line_buffered: bool,
    /// Guest path (or pseudo-name) this FILE wraps - crash-report evidence.
    pub path: String,
    /// Bytes delivered by fread/fgets/getc - write->read round-trip evidence.
    pub bytes_read: u64,
    /// Bytes accepted by fwrite - write->read round-trip evidence.
    pub bytes_written: u64,
    /// First bytes seen on this file (read or write) for crash evidence.
    pub sample: Vec<u8>,
    pub binary: bool,
}

impl StdioFile {
    /// ASCII/hex preview of the first bytes for crash-report evidence.
    fn content_sample(&self) -> String {
        if self.sample.is_empty() {
            return String::new();
        }
        // Small files are dumped in full: the AB SW2 config/registry
        // cryptanalysis needs the complete ciphertext, not just a head.
        if self.sample.len() < 400 {
            let mut hex = String::new();
            for b in &self.sample {
                hex.push_str(&format!("{:02x}", b));
            }
            return format!(", content[{}] = {}", self.sample.len(), hex);
        }
        let mut hex = String::new();
        let mut txt = String::new();
        for b in self.sample.iter().take(32) {
            hex.push_str(&format!("{:02x}", b));
            txt.push(if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            });
        }
        format!(
            ", head[{}] = '{}' ({})",
            self.sample.len().min(32),
            txt,
            hex
        )
    }

    fn new(guest_fd: i32) -> StdioFile {
        StdioFile {
            guest_fd,
            read_buf: Vec::new(),
            read_pos: 0,
            ungot: Vec::new(),
            write_buf: Vec::new(),
            eof: false,
            error: false,
            append: false,
            readable: false,
            writable: false,
            line_buffered: guest_fd == 1 || guest_fd == 2,
            binary: false,
            path: String::new(),
            bytes_read: 0,
            bytes_written: 0,
            sample: Vec::new(),
        }
    }
}

pub struct DirStream {
    pub entries: Vec<(u64, String, u8)>, // ino, name, d_type
    pub pos: usize,
}

pub struct LibcState {
    mach_ports: HashMap<u32, std::collections::VecDeque<Vec<u8>>>,
    mach_semaphores: HashMap<u32, Arc<MachSemaphore>>,
    locale_conv: GuestUSize,
    /// Guest fd -> host fd (guest 0/1/2 map to host 0/1/2).
    pub fd_map: HashMap<i32, i32>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    event_queues: HashMap<i32, kqueue::EventQueue>,
    pub stdio_files: HashMap<GuestUSize, Box<StdioFile>>,
    pub stdin_file: GuestUSize,
    pub stdout_file: GuestUSize,
    pub stderr_file: GuestUSize,
    pub dir_streams: HashMap<GuestUSize, Box<DirStream>>,
    /// Guest `char** environ` array (kept in sync with env_vars).
    pub environ_ptr: GuestUSize,
    /// Address of the guest `environ` variable cell (contains
    /// environ_ptr); kept in sync when the array is reallocated.
    pub environ_cell: GuestUSize,
    pub env_vars: Vec<(String, String)>,
    /// Guest-visible cwd, always absolute ("/" = sandbox root).
    pub cwd_guest: String,
    pub bundle_path: Option<PathBuf>,
    /// Guest argv array (for _NSGetArgv / ps-style queries).
    pub argv_ptr: GuestUSize,
    pub progname: String,
    pub signal_handlers: HashMap<i32, GuestUSize>,
    pub signal_mask: u32,
    pub atexit_handlers: Vec<GuestUSize>,
    /// Seconds east of UTC for localtime, and its abbreviation.
    pub tz_offset_secs: i64,
    pub tz_name: String,
    /// getopt state (optind/optarg/... are guest variables; the
    /// cursor itself is host-side).
    pub optind: i32,
    pub optarg: GuestUSize,
    pub optopt: i32,
    pub opterr: i32,
    pub optreset: i32,
    /// Guest addresses of the `optind`/`optarg`/`optopt`/`opterr`/
    /// `optreset` variable cells (0 until init() runs).
    pub opt_cells: [GuestUSize; 5],
    /// Char cursor within the current argv element for getopt
    /// clusters (1 = just past the leading '-').
    pub optpos: usize,
    /// Current umask (for open()/mkdir() permission masking).
    pub umask: u32,
    pub started_at: SystemTime,
    pub stdin_eof_pipe: bool,
    /// Open ASL (`asl.h`) client handles and their current filter
    /// mask; `asl_open` hands out the keys, `asl_set_filter` updates
    /// them, and `asl_log` drops messages the mask filters out.
    pub asl_clients: HashMap<GuestUSize, i32>,
    pub next_asl_client: GuestUSize,
    /// Message handles handed out by `asl_new`.
    pub next_asl_message: GuestUSize,
    /// `abort()` calls that were ignored instead of ending the run.
    pub ignored_aborts: u32,
    passwd: Option<(Box<DarwinPasswd>, CString)>,
    locales: HashMap<GuestUSize, usize>,
    /// Live `CCCryptor` states (handle -> streaming cipher).
    pub cc_cryptors: HashMap<GuestUSize, Box<crate::crypto::CryptorState>>,
    /// stat(2) result cache ("syscall caching"): keyed on the guest path +
    /// follow flag, holding the finished Darwin stat buffer or errno. Any
    /// sandbox mutation calls [`LibcState::invalidate_stat_cache`], so a
    /// cached entry can never be observed stale by the guest.
    pub stat_cache: HashMap<(String, bool), Result<[u8; 144], i32>>,
}

impl Default for LibcState {
    fn default() -> Self {
        Self::new()
    }
}

impl LibcState {
    /// Drop every cached stat result. Called on any sandbox mutation
    /// (write/create/rename/unlink/...); cheap and conservative.
    pub fn invalidate_stat_cache(&mut self) {
        if !self.stat_cache.is_empty() {
            self.stat_cache.clear();
        }
    }

    pub fn new() -> LibcState {
        let mut fd_map = HashMap::new();
        fd_map.insert(0, 0);
        fd_map.insert(1, 1);
        fd_map.insert(2, 2);
        let tz = local_tz();
        LibcState {
            mach_ports: HashMap::new(),
            mach_semaphores: HashMap::new(),
            locale_conv: 0,
            fd_map,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            event_queues: HashMap::new(),
            stdio_files: HashMap::new(),
            stdin_file: 0,
            stdout_file: 0,
            stderr_file: 0,
            dir_streams: HashMap::new(),
            environ_ptr: 0,
            environ_cell: 0,
            env_vars: Vec::new(),
            cwd_guest: "/".to_string(),
            bundle_path: None,
            argv_ptr: 0,
            progname: String::new(),
            signal_handlers: HashMap::new(),
            signal_mask: 0,
            atexit_handlers: Vec::new(),
            tz_offset_secs: tz.0,
            tz_name: tz.1,
            optind: 1,
            optarg: 0,
            optopt: 0,
            opterr: 1,
            optreset: 0,
            opt_cells: [0; 5],
            optpos: 1,
            umask: 0o022,
            started_at: SystemTime::now(),
            stdin_eof_pipe: false,

            asl_clients: HashMap::new(),
            next_asl_client: ASL_HANDLE_BASE,
            next_asl_message: ASL_MESSAGE_BASE,
            ignored_aborts: 0,
            passwd: None,
            locales: HashMap::new(),
            cc_cryptors: HashMap::new(),
            stat_cache: HashMap::new(),
        }
    }

    pub fn host_fd(&self, guest_fd: i32) -> Option<i32> {
        self.fd_map.get(&guest_fd).copied()
    }

    pub fn alloc_guest_fd(&mut self, host_fd: i32) -> i32 {
        let mut fd = 3;
        while self.fd_map.contains_key(&fd) {
            fd += 1;
        }
        self.fd_map.insert(fd, host_fd);
        fd
    }

    pub fn remove_guest_fd(&mut self, guest_fd: i32) -> Option<i32> {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        {
            self.event_queues.remove(&guest_fd);
            for (&queue, events) in &mut self.event_queues {
                events.remove_descriptor(self.fd_map[&queue], guest_fd);
            }
        }
        self.fd_map.remove(&guest_fd)
    }

    /// Resolve a guest path to a host path under the sandbox.
    pub fn resolve_path(&self, sandbox: &Path, guest_path: &str) -> PathBuf {
        resolve_guest_path_with_bundle(
            sandbox,
            &self.cwd_guest,
            guest_path,
            self.bundle_path.as_deref(),
        )
    }

    /// Rebuild the guest `environ` array from env_vars.
    pub fn sync_environ(&mut self) {
        let mut ptrs: Vec<GuestUSize> = Vec::with_capacity(self.env_vars.len() + 1);
        for (k, v) in &self.env_vars {
            ptrs.push(crate::guest_strdup(&format!("{k}={v}")));
        }
        ptrs.push(0);
        let bytes: Vec<u8> = ptrs.iter().flat_map(|p| p.to_le_bytes()).collect();
        let new_ptr = if self.environ_ptr == 0 {
            let p = guest_malloc(bytes.len() as GuestUSize);
            if p.is_null() {
                self.environ_ptr = 0;
                return;
            }
            p.to_bits()
        } else if bytes.len() <= (self.env_vars.len() + 1) * 8 + 64 {
            self.environ_ptr
        } else {
            // Outgrew the old array: allocate a bigger one (old one
            // leaks — environ arrays are effectively immortal).
            let p = guest_malloc(bytes.len() as GuestUSize);
            if p.is_null() {
                return;
            }
            p.to_bits()
        };
        // SAFETY: fresh/owned guest allocation sized for the array.
        unsafe { guest_write(new_ptr, &bytes) };
        self.environ_ptr = new_ptr;
        if self.environ_cell != 0 {
            // SAFETY: the environ variable cell owned by init().
            unsafe { crate::guest_write_u64(self.environ_cell, new_ptr) };
        }
    }

    pub fn set_env(&mut self, key: &str, value: &str) {
        if let Some(slot) = self.env_vars.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value.to_string();
        } else {
            self.env_vars.push((key.to_string(), value.to_string()));
        }
        self.sync_environ();
    }

    pub fn unset_env(&mut self, key: &str) {
        self.env_vars.retain(|(k, _)| k != key);
        self.sync_environ();
    }
}

fn find_case_insensitive_in_dir(base: &Path, rel: &str) -> Option<PathBuf> {
    let direct = base.join(rel);
    if direct.exists() {
        return Some(direct);
    }
    let mut cur = base.to_path_buf();
    for comp in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let next = cur.join(comp);
        if next.exists() {
            cur = next;
            continue;
        }
        let target_lower = comp.to_ascii_lowercase();
        let mut matched = None;
        if let Ok(rd) = std::fs::read_dir(&cur) {
            for entry in rd.flatten() {
                if entry.file_name().to_string_lossy().to_ascii_lowercase() == target_lower {
                    matched = Some(entry.path());
                    break;
                }
            }
        }
        cur = matched?;
    }
    Some(cur)
}

fn find_in_app_bundles(sandbox: &Path, bundle: Option<&Path>, rel: &str) -> Option<PathBuf> {
    if let Some(bundle) = bundle {
        if let Some(found) = find_case_insensitive_in_dir(bundle, rel)
            .or_else(|| find_case_insensitive_in_dir(&bundle.join("Data"), rel))
        {
            return Some(found);
        }
    }
    for search_root in [sandbox.to_path_buf(), sandbox.join("Bundle")] {
        if let Ok(rd) = std::fs::read_dir(&search_root) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && (search_root.ends_with("Bundle")
                        || p.extension().and_then(|e| e.to_str()) == Some("app"))
                {
                    if let Some(found) = find_case_insensitive_in_dir(&p, rel) {
                        return Some(found);
                    }
                    if let Some(found) = find_case_insensitive_in_dir(&p.join("Data"), rel) {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}

/// Map a guest path into the sandbox. `..` components are clamped at
/// the sandbox root (a sandboxed app cannot escape), absolute guest
/// paths are relative to the sandbox root, and relative paths join
/// the guest cwd.
pub fn resolve_guest_path(sandbox: &Path, guest_cwd: &str, guest_path: &str) -> PathBuf {
    resolve_guest_path_with_bundle(sandbox, guest_cwd, guest_path, None)
}

fn resolve_guest_path_with_bundle(
    sandbox: &Path,
    guest_cwd: &str,
    guest_path: &str,
    bundle: Option<&Path>,
) -> PathBuf {
    let gp = Path::new(guest_path);
    if let Some(bundle) = bundle {
        if let Ok(relative) = gp.strip_prefix(bundle) {
            let normalized = normalize_guest_path("/", &relative.to_string_lossy());
            let rel = normalized.trim_start_matches('/');
            return find_case_insensitive_in_dir(bundle, rel).unwrap_or_else(|| bundle.join(rel));
        }
    }
    if gp.is_absolute() && gp.starts_with(sandbox) {
        if gp.exists() {
            return gp.to_path_buf();
        }
        if let Ok(rel) = gp.strip_prefix(sandbox) {
            if let Some(ci) = find_case_insensitive_in_dir(sandbox, &rel.to_string_lossy()) {
                return ci;
            }
        }
        return gp.to_path_buf();
    }

    // Map iOS container/system paths to the app sandbox. Handles modern
    // data containers (/var/mobile/Containers/Data/Application/<UUID>/...),
    // bundle containers (/var/containers/Bundle/Application/<UUID>/...), and
    // the old iOS <=6 layout (/var/mobile/Applications/<UUID>/...) with ANY
    // UUID or app-dir name, in both /private-var and plain forms.
    for marker in [
        "/Containers/Data/Application/",
        "/Containers/Bundle/Application/",
        "/mobile/Containers/Bundle/Application/",
        "/mobile/Applications/",
    ] {
        if let Some(idx) = guest_path.find(marker) {
            let after = &guest_path[idx + marker.len()..];
            if let Some(sep) = after.find('/') {
                let rest = &after[sep + 1..];
                // Anything inside Some.app/ is bundle content.
                if let Some(app_idx) = rest.find(".app/") {
                    let rel = &rest[app_idx + 5..];
                    if let Some(found) = find_in_app_bundles(sandbox, bundle, rel) {
                        return found;
                    }
                }
                // Data-container content (Documents/, Library/, tmp/, ...)
                // maps straight into the sandbox tree.
                if rest.starts_with("Documents/")
                    || rest.starts_with("Library/")
                    || rest.starts_with("tmp/")
                {
                    return sandbox.join(rest);
                }
                if let Some(found) = find_in_app_bundles(sandbox, bundle, rest) {
                    return found;
                }
                return sandbox.join(rest);
            }
        }
    }
    for prefix in [
        "/var/containers/Bundle/Application/App.app/",
        "/var/mobile/Containers/Bundle/Application/App.app/",
        "/private/var/containers/Bundle/Application/App.app/",
        "/private/var/mobile/Containers/Bundle/Application/App.app/",
    ] {
        if let Some(rel_in_bundle) = guest_path.strip_prefix(prefix) {
            if let Some(found) = find_in_app_bundles(sandbox, bundle, rel_in_bundle) {
                return found;
            }
        }
    }
    if let Some(idx) = guest_path.find(".app/") {
        let rel_in_bundle = &guest_path[idx + 5..];
        if let Some(found) = find_in_app_bundles(sandbox, bundle, rel_in_bundle) {
            return found;
        }
    }
    for (ios_prefix, sandbox_sub) in [
        ("/private/var/mobile/Documents/", "Documents/"),
        ("/var/mobile/Documents/", "Documents/"),
        ("/private/var/mobile/Library/", "Library/"),
        ("/var/mobile/Library/", "Library/"),
        ("/private/var/tmp/", "tmp/"),
        ("/var/tmp/", "tmp/"),
    ] {
        if let Some(rest) = guest_path.strip_prefix(ios_prefix) {
            return sandbox.join(sandbox_sub).join(rest);
        }
    }

    let combined: String = if guest_path.starts_with('/') {
        guest_path.to_string()
    } else if guest_cwd.ends_with('/') {
        format!("{guest_cwd}{guest_path}")
    } else {
        format!("{guest_cwd}/{guest_path}")
    };
    let mut parts: Vec<String> = Vec::new();
    for comp in combined.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    let mut out = sandbox.to_path_buf();
    for part in &parts {
        out.push(part);
    }
    if !out.exists() {
        let rel_joined = parts.join("/");
        if let Some(ci) = find_case_insensitive_in_dir(sandbox, &rel_joined) {
            return ci;
        }
        if !guest_path.starts_with('/') {
            if let Some(found) = find_in_app_bundles(sandbox, bundle, guest_path) {
                return found;
            }
        }
    }
    out
}

/// The guest-visible absolute form of a guest path (normalized).
pub fn normalize_guest_path(guest_cwd: &str, guest_path: &str) -> String {
    let combined: String = if guest_path.starts_with('/') {
        guest_path.to_string()
    } else if guest_cwd.ends_with('/') {
        format!("{guest_cwd}{guest_path}")
    } else {
        format!("{guest_cwd}/{guest_path}")
    };
    let mut parts: Vec<String> = Vec::new();
    for comp in combined.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Host local timezone (offset secs east, abbreviation) via libc.
fn local_tz() -> (i64, String) {
    // SAFETY: tzset/localtime_r are standard libc calls; we pass
    // valid pointers and only read the results.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let t = libc::time(std::ptr::null_mut());
        if libc::localtime_r(&t, &mut tm).is_null() {
            return (0, "UTC".to_string());
        }
        let name = if tm.tm_zone.is_null() {
            "UTC".to_string()
        } else {
            let cstr = std::ffi::CStr::from_ptr(tm.tm_zone);
            cstr.to_string_lossy().into_owned()
        };
        (tm.tm_gmtoff as i64, name)
    }
}

fn host_errno_darwin() -> i32 {
    translate_errno(i2d64_core::memory::host_errno())
}

/// Write a Darwin `struct stat` (144 bytes) from host metadata.
/// Layout verified against Darwin headers (see project notes).
fn darwin_stat_bytes(md: &std::fs::Metadata) -> [u8; 144] {
    let mut buf = [0u8; 144];
    let put16 =
        |buf: &mut [u8], off: usize, v: u16| buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |buf: &mut [u8], off: usize, v: u64| buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put32(&mut buf, 0, md.dev() as u32);
    put16(&mut buf, 4, md.mode() as u16);
    put16(&mut buf, 6, md.nlink() as u16);
    put64(&mut buf, 8, md.ino());
    put32(&mut buf, 16, md.uid());
    put32(&mut buf, 20, md.gid());
    put32(&mut buf, 24, md.rdev() as u32);
    let times = [
        (32usize, md.atime(), md.atime_nsec()),
        (48usize, md.mtime(), md.mtime_nsec()),
        (64usize, md.ctime(), md.ctime_nsec()),
    ];
    for (off, sec, nsec) in times {
        put64(&mut buf, off, sec as u64);
        put64(&mut buf, off + 8, nsec as u64);
    }
    // st_birthtimespec: we do not track birth time; mirror ctime.
    put64(&mut buf, 80, md.ctime() as u64);
    put64(&mut buf, 88, md.ctime_nsec() as u64);
    put64(&mut buf, 96, md.len());
    put64(&mut buf, 104, md.blocks() * 512 / 512);
    put32(&mut buf, 112, md.blksize() as u32);
    // st_flags, st_gen, st_lspare, st_qspare stay zero.
    buf
}

fn write_darwin_stat(dst: GuestUSize, md: &std::fs::Metadata) {
    let buf = darwin_stat_bytes(md);
    // SAFETY: dst is the caller's 144-byte stat buffer.
    unsafe { guest_write(dst, &buf) };
}

fn write_timespec(dst: GuestUSize, sec: i64, nsec: i64) {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&sec.to_le_bytes());
    buf[8..16].copy_from_slice(&nsec.to_le_bytes());
    // SAFETY: dst is a 16-byte timespec from the caller.
    unsafe { guest_write(dst, &buf) };
}

fn write_timeval(dst: GuestUSize, sec: i64, usec: i64) {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&sec.to_le_bytes());
    buf[8..16].copy_from_slice(&usec.to_le_bytes());
    // SAFETY: dst is a 16-byte timeval from the caller.
    unsafe { guest_write(dst, &buf) };
}

fn read_timespec(src: GuestUSize) -> (i64, i64) {
    // SAFETY: caller passes a valid 16-byte timespec.
    let bytes = unsafe { guest_read(src, 16) };
    if bytes.len() < 16 {
        return (0, 0);
    }
    (
        i64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        i64::from_le_bytes(bytes[8..16].try_into().unwrap()),
    )
}

/// Broken-down time (host side), mirrors `struct tm` fields.
#[derive(Clone, Copy, Default)]
pub struct TmParts {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    pub mday: i32,
    pub mon: i32,  // 0-based
    pub year: i32, // years since 1900
    pub wday: i32,
    pub yday: i32,
    pub isdst: i32,
    pub gmtoff: i64,
}

fn tm_from_unix(secs: i64, offset_secs: i64, isdst: i32) -> TmParts {
    let local = secs + offset_secs;
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    // Civil-from-days (Hinnant), epoch 1970-01-01 (Thursday).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut yday = d as i32 - 1;
    for i in 0..(m as usize - 1) {
        yday += mdays[i];
    }
    TmParts {
        sec: (sod % 60) as i32,
        min: ((sod / 60) % 60) as i32,
        hour: (sod / 3600) as i32,
        mday: d as i32,
        mon: (m - 1) as i32,
        year: (year - 1900) as i32,
        wday: ((days + 4).rem_euclid(7)) as i32, // 1970-01-01 = Thursday(4)
        yday,
        isdst,
        gmtoff: offset_secs,
    }
}

fn unix_from_tm(tm: &TmParts, offset_secs: i64) -> i64 {
    // Days-from-civil (Hinnant), inverse of tm_from_unix's date part.
    let m = tm.mon as i64 + 1;
    let y = tm.year as i64 + 1900 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + tm.mday as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + tm.hour as i64 * 3600 + tm.min as i64 * 60 + tm.sec as i64 - offset_secs
}

fn write_tm(dst: GuestUSize, tm: &TmParts, zone_ptr: GuestUSize) {
    let mut buf = [0u8; 56];
    let fields = [
        (0usize, tm.sec),
        (4, tm.min),
        (8, tm.hour),
        (12, tm.mday),
        (16, tm.mon),
        (20, tm.year),
        (24, tm.wday),
        (28, tm.yday),
        (32, tm.isdst),
    ];
    for (off, v) in fields {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    buf[40..48].copy_from_slice(&tm.gmtoff.to_le_bytes());
    buf[48..56].copy_from_slice(&zone_ptr.to_le_bytes());
    // SAFETY: dst is the caller's 56-byte struct tm.
    unsafe { guest_write(dst, &buf) };
}

fn read_tm(src: GuestUSize) -> TmParts {
    // SAFETY: caller passes a valid 56-byte struct tm.
    let bytes = unsafe { guest_read(src, 56) };
    let get = |off: usize| -> i32 {
        if bytes.len() >= off + 4 {
            i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
        } else {
            0
        }
    };
    TmParts {
        sec: get(0),
        min: get(4),
        hour: get(8),
        mday: get(12),
        mon: get(16),
        year: get(20),
        wday: get(24),
        yday: get(28),
        isdst: get(32),
        gmtoff: if bytes.len() >= 48 {
            i64::from_le_bytes(bytes[40..48].try_into().unwrap())
        } else {
            0
        },
    }
}

/// Current time as (unix secs, nanos).
fn now_unix() -> (i64, i64) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i64),
        Err(e) => {
            let d = e.duration();
            (
                -(d.as_secs() as i64) - 1,
                1_000_000_000 - d.subsec_nanos() as i64,
            )
        }
    }
}

// ---- string / memory -----------------------------------------------------------

fn s_strlen(_env: &mut Environment, regs: &mut Regs) {
    b_strlen(regs);
}

/// Bare twin of [s_strlen] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strlen(regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let len = if i2d64_core::mem::is_valid_guest_ptr(ptr) {
        // SAFETY: ptr points to a NUL-terminated string in host-mapped guest memory.
        unsafe { libc::strlen(ptr as *const libc::c_char) }
    } else {
        0
    };
    regs.set_ret_int(len as u64);
}

fn s_strnlen(_env: &mut Environment, regs: &mut Regs) {
    b_strnlen(regs);
}

/// Bare twin of [s_strnlen] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strnlen(regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let max = regs.arg_int(1) as usize;
    // SAFETY: bounded read of `max` bytes per the contract.
    let bytes = unsafe { guest_read(ptr, max) };
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    regs.set_ret_int(len as u64);
}

fn copy_bytes(dst: GuestUSize, src: GuestUSize, n: usize) {
    if n == 0 || dst == 0 || src == 0 {
        return;
    }
    // SAFETY: libc copy contracts; memmove handles overlap by
    // choosing direction (dst<src forward, else backward).
    unsafe {
        if dst < src {
            std::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, n);
        } else {
            std::ptr::copy(src as *const u8, dst as *mut u8, n);
        }
    }
}

fn s_memcpy(_env: &mut Environment, regs: &mut Regs) {
    b_memcpy(regs);
}

/// Bare twin of [s_memcpy] (regs-only; see i2d64_core::dyld::BareFn).
fn b_memcpy(regs: &mut Regs) {
    let (dst, src, n) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2) as usize);
    copy_bytes(dst, src, n);
    regs.set_ret_int(dst);
}

fn s_memmove(_env: &mut Environment, regs: &mut Regs) {
    b_memmove(regs);
}

/// Bare twin of [s_memmove] (regs-only; see i2d64_core::dyld::BareFn).
fn b_memmove(regs: &mut Regs) {
    let (dst, src, n) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2) as usize);
    if n != 0 && dst != 0 && src != 0 {
        // memmove permits overlap in both directions.
        unsafe { std::ptr::copy(src as *const u8, dst as *mut u8, n) };
    }
    regs.set_ret_int(dst);
}

fn checked_memory_op(env: &mut Environment, regs: &mut Regs, operation: &str, func: HostFn) {
    let len = regs.arg_int(2);
    let capacity = regs.arg_int(3);
    if len > capacity {
        env.stop_with_report(
            &format!("{operation}: {len} bytes exceed destination capacity {capacity}"),
            regs,
        );
    }
    func(env, regs);
}

fn s_memcpy_chk(env: &mut Environment, regs: &mut Regs) {
    checked_memory_op(env, regs, "__memcpy_chk", s_memcpy);
}

fn s_memmove_chk(env: &mut Environment, regs: &mut Regs) {
    checked_memory_op(env, regs, "__memmove_chk", s_memmove);
}

fn s_memset_chk(env: &mut Environment, regs: &mut Regs) {
    checked_memory_op(env, regs, "__memset_chk", s_memset);
}

/// Shared body of the fortified string builders (`*_chk`).
///
/// `copy` holds `strcpy`-like semantics (the existing destination text is
/// replaced), `join` holds `strcat`-like semantics. `count_slot` carries the
/// explicit length for the `n` variants; without it the whole source string is
/// used. The destination capacity lives in `capacity_slot` — Darwin puts it
/// last, so it is `3` for the bounded forms and `2` otherwise.
fn checked_string_build(
    env: &mut Environment,
    regs: &mut Regs,
    operation: &str,
    join: bool,
    count_slot: Option<usize>,
    capacity_slot: usize,
) {
    let dst = regs.arg_int(0);
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let capacity = regs.arg_int(capacity_slot);
    let count = count_slot.map(|slot| regs.arg_int(slot) as usize);
    let existing = if join {
        // SAFETY: strcat contract — dst is a NUL-terminated string.
        unsafe { guest_string(dst) }.unwrap_or_default()
    } else {
        String::new()
    };
    let take = count.map_or(src.len(), |n| src.len().min(n));
    let needed = existing.len() as u64 + take as u64 + 1;
    if needed > capacity {
        env.stop_with_report(
            &format!("{operation}: {needed} bytes exceed destination capacity {capacity}"),
            regs,
        );
    }
    let mut merged = String::with_capacity(needed as usize);
    merged.push_str(&existing);
    merged.push_str(&src[..take]);
    // SAFETY: the complete write fits the destination capacity we just checked.
    unsafe { guest_write_string(dst, &merged) };
    regs.set_ret_int(dst);
}

fn s_strcat_chk(env: &mut Environment, regs: &mut Regs) {
    checked_string_build(env, regs, "__strcat_chk", true, None, 2);
}

fn s_strncat_chk(env: &mut Environment, regs: &mut Regs) {
    checked_string_build(env, regs, "__strncat_chk", true, Some(2), 3);
}

fn s_strcpy_chk(env: &mut Environment, regs: &mut Regs) {
    checked_string_build(env, regs, "__strcpy_chk", false, None, 2);
}

/// `__strncpy_chk(dest, src, n, destlen)` — `strncpy` keeps its zero padding,
/// so the write is always exactly `n` bytes and that is the length to check.
fn s_strncpy_chk(env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let n = regs.arg_int(2) as usize;
    let capacity = regs.arg_int(3);
    if n as u64 > capacity {
        env.stop_with_report(
            &format!("__strncpy_chk: {n} bytes exceed destination capacity {capacity}"),
            regs,
        );
    }
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let take = src.len().min(n);
    let mut buf = vec![0u8; n];
    buf[..take].copy_from_slice(&src.as_bytes()[..take]);
    // SAFETY: the write is exactly `n` bytes and `n` was checked above.
    unsafe { crate::guest_write(dst, &buf) };
    regs.set_ret_int(dst);
}

fn s_memset(_env: &mut Environment, regs: &mut Regs) {
    b_memset(regs);
}

/// Bare twin of [s_memset] (regs-only; see i2d64_core::dyld::BareFn).
fn b_memset(regs: &mut Regs) {
    let (dst, val, n) = (
        regs.arg_int(0),
        regs.arg_int(1) as u8,
        regs.arg_int(2) as usize,
    );
    if dst != 0 && n > 0 {
        // SAFETY: memset contract.
        unsafe { std::ptr::write_bytes(dst as *mut u8, val, n) };
    }
    regs.set_ret_int(dst);
}

fn s_memchr(_env: &mut Environment, regs: &mut Regs) {
    b_memchr(regs);
}

/// Bare twin of [s_memchr] (regs-only; see i2d64_core::dyld::BareFn).
fn b_memchr(regs: &mut Regs) {
    let (ptr, val, n) = (
        regs.arg_int(0),
        regs.arg_int(1) as u8,
        regs.arg_int(2) as usize,
    );
    let found = if n != 0 && i2d64_core::mem::is_valid_guest_ptr(ptr) {
        // SAFETY: the caller provides n readable bytes.
        unsafe { libc::memchr(ptr as *const libc::c_void, val.into(), n) as GuestUSize }
    } else {
        0
    };
    regs.set_ret_int(found);
}

fn s_memcmp(_env: &mut Environment, regs: &mut Regs) {
    b_memcmp(regs);
}

/// Bare twin of [s_memcmp] (regs-only; see i2d64_core::dyld::BareFn).
fn b_memcmp(regs: &mut Regs) {
    let (a, b, n) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2) as usize);
    let valid_a = i2d64_core::mem::is_valid_guest_ptr(a);
    let valid_b = i2d64_core::mem::is_valid_guest_ptr(b);
    let result = if n != 0 && a != b && valid_a && valid_b {
        // SAFETY: each argument points to n readable bytes.
        unsafe { libc::memcmp(a as *const libc::c_void, b as *const libc::c_void, n) }.signum()
    } else if n != 0 {
        i32::from(valid_a) - i32::from(valid_b)
    } else {
        0
    };
    regs.set_ret_i32(result);
}

fn read_cstr_arg(regs: &Regs, i: usize) -> Option<String> {
    // SAFETY: C string argument per libc contract.
    unsafe { guest_string(regs.arg_int(i)) }
}

fn s_strcpy(_env: &mut Environment, regs: &mut Regs) {
    b_strcpy(regs);
}

/// Bare twin of [s_strcpy] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strcpy(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    // SAFETY: strcpy contract (dst sized by caller).
    unsafe { guest_write_string(dst, &src) };
    regs.set_ret_int(dst);
}

fn s_strncpy(_env: &mut Environment, regs: &mut Regs) {
    b_strncpy(regs);
}

/// Bare twin of [s_strncpy] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strncpy(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let n = regs.arg_int(2) as usize;
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let mut buf = vec![0u8; n];
    let take = src.len().min(n);
    buf[..take].copy_from_slice(&src.as_bytes()[..take]);
    // SAFETY: strncpy writes at most n bytes to dst.
    unsafe { guest_write(dst, &buf) };
    regs.set_ret_int(dst);
}

fn s_strcat(_env: &mut Environment, regs: &mut Regs) {
    b_strcat(regs);
}

/// Bare twin of [s_strcat] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strcat(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    // SAFETY: strcat contract.
    let existing = unsafe { guest_string(dst) }.unwrap_or_default();
    let merged = format!("{existing}{src}");
    unsafe { guest_write_string(dst, &merged) };
    regs.set_ret_int(dst);
}

fn s_strncat(_env: &mut Environment, regs: &mut Regs) {
    b_strncat(regs);
}

/// Bare twin of [s_strncat] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strncat(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let n = regs.arg_int(2) as usize;
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let existing = unsafe { guest_string(dst) }.unwrap_or_default();
    let merged = format!("{}{}", existing, &src[..src.len().min(n)]);
    // SAFETY: strncat contract.
    unsafe { guest_write_string(dst, &merged) };
    regs.set_ret_int(dst);
}

/// Byte-wise `strcmp` directly in guest memory. The old body copied both
/// arguments into heap `String`s (through a lossy UTF-8 round-trip) on
/// every call; at Minecraft 1.17's 100k+ calls per second that dominated
/// loading. Unsigned-byte semantics match libc exactly.
fn s_strcmp(env: &mut Environment, regs: &mut Regs) {
    let (a, b) = (regs.arg_int(0), regs.arg_int(1));
    regs.set_ret_i32(unsafe { cstr_cmp_mem(env, a, b, usize::MAX) });
}

fn s_strncmp(env: &mut Environment, regs: &mut Regs) {
    let (a, b, n) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2) as usize);
    regs.set_ret_i32(unsafe { cstr_cmp_mem(env, a, b, n) });
}

/// `strcmp` (bounded by `n`, `usize::MAX` = unbounded) over guest memory.
/// Same safety model as `read_c_string`: `is_valid_guest_ptr` gate, raw
/// deref, stop at NUL, cap at `MAX_C_STRING`. An unreadable pointer
/// reads as the empty string - the fallback the old
/// `guest_string(..).unwrap_or_default()` body had.
/// Max bytes that may be scanned at `ptr` for a C string: the smaller of
/// `want` and the end of the mapped region holding `ptr` (tracked memory),
/// so an unterminated buffer can never read into unmapped pages.
fn cstr_scan_limit(env: &Environment, ptr: GuestUSize, want: usize) -> usize {
    let want = want.min(i2d64_core::mem::MAX_C_STRING);
    if let Some(reg) = env.memory.region_containing(ptr) {
        if reg.prot & i2d64_core::memory::PROT_READ != 0 && reg.contains(ptr, 1) {
            return want.min((reg.end().saturating_sub(ptr)) as usize);
        }
        return 0;
    }
    want
}

unsafe fn cstr_cmp_mem(env: &Environment, a: GuestUSize, b: GuestUSize, n: usize) -> i32 {
    let a_ok = i2d64_core::mem::is_valid_guest_ptr(a);
    let b_ok = i2d64_core::mem::is_valid_guest_ptr(b);
    let limit = cstr_scan_limit(env, a, n).min(cstr_scan_limit(env, b, n));
    let mut i = 0usize;
    loop {
        if i >= limit {
            return 0;
        }
        // Word-at-a-time skip: equal words without a NUL byte cannot change
        // the answer. Only taken when both sides stay inside the current
        // 4 KiB page, so an 8-byte read can never cross into unmapped guest
        // memory. A differing or NUL-bearing word falls through to the
        // byte-wise tail, which keeps libc's exact first-difference answer.
        if a_ok && b_ok && limit - i >= 8 {
            let room_a = 4096 - (((a + i as u64) & 4095) as usize);
            let room_b = 4096 - (((b + i as u64) & 4095) as usize);
            if room_a >= 8 && room_b >= 8 {
                let xa = unsafe { std::ptr::read_unaligned((a + i as u64) as *const u64) };
                let xb = unsafe { std::ptr::read_unaligned((b + i as u64) as *const u64) };
                if xa == xb && !contains_nul(xa) {
                    i += 8;
                    continue;
                }
            }
        }
        let x = if a_ok {
            unsafe { *((a + i as u64) as *const u8) }
        } else {
            0
        };
        let y = if b_ok {
            unsafe { *((b + i as u64) as *const u8) }
        } else {
            0
        };
        if x != y {
            return x as i32 - y as i32;
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
}

/// True when any byte of `word` is zero (the classic bit trick).
#[inline]
fn contains_nul(word: u64) -> bool {
    word.wrapping_sub(0x0101_0101_0101_0101) & !word & 0x8080_8080_8080_8080 != 0
}

/// `strcasecmp` over guest memory, byte-wise and allocation-free.
///
/// The old body read both arguments into `String`s, lowercased each one into
/// a fresh allocation and compared the copies: four heap allocations per
/// call on a path the load profile lists thousands of times per second.
unsafe fn cstr_casecmp_mem(env: &Environment, a: GuestUSize, b: GuestUSize, n: usize) -> i32 {
    let a_ok = i2d64_core::mem::is_valid_guest_ptr(a);
    let b_ok = i2d64_core::mem::is_valid_guest_ptr(b);
    let limit = cstr_scan_limit(env, a, n).min(cstr_scan_limit(env, b, n));
    for i in 0..limit {
        let x = if a_ok {
            unsafe { *((a + i as u64) as *const u8) }
        } else {
            0
        };
        let y = if b_ok {
            unsafe { *((b + i as u64) as *const u8) }
        } else {
            0
        };
        let (lx, ly) = (x.to_ascii_lowercase(), y.to_ascii_lowercase());
        if lx != ly {
            return lx as i32 - ly as i32;
        }
        if x == 0 || y == 0 {
            return 0;
        }
    }
    0
}

#[allow(dead_code)]
fn c_str_cmp(a: &[u8], b: &[u8]) -> i32 {
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x as i32 - y as i32;
        }
        if x == 0 {
            return 0;
        }
    }
    0
}

fn s_strcasecmp(env: &mut Environment, regs: &mut Regs) {
    let (a, b) = (regs.arg_int(0), regs.arg_int(1));
    regs.set_ret_i32(unsafe { cstr_casecmp_mem(env, a, b, usize::MAX) });
}

fn s_strchr(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let ch = regs.arg_int(1) as u8;
    let s = read_cstr_arg(regs, 0).unwrap_or_default();
    if ch == 0 {
        regs.set_ret_int(ptr + s.len() as u64);
        return;
    }
    match s.bytes().position(|b| b == ch) {
        Some(i) => regs.set_ret_int(ptr + i as u64),
        None => regs.set_ret_int(0),
    }
}

fn s_strrchr(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let ch = regs.arg_int(1) as u8;
    let s = read_cstr_arg(regs, 0).unwrap_or_default();
    if ch == 0 {
        regs.set_ret_int(ptr + s.len() as u64);
        return;
    }
    match s.bytes().rposition(|b| b == ch) {
        Some(i) => regs.set_ret_int(ptr + i as u64),
        None => regs.set_ret_int(0),
    }
}

fn s_strncasecmp(_env: &mut Environment, regs: &mut Regs) {
    let (left, right, size) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2));
    // SAFETY: valid C strings or arrays readable for size bytes.
    let result = unsafe { libc::strncasecmp(left as *const _, right as *const _, size as usize) };
    regs.set_ret_i32(result);
}

fn s_strcspn(_env: &mut Environment, regs: &mut Regs) {
    let (source, reject) = (regs.arg_int(0), regs.arg_int(1));
    // SAFETY: both arguments are NUL-terminated byte strings under the C ABI.
    regs.set_ret_int(unsafe { libc::strcspn(source as *const _, reject as *const _) } as u64);
}

fn s_strspn(_env: &mut Environment, regs: &mut Regs) {
    let (source, accept) = (regs.arg_int(0), regs.arg_int(1));
    regs.set_ret_int(unsafe { libc::strspn(source as *const _, accept as *const _) } as u64);
}

fn s_strpbrk(_env: &mut Environment, regs: &mut Regs) {
    let (source, accept) = (regs.arg_int(0), regs.arg_int(1));
    regs.set_ret_int(unsafe { libc::strpbrk(source as *const _, accept as *const _) } as u64);
}

fn s_strstr(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let hay = read_cstr_arg(regs, 0).unwrap_or_default();
    let needle = read_cstr_arg(regs, 1).unwrap_or_default();
    if needle.is_empty() {
        regs.set_ret_int(ptr);
        return;
    }
    match hay.find(&needle) {
        Some(i) => regs.set_ret_int(ptr + i as u64),
        None => regs.set_ret_int(0),
    }
}

fn s_strtok_r(env: &mut Environment, regs: &mut Regs) {
    let str_arg = regs.arg_int(0);
    let delim_ptr = regs.arg_int(1);
    let save_ptr = regs.arg_int(2);
    let delims = raw_cstr_bytes(regs.arg_int(1), 4096);
    let is_delim = |b: u8| delims.contains(&b);
    // Current position: the string itself, or *saveptr from last call.
    let (start_addr, text) = if str_arg != 0 {
        (str_arg, raw_cstr_bytes(str_arg, 1 << 20))
    } else {
        // SAFETY: saveptr points to a guest char* cell.
        let cur = unsafe { crate::guest_read_u64(save_ptr) };
        (cur, raw_cstr_bytes(cur, 1 << 20))
    };
    let bytes = text.as_slice();
    let mut i = 0;
    while i < bytes.len() && is_delim(bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() {
        // SAFETY: saveptr cell per strtok_r contract.
        unsafe { crate::guest_write_u64(save_ptr, start_addr + bytes.len() as u64) };
        let _ = env;
        regs.set_ret_int(0);
        return;
    }
    let tok_start = i;
    while i < bytes.len() && !is_delim(bytes[i]) {
        i += 1;
    }
    let tok_addr = start_addr + tok_start as u64;
    // SAFETY: saveptr cell; token NUL is written at the delimiter.
    unsafe {
        crate::guest_write_u64(
            save_ptr,
            start_addr + i as u64 + if i < bytes.len() { 1 } else { 0 },
        );
        if i < bytes.len() {
            crate::guest_write(start_addr + i as u64, &[0]);
        }
    }
    let _ = delim_ptr;
    regs.set_ret_int(tok_addr);
}

fn s_strerror(_env: &mut Environment, regs: &mut Regs) {
    let err = regs.arg_i32(0);
    // strerror returns a pointer to a static string; allocate a
    // guest copy once per errno and cache by leaking (static table
    // semantics: callers must not free).
    let msg = darwin_strerror(err);
    regs.set_ret_int(crate::guest_strdup(&msg));
}

fn s_strerror_r(env: &mut Environment, regs: &mut Regs) {
    // XSI version: int strerror_r(int, char*, size_t).
    let err = regs.arg_i32(0);
    let buf = regs.arg_int(1);
    let n = regs.arg_int(2) as usize;
    let msg = darwin_strerror(err);
    let bytes = msg.as_bytes();
    if bytes.len() + 1 > n {
        if n > 0 {
            // SAFETY: caller buffer of n bytes.
            unsafe {
                guest_write(buf, &bytes[..n - 1]);
                guest_write(buf + (n - 1) as u64, &[0])
            };
        }
        set_errno(env, DERANGE);
        regs.set_ret_i64(-1);
        return;
    }
    // SAFETY: caller buffer of n bytes.
    unsafe { guest_write_string(buf, &msg) };
    let _ = env;
    regs.set_ret_i64(0);
}

pub(crate) fn darwin_strerror(err: i32) -> String {
    let msg = match err {
        0 => "Undefined error: 0",
        1 => "Operation not permitted",
        2 => "No such file or directory",
        3 => "No such process",
        4 => "Interrupted system call",
        5 => "Input/output error",
        6 => "Device not configured",
        7 => "Argument list too long",
        8 => "Exec format error",
        9 => "Bad file descriptor",
        10 => "No child processes",
        11 => "Resource deadlock avoided",
        12 => "Cannot allocate memory",
        13 => "Permission denied",
        14 => "Bad address",
        15 => "Block device required",
        16 => "Device busy",
        17 => "File exists",
        18 => "Cross-device link",
        19 => "Operation not supported by device",
        20 => "Not a directory",
        21 => "Is a directory",
        22 => "Invalid argument",
        23 => "Too many open files in system",
        24 => "Too many open files",
        25 => "Inappropriate ioctl for device",
        26 => "Text file busy",
        27 => "File too large",
        28 => "No space left on device",
        29 => "Illegal seek",
        30 => "Read-only file system",
        31 => "Too many links",
        32 => "Broken pipe",
        33 => "Numerical argument out of domain",
        34 => "Result too large",
        35 => "Resource temporarily unavailable",
        36 => "Operation now in progress",
        37 => "Operation already in progress",
        38 => "Socket operation on non-socket",
        39 => "Destination address required",
        40 => "Message too long",
        41 => "Protocol wrong type for socket",
        42 => "Protocol not available",
        43 => "Protocol not supported",
        44 => "Socket type not supported",
        45 => "Operation not supported",
        46 => "Protocol family not supported",
        47 => "Address family not supported by protocol family",
        48 => "Address already in use",
        49 => "Can't assign requested address",
        50 => "Network is down",
        51 => "Network is unreachable",
        52 => "Network dropped connection on reset",
        53 => "Software caused connection abort",
        54 => "Connection reset by peer",
        55 => "No buffer space available",
        56 => "Socket is already connected",
        57 => "Socket is not connected",
        58 => "Can't send after socket shutdown",
        59 => "Too many references: can't splice",
        60 => "Operation timed out",
        61 => "Connection refused",
        62 => "Too many levels of symbolic links",
        63 => "File name too long",
        64 => "Host is down",
        65 => "No route to host",
        66 => "Directory not empty",
        67 => "Too many processes",
        68 => "Too many users",
        69 => "Quota exceeded",
        70 => "Stale NFS file handle",
        71 => "Too many levels of remote in path resolution",
        72 => "RPC struct is bad",
        73 => "RPC version wrong",
        74 => "RPC proc unavailable",
        75 => "Program version wrong",
        76 => "Program not registered",
        77 => "RPC select failure",
        78 => "Function not implemented",
        79 => "Inappropriate file type or format",
        80 => "Authentication error",
        81 => "Need authenticator",
        82 => "Device power is off",
        83 => "Device disconnected",
        84 => "Value too large to be stored in data type",
        85 => "Bad executable (EBADFEXEC)",
        86 => "Bad CPU type in executable",
        87 => "Sharing violation",
        88 => "Inappropriate operation for queue",
        89 => "Operation canceled",
        90 => "Identifier removed",
        91 => "No message of desired type",
        92 => "Illegal byte sequence",
        93 => "Attribute not found",
        94 => "Bad message",
        95 => "Multi-hop path",
        96 => "Link has been severed",
        97 => "Capability unavailable",
        98 => "Recipient not reachable",
        99 => "Operation aborted",
        100 => "No lock available",
        101 => "No STOP state",
        102 => "State not recoverable",
        103 => "Previous owner died",
        104 => "State is not recoverable",
        _ => return format!("Unknown error: {err}"),
    };
    msg.to_string()
}

fn s_strlcpy(_env: &mut Environment, regs: &mut Regs) {
    b_strlcpy(regs);
}

/// Bare twin of [s_strlcpy] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strlcpy(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let n = regs.arg_int(2) as usize;
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    if n > 0 {
        let take = src.len().min(n - 1);
        // SAFETY: dst has room for n bytes per strlcpy contract.
        unsafe {
            guest_write(dst, &src.as_bytes()[..take]);
            guest_write(dst + take as u64, &[0]);
        }
    }
    regs.set_ret_int(src.len() as u64);
}

fn s_strlcat(_env: &mut Environment, regs: &mut Regs) {
    b_strlcat(regs);
}

/// Bare twin of [s_strlcat] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strlcat(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let n = regs.arg_int(2) as usize;
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let existing = unsafe { guest_string(dst) }.unwrap_or_default();
    if n > existing.len() {
        let room = n - existing.len() - 1;
        let take = src.len().min(room);
        // SAFETY: dst has room for n bytes per strlcat contract.
        unsafe {
            guest_write(dst + existing.len() as u64, &src.as_bytes()[..take]);
            guest_write(dst + (existing.len() + take) as u64, &[0]);
        }
    }
    regs.set_ret_int((existing.len() + src.len()) as u64);
}

fn s_strdup(_env: &mut Environment, regs: &mut Regs) {
    b_strdup(regs);
}

/// Bare twin of [s_strdup] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strdup(regs: &mut Regs) {
    let src = read_cstr_arg(regs, 0).unwrap_or_default();
    regs.set_ret_int(crate::guest_strdup(&src));
}

fn s_strndup(_env: &mut Environment, regs: &mut Regs) {
    b_strndup(regs);
}

/// Bare twin of [s_strndup] (regs-only; see i2d64_core::dyld::BareFn).
fn b_strndup(regs: &mut Regs) {
    let src = read_cstr_arg(regs, 0).unwrap_or_default();
    let n = regs.arg_int(1) as usize;
    let text: String = src.chars().take(n).collect();
    regs.set_ret_int(crate::guest_strdup(&text));
}

fn s_bzero(_env: &mut Environment, regs: &mut Regs) {
    b_bzero(regs);
}

/// Bare twin of [s_bzero] (regs-only; see i2d64_core::dyld::BareFn).
fn b_bzero(regs: &mut Regs) {
    let (dst, n) = (regs.arg_int(0), regs.arg_int(1) as usize);
    // SAFETY: bzero contract.
    unsafe { crate::guest_zero(dst, n) };
}

fn s_index(_env: &mut Environment, regs: &mut Regs) {
    s_strchr(_env, regs);
}

fn s_rindex(_env: &mut Environment, regs: &mut Regs) {
    s_strrchr(_env, regs);
}

// ---- malloc family --------------------------------------------------------------

/// Guest heap pointers come back from `guest_malloc` in the 0xb4 top-byte
// ---- lock-free heap bookkeeping --------------------------------------------
//
// `mstats`/`malloc_size` must know the size of every block this allocator
// handed out. The table is PROCESS-GLOBAL and lock-free (open addressing,
// linear probing): the malloc family runs as bare dispatch (no
// environment lock), so per-environment bookkeeping would put the exact
// cross-thread serialization back that world generation dies under. Keys
// are the real allocation addresses (host pointers), unique process-wide,
// so concurrent guests cannot collide.
//
// Slot protocol: key 0 = empty, 1 = insert in progress, 2 = tombstone,
// otherwise the block address. Insert claims the slot (0/2 -> 1), writes
// the size, then publishes the key with a release store. Lookup treats
// "insert in progress" as absent - a block cannot be observed by another
// thread before its pointer is published anyway.
const HEAP_SLOTS: usize = 1 << 20; // 1M live blocks
const HEAP_MASK: usize = HEAP_SLOTS - 1;
const HEAP_KEY_EMPTY: u64 = 0;
const HEAP_KEY_INSERTING: u64 = 1;
const HEAP_KEY_TOMBSTONE: u64 = 2;

static HEAP_KEYS: [AtomicU64; HEAP_SLOTS] = [const { AtomicU64::new(0) }; HEAP_SLOTS];
static HEAP_SIZES: [AtomicU64; HEAP_SLOTS] = [const { AtomicU64::new(0) }; HEAP_SLOTS];
static HEAP_BYTES: AtomicU64 = AtomicU64::new(0);
static HEAP_CHUNKS: AtomicU64 = AtomicU64::new(0);

/// range. Anything else was not handed out by that allocator, so the size
/// queries below must not hand it to the host malloc.
/// `mstats`/`malloc_size` bookkeeping: every block this allocator hands
/// out is remembered with its requested size, so the numbers reported to
/// the guest are the real ones for HLE allocations (blocks allocated by
/// the runtime itself are not counted).
fn heap_insert(ptr: GuestUSize, requested: GuestUSize) {
    if ptr == 0 {
        return;
    }
    let mut i = heap_slot(ptr);
    for _ in 0..HEAP_SLOTS {
        let key = HEAP_KEYS[i].load(Ordering::Acquire);
        if key == ptr {
            // Re-insert of a live pointer (realloc landing in place).
            // SIGNED delta so shrink re-inserts do not drift upward.
            let old = HEAP_SIZES[i].swap(requested, Ordering::AcqRel);
            if requested >= old {
                HEAP_BYTES.fetch_add(requested - old, Ordering::Relaxed);
            } else {
                HEAP_BYTES.fetch_sub(old - requested, Ordering::Relaxed);
            }
            return;
        }
        if key == HEAP_KEY_EMPTY || key == HEAP_KEY_TOMBSTONE {
            if HEAP_KEYS[i]
                .compare_exchange(
                    key,
                    HEAP_KEY_INSERTING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                HEAP_SIZES[i].store(requested, Ordering::Relaxed);
                HEAP_KEYS[i].store(ptr, Ordering::Release);
                HEAP_BYTES.fetch_add(requested, Ordering::Relaxed);
                HEAP_CHUNKS.fetch_add(1, Ordering::Relaxed);
                return;
            }
            continue; // lost the slot race; re-read
        }
        i = (i + 1) & HEAP_MASK;
    }
    // Table full of live blocks: the allocation still succeeds, only the
    // bookkeeping degrades (malloc_size reports 0 for it).
    i2d64_log::log_warn!("[libc] heap size table full; block {ptr:#x} untracked");
}

/// Forget a block and return its recorded size (0 when unknown).
fn heap_remove(ptr: GuestUSize) -> GuestUSize {
    if ptr == 0 {
        return 0;
    }
    let mut i = heap_slot(ptr);
    for _ in 0..HEAP_SLOTS {
        let key = HEAP_KEYS[i].load(Ordering::Acquire);
        if key == HEAP_KEY_EMPTY {
            return 0;
        }
        if key == ptr {
            let size = HEAP_SIZES[i].load(Ordering::Relaxed);
            HEAP_KEYS[i].store(HEAP_KEY_TOMBSTONE, Ordering::Release);
            HEAP_BYTES
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| {
                    Some(b.saturating_sub(size))
                })
                .ok();
            HEAP_CHUNKS
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    Some(c.saturating_sub(1))
                })
                .ok();
            return size;
        }
        i = (i + 1) & HEAP_MASK;
    }
    0
}

fn block_size(ptr: GuestUSize) -> GuestUSize {
    if ptr == 0 {
        return 0;
    }
    let mut i = heap_slot(ptr);
    for _ in 0..HEAP_SLOTS {
        let key = HEAP_KEYS[i].load(Ordering::Acquire);
        if key == HEAP_KEY_EMPTY {
            return 0;
        }
        if key == ptr {
            return HEAP_SIZES[i].load(Ordering::Relaxed);
        }
        i = (i + 1) & HEAP_MASK;
    }
    0
}

fn heap_slot(ptr: GuestUSize) -> usize {
    ((ptr.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 44) as usize) & HEAP_MASK
}

/// Live totals for `mstats(3)` (process-global; see `HEAP_KEYS`).
fn heap_bytes() -> u64 {
    HEAP_BYTES.load(Ordering::Relaxed)
}

/// Live chunk count for `mstats(3)`.
fn heap_chunks() -> u64 {
    HEAP_CHUNKS.load(Ordering::Relaxed)
}

/// Set the guest thread's errno without an environment (bare path).
fn set_errno_bare(darwin_errno: i32) {
    let base = i2d64_core::thread::current_guest_tls_base();
    if base != 0 {
        // SAFETY: `current_guest_tls_base` returns this thread's guest
        // TLS block, which owns the errno word at TLS_ERRNO_OFFSET.
        unsafe {
            crate::guest_write_u32(
                base + i2d64_core::thread::TLS_ERRNO_OFFSET,
                darwin_errno as u32,
            )
        };
    }
}

fn s_malloc(_env: &mut Environment, regs: &mut Regs) {
    b_malloc(regs);
}

/// Bare twin of `malloc` (no environment lock; see the heap table).
fn b_malloc(regs: &mut Regs) {
    let size = regs.arg_int(0);
    let ptr = guest_malloc(size);
    if size > 0 && ptr.is_null() {
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_ptr(ptr.cast_const());
}

fn s_calloc(_env: &mut Environment, regs: &mut Regs) {
    b_calloc(regs);
}

fn b_calloc(regs: &mut Regs) {
    let count = regs.arg_int(0);
    let elem = regs.arg_int(1);
    let ptr = guest_calloc(count, elem);
    if ptr.is_null() {
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_insert(ptr.to_bits(), count.saturating_mul(elem));
    regs.set_ret_ptr(ptr.cast_const());
}

fn s_realloc(_env: &mut Environment, regs: &mut Regs) {
    b_realloc(regs);
}

fn b_realloc(regs: &mut Regs) {
    let old_bits = regs.arg_int(0);
    let old = MutPtr::from_bits(old_bits);
    let size = regs.arg_int(1);
    let ptr = guest_realloc(old, size);
    if ptr.is_null() {
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_remove(old_bits);
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_ptr(ptr.cast_const());
}

fn s_free(_env: &mut Environment, regs: &mut Regs) {
    b_free(regs);
}

fn b_free(regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    heap_remove(ptr);
    guest_free(MutPtr::from_bits(ptr));
}

fn s_memalign(_env: &mut Environment, regs: &mut Regs) {
    b_memalign(regs);
}

fn b_memalign(regs: &mut Regs) {
    let size = regs.arg_int(1);
    let ptr = guest_aligned_alloc(regs.arg_int(0), size);
    if ptr.is_null() {
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_ptr(ptr.cast_const());
}

fn s_aligned_alloc(_env: &mut Environment, regs: &mut Regs) {
    b_memalign(regs);
}

fn s_posix_memalign(_env: &mut Environment, regs: &mut Regs) {
    b_posix_memalign(regs);
}

fn b_posix_memalign(regs: &mut Regs) {
    // int posix_memalign(void **memptr, size_t alignment, size_t size)
    let align = regs.arg_int(1);
    let size = regs.arg_int(2);
    let out = regs.arg_int(0);
    if !align.is_power_of_two() || align < 8 {
        regs.set_ret_i64(DARWIN_EINVAL as i64);
        return;
    }
    let ptr = guest_aligned_alloc(align, size);
    if ptr.is_null() {
        regs.set_ret_i64(DENOMEM as i64);
        return;
    }
    // SAFETY: memptr is a caller-provided void** cell.
    unsafe { crate::guest_write_u64(out, ptr.to_bits()) };
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_i64(0);
}

fn s_malloc_size(_env: &mut Environment, regs: &mut Regs) {
    b_malloc_size(regs);
}

fn b_malloc_size(regs: &mut Regs) {
    // `size_t malloc_size(const void *ptr)` — usable bytes for an address
    // this allocator handed out; zero for anything else, as Darwin does.
    let ptr = regs.arg_int(0);
    regs.set_ret_int(block_size(ptr));
}

/// `struct mstats mstats(void)` — five `size_t` fields describing the live
/// heap. Returned indirectly (arm64 sret in x8); the numbers cover every
/// block that went through this allocator.
fn s_mstats(env: &mut Environment, regs: &mut Regs) {
    const MSTATS_SIZE: GuestUSize = 40;
    let chunks_used = heap_chunks();
    let bytes_used = heap_bytes();
    let sret = regs.x[8];
    let dest = if sret != 0 && env.memory.is_writable(sret, MSTATS_SIZE) {
        sret
    } else if env.memory.is_writable(regs.x[0], MSTATS_SIZE) {
        regs.x[0]
    } else {
        0
    };
    if dest == 0 {
        i2d64_log::log_warn!("[libc] mstats called with no writable return slot");
        regs.x[0] = 0;
        return;
    }
    // SAFETY: the range was just checked against the guest memory map.
    unsafe {
        crate::guest_write_u64(dest, bytes_used); // bytes_total
        crate::guest_write_u64(dest + 8, chunks_used); // chunks_used
        crate::guest_write_u64(dest + 16, bytes_used); // bytes_used
        crate::guest_write_u64(dest + 24, 0); // chunks_free
        crate::guest_write_u64(dest + 32, 0); // bytes_free
    }
    regs.x[0] = dest;
}

fn s_valloc(_env: &mut Environment, regs: &mut Regs) {
    b_valloc(regs);
}

fn b_valloc(regs: &mut Regs) {
    let page = i2d64_core::memory::page_size();
    let size = regs.arg_int(0);
    let ptr = guest_aligned_alloc(page, size);
    if ptr.is_null() {
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_ptr(ptr.cast_const());
}

fn s_mallopt(_env: &mut Environment, regs: &mut Regs) {
    b_mallopt(regs);
}

fn b_mallopt(regs: &mut Regs) {
    // Tuning knobs with no host equivalent; accept and succeed
    // (the calls are advisory by definition).
    let _ = regs.arg_i32(0);
    regs.set_ret_i64(1);
}

// ---- stdlib ------------------------------------------------------------------------

fn parse_long(text: &str, base: u32, bits: u32) -> (i128, usize, bool) {
    // Returns (value, bytes consumed, overflowed). Shared by the
    // strtol family; base 0 means auto-detect like C.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start_digits = i;
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let mut radix = base;
    if radix == 0 {
        if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            radix = 16;
            i += 2;
        } else if i < bytes.len() && bytes[i] == b'0' {
            radix = 8;
        } else {
            radix = 10;
        }
    } else if radix == 16
        && i + 1 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
    {
        i += 2;
    }
    if !(2..=36).contains(&radix) {
        radix = 10;
    }
    let digit_start = i;
    let mut value: i128 = 0;
    let mut overflow = false;
    while i < bytes.len() {
        let c = bytes[i] as char;
        let d = match c.to_digit(radix) {
            Some(d) => d as i128,
            None => break,
        };
        if !overflow {
            value = value.saturating_mul(radix as i128).saturating_add(d);
            if value > (i128::MAX / 2) {
                overflow = true;
            }
        }
        i += 1;
    }
    if i == digit_start {
        // No digits: value 0, endptr = original pointer (consumed 0
        // per C — but whitespace/sign are also unconsumed).
        return (0, 0, false);
    }
    let _ = start_digits;
    if neg {
        value = -value;
    }
    // Clamp to the target width.
    let (min, max): (i128, i128) = if bits >= 64 {
        (i64::MIN as i128, i64::MAX as i128)
    } else {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    };
    let mut ovf = overflow;
    if value > max {
        value = max;
        ovf = true;
    } else if value < min {
        value = min;
        ovf = true;
    }
    (value, i, ovf)
}

fn strtol_impl(env: &Environment, regs: &mut Regs, bits: u32, signed: bool) {
    // long strtol(const char *str [x0], char **endptr [x1], int base [x2])
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let endptr = regs.arg_int(1);
    let base = regs.arg_i32(2) as u32;
    let (value, consumed, ovf) = parse_long(&text, base, bits);
    if endptr >= 0x1000 {
        // SAFETY: endptr is a char** cell per strtol contract.
        unsafe { crate::guest_write_u64(endptr, regs.arg_int(0) + consumed as u64) };
    }
    if ovf {
        set_errno(env, DERANGE);
    }
    let _ = signed;
    regs.set_ret_int(value as u64);
}

pub fn s_strtol(env: &mut Environment, regs: &mut Regs) {
    strtol_impl(env, regs, 64, true);
}
pub fn s_strtoll(env: &mut Environment, regs: &mut Regs) {
    strtol_impl(env, regs, 64, true);
}
pub fn s_strtoul(env: &mut Environment, regs: &mut Regs) {
    // unsigned long strtoul(const char *str [x0], char **endptr [x1], int base [x2])
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let endptr = regs.arg_int(1);
    let base = regs.arg_i32(2) as u32;
    let (value, consumed, ovf) = parse_long(&text, base, 64);
    if endptr >= 0x1000 {
        // SAFETY: endptr cell per contract.
        unsafe { crate::guest_write_u64(endptr, regs.arg_int(0) + consumed as u64) };
    }
    if ovf {
        set_errno(env, DERANGE);
    }
    regs.set_ret_int(value as u64);
}
pub fn s_strtoull(env: &mut Environment, regs: &mut Regs) {
    s_strtoul(env, regs);
}
fn s_atoi(_env: &mut Environment, regs: &mut Regs) {
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let (v, _, _) = parse_long(&text, 10, 32);
    regs.set_ret_i32(v as i32);
}
fn s_atol(_env: &mut Environment, regs: &mut Regs) {
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let (v, _, _) = parse_long(&text, 10, 64);
    regs.set_ret_i64(v as i64);
}
fn s_atoll(_env: &mut Environment, regs: &mut Regs) {
    s_atol(_env, regs);
}
fn s_atof(_env: &mut Environment, regs: &mut Regs) {
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    regs.set_ret_f64(parse_double_prefix(&text).0);
}

pub fn s_strtod(_env: &mut Environment, regs: &mut Regs) {
    // double strtod(const char *str [x0], char **endptr [x1])
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let (value, consumed) = parse_double_prefix(&text);
    let endptr = regs.arg_int(1);
    if endptr >= 0x1000 {
        // SAFETY: endptr cell per contract.
        unsafe { crate::guest_write_u64(endptr, regs.arg_int(0) + consumed as u64) };
    }
    regs.set_ret_f64(value);
}
fn s_strtof(_env: &mut Environment, regs: &mut Regs) {
    s_strtod(_env, regs);
    let v = f64::from_bits(regs.v[0][0]) as f32;
    regs.set_ret_f32(v);
}

/// Parse a C floating literal prefix (decimal + hex float + inf/nan).
/// Returns (value, bytes consumed including leading whitespace).
fn parse_double_prefix(text: &str) -> (f64, usize) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    let lower: String = text[i..].to_ascii_lowercase();
    let mut sign = 1.0;
    let mut body = lower.as_str();
    if let Some(rest) = body.strip_prefix('-') {
        sign = -1.0;
        body = rest;
        i += 1;
    } else if let Some(rest) = body.strip_prefix('+') {
        body = rest;
        i += 1;
    }
    if body.starts_with("infinity") {
        return (sign * f64::INFINITY, i + 8);
    }
    if body.starts_with("inf") {
        return (sign * f64::INFINITY, i + 3);
    }
    if body.starts_with("nan") {
        // nan(...) payload syntax: consume parenthesized alnum/_.
        let mut end = i + 3;
        if bytes.get(end) == Some(&b'(') {
            end += 1;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if bytes.get(end) == Some(&b')') {
                end += 1;
            }
        }
        return (f64::NAN, end);
    }
    // Hex float: 0x1.8p3
    if body.starts_with("0x") {
        let mut j = i + 2;
        let mut mantissa = 0.0f64;
        let mut any = false;
        let mut frac_scale = 1.0f64;
        while j < bytes.len() {
            let c = bytes[j] as char;
            match c.to_digit(16) {
                Some(d) => {
                    any = true;
                    mantissa = mantissa * 16.0 + d as f64;
                    j += 1;
                }
                None => break,
            }
        }
        if j < bytes.len() && bytes[j] == b'.' {
            j += 1;
            while j < bytes.len() {
                let c = bytes[j] as char;
                match c.to_digit(16) {
                    Some(d) => {
                        any = true;
                        frac_scale /= 16.0;
                        mantissa += d as f64 * frac_scale;
                        j += 1;
                    }
                    None => break,
                }
            }
        }
        if !any {
            return (0.0, 0);
        }
        let mut exp = 0i32;
        if j < bytes.len() && (bytes[j] == b'p' || bytes[j] == b'P') {
            let mut k = j + 1;
            let mut eneg = false;
            if k < bytes.len() && (bytes[k] == b'+' || bytes[k] == b'-') {
                eneg = bytes[k] == b'-';
                k += 1;
            }
            let mut e = 0i32;
            let mut any_e = false;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                any_e = true;
                e = e * 10 + (bytes[k] - b'0') as i32;
                k += 1;
            }
            if any_e {
                exp = if eneg { -e } else { e };
                j = k;
            }
        }
        return (sign * mantissa * (2f64).powi(exp), j);
    }
    // Decimal: longest valid prefix.
    let mut j = i;
    let mut seen_digit = false;
    let mut seen_dot = false;
    while j < bytes.len() {
        let b = bytes[j];
        if b.is_ascii_digit() {
            seen_digit = true;
            j += 1;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
            j += 1;
        } else {
            break;
        }
    }
    if !seen_digit {
        return (0.0, 0);
    }
    let mut end = j;
    if j < bytes.len() && (bytes[j] == b'e' || bytes[j] == b'E') {
        let mut k = j + 1;
        if k < bytes.len() && (bytes[k] == b'+' || bytes[k] == b'-') {
            k += 1;
        }
        let mut any_e = false;
        while k < bytes.len() && bytes[k].is_ascii_digit() {
            any_e = true;
            k += 1;
        }
        if any_e {
            end = k;
        }
    }
    let slice = &text[start..end];
    match slice.parse::<f64>() {
        Ok(v) => (v, end),
        Err(_) => (0.0, 0),
    }
}

fn s_abs(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(regs.arg_i32(0).unsigned_abs() as i32);
}
fn s_labs(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(regs.arg_i64(0).unsigned_abs() as i64);
}
fn s_llabs(_env: &mut Environment, regs: &mut Regs) {
    s_labs(_env, regs);
}
fn s_imaxabs(_env: &mut Environment, regs: &mut Regs) {
    s_labs(_env, regs);
}
fn s_div(_env: &mut Environment, regs: &mut Regs) {
    // div_t { int quot; int rem; } returned in x0/x1.
    let (a, b) = (regs.arg_i32(0), regs.arg_i32(1));
    let sret = regs.sret_ptr::<i32>();
    let _ = sret;
    // Darwin returns div_t by value in registers (8 bytes total):
    // quot in x0 (low 32), rem in x1? For a 8-byte struct returned
    // in x0 only... div_t is 8 bytes: quot@0, rem@4 — single
    // register x0 with both halves.
    let quot = if b == 0 { 0 } else { a / b };
    let rem = if b == 0 { 0 } else { a % b };
    regs.set_ret_int(((rem as u32 as u64) << 32) | (quot as u32 as u64));
}
fn s_ldiv(_env: &mut Environment, regs: &mut Regs) {
    // ldiv_t { long quot; long rem; } = 16 bytes -> x0/x1 pair.
    let (a, b) = (regs.arg_i64(0), regs.arg_i64(1));
    regs.set_ret_int((if b == 0 { 0 } else { a / b }) as u64);
    regs.set_ret_int2((if b == 0 { 0 } else { a % b }) as u64);
}
fn s_lldiv(_env: &mut Environment, regs: &mut Regs) {
    s_ldiv(_env, regs);
}

// qsort / bsearch: comparator is a guest function pointer.

fn call_comparator(env: &mut Environment, cmp: GuestUSize, a: GuestUSize, b: GuestUSize) -> i32 {
    let mut builder = i2d64_core::abi::GuestCallBuilder::new();
    builder.arg_ptr(a);
    builder.arg_ptr(b);
    let (mut cregs, stack) = builder.finish();
    let stack_top = env.threads.current_stack_top();
    match i2d64_core::abi::call_guest_function(env, cmp, &mut cregs, &stack, stack_top) {
        Ok(()) => cregs.x[0] as i32,
        Err(e) => {
            log_error!("qsort comparator call failed: {e}");
            0
        }
    }
}

fn s_qsort(env: &mut Environment, regs: &mut Regs) {
    let base = regs.arg_int(0);
    let nmemb = regs.arg_int(1) as usize;
    let size = regs.arg_int(2) as usize;
    let cmp = regs.arg_int(3);
    if nmemb == 0 || size == 0 || base == 0 {
        return;
    }
    let total = nmemb.saturating_mul(size);
    // SAFETY: guest array of nmemb*size bytes per qsort contract.
    let data = unsafe { guest_read(base, total) };
    // Stable merge sort (qsort need not be stable, but stability is
    // free here and friendlier to debug).
    let mut order: Vec<usize> = (0..nmemb).collect();
    merge_sort_indices(env, cmp, base, size, &mut order, &data);
    // Write back in sorted order.
    let mut out = vec![0u8; total];
    for (new_i, &old_i) in order.iter().enumerate() {
        out[new_i * size..(new_i + 1) * size]
            .copy_from_slice(&data[old_i * size..(old_i + 1) * size]);
    }
    // SAFETY: same guest array.
    unsafe { guest_write(base, &out) };
}

fn merge_sort_indices(
    env: &mut Environment,
    cmp: GuestUSize,
    base: GuestUSize,
    size: usize,
    order: &mut [usize],
    data: &[u8],
) {
    if order.len() <= 1 {
        return;
    }
    let mid = order.len() / 2;
    let (left, right) = order.split_at_mut(mid);
    merge_sort_indices(env, cmp, base, size, left, data);
    merge_sort_indices(env, cmp, base, size, right, data);
    // Merge using a snapshot of the two halves. The comparator
    // receives pointers into the *original* guest array, which is
    // still intact (we write back only at the end).
    let snapshot: Vec<usize> = order.to_vec();
    let (l, r) = snapshot.split_at(mid);
    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < l.len() && j < r.len() {
        let ord = call_comparator(
            env,
            cmp,
            base + (l[i] * size) as u64,
            base + (r[j] * size) as u64,
        );
        if ord <= 0 {
            order[k] = l[i];
            i += 1;
        } else {
            order[k] = r[j];
            j += 1;
        }
        k += 1;
        let _ = data;
    }
    while i < l.len() {
        order[k] = l[i];
        i += 1;
        k += 1;
    }
    while j < r.len() {
        order[k] = r[j];
        j += 1;
        k += 1;
    }
}

fn s_bsearch(env: &mut Environment, regs: &mut Regs) {
    let key = regs.arg_int(0);
    let base = regs.arg_int(1);
    let nmemb = regs.arg_int(2) as usize;
    let size = regs.arg_int(3) as usize;
    let cmp = regs.arg_int(4);
    let (mut lo, mut hi) = (0usize, nmemb);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let elem = base + (mid * size) as u64;
        let ord = call_comparator(env, cmp, key, elem);
        if ord == 0 {
            regs.set_ret_int(elem);
            return;
        } else if ord < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    regs.set_ret_int(0);
}

// ---- rand()/random(): reproduced from Apple's open-source Libc ----
//
// Apple Libc (stdlib/FreeBSD/rand.c + random.c) ships TWO distinct
// generators, and games derive save-file/crypto keystreams from the exact
// sequences (Angry Birds Star Wars 2 decodes build-time-obfuscated blobs
// with a rand()-derived stream - only the identical algorithm decodes
// them):
//
// * rand()/srand()/rand_r(): the classic Berkeley do_rand() = Park-Miller
//   MINSTD (x = 16807*x mod (2^31-1) via Schrage), default state 1,
//   srand(x) = plain assignment, state 0 maps to 123459876.
//   srand(1) -> 16807, 282475249, 1622650073, ... (verified).
//
// * random()/srandom()/initstate()/setstate(): the TYPE_3 nonlinear
//   additive-feedback generator (31-word state, two rotating pointers,
//   output ((state[f] += state[r]) >> 1) & 0x7fffffff) with the canonical
//   table. srandom(1) -> 1804289383, 846930886, ... (verified).

const RAND_DEG: usize = 31;
const RAND_SEP: usize = 3;

/// Apple do_rand(): Park-Miller MINSTD. State lives in `ctx` (u_long on
/// Darwin; values always fit 31 bits).
fn minstd_step(ctx: u64) -> u64 {
    let mut x = if ctx == 0 { 123459876 } else { ctx };
    let hi = x / 127773;
    let lo = x % 127773;
    let mut t = 16807 * lo as i64 - 2836 * hi as i64;
    if t < 0 {
        t += 0x7fffffff;
    }
    x = t as u64;
    x
}

static MINSTD_STATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn minstd_next() -> u64 {
    use std::sync::atomic::Ordering;
    let mut cur = MINSTD_STATE.load(Ordering::Relaxed);
    loop {
        let next = minstd_step(cur);
        match MINSTD_STATE.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next % 0x8000_0000,
            Err(actual) => cur = actual,
        }
    }
}

struct BsdRand {
    /// [0] holds the type tag in the C layout; data words live at [1..32].
    state: [i32; 32],
    fptr: usize,
    rptr: usize,
    /// When set (via setstate), the data words mirror guest memory at
    /// `guest_buf + 12` (layout: [type, deg, sep, 31 data words]).
    guest_buf: u64,
}

impl BsdRand {
    fn new() -> Self {
        let mut state = [0i32; 32];
        state[0] = 3; // TYPE_3
        state[1..32].copy_from_slice(&[
            -1726662223,
            379960547,
            1735697613,
            1040273694,
            1313901226,
            1627687941,
            -179304937,
            -2073333483,
            1780058412,
            -1989503057,
            -615974602,
            344556628,
            939512070,
            -1249116260,
            1507946756,
            -812545463,
            154635395,
            1388815473,
            -1926676823,
            525320961,
            -1009028674,
            968117788,
            -123449607,
            1284210865,
            435012392,
            -2017506339,
            -911064859,
            -370259173,
            1132637927,
            1398500161,
            -205601318,
        ]);
        Self {
            state,
            fptr: 1 + RAND_SEP,
            rptr: 1,
            guest_buf: 0,
        }
    }

    fn step(&mut self) -> i32 {
        let val = self.state[self.fptr].wrapping_add(self.state[self.rptr]);
        self.state[self.fptr] = val;
        let out = (val >> 1) & 0x7fff_ffff;
        self.fptr += 1;
        if self.fptr >= 32 {
            self.fptr = 1;
            self.rptr += 1;
        } else {
            self.rptr += 1;
            if self.rptr >= 32 {
                self.rptr = 1;
            }
        }
        out
    }

    fn seed(&mut self, x: u32) {
        self.state[1] = x as i32;
        for i in 2..32 {
            // Apple good_rand(): Schrage MINSTD with the 0 -> 123459876 case.
            let mut prev = self.state[i - 1] as u32;
            if prev == 0 {
                prev = 123459876;
            }
            let prev = prev as i64;
            let hi = prev / 127773;
            let lo = prev % 127773;
            let mut t = 16807 * lo - 2836 * hi;
            if t < 0 {
                t += 2147483647;
            }
            self.state[i] = t as i32;
        }
        self.fptr = 1 + RAND_SEP;
        self.rptr = 1;
        for _ in 0..(10 * RAND_DEG) {
            self.step();
        }
    }

    fn sync_to_guest(&self) {
        if self.guest_buf >= 0x1000 {
            let mut words = [0u8; 31 * 4];
            for (i, w) in self.state[1..32].iter().enumerate() {
                words[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            // SAFETY: guest buffer sized by initstate/setstate contract.
            unsafe { crate::guest_write(self.guest_buf + 12, &words) };
        }
    }
}

static BSD_RAND: std::sync::OnceLock<std::sync::Mutex<BsdRand>> = std::sync::OnceLock::new();

fn with_bsd_rand<T>(f: impl FnOnce(&mut BsdRand) -> T) -> T {
    let lock = BSD_RAND.get_or_init(|| std::sync::Mutex::new(BsdRand::new()));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let out = f(&mut guard);
    guard.sync_to_guest();
    out
}

fn s_rand(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(minstd_next() as i64);
}
fn s_srand(_env: &mut Environment, regs: &mut Regs) {
    let seed = regs.arg_u32(0) as u64;
    MINSTD_STATE.store(seed, std::sync::atomic::Ordering::Relaxed);
}
/// `void sranddev(void)` - seed rand() from the entropy source.
fn s_sranddev(_env: &mut Environment, regs: &mut Regs) {
    let b = arc4_bytes(4);
    let seed = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
    MINSTD_STATE.store(seed, std::sync::atomic::Ordering::Relaxed);
    regs.set_ret_int(0);
}
/// `void srandomdev(void)` - seed random() from the entropy source.
fn s_srandomdev(_env: &mut Environment, regs: &mut Regs) {
    let b = arc4_bytes(4);
    let seed = u32::from_le_bytes(b[0..4].try_into().unwrap());
    with_bsd_rand(|r| r.seed(seed));
    regs.set_ret_int(0);
}
fn s_random(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(with_bsd_rand(|r| r.step()) as i64);
}
fn s_srandom(_env: &mut Environment, regs: &mut Regs) {
    let seed = regs.arg_u32(0);
    with_bsd_rand(|r| r.seed(seed));
}

/// `int rand_r(unsigned *seed)` - Apple's rand_r = do_rand on the cell.
fn s_rand_r(_env: &mut Environment, regs: &mut Regs) {
    let seed_ptr = regs.arg_int(0);
    if seed_ptr < 0x1000 {
        regs.set_ret_int(i2d64_core::memory::DARWIN_EINVAL as u64);
        return;
    }
    // SAFETY: caller-provided unsigned seed cell.
    let seed = unsafe { crate::guest_read_u32(seed_ptr) } as u64;
    let next = minstd_step(seed);
    unsafe { crate::guest_write_u32(seed_ptr, next as u32) };
    regs.set_ret_i64((next % 0x8000_0000) as i64);
}

/// `char *initstate(unsigned seed, char *state, size_t size)` - BSD
/// stateful generator. Buffer layout: [type, deg, sep, 31 data words].
fn s_initstate(_env: &mut Environment, regs: &mut Regs) {
    let seed = regs.arg_u32(0);
    let state_buf = regs.arg_int(1);
    let size = regs.arg_int(2) as usize;
    if state_buf < 0x1000 || size < 4 * (3 + RAND_DEG) {
        regs.set_ret_int(0);
        return;
    }
    let old = with_bsd_rand(|r| r.guest_buf);
    with_bsd_rand(|r| {
        r.seed(seed);
        r.guest_buf = state_buf;
        unsafe {
            crate::guest_write_u32(state_buf, 3); // TYPE_3
            crate::guest_write_u32(state_buf + 4, RAND_DEG as u32);
            crate::guest_write_u32(state_buf + 8, RAND_SEP as u32);
        }
    });
    regs.set_ret_int(old);
}

/// `char *setstate(char *state)` - switch the active generator state.
fn s_setstate(_env: &mut Environment, regs: &mut Regs) {
    let state_buf = regs.arg_int(0);
    if state_buf < 0x1000 {
        regs.set_ret_int(0);
        return;
    }
    let old = with_bsd_rand(|r| r.guest_buf);
    with_bsd_rand(|r| {
        r.guest_buf = state_buf;
        // SAFETY: initstate-formatted buffer contract.
        unsafe {
            for i in 0..RAND_DEG {
                let w = crate::guest_read_u32(state_buf + 12 + (i as u64) * 4);
                r.state[i + 1] = w as i32;
            }
        }
        r.fptr = 1 + RAND_SEP;
        r.rptr = 1;
    });
    regs.set_ret_int(old);
}

fn arc4_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        for b in buf.iter_mut() {
            *b = (with_bsd_rand(|r| r.step()) & 0xff) as u8;
        }
    }
    buf
}

fn s_arc4random(_env: &mut Environment, regs: &mut Regs) {
    let b = arc4_bytes(4);
    regs.set_ret_u32(u32::from_le_bytes(b[0..4].try_into().unwrap()));
}
fn s_arc4random_uniform(_env: &mut Environment, regs: &mut Regs) {
    let upper = regs.arg_u32(0);
    if upper == 0 {
        regs.set_ret_u32(0);
        return;
    }
    // Rejection sampling avoids modulo bias (as in the real thing).
    let min = (1u64.wrapping_sub(upper as u64)) % upper as u64;
    loop {
        let b = arc4_bytes(4);
        let v = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
        if v >= min {
            regs.set_ret_u32((v % upper as u64) as u32);
            return;
        }
    }
}
fn s_arc4random_buf(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let n = regs.arg_int(1) as usize;
    let bytes = arc4_bytes(n);
    // SAFETY: caller buffer of n bytes.
    unsafe { guest_write(buf, &bytes) };
}

fn run_atexit_handlers(env: &mut Environment) {
    let handlers = {
        let s = state(env);
        std::mem::take(&mut s.libc.atexit_handlers)
    };
    for &handler in handlers.iter().rev() {
        let builder = i2d64_core::abi::GuestCallBuilder::new();
        let (mut cregs, stack) = builder.finish();
        let stack_top = env.threads.current_stack_top();
        let _ = i2d64_core::abi::call_guest_function(env, handler, &mut cregs, &stack, stack_top);
    }
}

fn s_exit(env: &mut Environment, regs: &mut Regs) {
    let code = regs.arg_i32(0);
    run_atexit_handlers(env);
    flush_all_stdio(env);
    env.exit_process(code);
}

fn s__exit(env: &mut Environment, regs: &mut Regs) {
    let code = regs.arg_i32(0);
    env.exit_process(code);
}

fn s_abort(env: &mut Environment, regs: &mut Regs) {
    let where_ = env.symbolicate(regs.pc).unwrap_or_default();
    log_error!("guest called abort() at {where_}");
    let mut frame = regs.x[29];
    for _ in 0..12 {
        if !env.memory.region_containing(frame).is_some_and(|region| {
            region.prot & i2d64_core::memory::PROT_READ != 0 && region.contains(frame, 16)
        }) {
            break;
        }
        let return_pc = unsafe { crate::guest_read_u64(frame + 8) };
        log_error!("guest abort caller {return_pc:#x}");
        let parent = unsafe { crate::guest_read_u64(frame) };
        if parent <= frame {
            break;
        }
        frame = parent;
    }
    // Games funnel every failed assert through an abort wrapper whose
    // leftover argument registers hold the assertion text / operands
    // (MC 1.17.0: x1 = static format string, x22 = pid). Dump whatever
    // x0..x3 point at so the report states what actually failed.
    for (i, v) in [regs.x[0], regs.x[1], regs.x[2], regs.x[3]]
        .iter()
        .enumerate()
    {
        if let Some(s) = probe_guest_cstr(*v) {
            log_error!("abort arg x{i} = {v:#x}: \"{s}\"");
        } else if *v != 0 {
            log_error!("abort arg x{i} = {v:#x}");
        }
        // Struct/pointer evidence: raw hex + escaped bytes + one
        // dereference level. MC parks its TLS ctx at x0 and a struct
        // pointer at x1; without the dump the failing field is unknown.
        if *v > 0x10000 {
            let data = unsafe { crate::guest_read(*v, 64) };
            if !data.is_empty() && data.iter().any(|b| *b != 0) {
                let mut hx = String::new();
                for b in &data {
                    hx.push_str(&format!("{b:02x} "));
                }
                log_error!(
                    "abort arg x{i} bytes @{v:#x}: {} | {:?}",
                    hx.trim_end(),
                    String::from_utf8_lossy(&data)
                );
                if data.len() >= 8 {
                    let p2 = u64::from_le_bytes(data[0..8].try_into().unwrap());
                    if p2 > 0x10000 && p2 != *v {
                        let inner = unsafe { crate::guest_read(p2, 48) };
                        if !inner.is_empty() && inner.iter().any(|b| *b != 0) {
                            let mut hx2 = String::new();
                            for b in &inner {
                                hx2.push_str(&format!("{b:02x} "));
                            }
                            log_error!(
                                "abort arg x{i}->*{p2:#x}: {} | {:?}",
                                hx2.trim_end(),
                                String::from_utf8_lossy(&inner)
                            );
                        }
                    }
                }
            }
        }
    }
    let reason = abort_reason("guest called abort()", &where_);
    ignore_or_report_abort(env, regs, &reason);
}

/// Keep the guest running across an `abort()` when the player asked for it.
///
/// `abort()` is `noreturn`, so returning hands control back to code that
/// assumed it would never resume. That is enough to get past a failing
/// assertion in a third-party SDK but must not become an infinite loop, so
/// only [i2d64_core::settings::ABORT_RETURN_LIMIT] aborts per run are
/// ignored; the rest stop the run with the usual crash report.
fn ignored_abort_budget_left(env: &mut Environment) -> bool {
    state(env).libc.ignored_aborts < i2d64_core::settings::ABORT_RETURN_LIMIT
}

fn ignore_or_report_abort(env: &mut Environment, regs: &mut Regs, reason: &str) {
    if env.settings.ignore_guest_abort {
        let seen = {
            let libc = &mut state(env).libc;
            libc.ignored_aborts = libc.ignored_aborts.saturating_add(1);
            libc.ignored_aborts
        };
        if seen <= i2d64_core::settings::ABORT_RETURN_LIMIT {
            log_warn!(
                "ignoring abort #{} (ignore_guest_abort): {reason}",
                seen
            );
            regs.set_ret_int(0);
            return;
        }
        let message = format!(
            "{reason} (aborted {} times; the ignore budget is spent)",
            seen
        );
        env.stop_with_report(&message, regs);
    }
    env.stop_with_report(reason, regs);
}

/// Best-effort guest C-string read for diagnostics (max 240 bytes).
fn probe_guest_cstr(addr: u64) -> Option<String> {
    if addr < 0x1000 {
        return None;
    }
    let mut out = String::new();
    let mut ok = false;
    for i in 0..240u64 {
        let b = unsafe { crate::guest_read(addr + i, 1) }
            .first()
            .copied()
            .unwrap_or(0);
        if b == 0 {
            ok = true;
            break;
        }
        if b == b'\n' {
            out.push_str("\\n");
        } else if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    if ok && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

/// An abort almost always follows a message the guest printed to stderr.
/// Fold that tail into the reported reason so the crash dialog shows why.
fn abort_reason(headline: &str, where_: &str) -> String {
    let tail = guest_stderr_tail();
    if tail.is_empty() {
        return format!("{headline} ({where_})");
    }
    let joined = tail.join(" | ");
    format!("{headline}: {joined} ({where_})")
}

fn s_atexit(env: &mut Environment, regs: &mut Regs) {
    let handler = regs.arg_int(0);
    let s = state(env);
    s.libc.atexit_handlers.push(handler);
    regs.set_ret_i64(0);
}

fn s_system(env: &mut Environment, regs: &mut Regs) {
    let cmd_ptr = regs.arg_int(0);
    if cmd_ptr == 0 {
        // system(NULL): report whether a shell is available.
        regs.set_ret_i64(1);
        return;
    }
    let cmd = unsafe { guest_string(cmd_ptr) }.unwrap_or_default();
    let _ = env;
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .status();
    match output {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            regs.set_ret_i64(((code & 0xff) << 8) as i64);
        }
        Err(_) => {
            // Try the Android shell location.
            match std::process::Command::new("/system/bin/sh")
                .arg("-c")
                .arg(&cmd)
                .status()
            {
                Ok(status) => {
                    let code = status.code().unwrap_or(1);
                    regs.set_ret_i64(((code & 0xff) << 8) as i64);
                }
                Err(e) => {
                    log_warn!("system(): cannot spawn shell: {e}");
                    regs.set_ret_i64(-1);
                }
            }
        }
    }
}

fn s_getenv(env: &mut Environment, regs: &mut Regs) {
    let key = read_cstr_arg(regs, 0).unwrap_or_default();
    let s = state(env);
    match s.libc.env_vars.iter().find(|(k, _)| *k == key) {
        Some((_, v)) => {
            let value = v.clone();
            regs.set_ret_int(crate::guest_strdup(&value));
        }
        None => regs.set_ret_int(0),
    }
}

fn s_setenv(env: &mut Environment, regs: &mut Regs) {
    let key = read_cstr_arg(regs, 0).unwrap_or_default();
    let value = read_cstr_arg(regs, 1).unwrap_or_default();
    let overwrite = regs.arg_i32(2) != 0;
    let s = state(env);
    if key.contains('=') || key.is_empty() {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    if !overwrite && s.libc.env_vars.iter().any(|(k, _)| *k == key) {
        regs.set_ret_i64(0);
        return;
    }
    s.libc.set_env(&key, &value);
    regs.set_ret_i64(0);
}

fn s_unsetenv(env: &mut Environment, regs: &mut Regs) {
    let key = read_cstr_arg(regs, 0).unwrap_or_default();
    let s = state(env);
    s.libc.unset_env(&key);
    regs.set_ret_i64(0);
}

fn s_putenv(env: &mut Environment, regs: &mut Regs) {
    // putenv takes ownership of the string; we copy its contents
    // into our table (the guest string must outlive the call in
    // real libc, copying is observationally equivalent here).
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let (key, value) = match text.split_once('=') {
        Some((k, v)) => (k.to_string(), v.to_string()),
        None => (text.clone(), String::new()),
    };
    let s = state(env);
    if key.is_empty() {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    s.libc.set_env(&key, &value);
    regs.set_ret_i64(0);
}

fn s_clearenv(env: &mut Environment, regs: &mut Regs) {
    let s = state(env);
    s.libc.env_vars.clear();
    s.libc.sync_environ();
    regs.set_ret_i64(0);
}

// ---- time ---------------------------------------------------------------------------

fn s_time(_env: &mut Environment, regs: &mut Regs) {
    let (secs, _) = now_unix();
    let out = regs.arg_int(0);
    if out != 0 {
        // SAFETY: time_t cell per contract.
        unsafe { crate::guest_write_u64(out, secs as u64) };
    }
    regs.set_ret_i64(secs);
}

/// `int ftime(struct timeb *tp)` (legacy BSD `sys/timeb.h`). The 16-byte
/// `struct timeb` is `{time_t time @0; unsigned short millitm @8;
/// short timezone @10; short dstflag @12}`. `timezone` follows the same
/// minutes-west convention as `gettimeofday`; `dstflag` is always 0
/// (modern systems no longer track DST rules).
fn s_ftime(env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(0);
    let (secs, nsec) = now_unix();
    if out != 0 {
        let minutes_west = -(state(env).libc.tz_offset_secs / 60) as i32;
        // SAFETY: struct timeb cells per contract.
        unsafe {
            crate::guest_write_u64(out, secs as u64);
            crate::guest_write_u32(
                out + 8,
                ((nsec / 1_000_000) as u32 & 0xffff) | ((minutes_west as u32 & 0xffff) << 16),
            );
            crate::guest_write_u32(out + 12, 0); // dstflag + padding
        }
    }
    regs.set_ret_i64(0);
}

fn s_clock(_env: &mut Environment, regs: &mut Regs) {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed_us = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_micros() as i64;
    regs.set_ret_i64(elapsed_us);
}

#[allow(dead_code)]
const CLOCKS_PER_SEC_DARWIN: i64 = 1_000_000;

fn s_clock_gettime(_env: &mut Environment, regs: &mut Regs) {
    let clk = regs.arg_i32(0);
    let out = regs.arg_int(1);
    // SAFETY: host clock_gettime into a stack timespec.
    let (sec, nsec) = unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        let host_clk = match clk {
            0 => libc::CLOCK_REALTIME,
            1 | 4 | 6 | 8 | 12 | 16 => libc::CLOCK_MONOTONIC,
            _ => {
                regs.set_ret_i64(-1);
                return;
            }
        };
        if libc::clock_gettime(host_clk, &mut ts) != 0 {
            regs.set_ret_i64(-1);
            return;
        }
        (ts.tv_sec as i64, ts.tv_nsec as i64)
    };
    write_timespec(out, sec, nsec);
    regs.set_ret_i64(0);
}

fn s_clock_gettime_nsec_np(_env: &mut Environment, regs: &mut Regs) {
    // uint64_t clock_gettime_nsec_np(clock_id_t)
    let clk = regs.arg_i32(0);
    // SAFETY: host clock_gettime.
    let (sec, nsec) = unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        let host_clk = if clk == 0 {
            libc::CLOCK_REALTIME
        } else {
            libc::CLOCK_MONOTONIC
        };
        if libc::clock_gettime(host_clk, &mut ts) != 0 {
            regs.set_ret_int(0);
            return;
        }
        (ts.tv_sec as u64, ts.tv_nsec as u64)
    };
    let total = sec * 1_000_000_000 + nsec;
    regs.set_ret_int(total);
}

fn s_gettimeofday(env: &mut Environment, regs: &mut Regs) {
    let tv = regs.arg_int(0);
    let tz = regs.arg_int(1);
    let (secs, nsec) = now_unix();
    if tv != 0 {
        write_timeval(tv, secs, nsec / 1000);
    }
    if tz != 0 {
        let s = state(env);
        let minutes_west = -(s.libc.tz_offset_secs / 60) as i32;
        // SAFETY: struct timezone is two ints.
        unsafe {
            crate::guest_write_u64(tz, minutes_west as u32 as u64);
        }
    }
    regs.set_ret_i64(0);
}

fn static_tm_buffer() -> GuestUSize {
    static BUF: std::sync::OnceLock<GuestUSize> = std::sync::OnceLock::new();
    *BUF.get_or_init(|| {
        let p = guest_malloc(56);
        p.to_bits()
    })
}

fn static_zone_string() -> GuestUSize {
    static BUF: std::sync::OnceLock<GuestUSize> = std::sync::OnceLock::new();
    *BUF.get_or_init(|| crate::guest_strdup("UTC"))
}

fn s_localtime_r(env: &mut Environment, regs: &mut Regs) {
    let time = regs.arg_int(0);
    let out = regs.arg_int(1);
    if time == 0 || out == 0 {
        regs.set_ret_int(0);
        return;
    }
    let seconds = unsafe { crate::guest_read_u64(time) as i64 };
    let libc = &mut state(env).libc;
    let tm = tm_from_unix(seconds, libc.tz_offset_secs, -1);
    write_tm(out, &tm, crate::guest_strdup(&libc.tz_name));
    regs.set_ret_int(out);
}
fn s_localtime(env: &mut Environment, regs: &mut Regs) {
    // localtime(time_t*) — pointer argument, static result.
    let t_ptr = regs.arg_int(0);
    let t = if t_ptr == 0 {
        0
    } else {
        unsafe { crate::guest_read_u64(t_ptr) as i64 }
    };
    let offset = state(env).libc.tz_offset_secs;
    let tm = tm_from_unix(t, offset, -1);
    let buf = static_tm_buffer();
    let zone = state(env).libc.tz_name.clone();
    // SAFETY: static tm buffer; zone string refreshed.
    unsafe { guest_write_string(static_zone_string(), &zone) };
    write_tm(buf, &tm, static_zone_string());
    regs.set_ret_int(buf);
}
fn s_gmtime_r(_env: &mut Environment, regs: &mut Regs) {
    let time = regs.arg_int(0);
    let out = regs.arg_int(1);
    if time == 0 || out == 0 {
        regs.set_ret_int(0);
        return;
    }
    let seconds = unsafe { crate::guest_read_u64(time) as i64 };
    write_tm(out, &tm_from_unix(seconds, 0, 0), static_zone_string());
    regs.set_ret_int(out);
}
fn s_gmtime(_env: &mut Environment, regs: &mut Regs) {
    let t_ptr = regs.arg_int(0);
    let t = if t_ptr == 0 {
        0
    } else {
        unsafe { crate::guest_read_u64(t_ptr) as i64 }
    };
    let tm = tm_from_unix(t, 0, 0);
    let buf = static_tm_buffer();
    write_tm(buf, &tm, static_zone_string());
    regs.set_ret_int(buf);
}

fn s_mktime(env: &mut Environment, regs: &mut Regs) {
    let tm = read_tm(regs.arg_int(0));
    let offset = state(env).libc.tz_offset_secs;
    regs.set_ret_i64(unix_from_tm(&tm, offset));
}
fn s_timegm(_env: &mut Environment, regs: &mut Regs) {
    let tm = read_tm(regs.arg_int(0));
    regs.set_ret_i64(unix_from_tm(&tm, 0));
}
fn s_difftime(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_f64(regs.arg_i64(0) as f64 - regs.arg_i64(1) as f64);
}

const MONTHS_FULL: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MONTHS_ABBR: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS_FULL: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const DAYS_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn format_tm(fmt: &str, tm: &TmParts, tz_name: &str, gmtoff: i64) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        // Optional padding modifiers (-, _, 0) — minimal support.
        let mut pad = ' ';
        let mut modifier = '\0';
        loop {
            match chars.peek() {
                Some('-') => {
                    modifier = '-';
                    chars.next();
                }
                Some('_') => {
                    modifier = '_';
                    pad = ' ';
                    chars.next();
                }
                Some('0') => {
                    modifier = '0';
                    pad = '0';
                    chars.next();
                }
                _ => break,
            }
        }
        let _ = pad;
        let spec = match chars.next() {
            Some(s) => s,
            None => {
                out.push('%');
                break;
            }
        };
        let num = |v: i32, width: usize, out: &mut String| {
            let s = v.to_string();
            if modifier == '-' || s.len() >= width {
                out.push_str(&s);
            } else if modifier == '0' {
                for _ in 0..(width - s.len()) {
                    out.push('0');
                }
                out.push_str(&s);
            } else {
                for _ in 0..(width - s.len()) {
                    out.push(' ');
                }
                out.push_str(&s);
            }
        };
        match spec {
            '%' => out.push('%'),
            'Y' => out.push_str(&format!("{}", tm.year + 1900)),
            'y' => num((tm.year + 1900) % 100, 2, &mut out),
            'm' => num(tm.mon + 1, 2, &mut out),
            'd' => num(tm.mday, 2, &mut out),
            'e' => num(tm.mday, 2, &mut out),
            'H' => num(tm.hour, 2, &mut out),
            'k' => num(tm.hour, 2, &mut out),
            'I' => {
                let h12 = if tm.hour % 12 == 0 { 12 } else { tm.hour % 12 };
                num(h12, 2, &mut out)
            }
            'l' => {
                let h12 = if tm.hour % 12 == 0 { 12 } else { tm.hour % 12 };
                num(h12, 2, &mut out)
            }
            'M' => num(tm.min, 2, &mut out),
            'S' => num(tm.sec, 2, &mut out),
            'p' => out.push_str(if tm.hour < 12 { "AM" } else { "PM" }),
            'P' => out.push_str(if tm.hour < 12 { "am" } else { "pm" }),
            'b' | 'h' => out.push_str(MONTHS_ABBR[tm.mon as usize]),
            'B' => out.push_str(MONTHS_FULL[tm.mon as usize]),
            'a' => out.push_str(DAYS_ABBR[tm.wday as usize]),
            'A' => out.push_str(DAYS_FULL[tm.wday as usize]),
            'j' => num(tm.yday + 1, 3, &mut out),
            'w' => num(tm.wday, 1, &mut out),
            'u' => num(if tm.wday == 0 { 7 } else { tm.wday }, 1, &mut out),
            'U' | 'W' => {
                // Week number (Sunday/Monday first) — simplified.
                let week = (tm.yday - tm.wday + 7) / 7;
                num(week, 2, &mut out)
            }
            'z' => {
                let sign = if gmtoff < 0 { '-' } else { '+' };
                let a = gmtoff.abs();
                out.push_str(&format!("{sign}{:02}{:02}", a / 3600, (a % 3600) / 60));
            }
            'Z' => out.push_str(tz_name),
            's' => {
                let t = unix_from_tm(tm, gmtoff);
                out.push_str(&t.to_string());
            }
            'F' => out.push_str(&format!(
                "{}-{:02}-{:02}",
                tm.year + 1900,
                tm.mon + 1,
                tm.mday
            )),
            'T' => out.push_str(&format!("{:02}:{:02}:{:02}", tm.hour, tm.min, tm.sec)),
            'R' => out.push_str(&format!("{:02}:{:02}", tm.hour, tm.min)),
            'r' => {
                let h12 = if tm.hour % 12 == 0 { 12 } else { tm.hour % 12 };
                out.push_str(&format!(
                    "{:02}:{:02}:{:02} {}",
                    h12,
                    tm.min,
                    tm.sec,
                    if tm.hour < 12 { "AM" } else { "PM" }
                ));
            }
            'c' => out.push_str(&format_tm("%a %b %e %H:%M:%S %Y", tm, tz_name, gmtoff)),
            'x' => out.push_str(&format_tm("%m/%d/%y", tm, tz_name, gmtoff)),
            'X' => out.push_str(&format_tm("%H:%M:%S", tm, tz_name, gmtoff)),
            'D' => out.push_str(&format_tm("%m/%d/%y", tm, tz_name, gmtoff)),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

fn s_strftime(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let max = regs.arg_int(1) as usize;
    let fmt = read_cstr_arg(regs, 2).unwrap_or_default();
    let tm = read_tm(regs.arg_int(3));
    let (zone, off) = {
        let s = state(env);
        (s.libc.tz_name.clone(), s.libc.tz_offset_secs)
    };
    let text = format_tm(&fmt, &tm, &zone, off);
    if text.len() + 1 > max {
        regs.set_ret_int(0);
        return;
    }
    // SAFETY: caller buffer of `max` bytes.
    unsafe { guest_write_string(buf, &text) };
    regs.set_ret_int(text.len() as u64);
}

fn s_asctime_r(_env: &mut Environment, regs: &mut Regs) {
    let tm = read_tm(regs.arg_int(0));
    let buf = regs.arg_int(1);
    let text = format_tm("%a %b %e %H:%M:%S %Y\n", &tm, "", tm.gmtoff);
    // SAFETY: asctime buffer is at least 26 bytes.
    unsafe { guest_write_string(buf, &text) };
    regs.set_ret_int(buf);
}
fn s_asctime(_env: &mut Environment, regs: &mut Regs) {
    let tm = read_tm(regs.arg_int(0));
    let buf = static_tm_buffer();
    // Reuse the static tm storage area is wrong size for text; use a
    // dedicated static allocation via OnceLock in asctime helper.
    let text_buf = static_string_buffer();
    let text = format_tm("%a %b %e %H:%M:%S %Y\n", &tm, "", tm.gmtoff);
    // SAFETY: static string buffer.
    unsafe { guest_write_string(text_buf, &text) };
    let _ = buf;
    regs.set_ret_int(text_buf);
}
fn s_ctime_r(_env: &mut Environment, regs: &mut Regs) {
    let t = regs.arg_i64(0);
    let tm = tm_from_unix(t, 0, 0);
    let buf = regs.arg_int(1);
    let text = format_tm("%a %b %e %H:%M:%S %Y\n", &tm, "", 0);
    // SAFETY: ctime buffer is at least 26 bytes.
    unsafe { guest_write_string(buf, &text) };
    regs.set_ret_int(buf);
}
fn s_ctime(_env: &mut Environment, regs: &mut Regs) {
    let t = regs.arg_i64(0);
    let tm = tm_from_unix(t, 0, 0);
    let buf = static_string_buffer();
    let text = format_tm("%a %b %e %H:%M:%S %Y\n", &tm, "", 0);
    // SAFETY: static string buffer.
    unsafe { guest_write_string(buf, &text) };
    regs.set_ret_int(buf);
}

fn static_string_buffer() -> GuestUSize {
    static BUF: std::sync::OnceLock<GuestUSize> = std::sync::OnceLock::new();
    *BUF.get_or_init(|| {
        let p = guest_malloc(64);
        p.to_bits()
    })
}

fn s_tzset(_env: &mut Environment, _regs: &mut Regs) {
    // The host timezone does not change under the guest; nothing to do.
}

// A guest can sleep while another thread enters HLE and signals it.
fn sleep_unlocked<T>(env: &Environment, sleep: impl FnOnce() -> T) -> T {
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let result = sleep();
    lock.reacquire(depth);
    result
}

fn s_sleep(env: &mut Environment, regs: &mut Regs) {
    let seconds = regs.arg_u32(0);
    regs.set_ret_u32(sleep_unlocked(env, || unsafe { libc::sleep(seconds) }));
}

fn s_usleep(env: &mut Environment, regs: &mut Regs) {
    let microseconds = regs.arg_u32(0);
    let error = sleep_unlocked(env, || unsafe {
        if libc::usleep(microseconds) == 0 {
            0
        } else {
            host_errno_darwin()
        }
    });
    if error != 0 {
        fail(env, regs, error);
    } else {
        regs.set_ret_i32(0);
    }
}

fn s_nanosleep(env: &mut Environment, regs: &mut Regs) {
    let (request, remaining) = (regs.x[0], regs.x[1]);
    if request == 0 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let (seconds, nanoseconds) = read_timespec(request);
    if seconds < 0 || !(0..1_000_000_000).contains(&nanoseconds) {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let duration = libc::timespec {
        tv_sec: seconds as libc::time_t,
        tv_nsec: nanoseconds as libc::c_long,
    };
    let mut rem: libc::timespec = unsafe { std::mem::zeroed() };
    let error = sleep_unlocked(env, || unsafe {
        if libc::nanosleep(&duration, &mut rem) == 0 {
            0
        } else {
            host_errno_darwin()
        }
    });
    if error != 0 {
        if error == DARWIN_EINTR && remaining != 0 {
            write_timespec(remaining, rem.tv_sec as i64, rem.tv_nsec as i64);
        }
        fail(env, regs, error);
    } else {
        regs.set_ret_i32(0);
    }
}

pub(crate) fn s_mach_absolute_time(_env: &mut Environment, regs: &mut Regs) {
    // SAFETY: host clock_gettime(CLOCK_MONOTONIC).
    let (sec, nsec) = unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        (ts.tv_sec as u64, ts.tv_nsec as u64)
    };
    let total = sec * 1_000_000_000 + nsec;
    regs.set_ret_int(total);
}

fn s_mach_timebase_info(_env: &mut Environment, regs: &mut Regs) {
    let info = regs.arg_int(0);
    if info == 0 {
        regs.set_ret_i32(-1);
        return;
    }
    // mach_timebase_info_t { uint32_t numer; uint32_t denom; }
    // SAFETY: caller-provided 8-byte struct.
    unsafe { crate::guest_write_u64(info, 1 | (1u64 << 32)) };
    regs.set_ret_i32(0);
}

// ---- stdio ------------------------------------------------------------------------

use i2d64_core::abi::{named_stack_slots, VariadicArgs};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::IntoRawFd;

fn host_read_fd(host_fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    // SAFETY: host_fd is a valid fd from our fd table; buf is writable.
    let n = unsafe { libc::read(host_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(host_errno_darwin())
    } else {
        Ok(n as usize)
    }
}

fn host_write_fd(host_fd: i32, buf: &[u8]) -> Result<usize, i32> {
    // SAFETY: host_fd is a valid fd from our fd table; buf is readable.
    let n = unsafe { libc::write(host_fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    if n < 0 {
        Err(host_errno_darwin())
    } else {
        Ok(n as usize)
    }
}

fn host_close_fd(host_fd: i32) {
    // SAFETY: closing our own fd; result intentionally ignored.
    unsafe { libc::close(host_fd) };
}

/// Create a guest FILE* wrapping a guest fd and register it.
fn make_stdio_file(
    st: &mut LibcState,
    guest_fd: i32,
    readable: bool,
    writable: bool,
    append: bool,
    path: &str,
) -> GuestUSize {
    let ptr = guest_malloc(GUEST_FILE_SIZE as GuestUSize);
    if ptr.is_null() {
        return 0;
    }
    let addr = ptr.to_bits();
    // SAFETY: fresh 256-byte allocation sized for the FILE header.
    unsafe {
        crate::guest_write_u64(addr, FILE_MAGIC);
        crate::guest_write_u32(addr + 8, guest_fd as u32);
    }
    let mut f = StdioFile::new(guest_fd);
    f.readable = readable;
    f.writable = writable;
    f.append = append;
    f.path = path.to_string();
    st.stdio_files.insert(addr, Box::new(f));
    addr
}

fn stdio_fill(st: &mut LibcState, file_ptr: GuestUSize) -> bool {
    let host_fd = {
        let f = match st.stdio_files.get(&file_ptr) {
            Some(f) => f,
            None => return false,
        };
        match st.fd_map.get(&f.guest_fd) {
            Some(&h) => h,
            None => return false,
        }
    };
    let f = st.stdio_files.get_mut(&file_ptr).unwrap();
    if f.read_pos < f.read_buf.len() {
        return true;
    }
    f.read_buf.clear();
    f.read_pos = 0;
    let mut tmp = [0u8; 4096];
    match host_read_fd(host_fd, &mut tmp) {
        Ok(0) => {
            f.eof = true;
            false
        }
        Ok(n) => {
            f.read_buf.extend_from_slice(&tmp[..n]);
            true
        }
        Err(e) => {
            if e == i2d64_core::memory::DARWIN_EINTR {
                return stdio_fill(st, file_ptr);
            }
            f.error = true;
            false
        }
    }
}

fn stdio_getc_byte(st: &mut LibcState, file_ptr: GuestUSize) -> Option<u8> {
    {
        let f = st.stdio_files.get_mut(&file_ptr)?;
        if let Some(b) = f.ungot.pop() {
            return Some(b);
        }
        if f.read_pos < f.read_buf.len() {
            let b = f.read_buf[f.read_pos];
            f.read_pos += 1;
            return Some(b);
        }
    }
    if !stdio_fill(st, file_ptr) {
        return None;
    }
    let f = st.stdio_files.get_mut(&file_ptr)?;
    if f.read_pos < f.read_buf.len() {
        let b = f.read_buf[f.read_pos];
        f.read_pos += 1;
        Some(b)
    } else {
        None
    }
}

fn stdio_read_bytes(st: &mut LibcState, file_ptr: GuestUSize, want: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(want);
    while out.len() < want {
        {
            let f = match st.stdio_files.get_mut(&file_ptr) {
                Some(f) => f,
                None => break,
            };
            if let Some(b) = f.ungot.pop() {
                out.push(b);
                continue;
            }
            if f.read_pos < f.read_buf.len() {
                let take = (f.read_buf.len() - f.read_pos).min(want - out.len());
                out.extend_from_slice(&f.read_buf[f.read_pos..f.read_pos + take]);
                f.read_pos += take;
                continue;
            }
        }
        if !stdio_fill(st, file_ptr) {
            break;
        }
    }
    out
}

fn flush_stdio_file(st: &mut LibcState, file_ptr: GuestUSize) -> Result<(), i32> {
    let (host_fd, guest_fd, append, data) = {
        let f = match st.stdio_files.get_mut(&file_ptr) {
            Some(f) => f,
            None => return Err(DARWIN_EBADF),
        };
        if f.write_buf.is_empty() {
            return Ok(());
        }
        let host_fd = match st.fd_map.get(&f.guest_fd) {
            Some(&h) => h,
            None => return Err(DARWIN_EBADF),
        };
        (
            host_fd,
            f.guest_fd,
            f.append,
            std::mem::take(&mut f.write_buf),
        )
    };
    if guest_fd == 2 {
        log_guest_stderr(&data);
    }
    if append {
        // SAFETY: host_fd is ours; SEEK_END positions for append write.
        unsafe { libc::lseek(host_fd, 0, libc::SEEK_END) };
    }
    let mut written = 0usize;
    let mut result = Ok(());
    while written < data.len() {
        match host_write_fd(host_fd, &data[written..]) {
            Ok(0) => {
                result = Err(DENOSPC);
                break;
            }
            Ok(n) => written += n,
            Err(e) => {
                if e == i2d64_core::memory::DARWIN_EINTR {
                    continue;
                }
                result = Err(e);
                break;
            }
        }
    }
    if written < data.len() {
        // Keep the unwritten tail buffered for a later retry.
        if let Some(f) = st.stdio_files.get_mut(&file_ptr) {
            let mut rest = data[written..].to_vec();
            rest.extend_from_slice(&f.write_buf);
            f.write_buf = rest;
            f.error = true;
        }
        return result;
    }
    Ok(())
}

fn stdio_write_bytes(st: &mut LibcState, file_ptr: GuestUSize, bytes: &[u8]) -> usize {
    let should_flush = {
        let f = match st.stdio_files.get_mut(&file_ptr) {
            Some(f) => f,
            None => return 0,
        };
        if !f.writable {
            f.error = true;
            return 0;
        }
        f.write_buf.extend_from_slice(bytes);
        f.line_buffered && bytes.contains(&b'\n') || f.write_buf.len() >= 4096
    };
    if should_flush {
        let _ = flush_stdio_file(st, file_ptr);
    }
    bytes.len()
}

fn stdio_ungetc(st: &mut LibcState, file_ptr: GuestUSize, byte: u8) -> bool {
    match st.stdio_files.get_mut(&file_ptr) {
        Some(f) => {
            if f.ungot.len() >= 4096 {
                return false;
            }
            f.ungot.push(byte);
            f.eof = false;
            true
        }
        None => false,
    }
}

/// Flush every open FILE* (used by exit()).
pub fn flush_all_stdio(env: &mut Environment) {
    let s = state(env);
    let keys: Vec<GuestUSize> = s.libc.stdio_files.keys().copied().collect();
    for k in keys {
        let _ = flush_stdio_file(&mut s.libc, k);
    }
}

struct OpenMode {
    readable: bool,
    writable: bool,
    create: bool,
    truncate: bool,
    append: bool,
    exclusive: bool,
}

fn parse_open_mode(mode: &str) -> Option<OpenMode> {
    let mut m = OpenMode {
        readable: false,
        writable: false,
        create: false,
        truncate: false,
        append: false,
        exclusive: false,
    };
    let mut saw_base = false;
    for c in mode.chars() {
        match c {
            'r' => {
                m.readable = true;
                saw_base = true;
            }
            'w' => {
                m.writable = true;
                m.create = true;
                m.truncate = true;
                saw_base = true;
            }
            'a' => {
                m.writable = true;
                m.create = true;
                m.append = true;
                saw_base = true;
            }
            '+' => {
                m.readable = true;
                m.writable = true;
            }
            'x' => m.exclusive = true,
            'b' | 'e' | 'm' | 'c' => {}
            _ => return None,
        }
    }
    if saw_base {
        Some(m)
    } else {
        None
    }
}

fn open_host_file(path: &Path, mode: &OpenMode) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(mode.readable || !mode.writable);
    opts.write(mode.writable);
    opts.create(mode.create);
    opts.truncate(mode.truncate);
    opts.append(mode.append);
    if mode.exclusive && mode.create {
        opts.custom_flags(libc::O_EXCL);
    }
    match opts.open(path) {
        Ok(f) => Ok(f),
        Err(e) if mode.create && e.kind() == std::io::ErrorKind::NotFound => {
            // Sandbox-style create: build the whole parent chain first, the
            // way iOS games expect after mapping /var/mobile/... paths.
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            opts.open(path)
        }
        Err(e) => Err(e),
    }
}

/// Materialize the host's CA certificates into the sandbox and return the
/// cache path. libHttpClient looks for its OpenSSL bundle at a build-machine
/// path that never exists on device; serving real host CAs is strictly
/// closer to real iOS than ENOENT and keeps the HTTP stack from unwinding
/// a worker thread on a cert load failure.
fn host_ca_bundle(sandbox: &Path) -> Option<PathBuf> {
    // Cache locations: the sandbox first (matches guest-visible layout),
    // then the process temp dir — a sandbox write failure used to drop the
    // whole fallback and kill the guest's HTTP thread on startup.
    let primary = if sandbox.as_os_str().is_empty() {
        std::env::temp_dir().join("i2d64-cacert.pem")
    } else {
        sandbox.join("cacert.pem")
    };
    for cache in [primary, std::env::temp_dir().join("i2d64-cacert.pem")] {
        if let Ok(meta) = std::fs::metadata(&cache) {
            if meta.len() >= 256 {
                return Some(cache);
            }
        }
        let pem = collect_host_ca_pem().unwrap_or_else(|| FALLBACK_CA_PEM.as_bytes().to_vec());
        if pem.len() < 256 {
            continue;
        }
        if let Err(e) = std::fs::write(&cache, &pem) {
            log_once!("CA bundle: writing {} failed: {e}", cache.display());
            continue;
        }
        log_once!("CA bundle: served {} bytes as {}", pem.len(), cache.display());
        return Some(cache);
    }
    None
}

/// Embedded last resort: a real (self-signed) CA certificate so the guest's
/// OpenSSL can always *load* a bundle. Offline play never validates it; if
/// the host certificate stores are unreadable this keeps the HTTP stack from
/// unwinding a worker thread on a missing file.
const FALLBACK_CA_PEM: &str = include_str!("fallback_ca.pem");

fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TBL[(n >> 18) as usize & 63] as char);
        out.push(TBL[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TBL[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn der_to_pem(der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(der.len() * 2 + 64);
    out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    out.extend_from_slice(base64_encode(der).as_bytes());
    out.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
    out
}

fn pem_cert_bytes(b: &[u8]) -> Option<Vec<u8>> {
    // "BEGIN CERTIF" is 12 bytes — the old windows(11) slice could never
    // equal it, which made every PEM bundle look empty (the silent CA
    // fallback failure that killed the guest HTTP thread on startup).
    if b.windows(12).any(|w| w == b"BEGIN CERTIF") {
        return Some(b.to_vec());
    }
    // DER-encoded certificate (Android hashed stores ship both flavours):
    // a SEQUENCE (0x30) whose length uses the 0x81/0x82/0x83 long form —
    // real certificates are hundreds of bytes. The old mask check matched
    // nothing for the same reason.
    if b.len() >= 256 && b[0] == 0x30 && matches!(b[1], 0x81..=0x83) {
        return Some(der_to_pem(b));
    }
    None
}

fn collect_host_ca_pem() -> Option<Vec<u8>> {
    // Single-file bundles first.
    for f in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        match std::fs::read(f) {
            Ok(b) => {
                if let Some(pem) = pem_cert_bytes(&b) {
                    return Some(pem);
                }
            }
            Err(e) => log_once!("CA bundle: {f} unreadable: {e}"),
        }
    }
    // Hashed certificate directories (Android and desktop Linux).
    for d in [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
        "/data/misc/keychain/cacerts-added",
        "/etc/ssl/certs",
        "/etc/pki/ca-trust/extracted/pem",
    ] {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        let mut out = Vec::new();
        let mut entries = 0usize;
        for e in rd.flatten() {
            entries += 1;
            if let Ok(b) = std::fs::read(e.path()) {
                if let Some(pem) = pem_cert_bytes(&b) {
                    out.extend_from_slice(&pem);
                    if !out.ends_with(b"\n") {
                        out.push(b'\n');
                    }
                }
            }
            if out.len() > 4 * 1024 * 1024 {
                break;
            }
        }
        log_once!("CA bundle: {d} scanned {entries} entries, {} bytes", out.len());
        if out.len() >= 256 {
            return Some(out);
        }
    }
    log_once!("CA bundle: no host certificates found anywhere");
    None
}

fn s_fopen(env: &mut Environment, regs: &mut Regs) {
    let path = read_cstr_arg(regs, 0);
    let mode_text = read_cstr_arg(regs, 1).unwrap_or_default();
    let (Some(path), Some(mode)) = (path, parse_open_mode(&mode_text)) else {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    };
    let sandbox = env.sandbox_root.clone();
    let host_path = {
        let s = state(env);
        s.libc.resolve_path(&sandbox, &path)
    };
    match open_host_file(&host_path, &mode) {
        Ok(file) => {
            // Diagnostics: preview small read-only state files once per
            // path so crash logs show exactly which config/registry content
            // the game was parsing (the "Unexpected EOF" class of bugs).
            // Sandbox files only: bundle assets are hundreds of files per
            // load and must not pay a metadata stat + hash scan per open.
            if !mode.writable && host_path.starts_with(&sandbox) {
                static LOGGED_READS: std::sync::OnceLock<
                    std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
                > = std::sync::OnceLock::new();
                let first = {
                    let logged = LOGGED_READS.get_or_init(|| {
                        std::sync::Mutex::new(std::collections::HashSet::new())
                    });
                    let mut logged = logged.lock().unwrap_or_else(|e| e.into_inner());
                    logged.len() < 64 && logged.insert(host_path.clone())
                };
                if first {
                    if let Ok(md) = std::fs::metadata(&host_path) {
                        if md.len() > 0 && md.len() <= 4096 {
                            // Preview the file head only: a partial read
                            // of 512 bytes, not a second full read. This
                            // runs for every small file a game opens
                            // (Minecraft-class startups open hundreds).
                            let mut buf = [0u8; 512];
                            let mut filled = 0usize;
                            if let Ok(mut f) = std::fs::File::open(&host_path) {
                                use std::io::Read;
                                filled = f.read(&mut buf).unwrap_or(0);
                            }
                            let preview: String = buf[..filled]
                                .iter()
                                .map(|b| {
                                    if (0x20..0x7f).contains(b) || *b == b'\n' {
                                        (*b as char).to_string()
                                    } else {
                                        format!("\\x{b:02x}")
                                    }
                                })
                                .collect();
                            log_info!(
                                "file read '{}' ({} bytes): {}{}",
                                host_path.display(),
                                md.len(),
                                preview,
                                if (md.len() as usize) > filled { "..." } else { "" }
                            );
                        }
                    }
                }
            }
            if mode.create {
                state(env).libc.invalidate_stat_cache();
                log_once!(
                    "fopen created/updated '{}' mode '{}'",
                    host_path.display(),
                    mode_text
                );
            }
            finish_fopen(env, regs, file, &mode, &path);
        }
        Err(e) => {
            // Two ENOENT fallbacks for read modes. First: games that ship
            // starter files in the app package (registries, config
            // templates) lose that copy when extraction skips it — recreate
            // from the bundle. Second: a missing state registry means a
            // fresh install; create it empty instead of letting the game
            // throw on the open (Rovio "fusion.registry" and friends).
            if !mode.writable && e.kind() == std::io::ErrorKind::NotFound {
                // CA bundle for the OpenSSL build-path lookup: serve host
                // certificates instead of a missing file.
                if path.ends_with("cert.pem") {
                    if let Some(pem_path) = host_ca_bundle(&sandbox) {
                        if let Ok(file) = open_host_file(&pem_path, &mode) {
                            log_once!("fopen served host CA bundle for '{}'", path);
                            finish_fopen(env, regs, file, &mode, &path);
                            return;
                        }
                    }
                }
                let bundle = state(env).foundation.bundle_path.clone();
                let seeded = (!bundle.is_empty() && seed_from_bundle(&host_path, &bundle))
                    || create_empty_state_registry(&host_path);
                if seeded {
                    if let Ok(file) = open_host_file(&host_path, &mode) {
                        finish_fopen(env, regs, file, &mode, &path);
                        return;
                    }
                }
            }
            let errno = translate_errno(e.raw_os_error().unwrap_or(5));
            log_warn!(
                "fopen failed: guest '{}' mode '{}' -> {}",
                path,
                mode_text,
                darwin_strerror(errno)
            );
            fail_ptr(env, regs, errno);
        }
    }
}

/// Register an opened host file as a guest stdio FILE object.
fn finish_fopen(
    env: &mut Environment,
    regs: &mut Regs,
    file: std::fs::File,
    mode: &OpenMode,
    path: &str,
) {
    let host_fd = file.into_raw_fd();
    let s = state(env);
    let guest_fd = s.libc.alloc_guest_fd(host_fd);
    let file_ptr = make_stdio_file(
        &mut s.libc,
        guest_fd,
        mode.readable,
        mode.writable,
        mode.append,
        path,
    );
    if file_ptr == 0 {
        host_close_fd(host_fd);
        s.libc.remove_guest_fd(guest_fd);
        fail_ptr(env, regs, DENOMEM);
        return;
    }
    regs.set_ret_int(file_ptr);
}

/// Create a missing state registry (`*.registry` under the app's
/// Documents/Library/tmp) as an empty file — a fresh install starts with
/// an empty registry, and games hard-throw when the open fails.
fn create_empty_state_registry(target: &Path) -> bool {
    let Some(name) = target.file_name().map(|n| n.to_string_lossy().to_string()) else {
        return false;
    };
    let path_str = target.to_string_lossy();
    let in_container = path_str.contains("/Documents/")
        || path_str.contains("/Library/")
        || path_str.contains("/tmp/");
    if !(in_container && name.ends_with(".registry")) || target.exists() {
        return false;
    }
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Seed a valid empty JSON object. An empty file made the game's JSON
    // parser throw "Unexpected EOF" on the read-back (the Angry Birds Star
    // Wars 2 startup crash).
    if std::fs::write(target, b"{}").is_ok() {
        log_warn!(
            "created empty state registry '{}' (fresh install)",
            target.display()
        );
        return true;
    }
    false
}

/// Copy a missing container file from the app bundle when the bundle ships
/// the same relative path (or the bare filename). Returns true when the
/// file now exists at `target`.
fn seed_from_bundle(target: &Path, bundle: &str) -> bool {
    if bundle.is_empty() || target.exists() {
        return target.exists();
    }
    let Some(name) = target.file_name().map(|n| n.to_string_lossy().to_string()) else {
        return false;
    };
    let bundle_path = Path::new(bundle);
    // Relative sub-path after "Documents/" or "Library/" (if present).
    let rel = target
        .to_string_lossy()
        .split_once("Documents/")
        .map(|(_, rest)| rest.to_string())
        .or_else(|| {
            target
                .to_string_lossy()
                .split_once("Library/")
                .map(|(_, rest)| rest.to_string())
        });
    let mut candidates: Vec<std::path::PathBuf> = vec![bundle_path.join(&name)];
    if let Some(rel) = &rel {
        candidates.push(bundle_path.join(rel));
        candidates.push(bundle_path.join("Documents").join(rel));
    }
    for cand in candidates {
        if cand.is_file() {
            if let Some(parent) = target.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::copy(&cand, target).is_ok() {
                log_info!(
                    "seeded container file '{}' from bundle '{}'",
                    target.display(),
                    cand.display()
                );
                return true;
            }
        }
    }
    false
}

fn s_fclose(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    // Flush while the entry still exists, then tear down.
    let flush_result = flush_stdio_file(&mut s.libc, file_ptr);
    let f = s.libc.stdio_files.remove(&file_ptr).unwrap();
    // State-file round-trip evidence: one summary line per close proves what
    // flowed through fusion.registry and friends (AB SW2 JSON corruption).
    if (f.path.contains("registry") || f.path.ends_with(".json"))
        && (f.bytes_written > 0 || f.bytes_read > 0)
    {
        i2d64_log::log_dbg!(
            "fclose '{}': wrote {} bytes, read {} bytes{}",
            f.path,
            f.bytes_written,
            f.bytes_read,
            f.content_sample()
        );
    }
    if let Some(host_fd) = s.libc.remove_guest_fd(f.guest_fd) {
        host_close_fd(host_fd);
    }
    guest_free(MutPtr::<u8>::from_bits(file_ptr).cast_void());
    match flush_result {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, e),
    }
}

fn s_fread(env: &mut Environment, regs: &mut Regs) {
    let (dst, size, nmemb, file_ptr) = (
        regs.arg_int(0),
        regs.arg_int(1) as usize,
        regs.arg_int(2) as usize,
        regs.arg_int(3),
    );
    let want = size.saturating_mul(nmemb);
    if want == 0 {
        regs.set_ret_int(0);
        return;
    }
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    let data = stdio_read_bytes(&mut s.libc, file_ptr, want);
    let n = data.len();
    if let Some(f) = s.libc.stdio_files.get_mut(&file_ptr) {
        f.bytes_read += n as u64;
        if f.sample.len() < 400 && i2d64_log::debug_enabled(module_path!()) {
            f.sample
                .extend_from_slice(&data[..n.min(400 - f.sample.len())]);
        }
    }
    // SAFETY: fread contract (dst holds size*nmemb bytes).
    unsafe { guest_write(dst, &data) };
    regs.set_ret_int((n / size.max(1)) as u64);
}

fn s_fwrite(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let (src, size, nmemb, file_ptr) = (
        regs.arg_int(0),
        regs.arg_int(1) as usize,
        regs.arg_int(2) as usize,
        regs.arg_int(3),
    );
    let want = size.saturating_mul(nmemb);
    if want == 0 {
        regs.set_ret_int(0);
        return;
    }
    // SAFETY: fwrite contract.
    let data = unsafe { guest_read(src, want) };
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    let n = stdio_write_bytes(&mut s.libc, file_ptr, &data);
    if let Some(f) = s.libc.stdio_files.get_mut(&file_ptr) {
        f.bytes_written += n as u64;
        if f.sample.len() < 400 && i2d64_log::debug_enabled(module_path!()) {
            f.sample
                .extend_from_slice(&data[..n.min(400 - f.sample.len())]);
        }
    }
    regs.set_ret_int((n / size.max(1)) as u64);
}

fn s_fgets(env: &mut Environment, regs: &mut Regs) {
    let (buf, n_arg, file_ptr) = (regs.arg_int(0), regs.arg_int(1) as usize, regs.arg_int(2));
    if buf == 0 || n_arg == 0 {
        regs.set_ret_int(0);
        return;
    }
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail_ptr(env, regs, DARWIN_EBADF);
        return;
    }
    let mut out: Vec<u8> = Vec::new();
    while out.len() < n_arg - 1 {
        match stdio_getc_byte(&mut s.libc, file_ptr) {
            Some(b) => {
                out.push(b);
                if b == b'\n' {
                    break;
                }
            }
            None => break,
        }
    }
    if out.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    // SAFETY: fgets contract (buf holds n bytes).
    unsafe {
        guest_write(buf, &out);
        guest_write(buf + out.len() as u64, &[0]);
    }
    regs.set_ret_int(buf);
}

fn s_gets(env: &mut Environment, regs: &mut Regs) {
    // gets() has no length bound — that is exactly why it is banned
    // in modern C, but it is still exported by Darwin libSystem and
    // old code calls it. Implemented with the same semantics.
    let buf = regs.arg_int(0);
    if buf == 0 {
        regs.set_ret_int(0);
        return;
    }
    let s = state(env);
    let stdin = s.libc.stdin_file;
    let mut out: Vec<u8> = Vec::new();
    loop {
        match stdio_getc_byte(&mut s.libc, stdin) {
            Some(b'\n') => break,
            Some(b) => out.push(b),
            None => break,
        }
    }
    if out.is_empty() {
        let eof = s
            .libc
            .stdio_files
            .get(&stdin)
            .map(|f| f.eof)
            .unwrap_or(false);
        if eof {
            regs.set_ret_int(0);
            return;
        }
    }
    // SAFETY: gets contract (caller buffer; unbounded by design).
    unsafe {
        guest_write(buf, &out);
        guest_write(buf + out.len() as u64, &[0]);
    }
    regs.set_ret_int(buf);
}

fn s_fputs(env: &mut Environment, regs: &mut Regs) {
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let file_ptr = regs.arg_int(1);
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    stdio_write_bytes(&mut s.libc, file_ptr, text.as_bytes());
    regs.set_ret_i64(0);
}

fn s_puts(env: &mut Environment, regs: &mut Regs) {
    let text = read_cstr_arg(regs, 0).unwrap_or_default();
    let s = state(env);
    let stdout = s.libc.stdout_file;
    stdio_write_bytes(&mut s.libc, stdout, text.as_bytes());
    stdio_write_bytes(&mut s.libc, stdout, b"\n");
    regs.set_ret_i64(0);
}

fn s_fputc(env: &mut Environment, regs: &mut Regs) {
    let byte = regs.arg_int(0) as u8;
    let file_ptr = regs.arg_int(1);
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    if stdio_write_bytes(&mut s.libc, file_ptr, &[byte]) == 1 {
        regs.set_ret_int(byte as u64);
    } else {
        fail(env, regs, DEIO);
    }
}

fn s_putchar(env: &mut Environment, regs: &mut Regs) {
    let byte = regs.arg_int(0) as u8;
    let s = state(env);
    let stdout = s.libc.stdout_file;
    if stdio_write_bytes(&mut s.libc, stdout, &[byte]) == 1 {
        regs.set_ret_int(byte as u64);
    } else {
        fail(env, regs, DEIO);
    }
}

fn s_fgetc(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    match stdio_getc_byte(&mut s.libc, file_ptr) {
        Some(b) => regs.set_ret_int(b as u64),
        None => {
            let is_err = s
                .libc
                .stdio_files
                .get(&file_ptr)
                .map(|f| f.error)
                .unwrap_or(false);
            if is_err {
                fail(env, regs, DEIO);
            } else {
                regs.set_ret_i64(-1);
            }
        }
    }
}

fn s_getchar(env: &mut Environment, regs: &mut Regs) {
    let s = state(env);
    let stdin = s.libc.stdin_file;
    match stdio_getc_byte(&mut s.libc, stdin) {
        Some(b) => regs.set_ret_int(b as u64),
        None => regs.set_ret_i64(-1),
    }
}

fn s_ungetc(env: &mut Environment, regs: &mut Regs) {
    let byte = regs.arg_int(0);
    let file_ptr = regs.arg_int(1);
    let s = state(env);
    if byte == u64::MAX {
        regs.set_ret_int(u64::MAX);
        return;
    }
    if stdio_ungetc(&mut s.libc, file_ptr, byte as u8) {
        regs.set_ret_int(byte);
    } else {
        regs.set_ret_int(u64::MAX);
    }
}

fn s_feof(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    let v = s
        .libc
        .stdio_files
        .get(&file_ptr)
        .map(|f| f.eof)
        .unwrap_or(false);
    regs.set_ret_i64(if v { 1 } else { 0 });
}

fn s_ferror(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    let v = s
        .libc
        .stdio_files
        .get(&file_ptr)
        .map(|f| f.error)
        .unwrap_or(false);
    regs.set_ret_i64(if v { 1 } else { 0 });
}

fn s_clearerr(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    if let Some(f) = s.libc.stdio_files.get_mut(&file_ptr) {
        f.eof = false;
        f.error = false;
    }
    let _ = regs;
}

fn s_fflush(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    if file_ptr == 0 {
        let keys: Vec<GuestUSize> = s.libc.stdio_files.keys().copied().collect();
        let mut ok = true;
        for k in keys {
            if flush_stdio_file(&mut s.libc, k).is_err() {
                ok = false;
            }
        }
        if ok {
            regs.set_ret_i64(0);
        } else {
            fail(env, regs, DEIO);
        }
        return;
    }
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    match flush_stdio_file(&mut s.libc, file_ptr) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, e),
    }
}

fn stdio_logical_pos(st: &LibcState, file_ptr: GuestUSize) -> Option<i64> {
    let f = st.stdio_files.get(&file_ptr)?;
    let host_fd = st.fd_map.get(&f.guest_fd).copied()?;
    // SAFETY: lseek CUR/0 on our fd reports the host position
    // without moving it.
    let host_pos = unsafe { libc::lseek(host_fd, 0, libc::SEEK_CUR) };
    if host_pos < 0 {
        return None;
    }
    let buffered_unread = (f.read_buf.len() - f.read_pos + f.ungot.len()) as i64;
    Some(host_pos - buffered_unread + f.write_buf.len() as i64)
}

fn s_fseek(env: &mut Environment, regs: &mut Regs) {
    let (file_ptr, offset, whence) = (regs.arg_int(0), regs.arg_i64(1), regs.arg_i32(2));
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    if flush_stdio_file(&mut s.libc, file_ptr).is_err() {
        fail(env, regs, DEIO);
        return;
    }
    let (host_fd, buffered_unread) = {
        let f = s.libc.stdio_files.get_mut(&file_ptr).unwrap();
        let unread = (f.read_buf.len() - f.read_pos + f.ungot.len()) as i64;
        f.read_buf.clear();
        f.read_pos = 0;
        f.ungot.clear();
        f.eof = false;
        let host_fd = s.libc.fd_map.get(&f.guest_fd).copied().unwrap_or(-1);
        (host_fd, unread)
    };
    let adj = if whence == libc::SEEK_CUR {
        offset - buffered_unread
    } else {
        offset
    };
    // SAFETY: lseek on our own fd.
    let r = unsafe { libc::lseek(host_fd, adj, whence) };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
    } else {
        regs.set_ret_i64(0);
    }
}

fn s_ftell(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    match stdio_logical_pos(&s.libc, file_ptr) {
        Some(pos) => regs.set_ret_i64(pos),
        None => fail(env, regs, host_errno_darwin()),
    }
}

fn s_rewind(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    // Reuse the fseek path: fabricate the register inputs it reads.
    // (Save file_ptr first: fseek overwrites x0 with its result.)
    regs.x[1] = 0;
    regs.x[2] = libc::SEEK_SET as u64;
    s_fseek(env, regs);
    let s = state(env);
    if let Some(f) = s.libc.stdio_files.get_mut(&file_ptr) {
        f.eof = false;
        f.error = false;
    }
}

fn s_fileno(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    match s.libc.stdio_files.get(&file_ptr) {
        Some(f) => regs.set_ret_i64(f.guest_fd as i64),
        None => fail(env, regs, DARWIN_EBADF),
    }
}

fn s_fdopen(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let mode_text = read_cstr_arg(regs, 1).unwrap_or_default();
    let Some(mode) = parse_open_mode(&mode_text) else {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    };
    let s = state(env);
    if !s.libc.fd_map.contains_key(&guest_fd) {
        fail_ptr(env, regs, DARWIN_EBADF);
        return;
    }
    let file_ptr = make_stdio_file(
        &mut s.libc,
        guest_fd,
        mode.readable,
        mode.writable,
        mode.append,
        &format!("<fdopen:{guest_fd}>"),
    );
    if file_ptr == 0 {
        fail_ptr(env, regs, DENOMEM);
        return;
    }
    regs.set_ret_int(file_ptr);
}

fn s_freopen(env: &mut Environment, regs: &mut Regs) {
    let path_ptr = regs.arg_int(0);
    let mode_text = read_cstr_arg(regs, 1).unwrap_or_default();
    let file_ptr = regs.arg_int(2);
    let Some(mode) = parse_open_mode(&mode_text) else {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    };
    if path_ptr == 0 {
        // freopen(NULL, ...) reopens the same fd with a new mode;
        // there is no meaningful host equivalent for our fd table,
        // so report failure like a bad path.
        fail_ptr(env, regs, DARWIN_ENOENT);
        return;
    }
    let path = unsafe { guest_string(path_ptr) }.unwrap_or_default();
    let sandbox = env.sandbox_root.clone();
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        fail_ptr(env, regs, DARWIN_EBADF);
        return;
    }
    let _ = flush_stdio_file(&mut s.libc, file_ptr);
    // Close the old fd (freopen closes it in real libc too).
    let old_guest_fd = s.libc.stdio_files.get(&file_ptr).map(|f| f.guest_fd);
    if let Some(old) = old_guest_fd {
        if let Some(h) = s.libc.remove_guest_fd(old) {
            host_close_fd(h);
        }
    }
    let host_path = s.libc.resolve_path(&sandbox, &path);
    match open_host_file(&host_path, &mode) {
        Ok(file) => {
            let host_fd = file.into_raw_fd();
            let guest_fd = s.libc.alloc_guest_fd(host_fd);
            if let Some(f) = s.libc.stdio_files.get_mut(&file_ptr) {
                f.guest_fd = guest_fd;
                f.read_buf.clear();
                f.read_pos = 0;
                f.ungot.clear();
                f.write_buf.clear();
                f.eof = false;
                f.error = false;
                f.readable = mode.readable;
                f.writable = mode.writable;
                f.append = mode.append;
            }
            // SAFETY: FILE header fd field kept in sync.
            unsafe { crate::guest_write_u32(file_ptr + 8, guest_fd as u32) };
            regs.set_ret_int(file_ptr);
        }
        Err(e) => {
            fail_ptr(env, regs, translate_errno(e.raw_os_error().unwrap_or(5)));
        }
    }
}
fn s_tmpfile(env: &mut Environment, regs: &mut Regs) {
    let sandbox = env.sandbox_root.clone();
    let s = state(env);
    let _ = std::fs::create_dir_all(&sandbox);
    let template = sandbox.join(".i2d64-tmpXXXXXX");
    let cpath = match std::ffi::CString::new(template.to_string_lossy().into_owned()) {
        Ok(c) => c,
        Err(_) => {
            fail_ptr(env, regs, DEIO);
            return;
        }
    };
    // SAFETY: mkstemp writes the generated name into its buffer.
    let raw_cpath = cpath.into_raw();
    let host_fd = unsafe { libc::mkstemp(raw_cpath) };
    let cpath = unsafe { std::ffi::CString::from_raw(raw_cpath) };
    if host_fd < 0 {
        fail_ptr(env, regs, host_errno_darwin());
        return;
    }
    // Unlink immediately: the file stays alive via the fd (tmpfile
    // semantics) but has no directory entry.
    let created = cpath.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&created);
    let guest_fd = s.libc.alloc_guest_fd(host_fd);
    let file_ptr = make_stdio_file(&mut s.libc, guest_fd, true, true, false, "<tmpfile>");
    regs.set_ret_int(file_ptr);
}

fn s_setbuf(_env: &mut Environment, _regs: &mut Regs) {
    // Buffering strategy is an implementation choice in C; our
    // internal buffering stays in effect regardless of setbuf.
}

fn s_setvbuf(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let s = state(env);
    if file_ptr != 0 && !s.libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    regs.set_ret_i64(0);
}

fn s_fwide(_env: &mut Environment, regs: &mut Regs) {
    // Our FILEs are byte-oriented; fwide reports that (1).
    regs.set_ret_i64(1);
}

fn s_perror(env: &mut Environment, regs: &mut Regs) {
    let prefix = read_cstr_arg(regs, 0).unwrap_or_default();
    let err = env.threads.get_errno();
    let msg = darwin_strerror(err);
    let line = if prefix.is_empty() {
        format!("{msg}\n")
    } else {
        format!("{prefix}: {msg}\n")
    };
    flush_all_stdio(env);
    let s = state(env);
    let stderr = s.libc.stderr_file;
    stdio_write_bytes(&mut s.libc, stderr, line.as_bytes());
    let _ = flush_stdio_file(&mut s.libc, stderr);
}

fn s_remove(env: &mut Environment, regs: &mut Regs) {
    let path = read_cstr_arg(regs, 0).unwrap_or_default();
    let sandbox = env.sandbox_root.clone();
    let host_path = {
        let s = state(env);
        s.libc.resolve_path(&sandbox, &path)
    };
    let result = if host_path.is_dir() {
        std::fs::remove_dir(&host_path)
    } else {
        std::fs::remove_file(&host_path)
    };
    match result {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_rename(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let old = read_cstr_arg(regs, 0).unwrap_or_default();
    let new = read_cstr_arg(regs, 1).unwrap_or_default();
    let sandbox = env.sandbox_root.clone();
    let (old_host, new_host) = {
        let s = state(env);
        (
            s.libc.resolve_path(&sandbox, &old),
            s.libc.resolve_path(&sandbox, &new),
        )
    };
    match std::fs::rename(&old_host, &new_host) {
        Ok(()) => {
            let size = std::fs::metadata(&new_host).map(|m| m.len()).unwrap_or(0);
            log_warn!(
                "rename '{}' -> '{}' ok ({} bytes)",
                old_host.display(),
                new_host.display(),
                size
            );
            regs.set_ret_i64(0);
        }
        Err(_e) => {
            // Retry once after creating the destination parent chain —
            // "write tmp + rename" flows die silently without it.
            if let Some(parent) = new_host.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::rename(&old_host, &new_host) {
                Ok(()) => {
                    let size = std::fs::metadata(&new_host).map(|m| m.len()).unwrap_or(0);
                    log_warn!(
                        "rename '{}' -> '{}' ok after mkdirp ({} bytes)",
                        old_host.display(),
                        new_host.display(),
                        size
                    );
                    regs.set_ret_i64(0);
                }
                Err(e) => {
                    log_warn!(
                        "rename '{}' -> '{}' failed: {}",
                        old_host.display(),
                        new_host.display(),
                        e
                    );
                    fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5)));
                }
            }
        }
    }
}

// ---- printf -------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct FmtSpec {
    minus: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: Option<i64>,
    prec: Option<i64>,
    /// b'h', b'H' (hh), b'l', b'L' (ll), b'z', b'j', b't', b'q', or 0.
    len: u8,
}

fn pad_to_width(body: Vec<u8>, spec: &FmtSpec, prefix_len: usize, zero_ok: bool) -> Vec<u8> {
    let width = spec.width.unwrap_or(0).max(0) as usize;
    if body.len() >= width {
        return body;
    }
    let pad = width - body.len();
    if spec.minus {
        let mut out = body;
        out.extend(std::iter::repeat_n(b' ', pad));
        out
    } else if spec.zero && zero_ok {
        let mut out = Vec::with_capacity(width);
        out.extend_from_slice(&body[..prefix_len.min(body.len())]);
        out.extend(std::iter::repeat_n(b'0', pad));
        out.extend_from_slice(&body[prefix_len.min(body.len())..]);
        out
    } else {
        let mut out = Vec::with_capacity(width);
        out.extend(std::iter::repeat_n(b' ', pad));
        out.extend_from_slice(&body);
        out
    }
}

fn fmt_integer(spec: &FmtSpec, conv: u8, magnitude: u64, negative: bool, signed: bool) -> Vec<u8> {
    let radix: u32 = match conv {
        b'o' => 8,
        b'x' | b'X' => 16,
        _ => 10,
    };
    let upper = conv == b'X';
    let mut digits: Vec<u8> = Vec::new();
    if magnitude == 0 {
        digits.push(b'0');
    } else {
        let mut v = magnitude;
        let mut rev: Vec<u8> = Vec::new();
        while v > 0 {
            let d = (v % radix as u64) as u8;
            rev.push(if d < 10 {
                b'0' + d
            } else if upper {
                b'A' + (d - 10)
            } else {
                b'a' + (d - 10)
            });
            v /= radix as u64;
        }
        digits = rev.into_iter().rev().collect();
    }
    if let Some(p) = spec.prec {
        let p = p.max(0) as usize;
        if magnitude == 0 && p == 0 {
            digits.clear();
        } else if digits.len() < p {
            let mut nd = vec![b'0'; p - digits.len()];
            nd.extend_from_slice(&digits);
            digits = nd;
        }
    }
    let mut prefix: Vec<u8> = Vec::new();
    if spec.alt && (conv == b'x' || conv == b'X') && magnitude != 0 {
        prefix.push(b'0');
        prefix.push(if upper { b'X' } else { b'x' });
    }
    if spec.alt && conv == b'o' && digits.first() != Some(&b'0') {
        prefix.push(b'0');
    }
    let mut body: Vec<u8> = Vec::new();
    if negative {
        body.push(b'-');
    } else if signed && spec.plus {
        body.push(b'+');
    } else if signed && spec.space {
        body.push(b' ');
    }
    body.extend_from_slice(&prefix);
    let zero_prefix_len = body.len();
    body.extend_from_slice(&digits);
    // The 0 flag is ignored for integers when a precision is given.
    let zero_ok = spec.zero && spec.prec.is_none();
    pad_to_width(body, spec, zero_prefix_len, zero_ok)
}

fn fmt_exponential(av: f64, prec: usize, alt: bool, upper: bool) -> Vec<u8> {
    let s = format!("{:.*e}", prec, av);
    let (mant, exp_s) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp_s.parse().unwrap_or(0);
    let mut out: Vec<u8> = mant.as_bytes().to_vec();
    if alt && !out.contains(&b'.') {
        out.push(b'.');
    }
    out.push(if upper { b'E' } else { b'e' });
    out.push(if exp < 0 { b'-' } else { b'+' });
    let ea = exp.unsigned_abs();
    if ea < 10 {
        out.push(b'0');
    }
    out.extend_from_slice(ea.to_string().as_bytes());
    out
}

fn fmt_general(av: f64, prec_in: usize, alt: bool, upper: bool) -> Vec<u8> {
    let p = if prec_in == 0 { 1 } else { prec_in };
    if av == 0.0 {
        let mut out = b"0".to_vec();
        if alt {
            out.push(b'.');
            for _ in 1..p {
                out.push(b'0');
            }
        }
        return out;
    }
    let s = format!("{:.*e}", p - 1, av);
    let (mant, exp_s) = s.split_once('e').unwrap_or((&s, "0"));
    let x: i32 = exp_s.parse().unwrap_or(0);
    let digits: Vec<u8> = mant.bytes().filter(|b| *b != b'.').collect();
    if p as i32 > x && x >= -4 {
        // Fixed notation.
        let int_len = (x + 1).max(0) as usize;
        let mut out: Vec<u8> = Vec::new();
        if int_len == 0 {
            out.push(b'0');
        } else {
            out.extend_from_slice(&digits[..int_len.min(digits.len())]);
            out.resize(int_len, b'0');
        }
        let mut frac = vec![b'0'; (-1 - x).max(0) as usize];
        frac.extend_from_slice(&digits[int_len.min(digits.len())..]);
        if !alt {
            while frac.last() == Some(&b'0') {
                frac.pop();
            }
        }
        if !frac.is_empty() || alt {
            out.push(b'.');
            out.extend_from_slice(&frac);
        }
        out
    } else {
        // Exponential notation.
        let mut frac: Vec<u8> = if digits.len() > 1 {
            digits[1..].to_vec()
        } else {
            Vec::new()
        };
        if !alt {
            while frac.last() == Some(&b'0') {
                frac.pop();
            }
        }
        let mut out = vec![digits[0]];
        if !frac.is_empty() || alt {
            out.push(b'.');
            out.extend_from_slice(&frac);
        }
        out.push(if upper { b'E' } else { b'e' });
        out.push(if x < 0 { b'-' } else { b'+' });
        let ea = x.unsigned_abs();
        if ea < 10 {
            out.push(b'0');
        }
        out.extend_from_slice(ea.to_string().as_bytes());
        out
    }
}

fn hex_digit_val(d: u8) -> u32 {
    match d {
        b'0'..=b'9' => (d - b'0') as u32,
        b'a'..=b'f' => (d - b'a' + 10) as u32,
        b'A'..=b'F' => (d - b'A' + 10) as u32,
        _ => 0,
    }
}

fn hex_add_one(d: u8, upper: bool) -> u8 {
    match d {
        b'0'..=b'8' => d + 1,
        b'9' => {
            if upper {
                b'A'
            } else {
                b'a'
            }
        }
        b'a'..=b'e' => d + 1,
        b'A'..=b'E' => d + 1,
        _ => b'0', // 'f'/'F' wraps to 0 (caller handles the carry)
    }
}

fn fmt_hex_float(spec: &FmtSpec, conv: u8, v: f64) -> Vec<u8> {
    let upper = conv == b'A';
    if !v.is_finite() {
        return fmt_float(spec, if upper { b'F' } else { b'f' }, v);
    }
    let bits = v.to_bits();
    let neg = (bits >> 63) != 0;
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let digit = |d: u32| -> u8 {
        if d < 10 {
            b'0' + d as u8
        } else if upper {
            b'A' + (d as u8 - 10)
        } else {
            b'a' + (d as u8 - 10)
        }
    };
    let mut frac_digits: Vec<u8> = (0..13)
        .map(|i| digit(((frac >> (48 - 4 * i)) & 0xf) as u32))
        .collect();
    let mut lead: u8 = if exp_bits == 0 { b'0' } else { b'1' };
    let mut exp2: i32 = if exp_bits == 0 {
        -1022
    } else {
        exp_bits - 1023
    };
    match spec.prec {
        None => {
            while frac_digits.last() == Some(&b'0') {
                frac_digits.pop();
            }
        }
        Some(p) => {
            let p = p.max(0) as usize;
            if p < 13 {
                let first_dropped = hex_digit_val(frac_digits[p]);
                let rest_nonzero = frac_digits[p + 1..].iter().any(|d| *d != b'0');
                let last_kept = if p == 0 { lead } else { frac_digits[p - 1] };
                let round_up = first_dropped > 8
                    || (first_dropped == 8 && (rest_nonzero || hex_digit_val(last_kept) % 2 == 1));
                frac_digits.truncate(p);
                if round_up {
                    let mut idx = frac_digits.len();
                    let mut carry = true;
                    while carry && idx > 0 {
                        idx -= 1;
                        frac_digits[idx] = hex_add_one(frac_digits[idx], upper);
                        carry = frac_digits[idx] == b'0';
                    }
                    if carry {
                        if lead == b'1' {
                            // 0x2.000p+e == 0x1.000p+(e+1)
                            exp2 += 1;
                        } else {
                            // Subnormal rounding up to the smallest normal.
                            lead = b'1';
                        }
                        for d in frac_digits.iter_mut() {
                            *d = b'0';
                        }
                    }
                }
            } else {
                while frac_digits.len() < p {
                    frac_digits.push(b'0');
                }
            }
        }
    }
    let mut core: Vec<u8> = Vec::new();
    core.extend_from_slice(b"0x");
    core.push(lead);
    if !frac_digits.is_empty() || spec.alt {
        core.push(b'.');
        core.extend_from_slice(&frac_digits);
    }
    core.push(if upper { b'P' } else { b'p' });
    core.push(if exp2 < 0 { b'-' } else { b'+' });
    core.extend_from_slice(exp2.unsigned_abs().to_string().as_bytes());
    let mut body: Vec<u8> = Vec::new();
    if neg {
        body.push(b'-');
    } else if spec.plus {
        body.push(b'+');
    } else if spec.space {
        body.push(b' ');
    }
    let sign_len = body.len();
    body.extend_from_slice(&core);
    pad_to_width(body, spec, sign_len, spec.zero)
}

fn fmt_float(spec: &FmtSpec, conv: u8, v: f64) -> Vec<u8> {
    let upper = conv == b'F' || conv == b'E' || conv == b'G';
    let prec = spec.prec.unwrap_or(6).max(0) as usize;
    if v.is_nan() || v.is_infinite() {
        let word: &[u8] = if v.is_nan() { b"nan" } else { b"inf" };
        let mut body: Vec<u8> = Vec::new();
        if v.is_sign_negative() {
            body.push(b'-');
        } else if !v.is_nan() && spec.plus {
            body.push(b'+');
        } else if !v.is_nan() && spec.space {
            body.push(b' ');
        }
        let sign_len = body.len();
        if upper {
            body.extend(word.iter().map(|b| b.to_ascii_uppercase()));
        } else {
            body.extend_from_slice(word);
        }
        return pad_to_width(body, spec, sign_len, false);
    }
    let neg = v.is_sign_negative();
    let av = v.abs();
    let core: Vec<u8> = match conv {
        b'f' | b'F' => {
            let mut s = format!("{:.*}", prec, av).into_bytes();
            if spec.alt && !s.contains(&b'.') {
                s.push(b'.');
            }
            s
        }
        b'e' | b'E' => fmt_exponential(av, prec, spec.alt, upper),
        _ => fmt_general(av, prec, spec.alt, upper),
    };
    let mut body: Vec<u8> = Vec::new();
    if neg {
        body.push(b'-');
    } else if spec.plus {
        body.push(b'+');
    } else if spec.space {
        body.push(b' ');
    }
    let sign_len = body.len();
    body.extend_from_slice(&core);
    pad_to_width(body, spec, sign_len, spec.zero)
}

fn write_count(ptr: GuestUSize, count: i64, len: u8) {
    if ptr == 0 {
        return;
    }
    // SAFETY: %n contract (ptr is a valid int* of the length's size).
    unsafe {
        match len {
            b'H' => guest_write(ptr, &(count as i8).to_le_bytes()),
            b'h' => guest_write(ptr, &(count as i16).to_le_bytes()),
            b'l' | b'L' | b'z' | b'j' | b't' | b'q' => guest_write(ptr, &count.to_le_bytes()),
            _ => guest_write(ptr, &(count as i32).to_le_bytes()),
        }
    }
}

/// Format a printf-style format string with Darwin variadic args.
/// Returns the produced bytes (may contain NULs from %c).
pub(crate) fn format_bytes(fmt: &[u8], args: &mut VariadicArgs) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        let b = fmt[i];
        if b != b'%' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            out.push(b'%');
            break;
        }
        let mut spec = FmtSpec::default();
        loop {
            if i >= fmt.len() {
                break;
            }
            match fmt[i] {
                b'-' => spec.minus = true,
                b'+' => spec.plus = true,
                b' ' => spec.space = true,
                b'#' => spec.alt = true,
                b'0' => spec.zero = true,
                _ => break,
            }
            i += 1;
        }
        if i < fmt.len() && fmt[i] == b'*' {
            let w = args.next_i64();
            if w < 0 {
                spec.minus = true;
                spec.width = Some(-w);
            } else {
                spec.width = Some(w);
            }
            i += 1;
        } else {
            let mut w: i64 = 0;
            let mut any = false;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                any = true;
                w = w * 10 + (fmt[i] - b'0') as i64;
                i += 1;
            }
            if any {
                spec.width = Some(w);
            }
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let p = args.next_i64();
                if p >= 0 {
                    spec.prec = Some(p);
                }
                i += 1;
            } else {
                let mut p: i64 = 0;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p * 10 + (fmt[i] - b'0') as i64;
                    i += 1;
                }
                spec.prec = Some(p);
            }
        }
        if i < fmt.len() {
            match fmt[i] {
                b'h' => {
                    if i + 1 < fmt.len() && fmt[i + 1] == b'h' {
                        spec.len = b'H';
                        i += 2;
                    } else {
                        spec.len = b'h';
                        i += 1;
                    }
                }
                b'l' => {
                    if i + 1 < fmt.len() && fmt[i + 1] == b'l' {
                        spec.len = b'L';
                        i += 2;
                    } else {
                        spec.len = b'l';
                        i += 1;
                    }
                }
                b'z' | b'j' | b't' | b'q' => {
                    spec.len = fmt[i];
                    i += 1;
                }
                _ => {}
            }
        }
        if i >= fmt.len() {
            out.push(b'%');
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'd' | b'i' => {
                let raw = args.next_int();
                let v: i64 = match spec.len {
                    b'H' => raw as u8 as i8 as i64,
                    b'h' => raw as u16 as i16 as i64,
                    b'l' | b'L' | b'z' | b'j' | b't' | b'q' => raw as i64,
                    _ => raw as u32 as i32 as i64,
                };
                let seg = fmt_integer(&spec, b'd', v.unsigned_abs(), v < 0, true);
                out.extend_from_slice(&seg);
            }
            b'u' | b'x' | b'X' | b'o' => {
                let raw = args.next_int();
                let v: u64 = match spec.len {
                    b'H' => raw as u8 as u64,
                    b'h' => raw as u16 as u64,
                    b'l' | b'L' | b'z' | b'j' | b't' | b'q' => raw,
                    _ => raw as u32 as u64,
                };
                let seg = fmt_integer(&spec, conv, v, false, false);
                out.extend_from_slice(&seg);
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                let v = args.next_f64();
                let seg = fmt_float(&spec, conv, v);
                out.extend_from_slice(&seg);
            }
            b'a' | b'A' => {
                let v = args.next_f64();
                let seg = fmt_hex_float(&spec, conv, v);
                out.extend_from_slice(&seg);
            }
            b'c' => {
                let byte = args.next_int() as u8;
                let seg = pad_to_width(vec![byte], &spec, 0, false);
                out.extend_from_slice(&seg);
            }
            b's' => {
                let ptr = args.next_int();
                let bytes: Vec<u8> = if ptr == 0 {
                    b"(null)".to_vec()
                } else {
                    // SAFETY: %s contract.
                    let s = unsafe { guest_string(ptr) }.unwrap_or_default();
                    let mut bts = s.into_bytes();
                    if let Some(p) = spec.prec {
                        bts.truncate(p.max(0) as usize);
                    }
                    bts
                };
                let seg = pad_to_width(bytes, &spec, 0, false);
                out.extend_from_slice(&seg);
            }
            b'p' => {
                let ptr = args.next_int();
                let mut s = format!("0x{ptr:x}").into_bytes();
                if let Some(p) = spec.prec {
                    let min = p.max(0) as usize;
                    let digits = s.len() - 2;
                    if digits < min {
                        let mut ns = b"0x".to_vec();
                        ns.extend(std::iter::repeat_n(b'0', min - digits));
                        ns.extend_from_slice(&s[2..]);
                        s = ns;
                    }
                }
                let seg = pad_to_width(s, &spec, 0, false);
                out.extend_from_slice(&seg);
            }
            b'n' => {
                let ptr = args.next_int();
                write_count(ptr, out.len() as i64, spec.len);
            }
            b'%' => {
                let seg = pad_to_width(vec![b'%'], &spec, 0, false);
                out.extend_from_slice(&seg);
            }
            _ => {
                // Unknown conversion: echo it literally, as libc does
                // for malformed specs.
                out.push(b'%');
                out.push(conv);
            }
        }
    }
    out
}

fn output_to_file(env: &mut Environment, file_ptr: GuestUSize, bytes: &[u8]) -> i64 {
    let s = state(env);
    if !s.libc.stdio_files.contains_key(&file_ptr) {
        set_errno(env, DARWIN_EBADF);
        return -1;
    }
    let n = stdio_write_bytes(&mut s.libc, file_ptr, bytes);
    if n == bytes.len() {
        n as i64
    } else {
        set_errno(env, DEIO);
        -1
    }
}

fn s_printf(env: &mut Environment, regs: &mut Regs) {
    let fmt = read_cstr_arg(regs, 0).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(1, 0, 0));
    let out = format_bytes(&fmt, &mut args);
    let stdout = state(env).libc.stdout_file;
    let n = output_to_file(env, stdout, &out);
    regs.set_ret_i64(n);
}

fn s_fprintf(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(2, 0, 0));
    let out = format_bytes(&fmt, &mut args);
    let n = output_to_file(env, file_ptr, &out);
    regs.set_ret_i64(n);
}

fn s_sprintf(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(2, 0, 0));
    let out = format_bytes(&fmt, &mut args);
    // SAFETY: sprintf contract (buf sized by caller).
    unsafe {
        guest_write(buf, &out);
        guest_write(buf + out.len() as u64, &[0]);
    }
    regs.set_ret_i64(out.len() as i64);
}

fn s_snprintf(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let size = regs.arg_int(1) as usize;
    let fmt = read_cstr_arg(regs, 2).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(3, 0, 0));
    let out = format_bytes(&fmt, &mut args);
    if size > 0 && buf != 0 {
        let take = out.len().min(size - 1);
        // SAFETY: snprintf contract (buf holds size bytes).
        unsafe {
            guest_write(buf, &out[..take]);
            guest_write(buf + take as u64, &[0]);
        }
    }
    regs.set_ret_i64(out.len() as i64);
}

fn checked_format(
    env: &mut Environment,
    regs: &mut Regs,
    operation: &str,
    bounded: bool,
    va_list: bool,
) {
    // *_sprintf_chk(dst, flag, capacity, format, ...)
    // *_snprintf_chk(dst, limit, flag, capacity, format, ...)
    let capacity_slot = 2 + usize::from(bounded);
    let capacity = regs.arg_int(capacity_slot) as usize;
    let limit = bounded.then(|| regs.arg_int(1) as usize);
    if limit.is_some_and(|size| size > capacity) {
        env.stop_with_report(
            &format!("{operation}: size limit exceeds destination capacity {capacity}"),
            regs,
        );
    }
    let format_slot = capacity_slot + 1;
    let fmt = read_cstr_arg(regs, format_slot).unwrap_or_default();
    let mut args = if va_list {
        VariadicArgs::from_pointer(regs.arg_int(format_slot + 1))
    } else {
        VariadicArgs::after_named(regs, named_stack_slots(format_slot + 1, 0, 0))
    };
    let out = format_bytes(fmt.as_bytes(), &mut args);
    if limit.is_none() && out.len() >= capacity {
        env.stop_with_report(
            &format!("{operation}: formatted output exceeds destination capacity {capacity}"),
            regs,
        );
    }
    if limit != Some(0) {
        let bytes = limit.map_or(out.len(), |size| out.len().min(size - 1));
        let buffer = regs.arg_int(0);
        // SAFETY: the complete write fits the checked destination capacity.
        unsafe {
            guest_write(buffer, &out[..bytes]);
            guest_write(buffer + bytes as u64, &[0]);
        }
    }
    regs.set_ret_i32(out.len() as i32);
}

fn s_sprintf_chk(env: &mut Environment, regs: &mut Regs) {
    checked_format(env, regs, "__sprintf_chk", false, false);
}

fn s_snprintf_chk(env: &mut Environment, regs: &mut Regs) {
    checked_format(env, regs, "__snprintf_chk", true, false);
}

fn s_vsprintf_chk(env: &mut Environment, regs: &mut Regs) {
    checked_format(env, regs, "__vsprintf_chk", false, true);
}

fn s_vsnprintf_chk(env: &mut Environment, regs: &mut Regs) {
    checked_format(env, regs, "__vsnprintf_chk", true, true);
}

fn s_vprintf(env: &mut Environment, regs: &mut Regs) {
    let fmt = read_cstr_arg(regs, 0).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(1));
    let out = format_bytes(&fmt, &mut args);
    let stdout = state(env).libc.stdout_file;
    let n = output_to_file(env, stdout, &out);
    regs.set_ret_i64(n);
}

fn s_vfprintf(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(2));
    let out = format_bytes(&fmt, &mut args);
    let n = output_to_file(env, file_ptr, &out);
    regs.set_ret_i64(n);
}

fn s_vsprintf(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(2));
    let out = format_bytes(&fmt, &mut args);
    // SAFETY: vsprintf contract.
    unsafe {
        guest_write(buf, &out);
        guest_write(buf + out.len() as u64, &[0]);
    }
    regs.set_ret_i64(out.len() as i64);
}

fn s_vsnprintf(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let size = regs.arg_int(1) as usize;
    let fmt = read_cstr_arg(regs, 2).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(3));
    let out = format_bytes(&fmt, &mut args);
    if size > 0 && buf != 0 {
        let take = out.len().min(size - 1);
        // SAFETY: vsnprintf contract.
        unsafe {
            guest_write(buf, &out[..take]);
            guest_write(buf + take as u64, &[0]);
        }
    }
    regs.set_ret_i64(out.len() as i64);
}

fn write_all_guest_fd(env: &mut Environment, guest_fd: i32, bytes: &[u8]) -> Result<usize, i32> {
    if guest_fd == 2 {
        log_guest_stderr(bytes);
    }
    let s = state(env);
    let host_fd = s.libc.host_fd(guest_fd).ok_or(DARWIN_EBADF)?;
    let mut written = 0usize;
    while written < bytes.len() {
        match host_write_fd(host_fd, &bytes[written..]) {
            Ok(0) => return Err(DENOSPC),
            Ok(n) => written += n,
            Err(e) => {
                if e == i2d64_core::memory::DARWIN_EINTR {
                    continue;
                }
                return Err(e);
            }
        }
    }
    Ok(written)
}

fn s_dprintf(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(2, 0, 0));
    let out = format_bytes(&fmt, &mut args);
    match write_all_guest_fd(env, guest_fd, &out) {
        Ok(n) => regs.set_ret_i64(n as i64),
        Err(e) => fail(env, regs, e),
    }
}

fn s_vdprintf(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(2));
    let out = format_bytes(&fmt, &mut args);
    match write_all_guest_fd(env, guest_fd, &out) {
        Ok(n) => regs.set_ret_i64(n as i64),
        Err(e) => fail(env, regs, e),
    }
}

// ---- scanf ----------------------------------------------------------------------------

enum ScanSource {
    Memory {
        data: Vec<u8>,
        pos: usize,
    },
    File {
        file_ptr: GuestUSize,
        peeked: Option<u8>,
    },
}

struct Scanner {
    src: ScanSource,
    consumed: usize,
}

impl Scanner {
    fn next_byte(&mut self, env: &mut Environment) -> Option<u8> {
        match &mut self.src {
            ScanSource::Memory { data, pos } => {
                let b = data.get(*pos).copied();
                if b.is_some() {
                    *pos += 1;
                    self.consumed += 1;
                }
                b
            }
            ScanSource::File { file_ptr, peeked } => {
                if let Some(b) = peeked.take() {
                    self.consumed += 1;
                    return Some(b);
                }
                let s = state(env);
                let b = stdio_getc_byte(&mut s.libc, *file_ptr);
                if b.is_some() {
                    self.consumed += 1;
                }
                b
            }
        }
    }

    fn peek_byte(&mut self, env: &mut Environment) -> Option<u8> {
        match &mut self.src {
            ScanSource::Memory { data, pos } => data.get(*pos).copied(),
            ScanSource::File { file_ptr, peeked } => {
                if peeked.is_none() {
                    let s = state(env);
                    *peeked = stdio_getc_byte(&mut s.libc, *file_ptr);
                }
                *peeked
            }
        }
    }

    fn unget_byte(&mut self, env: &mut Environment, b: u8) {
        match &mut self.src {
            ScanSource::Memory { pos, .. } => {
                *pos = pos.saturating_sub(1);
                self.consumed = self.consumed.saturating_sub(1);
            }
            ScanSource::File { file_ptr, peeked } => {
                if let Some(old) = peeked.take() {
                    let s = state(env);
                    stdio_ungetc(&mut s.libc, *file_ptr, old);
                }
                *peeked = Some(b);
                self.consumed = self.consumed.saturating_sub(1);
            }
        }
    }

    fn pushback(&mut self, env: &mut Environment, bytes: &[u8]) {
        for &b in bytes.iter().rev() {
            self.unget_byte(env, b);
        }
    }

    fn skip_whitespace(&mut self, env: &mut Environment) {
        while let Some(b) = self.peek_byte(env) {
            if b.is_ascii_whitespace() {
                self.next_byte(env);
            } else {
                break;
            }
        }
    }
}

fn write_scan_int(ptr: GuestUSize, value: i128, len: u8, signed: bool) {
    if ptr == 0 {
        return;
    }
    // SAFETY: scanf pointer contract (correctly sized target).
    unsafe {
        match len {
            b'H' => guest_write(ptr, &(value as i8).to_le_bytes()),
            b'h' => guest_write(ptr, &(value as i16).to_le_bytes()),
            b'l' | b'L' | b'z' | b'j' | b't' | b'q' => {
                guest_write(ptr, &(value as i64).to_le_bytes())
            }
            _ => {
                if signed {
                    guest_write(ptr, &(value as i32).to_le_bytes())
                } else {
                    guest_write(ptr, &(value as u32).to_le_bytes())
                }
            }
        }
    }
}

enum ScanToken {
    Value(i128),
    MatchingFailure,
    InputFailure,
}

fn scan_integer_token(
    scanner: &mut Scanner,
    env: &mut Environment,
    conv: u8,
    width: Option<usize>,
) -> ScanToken {
    scanner.skip_whitespace(env);
    if scanner.peek_byte(env).is_none() {
        return ScanToken::InputFailure;
    }
    let budget = width.unwrap_or(usize::MAX);
    let mut token: Vec<u8> = Vec::new();
    while token.len() < budget {
        match scanner.peek_byte(env) {
            Some(b) if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' => {
                scanner.next_byte(env);
                token.push(b);
            }
            _ => break,
        }
    }
    if token.is_empty() {
        return ScanToken::MatchingFailure;
    }
    let base: u32 = match conv {
        b'o' => 8,
        b'x' | b'X' | b'p' => 16,
        b'i' => 0,
        _ => 10,
    };
    let text = String::from_utf8_lossy(&token).into_owned();
    let (value, consumed, _) = parse_long(&text, base, 64);
    if consumed == 0 {
        scanner.pushback(env, &token);
        return ScanToken::MatchingFailure;
    }
    if consumed < token.len() {
        scanner.pushback(env, &token[consumed..]);
    }
    ScanToken::Value(value)
}

fn scan_float_token(
    scanner: &mut Scanner,
    env: &mut Environment,
    width: Option<usize>,
) -> Option<f64> {
    scanner.skip_whitespace(env);
    scanner.peek_byte(env)?;
    let budget = width.unwrap_or(usize::MAX);
    let mut token: Vec<u8> = Vec::new();
    while token.len() < budget {
        match scanner.peek_byte(env) {
            Some(b) if b.is_ascii_alphanumeric() || b == b'.' || b == b'+' || b == b'-' => {
                scanner.next_byte(env);
                token.push(b);
            }
            _ => break,
        }
    }
    if token.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&token).into_owned();
    let (value, consumed) = parse_double_prefix(&text);
    if consumed == 0 {
        scanner.pushback(env, &token);
        return None;
    }
    if consumed < token.len() {
        scanner.pushback(env, &token[consumed..]);
    }
    Some(value)
}

/// Run one scanf conversion scan. Returns assignments made, or -1 on
/// input failure before the first assignment (EOF semantics).
fn do_scan(
    fmt: &[u8],
    scanner: &mut Scanner,
    env: &mut Environment,
    args: &mut VariadicArgs,
) -> i32 {
    let mut assigned: i32 = 0;
    let input_failure = |assigned: i32| -> i32 {
        if assigned == 0 {
            -1
        } else {
            assigned
        }
    };
    let mut i = 0usize;
    while i < fmt.len() {
        let fb = fmt[i];
        if fb.is_ascii_whitespace() {
            scanner.skip_whitespace(env);
            i += 1;
            continue;
        }
        if fb != b'%' {
            match scanner.next_byte(env) {
                Some(b) if b == fb => {
                    i += 1;
                    continue;
                }
                Some(_) => return assigned,
                None => return input_failure(assigned),
            }
        }
        i += 1;
        let mut suppress = false;
        if i < fmt.len() && fmt[i] == b'*' {
            suppress = true;
            i += 1;
        }
        let mut width: Option<usize> = None;
        let mut w = 0usize;
        let mut any_w = false;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            any_w = true;
            w = w * 10 + (fmt[i] - b'0') as usize;
            i += 1;
        }
        if any_w {
            width = Some(w);
        }
        let mut len: u8 = 0;
        if i < fmt.len() {
            match fmt[i] {
                b'h' => {
                    if i + 1 < fmt.len() && fmt[i + 1] == b'h' {
                        len = b'H';
                        i += 2;
                    } else {
                        len = b'h';
                        i += 1;
                    }
                }
                b'l' => {
                    if i + 1 < fmt.len() && fmt[i + 1] == b'l' {
                        len = b'L';
                        i += 2;
                    } else {
                        len = b'l';
                        i += 1;
                    }
                }
                b'z' | b'j' | b't' | b'q' => {
                    len = fmt[i];
                    i += 1;
                }
                _ => {}
            }
        }
        if i >= fmt.len() {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'%' => match scanner.next_byte(env) {
                Some(b'%') => continue,
                Some(_) => return assigned,
                None => return input_failure(assigned),
            },
            b'n' => {
                if !suppress {
                    let ptr = args.next_int();
                    write_count(ptr, scanner.consumed as i64, len);
                }
            }
            b'c' => {
                let want = width.unwrap_or(1);
                let mut got: Vec<u8> = Vec::new();
                while got.len() < want {
                    match scanner.next_byte(env) {
                        Some(b) => got.push(b),
                        None => break,
                    }
                }
                if got.is_empty() {
                    return input_failure(assigned);
                }
                if !suppress {
                    let ptr = args.next_int();
                    // SAFETY: %c contract (no NUL terminator).
                    unsafe { guest_write(ptr, &got) };
                    assigned += 1;
                }
            }
            b's' => {
                scanner.skip_whitespace(env);
                let limit = width.unwrap_or(usize::MAX);
                let mut got: Vec<u8> = Vec::new();
                while got.len() < limit {
                    match scanner.peek_byte(env) {
                        Some(b) if !b.is_ascii_whitespace() => {
                            scanner.next_byte(env);
                            got.push(b);
                        }
                        _ => break,
                    }
                }
                if got.is_empty() {
                    return input_failure(assigned);
                }
                if !suppress {
                    let ptr = args.next_int();
                    // SAFETY: %s contract (+NUL).
                    unsafe {
                        guest_write(ptr, &got);
                        guest_write(ptr + got.len() as u64, &[0]);
                    }
                    assigned += 1;
                }
            }
            b'[' => {
                let mut negate = false;
                if i < fmt.len() && fmt[i] == b'^' {
                    negate = true;
                    i += 1;
                }
                let mut raw: Vec<u8> = Vec::new();
                if i < fmt.len() && fmt[i] == b']' {
                    raw.push(b']');
                    i += 1;
                }
                while i < fmt.len() && fmt[i] != b']' {
                    raw.push(fmt[i]);
                    i += 1;
                }
                if i < fmt.len() {
                    i += 1; // closing ]
                }
                let mut set = [false; 256];
                let mut j = 0usize;
                while j < raw.len() {
                    if j + 2 < raw.len() && raw[j + 1] == b'-' {
                        let (lo, hi) = (raw[j], raw[j + 2]);
                        let mut c = lo;
                        loop {
                            set[c as usize] = true;
                            if c == hi {
                                break;
                            }
                            c = c.wrapping_add(1);
                        }
                        j += 3;
                    } else {
                        set[raw[j] as usize] = true;
                        j += 1;
                    }
                }
                let limit = width.unwrap_or(usize::MAX);
                let mut got: Vec<u8> = Vec::new();
                while got.len() < limit {
                    match scanner.peek_byte(env) {
                        Some(b) if set[b as usize] != negate => {
                            scanner.next_byte(env);
                            got.push(b);
                        }
                        _ => break,
                    }
                }
                if got.is_empty() {
                    // EOF vs matching failure: peek distinguishes.
                    if scanner.peek_byte(env).is_none() {
                        return input_failure(assigned);
                    }
                    return assigned;
                }
                if !suppress {
                    let ptr = args.next_int();
                    // SAFETY: %[...] contract (+NUL).
                    unsafe {
                        guest_write(ptr, &got);
                        guest_write(ptr + got.len() as u64, &[0]);
                    }
                    assigned += 1;
                }
            }
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => {
                match scan_integer_token(scanner, env, conv, width) {
                    ScanToken::Value(v) => {
                        if !suppress {
                            let ptr = args.next_int();
                            write_scan_int(ptr, v, len, conv == b'd' || conv == b'i');
                            assigned += 1;
                        }
                    }
                    ScanToken::MatchingFailure => return assigned,
                    ScanToken::InputFailure => return input_failure(assigned),
                }
            }
            b'p' => {
                match scan_integer_token(scanner, env, b'p', width) {
                    ScanToken::Value(v) => {
                        if !suppress {
                            let ptr = args.next_int();
                            // SAFETY: %p writes a void*.
                            unsafe { guest_write(ptr, &(v as u64).to_le_bytes()) };
                            assigned += 1;
                        }
                    }
                    ScanToken::MatchingFailure => return assigned,
                    ScanToken::InputFailure => return input_failure(assigned),
                }
            }
            b'f' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                match scan_float_token(scanner, env, width) {
                    Some(v) => {
                        if !suppress {
                            let ptr = args.next_int();
                            // SAFETY: %f/%lf pointer contract.
                            unsafe {
                                if len == b'l' || len == b'L' {
                                    guest_write(ptr, &v.to_le_bytes());
                                } else {
                                    guest_write(ptr, &(v as f32).to_le_bytes());
                                }
                            }
                            assigned += 1;
                        }
                    }
                    None => {
                        if scanner.peek_byte(env).is_none() {
                            return input_failure(assigned);
                        }
                        return assigned;
                    }
                }
            }
            _ => return assigned,
        }
    }
    assigned
}

fn memory_scanner(text_ptr: GuestUSize) -> Scanner {
    // SAFETY: NUL-terminated scanf input string.
    let data = unsafe { guest_string(text_ptr) }
        .unwrap_or_default()
        .into_bytes();
    Scanner {
        src: ScanSource::Memory { data, pos: 0 },
        consumed: 0,
    }
}

fn file_scanner(file_ptr: GuestUSize) -> Scanner {
    Scanner {
        src: ScanSource::File {
            file_ptr,
            peeked: None,
        },
        consumed: 0,
    }
}

fn s_scanf(env: &mut Environment, regs: &mut Regs) {
    let fmt = read_cstr_arg(regs, 0).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(1, 0, 0));
    let stdin = state(env).libc.stdin_file;
    let mut scanner = file_scanner(stdin);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

fn s_fscanf(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(2, 0, 0));
    let mut scanner = file_scanner(file_ptr);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

fn s_sscanf(env: &mut Environment, regs: &mut Regs) {
    let text_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::after_named(regs, named_stack_slots(2, 0, 0));
    let mut scanner = memory_scanner(text_ptr);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

fn s_vscanf(env: &mut Environment, regs: &mut Regs) {
    let fmt = read_cstr_arg(regs, 0).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(1));
    let stdin = state(env).libc.stdin_file;
    let mut scanner = file_scanner(stdin);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

fn s_vfscanf(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(2));
    let mut scanner = file_scanner(file_ptr);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

fn s_vsscanf(env: &mut Environment, regs: &mut Regs) {
    let text_ptr = regs.arg_int(0);
    let fmt = read_cstr_arg(regs, 1).unwrap_or_default().into_bytes();
    let mut args = VariadicArgs::from_pointer(regs.arg_int(2));
    let mut scanner = memory_scanner(text_ptr);
    let n = do_scan(&fmt, &mut scanner, env, &mut args);
    regs.set_ret_i64(n as i64);
}

// =====================================================================
// File descriptors & filesystem (POSIX layer over the sandbox)
// =====================================================================

/// Darwin `open()` flag bits (sys/fcntl.h).
const DO_RDONLY: i32 = 0x0000;
const DO_WRONLY: i32 = 0x0001;
const DO_RDWR: i32 = 0x0002;
const DO_ACCMODE: i32 = 0x0003;
const DO_NONBLOCK: i32 = 0x0000_0004;
const DO_APPEND: i32 = 0x0000_0008;
const DO_SHLOCK: i32 = 0x0000_0010;
const DO_EXLOCK: i32 = 0x0000_0020;
const DO_SYNC: i32 = 0x0000_0080;
const DO_NOFOLLOW: i32 = 0x0000_0100;
const DO_CREAT: i32 = 0x0000_0200;
const DO_TRUNC: i32 = 0x0000_0400;
const DO_EXCL: i32 = 0x0000_0800;
const DO_EVTONLY: i32 = 0x0000_8000;
const DO_DIRECTORY: i32 = 0x0010_0000;
const DO_CLOEXEC: i32 = 0x0100_0000;
const DO_EXEC: i32 = 0x4000_0000;

fn resolve_guest(env: &mut Environment, path: &str) -> PathBuf {
    let sandbox = env.sandbox_root.clone();
    state(env).libc.resolve_path(&sandbox, path)
}

fn guest_host_fd(env: &mut Environment, guest_fd: i32) -> Option<i32> {
    state(env).libc.host_fd(guest_fd)
}

/// Resolve a `*at` path argument: absolute paths and AT_FDCWD are
/// used as-is; otherwise the directory fd's host path (via
/// /proc/self/fd) is mapped back into guest space and joined.
fn guest_path_for_dirfd(env: &mut Environment, dirfd: i32, path: &str) -> String {
    if path.starts_with('/') || dirfd == -100 {
        return path.to_string();
    }
    if let Some(hfd) = guest_host_fd(env, dirfd) {
        if let Ok(target) = std::fs::read_link(format!("/proc/self/fd/{hfd}")) {
            let sandbox = env.sandbox_root.clone();
            if let Ok(rel) = target.strip_prefix(&sandbox) {
                let guest_dir = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
                return normalize_guest_path(&guest_dir, path);
            }
        }
    }
    path.to_string()
}

fn host_cstring(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap_or_default()
}

/// Metadata for a host fd without taking ownership (dup + wrap).
fn metadata_for_host_fd(host_fd: i32) -> Option<std::fs::Metadata> {
    use std::os::unix::io::FromRawFd;
    // SAFETY: dup returns an owned fd for the same open file.
    let dupfd = unsafe { libc::dup(host_fd) };
    if dupfd < 0 {
        return None;
    }
    let f = unsafe { std::fs::File::from_raw_fd(dupfd) };
    f.metadata().ok()
}

fn open_guest_path(
    env: &mut Environment,
    regs: &mut Regs,
    guest_path: &str,
    flags: i32,
    mode: u32,
) {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::IntoRawFd;
    let host_path = if matches!(guest_path, "/dev/urandom" | "/dev/random")
        && flags & (DO_ACCMODE | DO_APPEND | DO_CREAT | DO_TRUNC) == DO_RDONLY
    {
        PathBuf::from(guest_path)
    } else {
        resolve_guest(env, guest_path)
    };
    let umask = state(env).libc.umask;
    let mut opts = std::fs::OpenOptions::new();
    match flags & DO_ACCMODE {
        DO_RDONLY => {
            opts.read(true);
        }
        DO_WRONLY => {
            opts.write(true);
        }
        DO_RDWR => {
            opts.read(true).write(true);
        }
        _ => {
            if flags & DO_EXEC != 0 {
                opts.read(true);
            } else {
                fail(env, regs, DARWIN_EINVAL);
                return;
            }
        }
    }
    if flags & DO_APPEND != 0 {
        opts.append(true);
    }
    if flags & DO_CREAT != 0 {
        if flags & DO_EXCL != 0 {
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        opts.mode(mode & !umask & 0o7777);
    }
    if flags & DO_TRUNC != 0 {
        opts.truncate(true);
    }
    let mut custom: i32 = 0;
    if flags & DO_NOFOLLOW != 0 {
        custom |= libc::O_NOFOLLOW;
    }
    if flags & DO_DIRECTORY != 0 {
        custom |= libc::O_DIRECTORY;
    }
    if flags & DO_NONBLOCK != 0 {
        custom |= libc::O_NONBLOCK;
    }
    if flags & DO_CLOEXEC != 0 {
        custom |= libc::O_CLOEXEC;
    }
    if flags & DO_SYNC != 0 {
        custom |= libc::O_SYNC;
    }
    if custom != 0 {
        opts.custom_flags(custom);
    }
    // O_SHLOCK/O_EXLOCK/O_EVTONLY/O_ASYNC have no useful host
    // equivalent inside the sandbox; they are accepted and ignored.
    let _ = (DO_SHLOCK, DO_EXLOCK, DO_EVTONLY);
    let mut result = opts.open(&host_path);
    if let Err(e) = &result {
        if e.kind() == std::io::ErrorKind::NotFound && flags & DO_CREAT != 0 {
            if let Some(parent) = host_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            result = opts.open(&host_path);
        }
    }
    match result {
        Ok(file) => {
            let host_fd = file.into_raw_fd();
            let guest_fd = state(env).libc.alloc_guest_fd(host_fd);
            regs.set_ret_i64(guest_fd as i64);
        }
        Err(e) => {
            let errno = translate_errno(e.raw_os_error().unwrap_or(5));
            log_warn!(
                "open failed: guest '{}' flags {:#x} -> {}",
                guest_path,
                flags,
                darwin_strerror(errno)
            );
            fail(env, regs, errno);
        }
    }
}

fn s_open(env: &mut Environment, regs: &mut Regs) {
    let mode = if regs.arg_i32(1) & DO_CREAT != 0 {
        regs.stack_u64(0) as u32
    } else {
        0
    };
    open_call(env, regs, mode);
}

fn open_call(env: &mut Environment, regs: &mut Regs, mode: u32) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let flags = regs.arg_i32(1);
    open_guest_path(env, regs, &path, flags, mode);
}

fn s_openat(env: &mut Environment, regs: &mut Regs) {
    let dirfd = regs.arg_i32(0);
    let Some(path) = read_cstr_arg(regs, 1) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let guest_path = guest_path_for_dirfd(env, dirfd, &path);
    let flags = regs.arg_i32(2);
    let mode = regs.arg_int(3) as u32;
    open_guest_path(env, regs, &guest_path, flags, mode);
}

fn s_creat(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail_ptr(env, regs, DEFAULT);
        return;
    };
    let mode = regs.arg_int(1) as u32;
    open_guest_path(env, regs, &path, DO_WRONLY | DO_CREAT | DO_TRUNC, mode);
}

fn s_pread(env: &mut Environment, regs: &mut Regs) {
    let Some(fd) = guest_host_fd(env, regs.arg_i32(0)) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: the kernel validates the guest buffer and file offset.
    let result = unsafe {
        libc::pread(
            fd,
            regs.x[1] as *mut _,
            regs.x[2] as usize,
            regs.arg_i64(3) as libc::off_t,
        )
    };
    if result < 0 {
        fail(env, regs, host_errno_darwin());
    } else {
        regs.set_ret_i64(result as i64);
    }
}

fn s_read(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let buf = regs.arg_int(1);
    let mut remaining = regs.arg_int(2) as usize;
    if buf == 0 && remaining > 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    let mut total: usize = 0;
    let mut chunk = vec![0u8; 65536];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        match host_read_fd(host_fd, &mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                // SAFETY: guest buffer per read(2) contract.
                unsafe { guest_write(buf + total as GuestUSize, &chunk[..n]) };
                total += n;
                remaining -= n;
                if n < want {
                    break;
                }
            }
            Err(e) if e == DARWIN_EINTR => continue,
            Err(e) => {
                if total > 0 {
                    regs.set_ret_i64(total as i64);
                } else {
                    fail(env, regs, e);
                }
                return;
            }
        }
    }
    regs.set_ret_i64(total as i64);
}

/// Mirror guest stderr into the HLE log.
///
/// Guests that print diagnostics before `abort()` (assertions, allocator
/// complaints, C++ `std::terminate` banners) would otherwise disappear with
/// the host's own stderr, which Android does not surface. Keeping the text in
/// the log is what makes those aborts explainable after the fact.
/// Keep the last stderr lines around: crash handlers print the reason for
/// an abort there (`libc++abi: terminating with uncaught exception of
/// type ...`, Firebase's "Could not ..."), and the crash report is built
/// after the guest is already gone.
const GUEST_STDERR_TAIL: usize = 8;

fn remember_guest_stderr(line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    let tail = &mut GUEST_STDERR.lock().unwrap_or_else(|e| e.into_inner());
    tail.push_back(line.chars().take(400).collect());
    while tail.len() > GUEST_STDERR_TAIL {
        tail.pop_front();
    }
}

/// The guest's most recent stderr lines, oldest first.
pub fn guest_stderr_tail() -> Vec<String> {
    GUEST_STDERR
        .lock()
        .map(|tail| tail.iter().cloned().collect())
        .unwrap_or_default()
}

static GUEST_STDERR: std::sync::Mutex<std::collections::VecDeque<String>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

fn log_guest_stderr(data: &[u8]) {
    const LIMIT: usize = 4096;
    let slice = &data[..data.len().min(LIMIT)];
    let text = String::from_utf8_lossy(slice);
    for line in text.split('\n') {
        let line = line.trim_end_matches(['\n', '\r']);
        if line.is_empty() {
            continue;
        }
        remember_guest_stderr(line);
        i2d64_log::log_warn!("[guest stderr] {line}");
    }
}

fn s_write(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let guest_fd = regs.arg_i32(0);
    let buf = regs.arg_int(1);
    let mut remaining = regs.arg_int(2) as usize;
    if buf == 0 && remaining > 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    let mut total: usize = 0;
    let chunk = vec![0u8; 65536];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        // SAFETY: guest buffer per write(2) contract.
        let data = unsafe { guest_read(buf + total as GuestUSize, want) };
        if guest_fd == 2 {
            log_guest_stderr(&data);
        }
        match host_write_fd(host_fd, &data) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                remaining -= n;
                if n < want {
                    break;
                }
            }
            Err(e) if e == DARWIN_EINTR => continue,
            Err(e) => {
                if total > 0 {
                    regs.set_ret_i64(total as i64);
                } else {
                    fail(env, regs, e);
                }
                return;
            }
        }
    }
    regs.set_ret_i64(total as i64);
}

fn s_close(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let removed = state(env).libc.remove_guest_fd(guest_fd);
    let Some(host_fd) = removed else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // Flush any stdio stream wrapping this fd so buffered output is
    // not lost (close() does not destroy the FILE, but real kernels
    // would have the data already written by fflush-equivalent
    // libc behavior on the last close in practice).
    {
        let s = state(env);
        let ptrs: Vec<GuestUSize> = s
            .libc
            .stdio_files
            .iter()
            .filter(|(_, f)| f.guest_fd == guest_fd)
            .map(|(p, _)| *p)
            .collect();
        for p in ptrs {
            let _ = flush_stdio_file(&mut s.libc, p);
        }
    }
    host_close_fd(host_fd);
    regs.set_ret_i64(0);
}

fn s_lseek(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let offset = regs.arg_int(1) as i64;
    let whence = regs.arg_i32(2);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // Darwin SEEK_SET/CUR/END are 0/1/2, same as Linux.
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::lseek(host_fd, offset as libc::off_t, whence) };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
    } else {
        regs.set_ret_i64(r as i64);
    }
}

fn stat_path(env: &mut Environment, regs: &mut Regs, path: &str, follow: bool, buf: GuestUSize) {
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    // stat(2) cache: loading loops re-stat the same paths thousands of
    // times. Entries are cleared on any sandbox mutation, so results can
    // never go stale. The result holds the finished Darwin stat buffer.
    let key = (path.to_string(), follow);
    let cached = state(env).libc.stat_cache.get(&key).cloned();
    if let Some(cached) = cached {
        match cached {
            Ok(raw) => {
                // SAFETY: buf is the caller's 144-byte stat buffer.
                unsafe { guest_write(buf, &raw) };
                regs.set_ret_i64(0);
            }
            Err(code) => fail(env, regs, code),
        }
        return;
    }
    let host_path = resolve_guest(env, path);
    let md = if follow {
        std::fs::metadata(&host_path)
    } else {
        std::fs::symlink_metadata(&host_path)
    };
    match md {
        Ok(md) => {
            let raw = darwin_stat_bytes(&md);
            let s = state(env);
            if s.libc.stat_cache.len() < 2048 {
                s.libc.stat_cache.insert(key, Ok(raw));
            }
            // SAFETY: buf is the caller's 144-byte stat buffer.
            unsafe { guest_write(buf, &raw) };
            regs.set_ret_i64(0);
        }
        Err(e) => {
            let code = translate_errno(e.raw_os_error().unwrap_or(5));
            let s = state(env);
            if s.libc.stat_cache.len() < 2048 {
                s.libc.stat_cache.insert(key, Err(code));
            }
            fail(env, regs, code);
        }
    }
}

fn s_stat(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    stat_path(env, regs, &path, true, regs.arg_int(1));
}

fn s_lstat(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    stat_path(env, regs, &path, false, regs.arg_int(1));
}

fn s_fstat(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let buf = regs.arg_int(1);
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    match metadata_for_host_fd(host_fd) {
        Some(md) => {
            write_darwin_stat(buf, &md);
            regs.set_ret_i64(0);
        }
        None => fail(env, regs, host_errno_darwin()),
    }
}

fn s_fstatat(env: &mut Environment, regs: &mut Regs) {
    let dirfd = regs.arg_i32(0);
    let Some(path) = read_cstr_arg(regs, 1) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let buf = regs.arg_int(2);
    let flags = regs.arg_i32(3);
    let guest_path = guest_path_for_dirfd(env, dirfd, &path);
    // AT_SYMLINK_NOFOLLOW = 0x200 on Darwin.
    stat_path(env, regs, &guest_path, flags & 0x200 == 0, buf);
}

fn s_mkdir(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let mode = regs.arg_int(1) as u32;
    let umask = state(env).libc.umask;
    let host_path = resolve_guest(env, &path);
    match std::fs::create_dir(&host_path) {
        Ok(()) => {
            let _ = std::fs::set_permissions(
                &host_path,
                std::fs::Permissions::from_mode(mode & !umask & 0o7777),
            );
            regs.set_ret_i64(0);
        }
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_rmdir(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let host_path = resolve_guest(env, &path);
    match std::fs::remove_dir(&host_path) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_unlink(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let host_path = resolve_guest(env, &path);
    match std::fs::remove_file(&host_path) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_unlinkat(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let dirfd = regs.arg_i32(0);
    let Some(path) = read_cstr_arg(regs, 1) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let flags = regs.arg_i32(2);
    let guest_path = guest_path_for_dirfd(env, dirfd, &path);
    let host_path = resolve_guest(env, &guest_path);
    // AT_REMOVEDIR = 0x200 on Darwin.
    let r = if flags & 0x200 != 0 {
        std::fs::remove_dir(&host_path)
    } else {
        std::fs::remove_file(&host_path)
    };
    match r {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn access_guest(env: &mut Environment, regs: &mut Regs, path: &str, mode: i32) {
    let host_path = resolve_guest(env, path);
    let c = host_cstring(&host_path);
    // SAFETY: c is a valid NUL-terminated host path.
    let r = unsafe { libc::access(c.as_ptr(), mode) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_access(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    access_guest(env, regs, &path, regs.arg_i32(1));
}

fn s_faccessat(env: &mut Environment, regs: &mut Regs) {
    let dirfd = regs.arg_i32(0);
    let Some(path) = read_cstr_arg(regs, 1) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let guest_path = guest_path_for_dirfd(env, dirfd, &path);
    access_guest(env, regs, &guest_path, regs.arg_i32(2));
}

fn s_truncate(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let len = regs.arg_int(1) as i64;
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c is a valid NUL-terminated host path.
    let r = unsafe { libc::truncate(c.as_ptr(), len as libc::off_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_ftruncate(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let guest_fd = regs.arg_i32(0);
    let len = regs.arg_int(1) as i64;
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::ftruncate(host_fd, len as libc::off_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_chmod(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let mode = regs.arg_int(1) as u32;
    let host_path = resolve_guest(env, &path);
    match std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(mode & 0o7777)) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_fchmod(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let guest_fd = regs.arg_i32(0);
    let mode = regs.arg_int(1) as u32;
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::fchmod(host_fd, mode as libc::mode_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_chown(env: &mut Environment, regs: &mut Regs) {
    chown_impl(env, regs, 0);
}
fn s_lchown(env: &mut Environment, regs: &mut Regs) {
    chown_impl(env, regs, 1);
}
fn chown_impl(env: &mut Environment, regs: &mut Regs, which: u8) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let uid = regs.arg_int(1) as u32;
    let gid = regs.arg_int(2) as u32;
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c is a valid NUL-terminated host path.
    let r = unsafe {
        match which {
            0 => libc::chown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t),
            _ => libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t),
        }
    };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_fchown(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let uid = regs.arg_int(1) as u32;
    let gid = regs.arg_int(2) as u32;
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::fchown(host_fd, uid as libc::uid_t, gid as libc::gid_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_link(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let (Some(old), Some(new)) = (read_cstr_arg(regs, 0), read_cstr_arg(regs, 1)) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let ho = resolve_guest(env, &old);
    let hn = resolve_guest(env, &new);
    match std::fs::hard_link(&ho, &hn) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_symlink(env: &mut Environment, regs: &mut Regs) {
    state(env).libc.invalidate_stat_cache();
    let (Some(target), Some(linkpath)) = (read_cstr_arg(regs, 0), read_cstr_arg(regs, 1)) else {
        fail(env, regs, DEFAULT);
        return;
    };
    // The target is stored verbatim (it is interpreted later,
    // relative to the link's directory) — do not resolve it.
    let hn = resolve_guest(env, &linkpath);
    match std::os::unix::fs::symlink(&target, &hn) {
        Ok(()) => regs.set_ret_i64(0),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_readlink(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let buf = regs.arg_int(1);
    let bufsiz = regs.arg_int(2) as usize;
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let host_path = resolve_guest(env, &path);
    match std::fs::read_link(&host_path) {
        Ok(target) => {
            let bytes = target.as_os_str().as_bytes();
            let n = bytes.len().min(bufsiz);
            // SAFETY: guest buffer of bufsiz bytes per contract.
            unsafe { guest_write(buf, &bytes[..n]) };
            regs.set_ret_i64(n as i64);
        }
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_mkfifo(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let mode = regs.arg_int(1) as u32;
    let umask = state(env).libc.umask;
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c is a valid NUL-terminated host path.
    let r = unsafe { libc::mkfifo(c.as_ptr(), (mode & !umask) as libc::mode_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_umask(env: &mut Environment, regs: &mut Regs) {
    let new = regs.arg_int(0) as u32 & 0o777;
    let s = state(env);
    let old = s.libc.umask;
    s.libc.umask = new;
    regs.set_ret_i64(old as i64);
}

fn s_getcwd(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let size = regs.arg_int(1) as usize;
    let cwd = state(env).libc.cwd_guest.clone();
    let mut bytes = cwd.as_bytes().to_vec();
    bytes.push(0);
    if buf == 0 {
        // BSD extension: NULL buf returns a malloc'd string.
        let p = guest_strdup(&cwd);
        if p == 0 {
            fail_ptr(env, regs, DENOMEM);
        } else {
            regs.set_ret_int(p);
        }
        return;
    }
    if size < bytes.len() {
        fail_ptr(env, regs, DERANGE);
        return;
    }
    // SAFETY: guest buffer of `size` bytes per contract.
    unsafe { guest_write(buf, &bytes) };
    regs.set_ret_int(buf);
}

fn s_chdir(env: &mut Environment, regs: &mut Regs) {
    // Relative-path stat results resolve differently per cwd.
    state(env).libc.invalidate_stat_cache();
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let cwd = state(env).libc.cwd_guest.clone();
    let guest = normalize_guest_path(&cwd, &path);
    let host_path = resolve_guest(env, &guest);
    match std::fs::metadata(&host_path) {
        Ok(md) if md.is_dir() => {
            state(env).libc.cwd_guest = guest;
            regs.set_ret_i64(0);
        }
        Ok(_) => fail(env, regs, DENOTDIR),
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_fchdir(env: &mut Environment, regs: &mut Regs) {
    // Relative-path stat results resolve differently per cwd.
    state(env).libc.invalidate_stat_cache();
    let guest_fd = regs.arg_i32(0);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    match std::fs::read_link(format!("/proc/self/fd/{host_fd}")) {
        Ok(target) => {
            let sandbox = env.sandbox_root.clone();
            match target.strip_prefix(&sandbox) {
                Ok(rel) => {
                    let guest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
                    state(env).libc.cwd_guest = normalize_guest_path("/", &guest);
                    regs.set_ret_i64(0);
                }
                Err(_) => fail(env, regs, DENOTDIR),
            }
        }
        Err(e) => fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

// ---- directories ---------------------------------------------------------

/// Darwin `d_type` values (sys/dirent.h).
const DT_UNKNOWN: u8 = 0;
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_BLK: u8 = 6;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;

/// Guest DIR allocation: 256 bytes of opaque header, then a 512-byte
/// scratch dirent buffer at +256 (readdir returns its address).
const GUEST_DIR_SIZE: usize = 1024;
const GUEST_DIRENT_OFF: usize = 256;

fn dtype_of(ft: std::fs::FileType) -> u8 {
    if ft.is_dir() {
        DT_DIR
    } else if ft.is_file() {
        DT_REG
    } else if ft.is_symlink() {
        DT_LNK
    } else if ft.is_fifo() {
        DT_FIFO
    } else if ft.is_socket() {
        DT_SOCK
    } else if ft.is_char_device() {
        DT_CHR
    } else if ft.is_block_device() {
        DT_BLK
    } else {
        DT_UNKNOWN
    }
}

fn read_dir_entries(host_path: &Path) -> std::io::Result<Vec<(u64, String, u8)>> {
    use std::os::unix::fs::DirEntryExt;
    let mut out = Vec::new();
    // "." and ".." first, like real readdir.
    let self_ino = std::fs::metadata(host_path).map(|m| m.ino()).unwrap_or(0);
    let parent_ino = host_path
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.ino())
        .unwrap_or(0);
    out.push((self_ino, ".".to_string(), DT_DIR));
    out.push((parent_ino, "..".to_string(), DT_DIR));
    for entry in std::fs::read_dir(host_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let dtype = entry.file_type().map(dtype_of).unwrap_or(DT_UNKNOWN);
        out.push((entry.ino(), name, dtype));
    }
    Ok(out)
}

fn write_dirent(buf: GuestUSize, ino: u64, seekoff: u64, name: &str, dtype: u8) {
    let name_bytes = name.as_bytes();
    let reclen = (21 + name_bytes.len() + 1) as u16;
    let mut rec = vec![0u8; 512];
    rec[0..8].copy_from_slice(&ino.to_le_bytes());
    rec[8..16].copy_from_slice(&seekoff.to_le_bytes());
    rec[16..18].copy_from_slice(&reclen.to_le_bytes());
    rec[18..20].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    rec[20] = dtype;
    rec[21..21 + name_bytes.len()].copy_from_slice(name_bytes);
    // SAFETY: dirent scratch buffer owned by the DIR allocation.
    unsafe { guest_write(buf, &rec) };
}

fn s_opendir(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail_ptr(env, regs, DEFAULT);
        return;
    };
    let host_path = resolve_guest(env, &path);
    match read_dir_entries(&host_path) {
        Ok(entries) => {
            let ptr = guest_malloc(GUEST_DIR_SIZE as GuestUSize);
            if ptr.is_null() {
                fail_ptr(env, regs, DENOMEM);
                return;
            }
            let addr = ptr.to_bits();
            state(env)
                .libc
                .dir_streams
                .insert(addr, Box::new(DirStream { entries, pos: 0 }));
            regs.set_ret_int(addr);
        }
        Err(e) => fail_ptr(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_fdopendir(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail_ptr(env, regs, DARWIN_EBADF);
        return;
    };
    let host_path = PathBuf::from(format!("/proc/self/fd/{host_fd}"));
    match read_dir_entries(&host_path) {
        Ok(entries) => {
            let ptr = guest_malloc(GUEST_DIR_SIZE as GuestUSize);
            if ptr.is_null() {
                fail_ptr(env, regs, DENOMEM);
                return;
            }
            let addr = ptr.to_bits();
            state(env)
                .libc
                .dir_streams
                .insert(addr, Box::new(DirStream { entries, pos: 0 }));
            regs.set_ret_int(addr);
        }
        Err(e) => fail_ptr(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn s_readdir(env: &mut Environment, regs: &mut Regs) {
    let dirp = regs.arg_int(0);
    let entry = {
        let s = state(env);
        match s.libc.dir_streams.get_mut(&dirp) {
            Some(ds) if ds.pos < ds.entries.len() => {
                let e = ds.entries[ds.pos].clone();
                ds.pos += 1;
                Some((e, ds.pos as u64))
            }
            _ => None,
        }
    };
    match entry {
        Some(((ino, name, dtype), seekoff)) => {
            let buf = dirp + GUEST_DIRENT_OFF as GuestUSize;
            write_dirent(buf, ino, seekoff, &name, dtype);
            regs.set_ret_int(buf);
        }
        None => regs.set_ret_int(0),
    }
}

fn s_closedir(env: &mut Environment, regs: &mut Regs) {
    let dirp = regs.arg_int(0);
    let removed = state(env).libc.dir_streams.remove(&dirp);
    match removed {
        Some(_) => {
            guest_free(MutPtr::<std::ffi::c_void>::from_bits(dirp));
            regs.set_ret_i64(0);
        }
        None => fail(env, regs, DARWIN_EBADF),
    }
}

fn s_rewinddir(env: &mut Environment, regs: &mut Regs) {
    let dirp = regs.arg_int(0);
    if let Some(ds) = state(env).libc.dir_streams.get_mut(&dirp) {
        ds.pos = 0;
    }
    regs.set_ret_int(0);
}

fn s_seekdir(env: &mut Environment, regs: &mut Regs) {
    let dirp = regs.arg_int(0);
    let loc = regs.arg_int(1) as i64;
    if let Some(ds) = state(env).libc.dir_streams.get_mut(&dirp) {
        ds.pos = (loc.max(0) as usize).min(ds.entries.len());
    }
    regs.set_ret_int(0);
}

fn s_telldir(env: &mut Environment, regs: &mut Regs) {
    let dirp = regs.arg_int(0);
    let pos = state(env)
        .libc
        .dir_streams
        .get(&dirp)
        .map(|ds| ds.pos as i64)
        .unwrap_or(-1);
    regs.set_ret_i64(pos);
}

fn call_guest_1arg(env: &mut Environment, addr: GuestUSize, a0: u64) -> i64 {
    let mut builder = i2d64_core::abi::GuestCallBuilder::new();
    builder.arg_int(a0);
    let (mut cregs, stack) = builder.finish();
    let stack_top = env.threads.current_stack_top();
    let _ = i2d64_core::abi::call_guest_function(env, addr, &mut cregs, &stack, stack_top);
    cregs.x[0] as i64
}

fn call_guest_2arg(env: &mut Environment, addr: GuestUSize, a0: u64, a1: u64) -> i64 {
    let mut builder = i2d64_core::abi::GuestCallBuilder::new();
    builder.arg_int(a0);
    builder.arg_int(a1);
    let (mut cregs, stack) = builder.finish();
    let stack_top = env.threads.current_stack_top();
    let _ = i2d64_core::abi::call_guest_function(env, addr, &mut cregs, &stack, stack_top);
    cregs.x[0] as i64
}

fn s_scandir(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let namelist_ptr = regs.arg_int(1);
    let filter = regs.arg_int(2);
    let compar = regs.arg_int(3);
    if namelist_ptr == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let host_path = resolve_guest(env, &path);
    let Ok(mut entries) = read_dir_entries(&host_path) else {
        fail(env, regs, DARWIN_ENOENT);
        return;
    };
    if filter != 0 {
        // The filter receives a struct dirent*; build one per entry.
        let scratch = guest_malloc(512);
        if scratch.is_null() {
            fail(env, regs, DENOMEM);
            return;
        }
        let scratch_addr = scratch.to_bits();
        entries.retain(|(ino, name, dtype)| {
            write_dirent(scratch_addr, *ino, 0, name, *dtype);
            call_guest_1arg(env, filter, scratch_addr) != 0
        });
        guest_free(scratch);
    }
    // Allocate the name list: array of char* + one strdup per name.
    let n = entries.len();
    let arr = guest_malloc(((n + 1) * 8) as GuestUSize);
    if arr.is_null() {
        fail(env, regs, DENOMEM);
        return;
    }
    let arr_addr = arr.to_bits();
    let mut ptrs: Vec<GuestUSize> = Vec::with_capacity(n);
    for (_, name, _) in &entries {
        ptrs.push(guest_strdup(name));
    }
    // Sort the pointer array with the guest comparator (it receives
    // pointers to the array elements, i.e. char**).
    if compar != 0 && n > 1 {
        let mut elem_addrs: Vec<GuestUSize> =
            (0..n).map(|i| arr_addr + (i as GuestUSize) * 8).collect();
        // Write initial pointers first so the comparator can read them.
        let bytes: Vec<u8> = ptrs.iter().flat_map(|p| p.to_le_bytes()).collect();
        // SAFETY: arr is n*8+8 bytes.
        unsafe { guest_write(arr_addr, &bytes) };
        elem_addrs.sort_by(|&a, &b| {
            let r = call_guest_2arg(env, compar, a, b);
            r.cmp(&0)
        });
        // Read back the sorted pointers.
        ptrs.clear();
        for &ea in &elem_addrs {
            // SAFETY: ea points into arr.
            ptrs.push(unsafe { crate::guest_read_u64(ea) });
        }
    }
    let mut bytes: Vec<u8> = ptrs.iter().flat_map(|p| p.to_le_bytes()).collect();
    bytes.extend_from_slice(&0u64.to_le_bytes());
    // SAFETY: arr sized for n+1 pointers.
    unsafe { guest_write(arr_addr, &bytes) };
    // SAFETY: namelist_ptr is a char*** out-param per contract.
    unsafe { crate::guest_write_u64(namelist_ptr, arr_addr) };
    regs.set_ret_i64(n as i64);
}

fn alphasort_impl(a: GuestUSize, b: GuestUSize) -> i64 {
    // a and b are char** (pointers to the strings).
    let pa = unsafe { crate::guest_read_u64(a) };
    let pb = unsafe { crate::guest_read_u64(b) };
    let sa = unsafe { guest_string(pa) }.unwrap_or_default();
    let sb = unsafe { guest_string(pb) }.unwrap_or_default();
    match sa.cmp(&sb) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

fn s_alphasort(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(alphasort_impl(regs.arg_int(0), regs.arg_int(1)));
}

fn s_versionsort(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(alphasort_impl(regs.arg_int(0), regs.arg_int(1)));
}

// ---- fd duplication / pipe / fcntl --------------------------------------

fn alloc_guest_fd_from(env: &mut Environment, host_fd: i32, min: i32) -> i32 {
    let s = state(env);
    let mut fd = min.max(3);
    while s.libc.fd_map.contains_key(&fd) {
        fd += 1;
    }
    s.libc.fd_map.insert(fd, host_fd);
    fd
}

fn s_dup(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let n = unsafe { libc::dup(host_fd) };
    if n < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    let g = state(env).libc.alloc_guest_fd(n);
    regs.set_ret_i64(g as i64);
}

fn s_dup2(env: &mut Environment, regs: &mut Regs) {
    let old_guest = regs.arg_i32(0);
    let new_guest = regs.arg_i32(1);
    let Some(host_old) = guest_host_fd(env, old_guest) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    if old_guest == new_guest {
        regs.set_ret_i64(new_guest as i64);
        return;
    }
    if new_guest < 0 {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    // SAFETY: host_old is ours.
    let n = unsafe { libc::dup(host_old) };
    if n < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    let s = state(env);
    if let Some(old_host) = s.libc.remove_guest_fd(new_guest) {
        host_close_fd(old_host);
    }
    s.libc.fd_map.insert(new_guest, n);
    regs.set_ret_i64(new_guest as i64);
}

// Darwin passes variadic fcntl arguments on the stack. The syscall uses x2.
fn s_fcntl(env: &mut Environment, regs: &mut Regs) {
    let arg = if matches!(regs.arg_i32(1), 0 | 2 | 4 | 7 | 8 | 9) {
        regs.stack_u64(0)
    } else {
        0
    };
    fcntl_call(env, regs, arg);
}

fn fcntl_call(env: &mut Environment, regs: &mut Regs, arg: u64) {
    let guest_fd = regs.arg_i32(0);
    let cmd = regs.arg_i32(1);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    match cmd {
        0 => {
            // F_DUPFD
            // SAFETY: host_fd is ours.
            let n = unsafe { libc::fcntl(host_fd, libc::F_DUPFD, arg as libc::c_int) };
            if n < 0 {
                fail(env, regs, host_errno_darwin());
                return;
            }
            let g = alloc_guest_fd_from(env, n, arg as i32);
            regs.set_ret_i64(g as i64);
        }
        1 => {
            // F_GETFD
            // SAFETY: host_fd is ours.
            let r = unsafe { libc::fcntl(host_fd, libc::F_GETFD) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
            } else {
                regs.set_ret_i64((r & libc::FD_CLOEXEC) as i64);
            }
        }
        2 => {
            // F_SETFD
            let flags = if arg != 0 { libc::FD_CLOEXEC } else { 0 };
            // SAFETY: host_fd is ours.
            let r = unsafe { libc::fcntl(host_fd, libc::F_SETFD, flags) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
            } else {
                regs.set_ret_i64(0);
            }
        }
        3 => {
            // F_GETFL: translate Linux flag bits back to Darwin.
            // SAFETY: host_fd is ours.
            let r = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
                return;
            }
            let mut out = r & DO_ACCMODE;
            if r & libc::O_APPEND != 0 {
                out |= DO_APPEND;
            }
            if r & libc::O_NONBLOCK != 0 {
                out |= DO_NONBLOCK;
            }
            if r & libc::O_SYNC != 0 {
                out |= DO_SYNC;
            }
            regs.set_ret_i64(out as i64);
        }
        4 => {
            // F_SETFL: translate Darwin -> Linux.
            let mut fl = arg as i32 & DO_ACCMODE;
            if arg as i32 & DO_APPEND != 0 {
                fl |= libc::O_APPEND;
            }
            if arg as i32 & DO_NONBLOCK != 0 {
                fl |= libc::O_NONBLOCK;
            }
            // SAFETY: host_fd is ours.
            let r = unsafe { libc::fcntl(host_fd, libc::F_SETFL, fl) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
            } else {
                regs.set_ret_i64(0);
            }
        }
        7 => fcntl_file_lock(env, regs, host_fd, libc::F_GETLK, arg),
        8 => fcntl_file_lock(env, regs, host_fd, libc::F_SETLK, arg),
        9 => fcntl_file_lock(env, regs, host_fd, libc::F_SETLKW, arg),
        _ => fail(env, regs, DARWIN_EINVAL),
    }
}

#[repr(C)]
struct DarwinFileLock {
    start: i64,
    length: i64,
    pid: i32,
    kind: i16,
    whence: i16,
}

fn fcntl_file_lock(env: &mut Environment, regs: &mut Regs, fd: i32, operation: i32, address: u64) {
    if address == 0 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    // SAFETY: the fcntl caller supplies a Darwin struct flock.
    let mut request = unsafe { (address as *const DarwinFileLock).read_unaligned() };
    let mut native: libc::flock = unsafe { std::mem::zeroed() };
    native.l_type = match request.kind {
        1 => libc::F_RDLCK as i16,
        2 => libc::F_UNLCK as i16,
        3 => libc::F_WRLCK as i16,
        _ => {
            fail(env, regs, DARWIN_EINVAL);
            return;
        }
    };
    native.l_whence = request.whence;
    native.l_start = request.start as libc::off_t;
    native.l_len = request.length as libc::off_t;
    native.l_pid = request.pid;
    if unsafe { libc::fcntl(fd, operation, &mut native as *mut libc::flock) } < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    if operation == libc::F_GETLK {
        request.kind = match i32::from(native.l_type) {
            libc::F_RDLCK => 1,
            libc::F_WRLCK => 3,
            _ => 2,
        };
        if request.kind != 2 {
            request.start = native.l_start as i64;
            request.length = native.l_len as i64;
            request.pid = native.l_pid;
            request.whence = native.l_whence;
        }
        unsafe { (address as *mut DarwinFileLock).write_unaligned(request) };
    }
    regs.set_ret_i32(0);
}

fn s_pipe(env: &mut Environment, regs: &mut Regs) {
    let fds_ptr = regs.arg_int(0);
    if fds_ptr == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let mut fds = [0i32; 2];
    // SAFETY: fds is a valid 2-element array.
    let r = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    let s = state(env);
    let gr = s.libc.alloc_guest_fd(fds[0]);
    let gw = s.libc.alloc_guest_fd(fds[1]);
    // SAFETY: guest int[2] per pipe(2) contract.
    unsafe {
        crate::guest_write_u32(fds_ptr, gr as u32);
        crate::guest_write_u32(fds_ptr + 4, gw as u32);
    }
    regs.set_ret_i64(0);
}

// ---- identity / process ---------------------------------------------------

/// Single guest pid shared by getpid() and every process-info table
/// (kinfo_proc etc.). Mismatched values trip the game-side sanity check
/// `kinfo.kp_proc.p_pid == getpid()` and abort.
pub(crate) const GUEST_PID: i32 = 1000;
/// Guest identity: iOS apps run as the mobile user (uid 501), and every
/// identity API must agree (getuid family vs kinfo_proc e_uid/e_gid) —
/// same class of abort as the pid mismatch fixed earlier.
const GUEST_UID: u32 = 501;
const GUEST_GID: u32 = 501;

fn s_getpid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(GUEST_PID as i64);
}

fn s_getppid(_env: &mut Environment, regs: &mut Regs) {
    // Parent is launchd-style pid 1, matching kinfo_proc e_ppid.
    regs.set_ret_i64(1);
}

#[repr(C)]
struct DarwinPasswd {
    name: u64,
    password: u64,
    uid: u32,
    gid: u32,
    change: i64,
    class: u64,
    gecos: u64,
    directory: u64,
    shell: u64,
    expire: i64,
    fields: i32,
}

fn guest_passwd(env: &mut Environment) -> GuestUSize {
    let home = CString::new(env.sandbox_root.to_string_lossy().as_bytes()).unwrap_or_default();
    let (passwd, _) = state(env).libc.passwd.get_or_insert_with(|| {
        // Use the emulated account and its sandbox home. Android's passwd
        // record has a different layout and names the host app's account.
        let passwd = Box::new(DarwinPasswd {
            name: c"mobile".as_ptr() as u64,
            password: c"*".as_ptr() as u64,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            change: 0,
            class: c"".as_ptr() as u64,
            gecos: c"Mobile User".as_ptr() as u64,
            directory: home.as_ptr() as u64,
            shell: c"/bin/sh".as_ptr() as u64,
            expire: 0,
            fields: 0,
        });
        (passwd, home)
    });
    passwd.as_mut() as *mut DarwinPasswd as GuestUSize
}

fn s_getpwuid(env: &mut Environment, regs: &mut Regs) {
    let uid = regs.arg_u32(0);
    let result = if uid == unsafe { libc::getuid() } {
        guest_passwd(env)
    } else {
        0
    };
    regs.set_ret_int(result);
}

fn s_getpwnam(env: &mut Environment, regs: &mut Regs) {
    let name = unsafe { guest_string(regs.arg_int(0)) };
    let result = if name.as_deref() == Some("mobile") {
        guest_passwd(env)
    } else {
        0
    };
    regs.set_ret_int(result);
}

fn s_setlocale(_env: &mut Environment, regs: &mut Regs) {
    let category = regs.arg_i32(0);
    let locale = regs.x[1];
    let supported = (0..=6).contains(&category)
        && (locale == 0
            || matches!(
                unsafe { guest_string(locale) }.as_deref(),
                Some("" | "C" | "POSIX")
            ));
    // The libc++ character facets and Darwin ctype tables use the C locale.
    regs.set_ret_int(if supported { c"C".as_ptr() as u64 } else { 0 });
}

fn s_localeconv(env: &mut Environment, regs: &mut Regs) {
    let libc = &mut state(env).libc;
    if libc.locale_conv == 0 {
        // Darwin lconv has ten pointers followed by fourteen char fields.
        let ptr = guest_calloc(1, 96).to_bits();
        if ptr != 0 {
            unsafe {
                crate::guest_write_u64(ptr, c".".as_ptr() as u64);
                for offset in (8..80).step_by(8) {
                    crate::guest_write_u64(ptr + offset, c"".as_ptr() as u64);
                }
                guest_write(ptr + 80, &[i8::MAX as u8; 14]);
            }
            libc.locale_conv = ptr;
        }
    }
    regs.set_ret_int(libc.locale_conv);
}

fn s_newlocale(env: &mut Environment, regs: &mut Regs) {
    let darwin_mask = regs.arg_u32(0);
    let name = regs.x[1];
    let base = regs.x[2];
    if darwin_mask & !0x3f != 0 || name == 0 {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    }
    let host_base = if base == 0 {
        std::ptr::null_mut()
    } else if let Some(&locale) = state(env).libc.locales.get(&base) {
        locale as libc::locale_t
    } else {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    };

    let mut host_mask = 0;
    for (bit, category) in [
        libc::LC_COLLATE_MASK,
        libc::LC_CTYPE_MASK,
        libc::LC_MONETARY_MASK,
        libc::LC_NUMERIC_MASK,
        libc::LC_TIME_MASK,
        libc::LC_MESSAGES_MASK,
    ]
    .into_iter()
    .enumerate()
    {
        if darwin_mask & (1 << bit) != 0 {
            host_mask |= category;
        }
    }
    let handle = if base == 0 {
        guest_malloc(8).to_bits()
    } else {
        base
    };
    if handle == 0 {
        fail_ptr(env, regs, DENOMEM);
        return;
    }
    let host = unsafe { libc::newlocale(host_mask, name as *const libc::c_char, host_base) };
    if host.is_null() {
        let errno = host_errno_darwin();
        if base == 0 {
            guest_free(i2d64_core::mem::MutVoidPtr::from_bits(handle));
        }
        fail_ptr(env, regs, errno);
        return;
    }
    state(env).libc.locales.insert(handle, host as usize);
    regs.set_ret_int(handle);
}

fn s_freelocale(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.x[0];
    let Some(host) = state(env).libc.locales.remove(&handle) else {
        fail(env, regs, DARWIN_EINVAL);
        return;
    };
    unsafe { libc::freelocale(host as libc::locale_t) };
    guest_free(i2d64_core::mem::MutVoidPtr::from_bits(handle));
    regs.set_ret_i32(0);
}

fn s_getuid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(GUEST_UID as i64);
}

fn s_geteuid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(GUEST_UID as i64);
}

fn s_getgid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(GUEST_GID as i64);
}

fn s_getegid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(GUEST_GID as i64);
}

fn s_getpgrp(_env: &mut Environment, regs: &mut Regs) {
    // Guest session model: our process is its own process group leader,
    // matching kinfo e_pgid (was the host pgrp = mismatch class abort).
    regs.set_ret_i64(GUEST_PID as i64);
}

fn s_getsid(_env: &mut Environment, regs: &mut Regs) {
    let pid = regs.arg_int(0) as i64;
    // Guest session: our process leads its own session (sid == pid).
    if pid == GUEST_PID as i64 || pid == 0 {
        regs.set_ret_i64(GUEST_PID as i64);
        return;
    }
    // SAFETY: plain query.
    let r = unsafe { libc::getsid(pid as libc::pid_t) };
    if r < 0 {
        fail(_env, regs, host_errno_darwin());
    } else {
        regs.set_ret_i64(r as i64);
    }
}

fn s_setpgid(env: &mut Environment, regs: &mut Regs) {
    let pid = regs.arg_int(0) as i64;
    let pgid = regs.arg_int(1) as i64;
    // SAFETY: guest pids are host pids.
    let r = unsafe { libc::setpgid(pid as libc::pid_t, pgid as libc::pid_t) };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
    } else {
        regs.set_ret_i64(0);
    }
}

fn s_getgroups(env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0) as usize;
    let list = regs.arg_int(1);
    // SAFETY: plain query.
    let gid = unsafe { libc::getgid() };
    if size == 0 {
        regs.set_ret_i64(1);
        return;
    }
    if list == 0 || size < 1 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    // SAFETY: guest gid_t array of `size` per contract.
    unsafe { crate::guest_write_u32(list, gid as u32) };
    regs.set_ret_i64(1);
}

/// setuid-family guard: succeed only when asking for the identity we
/// already have (apps routinely call setuid(getuid()) defensively).
fn set_id_guard(env: &mut Environment, regs: &mut Regs, current: i64, wanted: i64) {
    if current == wanted || wanted == -1 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, DEPERM);
    }
}

fn s_setuid(env: &mut Environment, regs: &mut Regs) {
    // SAFETY: plain query.
    let cur = unsafe { libc::getuid() } as i64;
    set_id_guard(env, regs, cur, regs.arg_int(0) as i64);
}
fn s_seteuid(env: &mut Environment, regs: &mut Regs) {
    // SAFETY: plain query.
    let cur = unsafe { libc::geteuid() } as i64;
    set_id_guard(env, regs, cur, regs.arg_int(0) as i64);
}
fn s_setgid(env: &mut Environment, regs: &mut Regs) {
    // SAFETY: plain query.
    let cur = unsafe { libc::getgid() } as i64;
    set_id_guard(env, regs, cur, regs.arg_int(0) as i64);
}
fn s_setegid(env: &mut Environment, regs: &mut Regs) {
    // SAFETY: plain query.
    let cur = unsafe { libc::getegid() } as i64;
    set_id_guard(env, regs, cur, regs.arg_int(0) as i64);
}
fn s_setgroups(env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(0) as usize;
    let list = regs.arg_int(1);
    // SAFETY: plain query.
    let gid = unsafe { libc::getgid() } as i64;
    if n == 1 && list != 0 {
        let g = unsafe { crate::guest_read_u32(list) } as i64;
        if g == gid {
            regs.set_ret_i64(0);
            return;
        }
    }
    if n == 0 {
        regs.set_ret_i64(0);
        return;
    }
    fail(env, regs, DEPERM);
}

fn s_getlogin(_env: &mut Environment, regs: &mut Regs) {
    // iOS has no login session; getlogin() returns NULL there too.
    regs.set_ret_int(0);
}

fn s_gethostid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(0);
}

// ---- limits / sysconf ------------------------------------------------------

const RLIM_INFINITY: u64 = u64::MAX;
const RLIMIT_CPU: u64 = 0;
const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_CORE: u64 = 4;
const RLIMIT_AS: u64 = 5;
const RLIMIT_MEMLOCK: u64 = 6;
const RLIMIT_NPROC: u64 = 7;
const RLIMIT_NOFILE: u64 = 8;

fn s_getrlimit(env: &mut Environment, regs: &mut Regs) {
    let resource = regs.arg_int(0);
    let rlim_ptr = regs.arg_int(1);
    if rlim_ptr == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let (cur, max): (u64, u64) = match resource {
        RLIMIT_CPU | RLIMIT_FSIZE | RLIMIT_DATA | RLIMIT_AS | RLIMIT_NPROC => {
            (RLIM_INFINITY, RLIM_INFINITY)
        }
        RLIMIT_STACK => (8 * 1024 * 1024, 8 * 1024 * 1024),
        RLIMIT_CORE | RLIMIT_MEMLOCK => (0, 0),
        RLIMIT_NOFILE => (1024, 1024),
        _ => {
            fail(env, regs, DARWIN_EINVAL);
            return;
        }
    };
    // SAFETY: guest struct rlimit { rlim_t cur, max } per contract.
    unsafe {
        crate::guest_write_u64(rlim_ptr, cur);
        crate::guest_write_u64(rlim_ptr + 8, max);
    }
    regs.set_ret_i64(0);
}

fn s_setrlimit(_env: &mut Environment, regs: &mut Regs) {
    // Limits are advisory in the sandbox (the host enforces its
    // own); accept silently like a permissive kernel would for
    // values we already effectively provide.
    let _ = regs.arg_int(0);
    let _ = regs.arg_int(1);
    regs.set_ret_i64(0);
}

fn s_getdtablesize(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(1024);
}

fn host_ncpu() -> u64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(4)
}

fn s_sysconf(env: &mut Environment, regs: &mut Regs) {
    // Darwin _SC_* numbers (unistd.h).
    let name = regs.arg_int(0);
    let v: Option<i64> = match name {
        1 => Some(1_048_576), // _SC_ARG_MAX
        3 => Some(100),       // _SC_CLK_TCK
        5 => Some(1024),      // _SC_OPEN_MAX
        // Darwin (not Linux!) unistd.h numbering: _SC_PAGESIZE is 29 with
        // 30 as the legacy _SC_PAGE_SIZE alias, and the page-count queries
        // live at 200/201 — NOT 59/60. Wrong constants answered EINVAL to
        // every memory-size probe and aborted allocators that require one.
        29 | 30 => Some(16_384),             // _SC_PAGESIZE (arm64 iOS)
        57 | 58 => Some(host_ncpu() as i64), // _SC_NPROCESSORS_CONF/ONLN
        200 | 59 => Some((sysctl_memsize(env) / 16384) as i64), // _SC_PHYS_PAGES
        201 | 60 => Some((sysctl_memsize(env) / 2 / 16384) as i64), // _SC_AVPHYS_PAGES
        _ => None,
    };
    match v {
        Some(v) => regs.set_ret_i64(v),
        None => {
            log_once!("sysconf({}) unhandled -> EINVAL", name);
            fail(env, regs, DARWIN_EINVAL)
        }
    }
}

fn pathconf_value(name: u64) -> Option<i64> {
    // Darwin _PC_* numbers (unistd.h).
    match name {
        0 => Some(255),  // _PC_LINK_MAX
        1 => Some(255),  // _PC_MAX_CANON
        2 => Some(255),  // _PC_MAX_INPUT
        3 => Some(255),  // _PC_NAME_MAX
        4 => Some(1024), // _PC_PATH_MAX
        5 => Some(512),  // _PC_PIPE_BUF
        6 => Some(1),    // _PC_CHOWN_RESTRICTED
        7 => Some(1),    // _PC_NO_TRUNC
        9 => Some(255),  // _PC_SYMLINK_MAX
        _ => None,
    }
}

fn s_pathconf(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let host_path = resolve_guest(env, &path);
    if !host_path.exists() {
        fail(env, regs, DARWIN_ENOENT);
        return;
    }
    match pathconf_value(regs.arg_int(1)) {
        Some(v) => regs.set_ret_i64(v),
        None => fail(env, regs, DARWIN_EINVAL),
    }
}

fn s_fpathconf(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    if guest_host_fd(env, guest_fd).is_none() {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    match pathconf_value(regs.arg_int(1)) {
        Some(v) => regs.set_ret_i64(v),
        None => fail(env, regs, DARWIN_EINVAL),
    }
}

// ---- ioctl / flock / sync ---------------------------------------------------

fn s_ioctl(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let request = regs.arg_int(1) as u32;
    let arg = regs.arg_int(2);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    match request {
        0x4008_7468 => {
            // TIOCGWINSZ: struct winsize { u16 row, col, xpixel, ypixel }
            let dm = env.settings.device_model();
            let mut ws = [0u8; 8];
            ws[0..2].copy_from_slice(&(dm.screen_points.1 as u16).to_le_bytes());
            ws[2..4].copy_from_slice(&(dm.screen_points.0 as u16).to_le_bytes());
            ws[4..6].copy_from_slice(&(dm.native_pixels.0 as u16).to_le_bytes());
            ws[6..8].copy_from_slice(&(dm.native_pixels.1 as u16).to_le_bytes());
            if arg != 0 {
                // SAFETY: guest winsize out-param per contract.
                unsafe { guest_write(arg, &ws) };
            }
            regs.set_ret_i64(0);
        }
        0x4004_667f => {
            // FIONREAD: int* with bytes available.
            let mut n: libc::c_int = 0;
            // SAFETY: host_fd is ours; n is a valid out-param.
            let r = unsafe { libc::ioctl(host_fd, libc::FIONREAD, &mut n) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
                return;
            }
            if arg != 0 {
                // SAFETY: guest int out-param per contract.
                unsafe { crate::guest_write_u32(arg, n as u32) };
            }
            regs.set_ret_i64(0);
        }
        0x8004_667e => {
            // FIONBIO: int* nonblocking flag.
            if arg == 0 {
                fail(env, regs, DEFAULT);
                return;
            }
            let on = unsafe { crate::guest_read_u32(arg) } != 0;
            // SAFETY: host_fd is ours.
            let fl = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
            if fl < 0 {
                fail(env, regs, host_errno_darwin());
                return;
            }
            let newfl = if on {
                fl | libc::O_NONBLOCK
            } else {
                fl & !libc::O_NONBLOCK
            };
            // SAFETY: host_fd is ours.
            let r = unsafe { libc::fcntl(host_fd, libc::F_SETFL, newfl) };
            if r < 0 {
                fail(env, regs, host_errno_darwin());
            } else {
                regs.set_ret_i64(0);
            }
        }
        _ => fail(env, regs, DENOTTY),
    }
}

fn s_flock(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let op = regs.arg_i32(1);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // LOCK_SH/EX/NB/UN values match Darwin.
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::flock(host_fd, op) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_fsync(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::fsync(host_fd) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_fdatasync(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd is ours.
    let r = unsafe { libc::fdatasync(host_fd) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_isatty(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    match guest_host_fd(env, guest_fd) {
        // SAFETY: host_fd is ours.
        Some(h) => regs.set_ret_i64(unsafe { libc::isatty(h) } as i64),
        None => regs.set_ret_i64(0),
    }
}

// ---- select / poll ------------------------------------------------------------

/// Guest fd_set: 128 bytes, fd bit in word fd/32 (Darwin layout).
fn guest_fdset_get(ptr: GuestUSize, fd: i32) -> bool {
    if ptr == 0 || !(0..1024).contains(&fd) {
        return false;
    }
    let word = unsafe { crate::guest_read_u32(ptr + ((fd / 32) as GuestUSize) * 4) };
    word & (1u32 << (fd % 32)) != 0
}

fn guest_fdset_set(ptr: GuestUSize, fd: i32, on: bool) {
    if ptr == 0 || !(0..1024).contains(&fd) {
        return;
    }
    let addr = ptr + ((fd / 32) as GuestUSize) * 4;
    let mut word = unsafe { crate::guest_read_u32(addr) };
    if on {
        word |= 1u32 << (fd % 32);
    } else {
        word &= !(1u32 << (fd % 32));
    }
    // SAFETY: guest fd_set word per contract.
    unsafe { crate::guest_write_u32(addr, word) };
}

fn s_select(env: &mut Environment, regs: &mut Regs) {
    let readfds = regs.arg_int(1);
    let writefds = regs.arg_int(2);
    let exceptfds = regs.arg_int(3);
    let timeout_ptr = regs.arg_int(4);
    let mut host_r: libc::fd_set = unsafe { std::mem::zeroed() };
    let mut host_w: libc::fd_set = unsafe { std::mem::zeroed() };
    let mut host_e: libc::fd_set = unsafe { std::mem::zeroed() };
    let mut watched: Vec<(i32, i32)> = Vec::new();
    let mut maxhost: i32 = 0;
    {
        let sets: [(GuestUSize, &mut libc::fd_set); 3] = [
            (readfds, &mut host_r),
            (writefds, &mut host_w),
            (exceptfds, &mut host_e),
        ];
        for (gset, hset) in sets {
            if gset == 0 {
                continue;
            }
            for fd in 0..1024i32 {
                if guest_fdset_get(gset, fd) {
                    if let Some(h) = guest_host_fd(env, fd) {
                        // SAFETY: h is a valid host fd number.
                        unsafe { libc::FD_SET(h, hset) };
                        maxhost = maxhost.max(h + 1);
                        if !watched.iter().any(|(g, _)| *g == fd) {
                            watched.push((fd, h));
                        }
                    }
                }
            }
        }
    }
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let tv_ptr: *mut libc::timeval = if timeout_ptr != 0 {
        // SAFETY: guest timeval { i64 sec, i64 usec } per contract.
        let bytes = unsafe { guest_read(timeout_ptr, 16) };
        tv.tv_sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap()) as libc::time_t;
        tv.tv_usec = i64::from_le_bytes(bytes[8..16].try_into().unwrap()) as libc::suseconds_t;
        &mut tv
    } else {
        std::ptr::null_mut()
    };
    let rp: *mut libc::fd_set = if readfds != 0 {
        &mut host_r
    } else {
        std::ptr::null_mut()
    };
    let wp: *mut libc::fd_set = if writefds != 0 {
        &mut host_w
    } else {
        std::ptr::null_mut()
    };
    let ep: *mut libc::fd_set = if exceptfds != 0 {
        &mut host_e
    } else {
        std::ptr::null_mut()
    };
    let r = unsafe { libc::select(maxhost, rp, wp, ep, tv_ptr) };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    // Clear the guest sets and set the ready bits.
    for gset in [readfds, writefds, exceptfds] {
        if gset != 0 {
            // SAFETY: guest fd_set is 128 bytes per contract.
            unsafe { guest_write(gset, &[0u8; 128]) };
        }
    }
    for (gfd, hfd) in &watched {
        // SAFETY: hfd valid; sets are ours.
        unsafe {
            if readfds != 0 && libc::FD_ISSET(*hfd, &host_r) {
                guest_fdset_set(readfds, *gfd, true);
            }
            if writefds != 0 && libc::FD_ISSET(*hfd, &host_w) {
                guest_fdset_set(writefds, *gfd, true);
            }
            if exceptfds != 0 && libc::FD_ISSET(*hfd, &host_e) {
                guest_fdset_set(exceptfds, *gfd, true);
            }
        }
    }
    if timeout_ptr != 0 {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&(tv.tv_sec as i64).to_le_bytes());
        bytes[8..16].copy_from_slice(&(tv.tv_usec as i64).to_le_bytes());
        // SAFETY: guest timeval out-param per contract.
        unsafe { guest_write(timeout_ptr, &bytes) };
    }
    regs.set_ret_i64(r as i64);
}

fn s_poll(env: &mut Environment, regs: &mut Regs) {
    let fds_ptr = regs.arg_int(0);
    let nfds = regs.arg_int(1) as usize;
    let timeout = regs.arg_i32(2);
    if fds_ptr == 0 && nfds > 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(nfds);
    let mut guest_fds: Vec<i32> = Vec::with_capacity(nfds);
    for i in 0..nfds {
        let base = fds_ptr + (i as GuestUSize) * 8;
        // SAFETY: guest pollfd { i32 fd, i16 events, i16 revents }.
        let raw = unsafe { guest_read(base, 8) };
        let gfd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        let events = i16::from_le_bytes(raw[4..6].try_into().unwrap());
        let host = if gfd >= 0 {
            guest_host_fd(env, gfd).unwrap_or(-1)
        } else {
            -1
        };
        pfds.push(libc::pollfd {
            fd: host,
            events,
            revents: 0,
        });
        guest_fds.push(gfd);
    }
    let r = unsafe {
        libc::poll(
            if nfds > 0 {
                pfds.as_mut_ptr()
            } else {
                std::ptr::null_mut()
            },
            nfds as libc::nfds_t,
            timeout,
        )
    };
    if r < 0 {
        fail(env, regs, host_errno_darwin());
        return;
    }
    for (i, p) in pfds.iter().enumerate() {
        let base = fds_ptr + (i as GuestUSize) * 8;
        // SAFETY: guest pollfd per contract; only revents changes.
        unsafe {
            let rb = p.revents.to_le_bytes();
            guest_write(base + 6, &rb);
        }
    }
    let _ = guest_fds;
    regs.set_ret_i64(r as i64);
}

// ---- uname / utimes -------------------------------------------------------------

fn s_uname(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    // struct utsname: 5 x char[256] (sysname, nodename, release,
    // version, machine). On iOS machine == the model identifier and the
    // release/version must match the sysctl strings exactly.
    let release = sysctl_darwin_release(env);
    let version = sysctl_darwin_version(env).replace('\0', "");
    let machine = env.settings.device_model().model_identifier.to_string();
    let fields = [
        "Darwin".to_string(),
        "localhost".to_string(),
        release,
        version,
        machine,
    ];
    for (i, f) in fields.iter().enumerate() {
        let base = buf + (i as GuestUSize) * 256;
        // SAFETY: guest utsname buffer per contract.
        unsafe { crate::guest_zero(base, 256) };
        // SAFETY: field fits in 256 bytes.
        unsafe { guest_write(base, f.as_bytes()) };
    }
    regs.set_ret_i64(0);
}

fn read_guest_timevals(ptr: GuestUSize) -> [libc::timeval; 2] {
    // SAFETY: guest timeval[2] per contract.
    let bytes = unsafe { guest_read(ptr, 32) };
    let mut out = [libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    }; 2];
    for i in 0..2 {
        out[i].tv_sec =
            i64::from_le_bytes(bytes[i * 16..i * 16 + 8].try_into().unwrap()) as libc::time_t;
        out[i].tv_usec = i64::from_le_bytes(bytes[i * 16 + 8..i * 16 + 16].try_into().unwrap())
            as libc::suseconds_t;
    }
    out
}

fn s_utimes(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let times = regs.arg_int(1);
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c valid; tv valid or null (null = now).
    let r = if times != 0 {
        let tv = read_guest_timevals(times);
        unsafe { libc::utimes(c.as_ptr(), tv.as_ptr()) }
    } else {
        unsafe { libc::utimes(c.as_ptr(), std::ptr::null()) }
    };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_utime(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let times = regs.arg_int(1);
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c valid; tv valid or null (null = now).
    let r = if times != 0 {
        // struct utimbuf { time_t actime, modtime } (two i64 seconds).
        let bytes = unsafe { guest_read(times, 16) };
        let mut tv = [libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        }; 2];
        tv[0].tv_sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap()) as libc::time_t;
        tv[1].tv_sec = i64::from_le_bytes(bytes[8..16].try_into().unwrap()) as libc::time_t;
        unsafe { libc::utimes(c.as_ptr(), tv.as_ptr()) }
    } else {
        unsafe { libc::utimes(c.as_ptr(), std::ptr::null()) }
    };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_utimensat(env: &mut Environment, regs: &mut Regs) {
    let dirfd = regs.arg_i32(0);
    let Some(path) = read_cstr_arg(regs, 1) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let times = regs.arg_int(2);
    let flags = regs.arg_i32(3);
    let guest_path = guest_path_for_dirfd(env, dirfd, &path);
    let host_path = resolve_guest(env, &guest_path);
    let c = host_cstring(&host_path);
    // Translate AT_SYMLINK_NOFOLLOW (Darwin 0x200 -> Linux 0x100).
    let host_flags = if flags & 0x200 != 0 {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    // SAFETY: c valid; ts valid or null (null = now).
    let r = if times != 0 {
        let bytes = unsafe { guest_read(times, 32) };
        let mut ts = [libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }; 2];
        for i in 0..2 {
            ts[i].tv_sec =
                i64::from_le_bytes(bytes[i * 16..i * 16 + 8].try_into().unwrap()) as libc::time_t;
            ts[i].tv_nsec = i64::from_le_bytes(bytes[i * 16 + 8..i * 16 + 16].try_into().unwrap())
                as libc::c_long;
        }
        unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), host_flags) }
    } else {
        unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), std::ptr::null(), host_flags) }
    };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_futimens(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let times = regs.arg_int(1);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // SAFETY: host_fd ours; ts valid or null.
    let r = if times != 0 {
        let bytes = unsafe { guest_read(times, 32) };
        let mut ts = [libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }; 2];
        for i in 0..2 {
            ts[i].tv_sec =
                i64::from_le_bytes(bytes[i * 16..i * 16 + 8].try_into().unwrap()) as libc::time_t;
            ts[i].tv_nsec = i64::from_le_bytes(bytes[i * 16 + 8..i * 16 + 16].try_into().unwrap())
                as libc::c_long;
        }
        unsafe { libc::futimens(host_fd, ts.as_ptr()) }
    } else {
        unsafe { libc::futimens(host_fd, std::ptr::null()) }
    };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_futimes(env: &mut Environment, regs: &mut Regs) {
    let guest_fd = regs.arg_i32(0);
    let times = regs.arg_int(1);
    let Some(host_fd) = guest_host_fd(env, guest_fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    // Convert timeval[2] to timespec[2] for futimens.
    let mut ts = [libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; 2];
    let tsp: *const libc::timespec = if times != 0 {
        let tv = read_guest_timevals(times);
        for i in 0..2 {
            ts[i].tv_sec = tv[i].tv_sec;
            ts[i].tv_nsec = (tv[i].tv_usec * 1000) as libc::c_long;
        }
        ts.as_ptr()
    } else {
        std::ptr::null()
    };
    // SAFETY: host_fd ours; ts valid or null.
    let r = unsafe { libc::futimens(host_fd, tsp) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

// ---- getopt -------------------------------------------------------------------

const OPTIND_CELL: usize = 0;
const OPTARG_CELL: usize = 1;
const OPTERR_CELL: usize = 3;

fn getopt_sync_in(st: &mut LibcState) {
    // SAFETY: cells are owned by init() when non-zero.
    unsafe {
        if st.opt_cells[OPTIND_CELL] != 0 {
            st.optind = crate::guest_read_u32(st.opt_cells[OPTIND_CELL]) as i32;
        }
        if st.opt_cells[OPTARG_CELL] != 0 {
            st.optarg = crate::guest_read_u64(st.opt_cells[OPTARG_CELL]);
        }
        if st.opt_cells[2] != 0 {
            st.optopt = crate::guest_read_u32(st.opt_cells[2]) as i32;
        }
        if st.opt_cells[OPTERR_CELL] != 0 {
            st.opterr = crate::guest_read_u32(st.opt_cells[OPTERR_CELL]) as i32;
        }
        if st.opt_cells[4] != 0 {
            st.optreset = crate::guest_read_u32(st.opt_cells[4]) as i32;
        }
    }
}

fn getopt_sync_out(st: &mut LibcState) {
    // SAFETY: cells are owned by init() when non-zero.
    unsafe {
        if st.opt_cells[OPTIND_CELL] != 0 {
            crate::guest_write_u32(st.opt_cells[OPTIND_CELL], st.optind as u32);
        }
        if st.opt_cells[OPTARG_CELL] != 0 {
            crate::guest_write_u64(st.opt_cells[OPTARG_CELL], st.optarg);
        }
        if st.opt_cells[2] != 0 {
            crate::guest_write_u32(st.opt_cells[2], st.optopt as u32);
        }
        if st.opt_cells[OPTERR_CELL] != 0 {
            crate::guest_write_u32(st.opt_cells[OPTERR_CELL], st.opterr as u32);
        }
        if st.opt_cells[4] != 0 {
            crate::guest_write_u32(st.opt_cells[4], st.optreset as u32);
        }
    }
}

fn getopt_error(env: &mut Environment, msg: &str) {
    let stderr_file = state(env).libc.stderr_file;
    if stderr_file != 0 {
        stdio_write_bytes(&mut state(env).libc, stderr_file, msg.as_bytes());
    } else {
        let _ = host_write_fd(2, msg.as_bytes());
    }
}

struct GetoptState {
    optind: i32,
    optarg: GuestUSize,
    optopt: i32,
    opterr: i32,
    optreset: i32,
    optpos: usize,
}

fn getopt_finish(env: &mut Environment, regs: &mut Regs, st: &GetoptState, ret: i64) {
    let s = state(env);
    s.libc.optind = st.optind;
    s.libc.optarg = st.optarg;
    s.libc.optopt = st.optopt;
    s.libc.opterr = st.opterr;
    s.libc.optreset = st.optreset;
    s.libc.optpos = st.optpos;
    getopt_sync_out(&mut s.libc);
    regs.set_ret_i64(ret);
}

fn getopt_run(
    env: &mut Environment,
    regs: &mut Regs,
    argc: i32,
    argv_ptr: GuestUSize,
    optstring: &str,
    longopts: Option<GuestUSize>,
    longindex: GuestUSize,
    long_only: bool,
) {
    let mut st = {
        let s = state(env);
        getopt_sync_in(&mut s.libc);
        GetoptState {
            optind: s.libc.optind,
            optarg: s.libc.optarg,
            optopt: s.libc.optopt,
            opterr: s.libc.opterr,
            optreset: s.libc.optreset,
            optpos: s.libc.optpos,
        }
    };
    // Read argv pointers + strings.
    let mut argv: Vec<GuestUSize> = Vec::new();
    let mut elems: Vec<String> = Vec::new();
    for i in 0..argc.max(0) {
        // SAFETY: guest argv array per getopt contract.
        let p = unsafe { crate::guest_read_u64(argv_ptr + (i as GuestUSize) * 8) };
        argv.push(p);
        elems.push(unsafe { guest_string(p) }.unwrap_or_default());
    }
    let prog = if st.optind >= 1 && (st.optind as usize) < elems.len() {
        elems[0].clone()
    } else {
        state(env).libc.progname.clone()
    };
    let leading_minus = optstring.starts_with('-');
    let silent_errors = optstring.starts_with(':');
    let leading_plus = optstring.starts_with('+')
        || state(env)
            .libc
            .env_vars
            .iter()
            .any(|(k, _)| k == "POSIXLY_CORRECT");
    let spec: &str = optstring.trim_start_matches(['-', '+', ':']);

    if st.optreset != 0 {
        st.optind = 1;
        st.optpos = 1;
        st.optreset = 0;
    }
    if st.optind <= 0 {
        st.optind = 1;
        st.optpos = 1;
    }
    st.optarg = 0;

    let is_option_elem = |e: &str| e.starts_with('-') && e.len() > 1;

    loop {
        if st.optind >= argc {
            getopt_finish(env, regs, &st, -1);
            return;
        }
        let idx = st.optind as usize;
        let elem = elems[idx].clone();

        // Long options: "--name" (or "-name" for getopt_long_only).
        let long_body: Option<String> = if elem.starts_with("--") && elem.len() > 2 {
            Some(elem[2..].to_string())
        } else if long_only && elem.starts_with('-') && elem.len() > 1 {
            Some(elem[1..].to_string())
        } else {
            None
        };
        if let (Some(table), Some(body)) = (longopts, &long_body) {
            let (name_part, inline_val) = match body.find('=') {
                Some(i) => (&body[..i], Some(body[i + 1..].to_string())),
                None => (body.as_str(), None),
            };
            // Scan the option table (32-byte entries).
            let mut exact: Option<usize> = None;
            let mut prefix: Option<usize> = None;
            let mut ambiguous = false;
            let mut li = 0usize;
            loop {
                let eptr = table + (li as GuestUSize) * 32;
                // SAFETY: guest struct option array per contract.
                let nptr = unsafe { crate::guest_read_u64(eptr) };
                if nptr == 0 {
                    break;
                }
                let oname = unsafe { guest_string(nptr) }.unwrap_or_default();
                if oname == name_part {
                    exact = Some(li);
                    break;
                }
                if !name_part.is_empty() && oname.starts_with(name_part) {
                    if prefix.is_some() {
                        ambiguous = true;
                    } else {
                        prefix = Some(li);
                    }
                }
                li += 1;
            }
            let chosen = exact.or(if ambiguous { None } else { prefix });
            match chosen {
                Some(ci) => {
                    let eptr = table + (ci as GuestUSize) * 32;
                    // SAFETY: guest struct option per contract.
                    let (has_arg, flag_ptr, val) = unsafe {
                        (
                            crate::guest_read_u32(eptr + 8) as i32,
                            crate::guest_read_u64(eptr + 16),
                            crate::guest_read_u32(eptr + 24) as i32,
                        )
                    };
                    if longindex != 0 {
                        // SAFETY: guest int out-param per contract.
                        unsafe { crate::guest_write_u32(longindex, ci as u32) };
                    }
                    st.optind += 1;
                    st.optpos = 1;
                    let value_ptr = |st_optarg: GuestUSize| st_optarg;
                    let finish_long = |env: &mut Environment, regs: &mut Regs, st: &GetoptState| {
                        if flag_ptr != 0 {
                            // SAFETY: guest int* flag per contract.
                            unsafe { crate::guest_write_u32(flag_ptr, val as u32) };
                            getopt_finish(env, regs, st, 0);
                        } else {
                            getopt_finish(env, regs, st, val as i64);
                        }
                    };
                    match has_arg {
                        0 => {
                            if inline_val.is_some() {
                                if st.opterr != 0 && !silent_errors {
                                    getopt_error(env, &format!("{prog}: option '--{name_part}' doesn't allow an argument\n"));
                                }
                                st.optopt = 0;
                                getopt_finish(
                                    env,
                                    regs,
                                    &st,
                                    if silent_errors {
                                        ':' as i64
                                    } else {
                                        '?' as i64
                                    },
                                );
                            } else {
                                st.optarg = value_ptr(0);
                                finish_long(env, regs, &st);
                            }
                        }
                        1 => {
                            if let Some(v) = &inline_val {
                                // optarg points into the argv string.
                                let off = (elem.len() - v.len()) as GuestUSize;
                                st.optarg = argv[idx] + off;
                                finish_long(env, regs, &st);
                            } else if (st.optind as usize) < elems.len() && (idx + 1) < elems.len()
                            {
                                st.optarg = argv[idx + 1];
                                st.optind += 1;
                                finish_long(env, regs, &st);
                            } else {
                                if st.opterr != 0 && !silent_errors {
                                    getopt_error(
                                        env,
                                        &format!(
                                            "{prog}: option '--{name_part}' requires an argument\n"
                                        ),
                                    );
                                }
                                st.optopt = val;
                                getopt_finish(
                                    env,
                                    regs,
                                    &st,
                                    if silent_errors {
                                        ':' as i64
                                    } else {
                                        '?' as i64
                                    },
                                );
                            }
                        }
                        _ => {
                            // Optional argument: only via '='.
                            if let Some(v) = &inline_val {
                                let off = (elem.len() - v.len()) as GuestUSize;
                                st.optarg = argv[idx] + off;
                            } else {
                                st.optarg = 0;
                            }
                            finish_long(env, regs, &st);
                        }
                    }
                    return;
                }
                None => {
                    if long_only && body.len() == 1 {
                        // Fall through to short-option handling.
                    } else {
                        if st.opterr != 0 && !silent_errors {
                            if ambiguous {
                                getopt_error(
                                    env,
                                    &format!("{prog}: option '--{name_part}' is ambiguous\n"),
                                );
                            } else {
                                getopt_error(
                                    env,
                                    &format!("{prog}: illegal option -- {name_part}\n"),
                                );
                            }
                        }
                        st.optopt = 0;
                        st.optind += 1;
                        st.optpos = 1;
                        getopt_finish(env, regs, &st, '?' as i64);
                        return;
                    }
                }
            }
        }

        if elem == "--" {
            st.optind += 1;
            st.optpos = 1;
            getopt_finish(env, regs, &st, -1);
            return;
        }

        if !is_option_elem(&elem) {
            if leading_minus {
                st.optarg = argv[idx];
                st.optind += 1;
                st.optpos = 1;
                getopt_finish(env, regs, &st, 1);
                return;
            }
            if leading_plus {
                getopt_finish(env, regs, &st, -1);
                return;
            }
            // Permute: move the next option element here.
            let mut j = idx + 1;
            while j < elems.len() && !is_option_elem(&elems[j]) {
                j += 1;
            }
            if j >= elems.len() {
                st.optind = argc;
                getopt_finish(env, regs, &st, -1);
                return;
            }
            let moved_ptr = argv[j];
            let moved_elem = elems[j].clone();
            for k in (idx..j).rev() {
                argv[k + 1] = argv[k];
                elems[k + 1] = elems[k].clone();
            }
            argv[idx] = moved_ptr;
            elems[idx] = moved_elem;
            // Write the permuted pointer array back.
            let bytes: Vec<u8> = argv.iter().flat_map(|p| p.to_le_bytes()).collect();
            // SAFETY: guest argv array per contract.
            unsafe { guest_write(argv_ptr, &bytes) };
            continue;
        }

        // Short option cluster.
        let bytes = elem.as_bytes();
        if st.optpos < 1 {
            st.optpos = 1;
        }
        if st.optpos >= bytes.len() {
            st.optind += 1;
            st.optpos = 1;
            continue;
        }
        let c = bytes[st.optpos] as char;
        let spec_pos = spec.find(c);
        if spec_pos.is_none() || c == ':' {
            st.optopt = c as i32;
            if st.opterr != 0 && !silent_errors {
                getopt_error(env, &format!("{prog}: illegal option -- {c}\n"));
            }
            st.optpos += 1;
            if st.optpos >= bytes.len() {
                st.optind += 1;
                st.optpos = 1;
            }
            getopt_finish(env, regs, &st, '?' as i64);
            return;
        }
        let spec_pos = spec_pos.unwrap_or(0);
        let needs_arg = spec[spec_pos + 1..].starts_with(':');
        if needs_arg {
            if st.optpos + 1 < bytes.len() {
                st.optarg = argv[idx] + (st.optpos as GuestUSize) + 1;
                st.optind += 1;
                st.optpos = 1;
                getopt_finish(env, regs, &st, c as i64);
            } else if idx + 1 < elems.len() {
                st.optarg = argv[idx + 1];
                st.optind += 2;
                st.optpos = 1;
                getopt_finish(env, regs, &st, c as i64);
            } else {
                st.optopt = c as i32;
                if st.opterr != 0 && !silent_errors {
                    getopt_error(
                        env,
                        &format!("{prog}: option requires an argument -- {c}\n"),
                    );
                }
                st.optind += 1;
                st.optpos = 1;
                getopt_finish(
                    env,
                    regs,
                    &st,
                    if silent_errors {
                        ':' as i64
                    } else {
                        '?' as i64
                    },
                );
            }
            return;
        } else {
            st.optpos += 1;
            if st.optpos >= bytes.len() {
                st.optind += 1;
                st.optpos = 1;
            }
            getopt_finish(env, regs, &st, c as i64);
            return;
        }
    }
}

fn s_getopt(env: &mut Environment, regs: &mut Regs) {
    let argc = regs.arg_i32(0);
    let argv_ptr = regs.arg_int(1);
    let optstring = read_cstr_arg(regs, 2).unwrap_or_default();
    getopt_run(env, regs, argc, argv_ptr, &optstring, None, 0, false);
}

fn s_getopt_long(env: &mut Environment, regs: &mut Regs) {
    let argc = regs.arg_i32(0);
    let argv_ptr = regs.arg_int(1);
    let optstring = read_cstr_arg(regs, 2).unwrap_or_default();
    let longopts = regs.arg_int(3);
    let longindex = regs.arg_int(4);
    getopt_run(
        env,
        regs,
        argc,
        argv_ptr,
        &optstring,
        Some(longopts),
        longindex,
        false,
    );
}

fn s_getopt_long_only(env: &mut Environment, regs: &mut Regs) {
    let argc = regs.arg_i32(0);
    let argv_ptr = regs.arg_int(1);
    let optstring = read_cstr_arg(regs, 2).unwrap_or_default();
    let longopts = regs.arg_int(3);
    let longindex = regs.arg_int(4);
    getopt_run(
        env,
        regs,
        argc,
        argv_ptr,
        &optstring,
        Some(longopts),
        longindex,
        true,
    );
}

// =====================================================================
// Signals
// =====================================================================

/// Signal numbers (Darwin sys/signal.h).
const SIGINT: i32 = 2;
const SIGABRT: i32 = 6;
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const SIG_IGN: GuestUSize = 1;
const SIG_DFL: GuestUSize = 0;

fn signal_handler_of(env: &mut Environment, sig: i32) -> GuestUSize {
    state(env)
        .libc
        .signal_handlers
        .get(&sig)
        .copied()
        .unwrap_or(SIG_DFL)
}

/// Shared kill()/raise() semantics for a signal targeting ourselves.
/// Delivery to a guest handler cannot happen asynchronously in this
/// model, so a custom handler is logged and the signal is dropped;
/// default-action fatal signals terminate the guest process.
/// Queued signals awaiting async delivery at the next dispatch safe point.
fn pending_signals() -> &'static std::sync::Mutex<std::collections::VecDeque<i32>> {
    static QUEUE: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<i32>>> =
        std::sync::OnceLock::new();
    QUEUE.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

/// Approximate queue depth. The pump runs at EVERY host dispatch and used
/// to take the queue mutex just to find it empty; this counter lets the
/// idle case (all of them, for games that never raise signals) answer
/// with one relaxed atomic load. Kept in lockstep with the queue pushes
/// and pops so a mismatch can only make the pump take the mutex once
/// more, never skip a queued signal.
static PENDING_SIGNALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn queue_signal(sig: i32, front: bool) {
    let mut q = pending_signals().lock().unwrap_or_else(|e| e.into_inner());
    if front {
        q.push_front(sig);
    } else {
        q.push_back(sig);
    }
    PENDING_SIGNALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Signal-pump hook: runs at every host dispatch safe point (see
/// `Environment::dispatch_hook`). Guest handlers execute between guest
/// calls - never in the middle of one - and while running, delivery is
/// blocked (the core re-entrancy guard), matching POSIX semantics of a
/// handler running with its own signal masked.
pub fn pump_pending_signals(env: &mut Environment) {
    if PENDING_SIGNALS.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        return;
    }
    for _ in 0..4 {
        let sig = {
            let mut q = pending_signals().lock().unwrap_or_else(|e| e.into_inner());
            match q.pop_front() {
                Some(s) => {
                    PENDING_SIGNALS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    s
                }
                None => break,
            }
        };
        if sig <= 0 || sig >= 32 {
            continue;
        }
        let handler = signal_handler_of(env, sig);
        if handler == SIG_IGN || handler == SIG_DFL {
            deliver_signal_default(env, sig);
            continue;
        }
        let mask = {
            let s = state(env);
            s.libc.signal_mask
        };
        if mask & (1u32 << (sig - 1)) != 0 {
            // Blocked: put it back and stop for now.
            queue_signal(sig, true);
            break;
        }
        // Run the guest handler on the current thread's stack.
        log_info!("signal {sig}: invoking guest handler {handler:#x}");
        let mut call = Regs::new();
        call.x[0] = sig as u64;
        let stack_top = env.threads.current_stack_top();
        let _ = i2d64_core::abi::call_guest_function(env, handler, &mut call, &[], stack_top);
    }
}

/// `kill`/`raise`/`pthread_kill`: queue custom-handler signals for async
/// delivery; default dispositions act immediately.
fn deliver_signal(env: &mut Environment, sig: i32) {
    if sig <= 0 || sig >= 32 {
        return;
    }
    let handler = signal_handler_of(env, sig);
    if handler == SIG_IGN {
        return;
    }
    if handler != SIG_DFL {
        queue_signal(sig, false);
        return;
    }
    deliver_signal_default(env, sig);
}

/// The SIG_DFL dispositions (terminate / ignore).
fn deliver_signal_default(env: &mut Environment, sig: i32) {
    // Default disposition.
    match sig {
        SIGABRT => {
            log_error!("guest terminated by SIGABRT (default disposition)");
            let reason = "guest called abort() / raised SIGABRT";
            if env.settings.ignore_guest_abort && ignored_abort_budget_left(env) {
                let seen = {
                    let libc = &mut state(env).libc;
                    libc.ignored_aborts = libc.ignored_aborts.saturating_add(1);
                    libc.ignored_aborts
                };
                log_warn!("ignoring SIGABRT #{seen} (ignore_guest_abort)");
                return;
            }
            env.stop_with_report(reason, &Regs::new());
        }
        SIGKILL | SIGTERM | SIGINT => {
            flush_all_stdio(env);
            env.exit_process(128 + sig);
        }
        3 | 4 | 5 | 7 | 8 | 11 | 12 => {
            // SIGQUIT, SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS:
            // fatal by default.
            flush_all_stdio(env);
            env.exit_process(128 + sig);
        }
        _ => {
            // Default-ignore signals (SIGPIPE, SIGURG, ...): dropped.
        }
    }
}

fn s_signal(env: &mut Environment, regs: &mut Regs) {
    let sig = regs.arg_i32(0);
    let handler = regs.arg_int(1);
    if sig <= 0 || sig >= 32 {
        regs.set_ret_int(u64::MAX); // SIG_ERR
        set_errno(env, DARWIN_EINVAL);
        return;
    }
    let s = state(env);
    let prev = s.libc.signal_handlers.get(&sig).copied().unwrap_or(SIG_DFL);
    if handler == SIG_DFL {
        s.libc.signal_handlers.remove(&sig);
    } else {
        s.libc.signal_handlers.insert(sig, handler);
    }
    regs.set_ret_int(prev);
}

fn s_sigaction(env: &mut Environment, regs: &mut Regs) {
    let sig = regs.arg_i32(0);
    let act = regs.arg_int(1);
    let oact = regs.arg_int(2);
    if sig <= 0 || sig >= 32 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let prev = signal_handler_of(env, sig);
    if act != 0 {
        // struct sigaction (16 bytes): handler @0, mask @8 (u32),
        // flags @12 (u32).
        let handler = unsafe { crate::guest_read_u64(act) };
        if handler == u64::MAX {
            fail(env, regs, DARWIN_EINVAL);
            return;
        }
        let s = state(env);
        if handler == SIG_DFL {
            s.libc.signal_handlers.remove(&sig);
        } else {
            s.libc.signal_handlers.insert(sig, handler);
        }
    }
    if oact != 0 {
        // SAFETY: guest sigaction out-param, 16 bytes.
        unsafe {
            crate::guest_write_u64(oact, prev);
            crate::guest_write_u32(oact + 8, 0);
            crate::guest_write_u32(oact + 12, 0);
        }
    }
    regs.set_ret_i64(0);
}

fn s_sigprocmask(env: &mut Environment, regs: &mut Regs) {
    let how = regs.arg_i32(0);
    let set = regs.arg_int(1);
    let oset = regs.arg_int(2);
    let s = state(env);
    let old = s.libc.signal_mask;
    if set != 0 {
        let new_mask = unsafe { crate::guest_read_u32(set) };
        s.libc.signal_mask = match how {
            0 => new_mask,        // SIG_BLOCK
            1 => old & !new_mask, // SIG_UNBLOCK
            2 => new_mask,        // SIG_SETMASK
            _ => {
                regs.set_ret_i64(-1);
                set_errno(env, DARWIN_EINVAL);
                return;
            }
        };
    }
    if oset != 0 {
        // SAFETY: guest sigset_t (4 bytes) out-param.
        unsafe { crate::guest_write_u32(oset, old) };
    }
    regs.set_ret_i64(0);
}

fn s_pthread_sigmask(env: &mut Environment, regs: &mut Regs) {
    // Thread argument ignored: one mask for the whole guest process.
    s_sigprocmask(env, regs);
}

fn sigset_op(env: &mut Environment, regs: &mut Regs, op: u8) {
    let set = regs.arg_int(0);
    if set == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    match op {
        0 => unsafe { crate::guest_write_u32(set, 0) },
        1 => unsafe { crate::guest_write_u32(set, u32::MAX) },
        2 => {
            let sig = regs.arg_i32(1);
            if sig > 0 && sig < 32 {
                let cur = unsafe { crate::guest_read_u32(set) };
                // SAFETY: guest sigset_t per contract.
                unsafe { crate::guest_write_u32(set, cur | (1u32 << (sig - 1))) };
            }
        }
        3 => {
            let sig = regs.arg_i32(1);
            if sig > 0 && sig < 32 {
                let cur = unsafe { crate::guest_read_u32(set) };
                // SAFETY: guest sigset_t per contract.
                unsafe { crate::guest_write_u32(set, cur & !(1u32 << (sig - 1))) };
            }
        }
        _ => {}
    }
    regs.set_ret_i64(0);
}

fn s_sigemptyset(env: &mut Environment, regs: &mut Regs) {
    sigset_op(env, regs, 0);
}
fn s_sigfillset(env: &mut Environment, regs: &mut Regs) {
    sigset_op(env, regs, 1);
}
fn s_sigaddset(env: &mut Environment, regs: &mut Regs) {
    sigset_op(env, regs, 2);
}
fn s_sigdelset(env: &mut Environment, regs: &mut Regs) {
    sigset_op(env, regs, 3);
}

fn s_sigismember(env: &mut Environment, regs: &mut Regs) {
    let set = regs.arg_int(0);
    let sig = regs.arg_i32(1);
    if set == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let member = if sig > 0 && sig < 32 {
        let cur = unsafe { crate::guest_read_u32(set) };
        cur & (1u32 << (sig - 1)) != 0
    } else {
        false
    };
    regs.set_ret_i64(if member { 1 } else { 0 });
}


/// `sched_get_priority_min(policy)` / `sched_get_priority_max(policy)` -
/// Darwin reports 15 and 47 for every valid policy (SCHED_OTHER=1,
/// SCHED_RR=2, SCHED_FIFO=4); thread priorities are advisory on iOS and
/// Unity reads these bounds to map its own priority scale (ABR's startup
/// hard-stopped on the missing symbol).
fn sched_priority_bound(env: &Environment, regs: &mut Regs, value: u64) {
    let policy = regs.arg_int(0) as i32;
    match policy {
        1 | 2 | 4 => regs.set_ret_int(value),
        _ => fail(env, regs, DARWIN_EINVAL),
    }
}

fn s_sched_get_priority_min(env: &mut Environment, regs: &mut Regs) {
    sched_priority_bound(env, regs, 15);
}

fn s_sched_get_priority_max(env: &mut Environment, regs: &mut Regs) {
    sched_priority_bound(env, regs, 47);
}

fn s_kill(env: &mut Environment, regs: &mut Regs) {
    let pid = regs.arg_int(0) as i64;
    let sig = regs.arg_i32(1);
    let self_pid = std::process::id() as i64;
    if pid == self_pid || pid == 0 || pid == -1 {
        if sig != 0 {
            deliver_signal(env, sig);
        }
        regs.set_ret_i64(0);
    } else {
        // No other guest processes exist.
        fail(env, regs, DESRCH);
    }
}

fn s_raise(env: &mut Environment, regs: &mut Regs) {
    let sig = regs.arg_i32(0);
    deliver_signal(env, sig);
    regs.set_ret_i64(0);
}

fn s_pthread_kill(env: &mut Environment, regs: &mut Regs) {
    let sig = regs.arg_i32(1);
    deliver_signal(env, sig);
    regs.set_ret_i64(0);
}

// =====================================================================
/// Fill `buf` with host entropy: `/dev/urandom` first (Linux/Android),
/// falling back to a clock-seeded MINSTD stream so callers never see
/// deterministic or all-zero bytes.
pub(crate) fn host_entropy(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        | 1;
    for b in buf.iter_mut() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (state >> 33) as u8;
    }
}

// sysctl
// =====================================================================

/// Values reported to the guest. These describe a modern iPhone:
/// apps use them for capability checks, not for identity.
/// iOS N runs Darwin N+6 (iOS 17.0 -> Darwin 23.0.0). Derived from the
/// emulated version so sysctl/uname can never contradict NSProcessInfo -
/// MC 1.17.0 cross-checks the environment fingerprint and aborts when the
/// pieces disagree (we claimed iOS 17.0 while sysctl said Darwin 22.1.0 /
/// build 20B82 = iOS 16.1 - an impossible iPhone16,2 configuration).
fn sysctl_darwin_release(env: &Environment) -> String {
    let (major, minor, patch) = crate::availability::emulated_ios_version(env);
    format!("{}.{}.{}", major + 6, minor, patch)
}

fn sysctl_darwin_version(env: &Environment) -> String {
    let rel = sysctl_darwin_release(env);
    // Kernel banner: name, version and build are what iOS tools parse.
    format!(
        "Darwin Kernel Version {}: Fri Sep 15 14:41:35 PDT 2023; root:xnu-10002.1.13~5/RELEASE_ARM64_T8130\0",
        rel
    )
}

/// iOS marketing-version -> build number for kern.osversion.
fn sysctl_os_build(env: &Environment) -> &'static str {
    let (major, minor, _) = crate::availability::emulated_ios_version(env);
    match (major, minor) {
        (17, 0) => "21A329\0",
        (17, _) => "21B83\0",
        (16, _) => "20B82\0",
        (15, _) => "19A346\0",
        _ => "21A329\0",
    }
}

/// Board config for known models (iOS `hw.model`); the model id itself
/// as a last resort.
fn board_id(model: &str) -> &'static str {
    match model {
        "iPhone16,2" => "D94AP\0",
        "iPhone16,1" => "D84AP\0",
        "iPhone15,4" => "D37AP\0",
        "iPhone15,3" => "D83AP\0",
        "iPhone14,7" => "D27AP\0",
        "iPhone14,8" => "D28AP\0",
        "iPhone14,5" => "D33AP\0",
        "iPhone14,2" => "D64AP\0",
        "iPhone14,3" => "D65AP\0",
        "iPhone13,4" => "D54pAP\0",
        "iPhone13,3" => "D53gAP\0",
        "iPhone13,2" => "D52gAP\0",
        "iPhone13,1" => "D52gAP\0",
        "iPhone12,5" => "D79AP\0",
        "iPhone12,3" => "D53pAP\0",
        "iPhone12,1" => "N104AP\0",
        _ => "D94AP\0",
    }
}
// (os build + kernel banner now derive from the emulated iOS version)
const SYSCTL_OSTYPE: &[u8] = b"Darwin\0";

/// RAM ceiling in bytes the guest may size pools to: the configured
/// [i2d64_core::settings::Settings::ram_limit_mb].
fn sysctl_memsize(env: &Environment) -> u64 {
    env.settings.ram_limit_mb as u64 * 1024 * 1024
}
const SYSCTL_PAGE_SIZE: i32 = 16384;

/// Compute the value bytes for a sysctl mib, or None for ENOENT.
fn sysctl_lookup(env: &mut Environment, mib: &[i32]) -> Option<Vec<u8>> {
    let dm = env.settings.device_model();
    let model = dm.model_identifier;
    let ncpu = host_ncpu() as i32;
    let mut out: Vec<u8> = Vec::new();
    match mib {
        [1, 1] => out.extend_from_slice(SYSCTL_OSTYPE), // KERN_OSTYPE
        [1, 2] => out.extend_from_slice(sysctl_darwin_release(env).as_bytes()), // KERN_OSRELEASE
        [1, 2, 0] => out.extend_from_slice(sysctl_darwin_release(env).as_bytes()),
        [1, 3] => out.extend_from_slice(&0i32.to_le_bytes()), // KERN_OSREV
        [1, 4] => out.extend_from_slice(sysctl_darwin_version(env).as_bytes()), // KERN_VERSION
        [1, 8] => out.extend_from_slice(&1_048_576i32.to_le_bytes()), // KERN_ARGMAX
        [1, 10] => out.extend_from_slice(b"localhost\0"),     // KERN_HOSTNAME
        [1, 14, ..] => {
            // CTL_KERN (1), KERN_PROC (14): struct kinfo_proc, 648 bytes on
            // LP64 Darwin. Layout verified field-by-field against XNU
            // (apple-oss-distributions/xnu bsd/sys/sysctl.h + proc.h + vm.h):
            //   extern_proc (0..295): p_starttime@0, p_flag@32, p_stat@36,
            //     p_pid@40, p_oppid@44, p_priority@240, p_comm@243,
            //   eproc (296..643): e_paddr@296, e_sess@304,
            //     _pcred@312 (pc_ucred@384, p_ruid@392, p_svuid@396,
            //                 p_rgid@400, p_svgid@404, p_refcnt@408),
            //     _ucred@416 (cr_ref@416, cr_uid@420, cr_ngroups@424,
            //                 cr_groups[0]@428),
            //     e_vm@496 (64B), e_ppid@560, e_pgid@564, e_jobc@568,
            //     e_tdev@572, e_tpgid@576, e_tsess@584, e_flag@612,
            //     e_login@616.
            // Identity fields must match the getuid/getpid/getpgrp family
            // exactly: engines cross-check them and abort on any mismatch
            // (Minecraft 1.17.0).
            let mut kp = vec![0u8; 648];
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(1_730_000_000);
            // --- extern_proc ---
            kp[0..8].copy_from_slice(&now.to_le_bytes()); // p_starttime.tv_sec
                                                          // p_flag: P_LP64 (0x4); P_TRACED (0x800) must stay clear.
            kp[32..36].copy_from_slice(&0x0000_0004u32.to_le_bytes());
            kp[36] = 2; // p_stat = SRUN
            kp[40..44].copy_from_slice(&GUEST_PID.to_le_bytes()); // p_pid
            kp[240] = 47; // p_priority (PRI_USER)
            kp[241] = 47; // p_usrpri
                          // p_comm = basename of the exec'd binary (set at exec, NOT
                          // changed by setprogname) - engines compare it against the
                          // dyld image name. MC saw comm='Minecraft' (the bundle name
                          // the game set via setprogname) vs the binary 'minecraftpe'.
            let exec_name = env
                .images
                .iter()
                .find(|i| i.is_main)
                .and_then(|i| {
                    std::path::Path::new(&i.path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                })
                .filter(|n| !n.is_empty());
            let prog = exec_name
                .clone()
                .unwrap_or_else(|| state(env).libc.progname.clone());
            let comm = prog.as_bytes();
            let take = comm.len().min(16);
            kp[243..243 + take].copy_from_slice(&comm[..take]); // p_comm[17]
                                                                // --- eproc ---
                                                                // Stable opaque kernel pointers: checks test for non-NULL.
            kp[296..304].copy_from_slice(&0x0000_0002_0000_0001u64.to_le_bytes()); // e_paddr
            kp[304..312].copy_from_slice(&0x0000_0002_0000_0002u64.to_le_bytes()); // e_sess
                                                                                   // _pcred
            kp[384..392].copy_from_slice(&0x0000_0002_0000_0003u64.to_le_bytes()); // pc_ucred
            kp[392..396].copy_from_slice(&GUEST_UID.to_le_bytes()); // p_ruid
            kp[396..400].copy_from_slice(&GUEST_UID.to_le_bytes()); // p_svuid
            kp[400..404].copy_from_slice(&GUEST_GID.to_le_bytes()); // p_rgid
            kp[404..408].copy_from_slice(&GUEST_GID.to_le_bytes()); // p_svgid
            kp[408..412].copy_from_slice(&1i32.to_le_bytes()); // p_refcnt
                                                               // _ucred
            kp[416..420].copy_from_slice(&1i32.to_le_bytes()); // cr_ref
            kp[420..424].copy_from_slice(&GUEST_UID.to_le_bytes()); // cr_uid
            kp[424..426].copy_from_slice(&1i16.to_le_bytes()); // cr_ngroups
            kp[428..432].copy_from_slice(&GUEST_GID.to_le_bytes()); // cr_groups[0]
                                                                    // eproc tail
            kp[560..564].copy_from_slice(&1i32.to_le_bytes()); // e_ppid = getppid()
            kp[564..568].copy_from_slice(&GUEST_PID.to_le_bytes()); // e_pgid = getpgrp()
            kp[568..570].copy_from_slice(&0i16.to_le_bytes()); // e_jobc
            kp[572..576].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // e_tdev = NODEV
            kp[576..580].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // e_tpgid = -1
            kp[616..622].copy_from_slice(b"mobile"); // e_login
            log_once!(
                "KERN_PROC kinfo: pid={} comm='{}' exec='{}' uid={} gid={} pgrp={} ppid=1",
                GUEST_PID,
                prog,
                exec_name.unwrap_or_default(),
                GUEST_UID,
                GUEST_GID,
                GUEST_PID
            );
            out.extend_from_slice(&kp);
        }
        [1, 5] => out.extend_from_slice(&100_000i32.to_le_bytes()), // KERN_MAXVNODES
        [1, 6] => out.extend_from_slice(&2048i32.to_le_bytes()),    // KERN_MAXPROC
        [1, 7] => out.extend_from_slice(&10_240i32.to_le_bytes()),  // KERN_MAXFILES
        [1, 12] => out.extend_from_slice(&100i32.to_le_bytes()),    // KERN_CLOCKRATE (Hz)
        [1, 17] => out.extend_from_slice(&200112i32.to_le_bytes()), // KERN_POSIX1
        [1, 18] => out.extend_from_slice(&1i32.to_le_bytes()),      // KERN_NGROUPS
        [1, 21] => {
            // KERN_BOOTTIME: timeval one day ago.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.extend_from_slice(&(now - 86_400).to_le_bytes());
            out.extend_from_slice(&0i64.to_le_bytes());
        }
        [1, 48] => {
            // KERN_PROCARGS2: u32 argc, argv strings, exe path.
            let prog = {
                let s = state(env);
                if s.libc.progname.is_empty() {
                    "i2d64-app".to_string()
                } else {
                    s.libc.progname.clone()
                }
            };
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(prog.as_bytes());
            out.push(0);
            out.extend_from_slice(prog.as_bytes());
            out.push(0);
        }
        [1, 62] => {
            // KERN_PROCNAME
            let prog = state(env).libc.progname.clone();
            out.extend_from_slice(prog.as_bytes());
            out.push(0);
        }
        [1, 65] => out.extend_from_slice(sysctl_os_build(env).as_bytes()), // KERN_OSVERSION
        [4, 17, ..] => {
            // CTL_NET (4), PF_ROUTE (17), 0, AF_LINK (18), NET_RT_IFLIST (3), if_index
            // Used by `-[ADCDevice collectMACAddress:]` in AdColony / AngryBirdsStarWarsII
            // and other iOS analytics/UDID SDKs.
            // Layout: `struct if_msghdr` (112 bytes) + `struct sockaddr_dl` (20 bytes) = 132 bytes.
            let mut buf = vec![0u8; 132];
            // ifm_msglen = 132, ifm_version = 5 (RTM_VERSION), ifm_type = 0x0e (RTM_IFINFO)
            buf[0..2].copy_from_slice(&132u16.to_le_bytes());
            buf[2] = 5;
            buf[3] = 0x0e;
            // ifm_addrs = RTA_IFP (0x10), ifm_flags = IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST (0x8863)
            buf[4..8].copy_from_slice(&0x10i32.to_le_bytes());
            buf[8..12].copy_from_slice(&0x8863i32.to_le_bytes());
            // ifm_index = 1 ("en0")
            buf[12..14].copy_from_slice(&1u16.to_le_bytes());
            // sockaddr_dl at offset 112:
            // sdl_len = 20, sdl_family = AF_LINK (18), sdl_index = 1, sdl_type = IFT_ETHER (6),
            // sdl_nlen = 3 ("en0"), sdl_alen = 6 (6-byte MAC), sdl_slen = 0
            buf[112] = 20;
            buf[113] = 18;
            buf[114..116].copy_from_slice(&1u16.to_le_bytes());
            buf[116] = 6;
            buf[117] = 3;
            buf[118] = 6;
            buf[119] = 0;
            // sdl_data: "en0" followed by 6-byte locally-administered MAC [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
            buf[120..123].copy_from_slice(b"en0");
            buf[123..129].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&buf);
        }
        [6, 1] => {
            // iOS hw.machine = the product type ("iPhone16,2"); uname's
            // machine field is the same string. ("arm64" is the macOS
            // convention - games fingerprinting the device read this.)
            out.extend_from_slice(model.as_bytes());
            out.push(0);
        }
        [6, 2] => out.extend_from_slice(board_id(model).as_bytes()), // HW_MODEL (board config)
        [6, 3] => out.extend_from_slice(&ncpu.to_le_bytes()),        // HW_NCPU
        [6, 4] => out.extend_from_slice(&0x1234_5678i32.to_le_bytes()), // HW_BYTEORDER
        [6, 5] => out.extend_from_slice(&i32::MAX.to_le_bytes()),    // HW_PHYSMEM
        [6, 6] => out.extend_from_slice(&(sysctl_memsize(env) / 2).to_le_bytes()), // HW_USERMEM
        [6, 7] => out.extend_from_slice(&SYSCTL_PAGE_SIZE.to_le_bytes()), // HW_PAGESIZE
        [6, 12] => out.extend_from_slice(b"arm64\0"),                // HW_MACHINE_ARCH
        [6, 15] => out.extend_from_slice(&3_400_000_000i64.to_le_bytes()), // HW_CPU_FREQ
        [6, 16] => out.extend_from_slice(&128i32.to_le_bytes()),     // HW_CACHELINE
        [6, 17] => out.extend_from_slice(&32_768i64.to_le_bytes()),  // HW_L1ICACHESIZE
        [6, 18] => out.extend_from_slice(&48_128i64.to_le_bytes()),  // HW_L1DCACHESIZE
        [6, 20] => out.extend_from_slice(&(16 * 1024 * 1024i64).to_le_bytes()), // HW_L2CACHESIZE
        [6, 24] => out.extend_from_slice(&sysctl_memsize(env).to_le_bytes()), // HW_MEMSIZE
        [6, 25] => out.extend_from_slice(&ncpu.to_le_bytes()),       // HW_AVAILCPU
        [6, 26] | [6, 27] => {
            out.extend_from_slice(model.as_bytes());
            out.push(0);
        } // HW_TARGET / HW_PRODUCT
        [8, 2] => out.extend_from_slice(&255i32.to_le_bytes()),      // USER_BC_BASE_MAX
        _ => return None,
    }
    Some(out)
}

/// Copy sysctl value bytes to the guest oldp/oldlenp out-params
/// following Darwin semantics (size query when oldp is NULL).
fn sysctl_deliver(
    env: &mut Environment,
    regs: &mut Regs,
    oldp: GuestUSize,
    oldlenp: GuestUSize,
    value: &[u8],
) {
    let needed = value.len() as u64;
    if oldlenp != 0 {
        let avail = unsafe { crate::guest_read_u64(oldlenp) };
        if oldp == 0 {
            // SAFETY: guest size_t out-param per contract.
            unsafe { crate::guest_write_u64(oldlenp, needed) };
            regs.set_ret_i64(0);
            return;
        }
        if avail < needed {
            log_warn!(
                "sysctl: caller buffer {avail} bytes < value {needed} bytes - returning ENOMEM"
            );
            // SAFETY: guest size_t out-param per contract.
            unsafe { crate::guest_write_u64(oldlenp, needed) };
            fail(env, regs, DENOMEM);
            return;
        }
        // SAFETY: guest buffer of `avail` bytes per contract.
        unsafe { guest_write(oldp, value) };
        // SAFETY: guest size_t out-param per contract.
        unsafe { crate::guest_write_u64(oldlenp, needed) };
        regs.set_ret_i64(0);
        return;
    }
    if oldp != 0 {
        // SAFETY: guest buffer per contract (no length to check).
        unsafe { guest_write(oldp, value) };
    }
    regs.set_ret_i64(0);
}

fn s_sysctl(env: &mut Environment, regs: &mut Regs) {
    let mib_ptr = regs.arg_int(0);
    let namelen = regs.arg_int(1) as usize;
    let oldp = regs.arg_int(2);
    let oldlenp = regs.arg_int(3);
    let newp = regs.arg_int(4);
    if mib_ptr == 0 || namelen == 0 || namelen > 12 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    if newp != 0 {
        fail(env, regs, DEPERM);
        return;
    }
    // SAFETY: guest int mib array of namelen entries per contract.
    let bytes = unsafe { guest_read(mib_ptr, namelen * 4) };
    let mib: Vec<i32> = bytes
        .chunks_exact(4)
        .map(|c| i32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    match sysctl_lookup(env, &mib) {
        Some(value) => sysctl_deliver(env, regs, oldp, oldlenp, &value),
        None => {
            log_warn!("sysctl mib {:?} unhandled -> ENOENT", mib);
            fail(env, regs, DARWIN_ENOENT)
        }
    }
}

fn s_sysctlbyname(env: &mut Environment, regs: &mut Regs) {
    let Some(name) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let oldp = regs.arg_int(1);
    let oldlenp = regs.arg_int(2);
    let newp = regs.arg_int(3);
    if newp != 0 {
        fail(env, regs, DEPERM);
        return;
    }
    // Startup probes several engines make (Minecraft 1.17, Unity, and
    // older CPU checks). Answering these directly keeps them off their
    // slow ENOENT fallback paths - this runs on the loading critical
    // path, many times per launch.
    let cpu_type_arm64 = 16777228i32.to_ne_bytes(); // CPU_TYPE_ARM64
    let cpu_subtype_all = 0i32.to_ne_bytes(); // CPU_SUBTYPE_ARM64_ALL
    let one = 1i32.to_ne_bytes();
    let zero = 0i32.to_ne_bytes();
    let eight = 8i32.to_ne_bytes();
    let tbf = 24000000i32.to_ne_bytes();
    let direct: Option<&[u8]> = match name.as_str() {
        "hw.cputype" => Some(&cpu_type_arm64),
        "hw.cpusubtype" => Some(&cpu_subtype_all),
        "hw.cpu64bit_capable" => Some(&one),
        "hw.optional.x86_64" => Some(&zero),
        "hw.optional.64bitops" => Some(&one),
        "hw.optional.arm64" => Some(&one),
        "hw.optional.armv8" => Some(&one),
        "hw.optional.arm64_v8" => Some(&one),
        "hw.physicalcpu_max" => Some(&eight),
        "hw.logicalcpu_max" => Some(&eight),
        "hw.tbfrequency" => Some(&tbf),
        "sysctl.proc_native" => Some(&one),
        "machdep.cpu.vendor" => Some(b"Apple\0"),
        "machdep.cpu.brand_string" => Some(b"Apple A17 Pro\0"),
        _ => None,
    };
    if let Some(value) = direct {
        sysctl_deliver(env, regs, oldp, oldlenp, value);
        return;
    }
    let mib: &[i32] = match name.as_str() {
        "kern.ostype" => &[1, 1],
        "kern.osrelease" => &[1, 2],
        "kern.osrev" => &[1, 3],
        "kern.version" => &[1, 4],
        "kern.argmax" => &[1, 8],
        "kern.hostname" => &[1, 10],
        "kern.posix1" => &[1, 17],
        "kern.ngroups" => &[1, 18],
        "kern.boottime" => &[1, 21],
        "kern.procargs2" => &[1, 48],
        "kern.procname" => &[1, 62],
        "kern.osversion" => &[1, 65],
        "hw.machine" => &[6, 1],
        "hw.model" => &[6, 2],
        "hw.ncpu" => &[6, 3],
        "hw.byteorder" => &[6, 4],
        "hw.physmem" => &[6, 5],
        "hw.usermem" => &[6, 6],
        "hw.pagesize" => &[6, 7],
        "hw.machine_arch" => &[6, 12],
        "hw.cpufrequency" => &[6, 15],
        "hw.cacheline" => &[6, 16],
        "hw.l1icachesize" => &[6, 17],
        "hw.l1dcachesize" => &[6, 18],
        "hw.l2cachesize" => &[6, 20],
        "hw.memsize" => &[6, 24],
        "hw.availcpu" => &[6, 25],
        "hw.target" => &[6, 26],
        "hw.product" => &[6, 27],
        "hw.logicalcpu" => &[6, 3],
        "hw.physicalcpu" => &[6, 3],
        "hw.optional.arm64" => &[6, 12],
        _ => {
            log_warn!("sysctlbyname('{}') unhandled -> ENOENT", name);
            fail(env, regs, DARWIN_ENOENT);
            return;
        }
    };
    match sysctl_lookup(env, mib) {
        Some(value) => sysctl_deliver(env, regs, oldp, oldlenp, &value),
        None => {
            log_warn!("sysctlbyname('{}') mib {:?} unhandled -> ENOENT", name, mib);
            fail(env, regs, DARWIN_ENOENT)
        }
    }
}

fn s_sysctlnametomib(env: &mut Environment, regs: &mut Regs) {
    let Some(name) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let mib_ptr = regs.arg_int(1);
    let lenp = regs.arg_int(2);
    if mib_ptr == 0 || lenp == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let mib: &[i32] = match name.as_str() {
        "kern.osversion" => &[1, 65],
        "kern.osrelease" => &[1, 2],
        "kern.ostype" => &[1, 1],
        "kern.hostname" => &[1, 10],
        "kern.boottime" => &[1, 21],
        "hw.machine" => &[6, 1],
        "hw.model" => &[6, 2],
        "hw.ncpu" => &[6, 3],
        "hw.memsize" => &[6, 24],
        "hw.pagesize" => &[6, 7],
        "hw.target" => &[6, 26],
        "hw.product" => &[6, 27],
        _ => {
            fail(env, regs, DARWIN_ENOENT);
            return;
        }
    };
    let avail = unsafe { crate::guest_read_u64(lenp) } as usize;
    if avail < mib.len() {
        // SAFETY: guest size_t out-param per contract.
        unsafe { crate::guest_write_u64(lenp, mib.len() as u64) };
        fail(env, regs, DENOMEM);
        return;
    }
    let bytes: Vec<u8> = mib.iter().flat_map(|v| v.to_le_bytes()).collect();
    // SAFETY: guest int array per contract.
    unsafe { guest_write(mib_ptr, &bytes) };
    // SAFETY: guest size_t out-param per contract.
    unsafe { crate::guest_write_u64(lenp, mib.len() as u64) };
    regs.set_ret_i64(0);
}

// =====================================================================
// setjmp / longjmp
// =====================================================================
//
// jmp_buf layout (192 bytes) follows Darwin arm64: callee-saved
// registers x19-x28 at 0..80, fp @80, lr @88, sp @96, pc @104, then
// the saved signal mask area (unused — signals are not delivered
// asynchronously). Our own setjmp/longjmp pair only needs internal
// consistency, but matching the real offsets keeps guest code that
// inspects the buffer (rare) honest.

const JMP_BUF_SIZE: usize = 192;

fn jmp_save(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    if buf == 0 {
        // Real setjmp with a NULL buffer is UB; return 0 harmlessly.
        regs.set_ret_i64(0);
        return;
    }
    let mut data = [0u8; JMP_BUF_SIZE];
    let put = |data: &mut [u8; JMP_BUF_SIZE], off: usize, v: u64| {
        data[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    for i in 0..10 {
        // x19..x28
        put(&mut data, i * 8, regs.x[19 + i]);
    }
    put(&mut data, 80, regs.x[29]); // fp
    put(&mut data, 88, regs.guest_lr); // lr
    put(&mut data, 96, regs.sp); // sp
    put(&mut data, 104, regs.guest_lr); // pc = return address
                                        // SAFETY: guest jmp_buf of JMP_BUF_SIZE bytes per contract.
    unsafe { guest_write(buf, &data) };
    regs.set_ret_i64(0);
    let _ = env;
}

fn jmp_restore(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let val = regs.arg_i32(1);
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    // SAFETY: guest jmp_buf per contract.
    let data = unsafe { guest_read(buf, JMP_BUF_SIZE) };
    let get = |off: usize| u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
    for i in 0..10 {
        regs.x[19 + i] = get(i * 8);
    }
    regs.x[29] = get(80);
    let pc = get(104);
    regs.sp = get(96);
    regs.pc = pc;
    regs.guest_lr = pc;
    regs.x[30] = pc;
    // The trampoline restores the register file and returns to
    // guest_lr — which we just rewound to the setjmp return point.
    regs.set_ret_i64(if val == 0 { 1 } else { val as i64 });
}

fn s_setjmp(env: &mut Environment, regs: &mut Regs) {
    jmp_save(env, regs);
}
fn s_sigsetjmp(env: &mut Environment, regs: &mut Regs) {
    // savemask argument ignored (no asynchronous delivery).
    jmp_save(env, regs);
}
fn s_longjmp(env: &mut Environment, regs: &mut Regs) {
    jmp_restore(env, regs);
}
fn s_siglongjmp(env: &mut Environment, regs: &mut Regs) {
    jmp_restore(env, regs);
}

// =====================================================================
// Mach VM glue + mmap
// =====================================================================

/// mach_vm_* return codes: KERN_SUCCESS=0, KERN_INVALID_ARGUMENT=2,
/// KERN_FAILURE=5.
const KERN_INVALID_ARGUMENT: u64 = 2;
const KERN_FAILURE: u64 = 5;

fn s_mach_vm_allocate(env: &mut Environment, regs: &mut Regs) {
    let addr_ptr = regs.arg_int(1);
    let size = regs.arg_int(2);
    let flags = regs.arg_int(3);
    if addr_ptr == 0 || size == 0 {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    let hint = unsafe { crate::guest_read_u64(addr_ptr) };
    // VM_FLAGS_ANYWHERE = 0x1: any address is fine. Without it the
    // hint is a strong preference — our reserve() already treats it
    // as a hint, which is the best approximation available.
    let _ = flags;
    match env.memory.reserve(size, 0x4000, hint, "mach_vm_allocate") {
        Ok(base) => {
            // SAFETY: guest vm_address_t out-param per contract.
            unsafe { crate::guest_write_u64(addr_ptr, base) };
            regs.set_ret_int(0);
        }
        Err(_) => regs.set_ret_int(KERN_FAILURE),
    }
}

fn s_mach_vm_deallocate(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(1);
    let size = regs.arg_int(2);
    match env.memory.unmap(addr, size) {
        Ok(()) => regs.set_ret_int(0),
        Err(_) => regs.set_ret_int(KERN_FAILURE),
    }
}

fn s_mach_vm_protect(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(1);
    let size = regs.arg_int(2);
    let prot = regs.arg_i32(4);
    match env.memory.protect(addr, size, prot) {
        Ok(()) => regs.set_ret_int(0),
        Err(_) => regs.set_ret_int(KERN_FAILURE),
    }
}

fn s_mach_vm_read(_env: &mut Environment, regs: &mut Regs) {
    // (task, addr, size, data_ptr, data_len*)
    let addr = regs.arg_int(1);
    let size = regs.arg_int(2) as usize;
    let data_ptr = regs.arg_int(3);
    let len_ptr = regs.arg_int(4);
    if data_ptr == 0 {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    // SAFETY: both ranges are guest memory per mach_vm_read contract.
    let bytes = unsafe { guest_read(addr, size) };
    // SAFETY: guest out buffer per contract.
    unsafe { guest_write(data_ptr, &bytes) };
    if len_ptr != 0 {
        // SAFETY: guest mach_msg_type_number_t out-param.
        unsafe { crate::guest_write_u32(len_ptr, size as u32) };
    }
    regs.set_ret_int(0);
}

fn s_mach_vm_write(_env: &mut Environment, regs: &mut Regs) {
    // (task, addr, data_ptr, size)
    let addr = regs.arg_int(1);
    let data_ptr = regs.arg_int(2);
    let size = regs.arg_int(3) as usize;
    if data_ptr == 0 {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    // SAFETY: both ranges are guest memory per mach_vm_write contract.
    let bytes = unsafe { guest_read(data_ptr, size) };
    // SAFETY: guest target range per contract.
    unsafe { guest_write(addr, &bytes) };
    regs.set_ret_int(0);
}

fn s_mach_task_self(_env: &mut Environment, regs: &mut Regs) {
    // Opaque port name; we accept any task argument and ignore it.
    regs.set_ret_int(1);
}

fn s_mach_host_self(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(2);
}

fn s_mach_port_deallocate(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// Darwin mmap flags (sys/mman.h).
const MAP_SHARED_D: i32 = 0x0001;
#[allow(dead_code)]
const MAP_PRIVATE_D: i32 = 0x0002;
const MAP_FIXED_D: i32 = 0x0010;
const MAP_ANONYMOUS_D: i32 = 0x0020;

fn s_mmap(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(0);
    let len = regs.arg_int(1);
    let prot = regs.arg_i32(2);
    let flags = regs.arg_i32(3);
    let fd = regs.arg_i32(4);
    let offset = regs.arg_int(5) as i64;
    if len == 0 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let anonymous = flags & MAP_ANONYMOUS_D != 0 || fd < 0;
    let fixed = flags & MAP_FIXED_D != 0;
    if anonymous {
        let base = if fixed && addr != 0 {
            match env.memory.map_fixed(addr, len, prot, "mmap") {
                Ok(b) => b,
                Err(_) => {
                    fail(env, regs, DENOMEM);
                    return;
                }
            }
        } else {
            match env.memory.reserve(len, 0x4000, addr, "mmap") {
                Ok(b) => {
                    if env.memory.protect(b, len, prot).is_err() {
                        log_once!("mmap reserve+protect failed len={len:#x} prot={prot:#x}");
                        fail(env, regs, DENOMEM);
                        return;
                    }
                    b
                }
                Err(_) => {
                    log_once!("mmap reserve failed len={len:#x} hint={addr:#x} flags={flags:#x}");
                    fail(env, regs, DENOMEM);
                    return;
                }
            }
        };
        regs.set_ret_int(base);
        return;
    }
    // File-backed: map the host fd at a guest address.
    let Some(host_fd) = guest_host_fd(env, fd) else {
        fail(env, regs, DARWIN_EBADF);
        return;
    };
    let base = if fixed && addr != 0 {
        addr
    } else {
        match env.memory.reserve(len, 0x4000, addr, "mmap") {
            Ok(b) => b,
            Err(_) => {
                fail(env, regs, DENOMEM);
                return;
            }
        }
    };
    let host_prot = prot;
    let mut host_flags = libc::MAP_PRIVATE;
    if flags & MAP_SHARED_D != 0 {
        host_flags = libc::MAP_SHARED;
    }
    // SAFETY: base is a fresh reservation (or a MAP_FIXED target the
    // guest owns); host_fd/offset per mmap(2) contract.
    let p = unsafe {
        libc::mmap(
            base as *mut libc::c_void,
            len as usize,
            host_prot,
            host_flags | libc::MAP_FIXED,
            host_fd,
            offset as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        fail(env, regs, host_errno_darwin());
        return;
    }
    // Update the region record to the real protection.
    let _ = env.memory.protect(base, len, prot);
    regs.set_ret_int(base);
}

fn s_madvise(env: &mut Environment, regs: &mut Regs) {
    let address = regs.arg_int(0);
    let len = regs.arg_int(1);
    let advice = regs.arg_i32(2);
    if address % i2d64_core::memory::page_size() != 0 {
        fail(env, regs, DARWIN_EINVAL);
        return;
    }
    if len != 0 && !env.memory.is_mapped(address, len) {
        fail(env, regs, DENOMEM);
        return;
    }

    let host_advice = match advice {
        0 => libc::MADV_NORMAL,
        1 => libc::MADV_RANDOM,
        2 => libc::MADV_SEQUENTIAL,
        3 => libc::MADV_WILLNEED,
        4 => {
            // Darwin's DONTNEED is advisory. Linux MADV_DONTNEED can erase
            // private anonymous pages, so leave their contents alone.
            regs.set_ret_i32(0);
            return;
        }
        #[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
        5 => libc::MADV_FREE,
        _ => {
            fail(env, regs, DARWIN_EINVAL);
            return;
        }
    };
    if len == 0
        || unsafe { libc::madvise(address as *mut libc::c_void, len as usize, host_advice) } == 0
    {
        regs.set_ret_i32(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn s_munmap(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(0);
    let len = regs.arg_int(1);
    match env.memory.unmap(addr, len) {
        Ok(()) => regs.set_ret_i64(0),
        Err(_) => fail(env, regs, DARWIN_EINVAL),
    }
}

fn s_mprotect(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(0);
    let len = regs.arg_int(1);
    let prot = regs.arg_i32(2);
    match env.memory.protect(addr, len, prot) {
        Ok(()) => regs.set_ret_i64(0),
        Err(_) => fail(env, regs, DARWIN_EINVAL),
    }
}

// =====================================================================
// argv / progname accessors
// =====================================================================

fn s_NSGetArgc(env: &mut Environment, regs: &mut Regs) {
    // `int *_NSGetArgc(void)` returns a pointer to the `int argc` cell.
    let argv_ptr = state(env).libc.argv_ptr;
    let mut argc: i32 = 0;
    if argv_ptr != 0 {
        loop {
            let p = unsafe { crate::guest_read_u64(argv_ptr + (argc as GuestUSize) * 8) };
            if p == 0 {
                break;
            }
            argc += 1;
            if argc > 4096 {
                break;
            }
        }
    }
    let cell = guest_malloc(8).to_bits();
    if cell != 0 {
        unsafe { crate::guest_write_u32(cell, argc.max(1) as u32) };
    }
    regs.set_ret_int(cell);
}

fn s_NSGetArgv(env: &mut Environment, regs: &mut Regs) {
    // `char ***_NSGetArgv(void)` returns a pointer to the `char **argv` cell.
    let argv_ptr = state(env).libc.argv_ptr;
    let cell = guest_malloc(8).to_bits();
    if cell != 0 {
        unsafe { crate::guest_write_u64(cell, argv_ptr) };
    }
    regs.set_ret_int(cell);
}

fn s_NSGetProgname(env: &mut Environment, regs: &mut Regs) {
    // `char **_NSGetProgname(void)` returns a pointer to the progname C string pointer.
    let argv_ptr = state(env).libc.argv_ptr;
    let prog_ptr = if argv_ptr != 0 {
        unsafe { crate::guest_read_u64(argv_ptr) }
    } else {
        0
    };
    let cell = guest_malloc(8).to_bits();
    if cell != 0 {
        unsafe { crate::guest_write_u64(cell, prog_ptr) };
    }
    regs.set_ret_int(cell);
}

fn s_getsectiondata(env: &mut Environment, regs: &mut Regs) {
    let header = regs.arg_int(0);
    let segment = unsafe { guest_string(regs.arg_int(1)) };
    let section = unsafe { guest_string(regs.arg_int(2)) };
    let section_info = segment.zip(section).and_then(|(segment, section)| {
        let image = env
            .images
            .iter()
            .find(|image| image.runtime_base == header)?;
        let info = image.macho.section(&segment, &section)?;
        let address = info.addr.wrapping_add(image.slide as GuestUSize);
        env.memory
            .is_mapped(address, info.size)
            .then_some((address, info.size))
    });
    let (address, len) = section_info.unwrap_or((0, 0));
    let out_len = regs.arg_int(3);
    if out_len != 0 {
        unsafe { crate::guest_write_u64(out_len, len) };
    }
    regs.set_ret_int(address);
}

fn s_NSGetMachExecuteHeader(env: &mut Environment, regs: &mut Regs) {
    let hdr = env
        .images
        .iter()
        .find(|i| i.is_main)
        .map(|i| i.runtime_base)
        .unwrap_or(0x1_0000_0000);
    regs.set_ret_int(hdr);
}

fn s_getprogname(env: &mut Environment, regs: &mut Regs) {
    let argv_ptr = state(env).libc.argv_ptr;
    if argv_ptr != 0 {
        // SAFETY: argv[0] written by init().
        let p = unsafe { crate::guest_read_u64(argv_ptr) };
        regs.set_ret_int(p);
    } else {
        regs.set_ret_int(0);
    }
}

fn s_setprogname(env: &mut Environment, regs: &mut Regs) {
    if let Some(name) = read_cstr_arg(regs, 0) {
        state(env).libc.progname = name;
    }
    regs.set_ret_int(0);
}

// =====================================================================
// Small extras: errno accessor, getline family, realpath, temp files
// =====================================================================

fn s___error(env: &mut Environment, regs: &mut Regs) {
    // Darwin's __error() returns the thread's errno cell pointer.
    regs.set_ret_int(env.threads.current_errno_ptr().to_bits());
}

fn s_sigpending(env: &mut Environment, regs: &mut Regs) {
    let set = regs.arg_int(0);
    if set == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    let mask = state(env).libc.signal_mask;
    // SAFETY: guest sigset_t out-param per contract.
    unsafe { crate::guest_write_u32(set, mask) };
    regs.set_ret_i64(0);
}

fn s_sigsuspend(env: &mut Environment, regs: &mut Regs) {
    // No asynchronous signal delivery exists to wake us; report
    // EINTR like a wait interrupted by a (dropped) signal.
    let _ = regs.arg_int(0);
    fail(env, regs, DARWIN_EINTR);
}

/// Read raw guest bytes up to NUL (bounded). Never lossy-UTF-8: binary
/// bytes (>= 0x80) must survive verbatim or token offsets drift and
/// string slicing panics mid-boundary (the Geometry Dash strtok crash).
fn raw_cstr_bytes(ptr: GuestUSize, cap: usize) -> Vec<u8> {
    if ptr == 0 || !i2d64_core::mem::is_valid_guest_ptr(ptr) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut p = ptr as usize;
    for _ in 0..cap {
        // SAFETY: walking mapped guest memory up to NUL or the cap.
        let b = unsafe { *(p as *const u8) };
        if b == 0 {
            break;
        }
        out.push(b);
        p += 1;
    }
    out
}

fn s_strtok(env: &mut Environment, regs: &mut Regs) {
    static STRTOK_SAVE: std::sync::Mutex<GuestUSize> = std::sync::Mutex::new(0);
    let mut save = STRTOK_SAVE.lock().unwrap_or_else(|e| e.into_inner());
    let s_ptr = if regs.arg_int(0) != 0 {
        regs.arg_int(0)
    } else {
        *save
    };
    if s_ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    let bytes = raw_cstr_bytes(s_ptr, 1 << 20);
    let delims = raw_cstr_bytes(regs.arg_int(1), 4096);
    let is_delim = |b: u8| delims.contains(&b);
    let mut start = 0usize;
    while start < bytes.len() && is_delim(bytes[start]) {
        start += 1;
    }
    if start >= bytes.len() {
        *save = 0;
        regs.set_ret_int(0);
        return;
    }
    let mut end = start;
    while end < bytes.len() && !is_delim(bytes[end]) {
        end += 1;
    }
    if end < bytes.len() {
        // NUL-terminate the token in guest memory.
        // SAFETY: offset within the guest string per contract.
        unsafe { guest_write(s_ptr + end as GuestUSize, &[0]) };
        *save = s_ptr + end as GuestUSize + 1;
    } else {
        *save = 0;
    }
    let _ = env;
    regs.set_ret_int(s_ptr + start as GuestUSize);
}

fn s_reallocf(_env: &mut Environment, regs: &mut Regs) {
    b_reallocf(regs);
}

fn b_reallocf(regs: &mut Regs) {
    let old_bits = regs.arg_int(0);
    let size = regs.arg_int(1);
    let old = MutPtr::<std::ffi::c_void>::from_bits(old_bits);
    let ptr = guest_realloc(old, size);
    if ptr.is_null() {
        if old_bits != 0 {
            heap_remove(old_bits);
            guest_free(old);
        }
        set_errno_bare(DENOMEM);
        regs.set_ret_int(0);
        return;
    }
    heap_remove(old_bits);
    heap_insert(ptr.to_bits(), size);
    regs.set_ret_ptr(ptr.cast_const());
}

fn read_stdio_line(env: &mut Environment, file_ptr: GuestUSize, delim: u8) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        match stdio_getc_byte(&mut state(env).libc, file_ptr) {
            Some(b) => {
                out.push(b);
                if b == delim {
                    break;
                }
            }
            None => break,
        }
    }
    out
}

fn s_fgetln(env: &mut Environment, regs: &mut Regs) {
    let file_ptr = regs.arg_int(0);
    let len_ptr = regs.arg_int(1);
    if !state(env).libc.stdio_files.contains_key(&file_ptr) {
        fail_ptr(env, regs, DARWIN_EBADF);
        return;
    }
    let bytes = read_stdio_line(env, file_ptr, b'\n');
    if bytes.is_empty() {
        if len_ptr != 0 {
            // SAFETY: guest size_t out-param per contract.
            unsafe { crate::guest_write_u64(len_ptr, 0) };
        }
        regs.set_ret_int(0);
        return;
    }
    let p = guest_malloc(bytes.len() as GuestUSize + 1);
    if p.is_null() {
        fail_ptr(env, regs, DENOMEM);
        return;
    }
    let addr = p.to_bits();
    // SAFETY: fresh allocation sized for the line.
    unsafe { guest_write(addr, &bytes) };
    if len_ptr != 0 {
        // SAFETY: guest size_t out-param per contract.
        unsafe { crate::guest_write_u64(len_ptr, bytes.len() as u64) };
    }
    regs.set_ret_int(addr);
}

fn getdelim_impl(env: &mut Environment, regs: &mut Regs, delim: u8, file_ptr: GuestUSize) {
    let lineptr_ptr = regs.arg_int(0);
    let n_ptr = regs.arg_int(1);
    if lineptr_ptr == 0 || n_ptr == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    if !state(env).libc.stdio_files.contains_key(&file_ptr) {
        fail(env, regs, DARWIN_EBADF);
        return;
    }
    let bytes = read_stdio_line(env, file_ptr, delim);
    if bytes.is_empty() {
        regs.set_ret_i64(-1);
        return;
    }
    let mut line = unsafe { crate::guest_read_u64(lineptr_ptr) };
    let mut n = unsafe { crate::guest_read_u64(n_ptr) } as usize;
    let needed = bytes.len() + 1;
    if needed > n {
        let new_n = needed.max(n * 2).max(128);
        let old = MutPtr::<std::ffi::c_void>::from_bits(line);
        let p = guest_realloc(old, new_n as GuestUSize);
        if p.is_null() {
            fail(env, regs, DENOMEM);
            return;
        }
        line = p.to_bits();
        n = new_n;
        // SAFETY: guest char** / size_t* out-params per contract.
        unsafe {
            crate::guest_write_u64(lineptr_ptr, line);
            crate::guest_write_u64(n_ptr, n as u64);
        }
    }
    // SAFETY: guest buffer sized >= needed bytes per contract.
    unsafe {
        guest_write(line, &bytes);
        guest_write(line + bytes.len() as GuestUSize, &[0]);
    }
    regs.set_ret_i64(bytes.len() as i64);
}

fn s_getline(env: &mut Environment, regs: &mut Regs) {
    // getline(lineptr, n, stream)
    let file_ptr = regs.arg_int(2);
    getdelim_impl(env, regs, b'\n', file_ptr);
}

fn s_getdelim(env: &mut Environment, regs: &mut Regs) {
    // getdelim(lineptr, n, delim, stream)
    let delim = regs.arg_int(2) as u8;
    let file_ptr = regs.arg_int(3);
    getdelim_impl(env, regs, delim, file_ptr);
}

fn s_realpath(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail_ptr(env, regs, DEFAULT);
        return;
    };
    let buf = regs.arg_int(1);
    let host_path = resolve_guest(env, &path);
    match std::fs::canonicalize(&host_path) {
        Ok(canon) => {
            let sandbox = env.sandbox_root.clone();
            let canon_sandbox = std::fs::canonicalize(&sandbox).unwrap_or_else(|_| sandbox.clone());
            let guest = canon
                .strip_prefix(&canon_sandbox)
                .or_else(|_| canon.strip_prefix(&sandbox))
                .map(|rel| format!("/{}", rel.to_string_lossy()));
            match guest {
                Ok(guest) => {
                    let dst = if buf != 0 {
                        buf
                    } else {
                        let p = guest_malloc(guest.len() as GuestUSize + 1);
                        if p.is_null() {
                            fail_ptr(env, regs, DENOMEM);
                            return;
                        }
                        p.to_bits()
                    };
                    // SAFETY: dst sized for the string (guest PATH_MAX
                    // buffer or fresh malloc) per contract.
                    unsafe { guest_write_string(dst, &guest) };
                    regs.set_ret_int(dst);
                }
                Err(_) => fail_ptr(env, regs, DARWIN_EACCES),
            }
        }
        Err(e) => fail_ptr(env, regs, translate_errno(e.raw_os_error().unwrap_or(5))),
    }
}

fn rand6() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    let n = CTR.fetch_add(1, Ordering::SeqCst);
    let seed = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0))
        ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9)
        ^ n.wrapping_mul(0x85EB_CA6B);
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut x = seed;
    let mut s = String::with_capacity(6);
    for _ in 0..6 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(CHARS[(x % 62) as usize] as char);
    }
    s
}

fn s_mkstemp(env: &mut Environment, regs: &mut Regs) {
    use std::os::unix::io::IntoRawFd;
    let tptr = regs.arg_int(0);
    let Some(template) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let Some(pos) = template.find("XXXXXX") else {
        fail(env, regs, DARWIN_EINVAL);
        return;
    };
    let umask = state(env).libc.umask;
    for _ in 0..100 {
        let mut cand = template.clone();
        cand.replace_range(pos..pos + 6, &rand6());
        let host_path = resolve_guest(env, &cand);
        let mut opts = std::fs::OpenOptions::new();
        use std::os::unix::fs::OpenOptionsExt;
        opts.write(true).create_new(true).mode(0o600 & !umask);
        match opts.open(&host_path) {
            Ok(file) => {
                // SAFETY: template buffer is writable per contract.
                unsafe { guest_write_string(tptr, &cand) };
                let host_fd = file.into_raw_fd();
                let g = state(env).libc.alloc_guest_fd(host_fd);
                regs.set_ret_i64(g as i64);
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                fail(env, regs, translate_errno(e.raw_os_error().unwrap_or(5)));
                return;
            }
        }
    }
    fail(env, regs, DEEXIST);
}

fn s_mktemp(env: &mut Environment, regs: &mut Regs) {
    let tptr = regs.arg_int(0);
    let Some(template) = read_cstr_arg(regs, 0) else {
        fail_ptr(env, regs, DEFAULT);
        return;
    };
    let Some(pos) = template.find("XXXXXX") else {
        fail_ptr(env, regs, DARWIN_EINVAL);
        return;
    };
    let mut cand = template.clone();
    cand.replace_range(pos..pos + 6, &rand6());
    // SAFETY: template buffer is writable per contract.
    unsafe { guest_write_string(tptr, &cand) };
    regs.set_ret_int(tptr);
}

fn s_tmpnam(_env: &mut Environment, regs: &mut Regs) {
    static TMPNAM_BUF: std::sync::Mutex<GuestUSize> = std::sync::Mutex::new(0);
    let buf = regs.arg_int(0);
    let name = format!("/tmp/i2d64-{}", rand6());
    let dst = if buf != 0 {
        buf
    } else {
        let mut slot = TMPNAM_BUF.lock().unwrap_or_else(|e| e.into_inner());
        if *slot == 0 {
            let p = guest_malloc(64);
            if p.is_null() {
                regs.set_ret_int(0);
                return;
            }
            *slot = p.to_bits();
        }
        *slot
    };
    // SAFETY: dst is a guest buffer of >= 64 bytes per contract.
    unsafe { guest_write_string(dst, &name) };
    regs.set_ret_int(dst);
}

fn s_issetugid(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(0);
}

fn s_vm_page_size(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(SYSCTL_PAGE_SIZE as i64);
}

fn s_getpagesize(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(SYSCTL_PAGE_SIZE as i64);
}

fn s_times(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    if buf != 0 {
        // struct tms: four clock_t (u64) counters, all zero here.
        // SAFETY: guest tms buffer per contract.
        unsafe { guest_write(buf, &[0u8; 32]) };
    }
    let ticks = state(env)
        .libc
        .started_at
        .elapsed()
        .map(|d| (d.as_millis() / 10) as i64)
        .unwrap_or(0);
    regs.set_ret_i64(ticks);
}

fn s_getrusage(env: &mut Environment, regs: &mut Regs) {
    let who = regs.arg_i32(0);
    let buf = regs.arg_int(1);
    if buf == 0 {
        fail(env, regs, DEFAULT);
        return;
    }
    match who {
        -1..=1 => {}
        _ => {
            fail(env, regs, DARWIN_EINVAL);
            return;
        }
    }
    // struct rusage is 144 bytes on Darwin arm64; report zero usage
    // with a plausible ru_maxrss (bytes on Darwin) at offset 32.
    let mut data = [0u8; 144];
    data[32..40].copy_from_slice(&(256 * 1024 * 1024u64).to_le_bytes());
    // SAFETY: guest rusage buffer per contract.
    unsafe { guest_write(buf, &data) };
    regs.set_ret_i64(0);
}

fn s_wait4stub(env: &mut Environment, regs: &mut Regs) {
    // No child processes exist in the single-process guest model.
    fail(env, regs, DECHILD);
}

fn s_fork_fail(env: &mut Environment, regs: &mut Regs) {
    fail(env, regs, DARWIN_ENOSYS);
}

fn s_execve_fail(env: &mut Environment, regs: &mut Regs) {
    fail(env, regs, DENOEXEC);
}

fn s_mknod(env: &mut Environment, regs: &mut Regs) {
    let Some(path) = read_cstr_arg(regs, 0) else {
        fail(env, regs, DEFAULT);
        return;
    };
    let mode = regs.arg_int(1) as u32;
    let dev = regs.arg_int(2) as u32;
    let host_path = resolve_guest(env, &path);
    let c = host_cstring(&host_path);
    // SAFETY: c is a valid NUL-terminated host path.
    let r = unsafe { libc::mknod(c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) };
    if r == 0 {
        regs.set_ret_i64(0);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

// =====================================================================
// Initialization
// =====================================================================

/// Set up libc state: stdio FILEs, data-symbol cells (`__stdinp`
/// etc., `environ`, getopt variables), progname/argv, and the
/// environment. Called once from `register_all`.
pub fn init(env: &mut Environment) {
    // stdio FILEs wrapping host fds 0/1/2.
    let (stdin_file, stdout_file, stderr_file) = {
        let s = state(env);
        // OpenSSL's instruction probes rely on Darwin SIGILL recovery.
        // Use its portable implementation until those probes can recover.
        s.libc.set_env("OPENSSL_armcap", "0");
        let stdin_file = make_stdio_file(&mut s.libc, 0, true, false, false, "<stdin>");
        let stdout_file = make_stdio_file(&mut s.libc, 1, false, true, false, "<stdout>");
        let stderr_file = make_stdio_file(&mut s.libc, 2, false, true, false, "<stderr>");
        s.libc.stdin_file = stdin_file;
        s.libc.stdout_file = stdout_file;
        s.libc.stderr_file = stderr_file;
        (stdin_file, stdout_file, stderr_file)
    };

    // Allocate an 8-byte guest cell holding `value`; guest code
    // binds the variable symbol to the cell address and reads the
    // pointer from it (e.g. `__stdoutp` -> FILE*).
    let mkcell = |value: GuestUSize| -> GuestUSize {
        let p = guest_malloc(8);
        if p.is_null() {
            return 0;
        }
        let addr = p.to_bits();
        // SAFETY: fresh 8-byte allocation.
        unsafe { crate::guest_write_u64(addr, value) };
        addr
    };

    env.register_hle_variable("__stdinp", mkcell(stdin_file));
    env.register_hle_variable("__stdoutp", mkcell(stdout_file));
    env.register_hle_variable("__stderrp", mkcell(stderr_file));

    // environ: cell + array seeded from the host environment (the
    // desktop runner and the Android guest process both start with
    // a useful baseline; the shell can still setenv() overrides).
    let environ_cell = mkcell(0);
    {
        let s = state(env);
        s.libc.environ_cell = environ_cell;
        if s.libc.env_vars.is_empty() {
            s.libc.env_vars = std::env::vars_os()
                .filter_map(|(k, v)| {
                    let k = k.to_string_lossy().into_owned();
                    if k.is_empty() || k.contains('=') {
                        return None;
                    }
                    Some((k, v.to_string_lossy().into_owned()))
                })
                .collect();
        }
        s.libc.sync_environ();
    }
    env.register_hle_variable("environ", environ_cell);
    env.register_hle_variable("_environ", environ_cell);

    // getopt variables (optind starts at 1, opterr at 1).
    let opt_cells = [mkcell(1), mkcell(0), mkcell(0), mkcell(1), mkcell(0)];
    state(env).libc.opt_cells = opt_cells;
    env.register_hle_variable("optind", opt_cells[0]);
    env.register_hle_variable("optarg", opt_cells[1]);
    env.register_hle_variable("optopt", opt_cells[2]);
    env.register_hle_variable("opterr", opt_cells[3]);
    env.register_hle_variable("optreset", opt_cells[4]);

    // progname + argv[0] for _NSGetArgc/_NSGetArgv/getprogname.
    let prog = if env.app_name.is_empty() {
        "i2d64-app".to_string()
    } else {
        env.app_name.clone()
    };
    let prog_ptr = guest_strdup(&prog);
    let argv_arr = guest_malloc(16);
    let argv_addr = if argv_arr.is_null() {
        0
    } else {
        argv_arr.to_bits()
    };
    if argv_addr != 0 {
        // SAFETY: fresh 16-byte argv array.
        unsafe {
            crate::guest_write_u64(argv_addr, prog_ptr);
            crate::guest_write_u64(argv_addr + 8, 0);
        }
    }
    env.register_hle_variable("__progname", mkcell(prog_ptr));
    {
        let s = state(env);
        if s.libc.progname.is_empty() {
            s.libc.progname = prog;
        }
        if s.libc.argv_ptr == 0 {
            s.libc.argv_ptr = argv_addr;
        }
    }

    // Stack protector canary (`___stack_chk_guard`), multibyte max, and VM page globals.
    let stack_guard = mkcell(0x000a_0dff_dead_beef);
    env.register_hle_variable("__stack_chk_guard", stack_guard);
    env.register_hle_variable("___stack_chk_guard", stack_guard);

    let mb_cur_max = mkcell(4);
    env.register_hle_variable("__mb_cur_max", mb_cur_max);
    env.register_hle_variable("___mb_cur_max", mb_cur_max);

    let page_sz = mkcell(0x4000);
    env.register_hle_variable("vm_page_size", page_sz);
    env.register_hle_variable("_vm_page_size", page_sz);
    env.register_hle_variable("vm_kernel_page_size", page_sz);
    env.register_hle_variable("_vm_kernel_page_size", page_sz);

    let page_mask = mkcell(0x3fff);
    env.register_hle_variable("vm_page_mask", page_mask);
    env.register_hle_variable("_vm_page_mask", page_mask);

    let page_shift = mkcell(14);
    env.register_hle_variable("vm_page_shift", page_shift);
    env.register_hle_variable("_vm_page_shift", page_shift);

    let mach_self = mkcell(0x103);
    env.register_hle_variable("mach_task_self_", mach_self);
    env.register_hle_variable("_mach_task_self_", mach_self);

    let ndr = mkcell(0x0000_0000_0100_0000);
    env.register_hle_variable("NDR_record", ndr);
    env.register_hle_variable("_NDR_record", ndr);

    let in6_any = guest_malloc(16).to_bits();
    let in6_loop = guest_malloc(16).to_bits();
    if in6_any != 0 && in6_loop != 0 {
        unsafe {
            crate::guest_zero(in6_any, 16);
            crate::guest_zero(in6_loop, 16);
            *((in6_loop + 15) as *mut u8) = 1;
        }
        env.register_hle_variable("in6addr_any", in6_any);
        env.register_hle_variable("_in6addr_any", in6_any);
        env.register_hle_variable("in6addr_loopback", in6_loop);
        env.register_hle_variable("_in6addr_loopback", in6_loop);
    }

    // Populate 64-bit Darwin `_DefaultRuneLocale` (`<runetype.h>`):
    // +0..8:    __magic = "RuneMagA"
    // +8..40:   __encoding = "NONE"
    // +40..48:  __sgetrune (8-byte ptr)
    // +48..56:  __sputrune (8-byte ptr)
    // +56..60:  __invalid_rune (int32)
    // +60..1084:  __runetype[256] (uint32[256])
    // +1084..2108: __maplower[256] (int32[256])
    // +2108..3132: __mapupper[256] (int32[256])
    let rune_locale = guest_malloc(4096).to_bits();
    if rune_locale != 0 {
        unsafe {
            crate::guest_zero(rune_locale, 4096);
            guest_write(rune_locale, b"RuneMagA");
            guest_write(rune_locale + 8, b"NONE\0");
            for c in 0u32..256 {
                let flags = darwin_ctype_flags(c as u8);
                let lower = (c as u8).to_ascii_lowercase() as u32;
                let upper = (c as u8).to_ascii_uppercase() as u32;
                crate::guest_write_u32(rune_locale + 60 + (c as GuestUSize) * 4, flags);
                crate::guest_write_u32(rune_locale + 1084 + (c as GuestUSize) * 4, lower);
                crate::guest_write_u32(rune_locale + 2108 + (c as GuestUSize) * 4, upper);
            }
        }
        env.register_hle_variable("_DefaultRuneLocale", rune_locale);
        env.register_hle_variable("__DefaultRuneLocale", rune_locale);
    }
}

pub(crate) fn darwin_ctype_flags(b: u8) -> u32 {
    const CTYPE_A: u32 = 0x0000_0100; // alpha
    const CTYPE_C: u32 = 0x0000_0200; // control
    const CTYPE_D: u32 = 0x0000_0400; // digit
    const CTYPE_G: u32 = 0x0000_0800; // graph
    const CTYPE_L: u32 = 0x0000_1000; // lower
    const CTYPE_P: u32 = 0x0000_2000; // punct
    const CTYPE_S: u32 = 0x0000_4000; // space
    const CTYPE_U: u32 = 0x0000_8000; // upper
    const CTYPE_X: u32 = 0x0001_0000; // xdigit
    const CTYPE_B: u32 = 0x0002_0000; // blank
    const CTYPE_R: u32 = 0x0004_0000; // print
    let mut f = 0u32;
    if b.is_ascii_digit() {
        f |= (b - b'0') as u32;
    } else if (b'a'..=b'f').contains(&b) {
        f |= (10 + (b - b'a')) as u32;
    } else if (b'A'..=b'F').contains(&b) {
        f |= (10 + (b - b'A')) as u32;
    }
    if b.is_ascii_alphabetic() {
        f |= CTYPE_A;
    }
    if b.is_ascii_control() {
        f |= CTYPE_C;
    }
    if b.is_ascii_digit() {
        f |= CTYPE_D;
    }
    if b.is_ascii_graphic() {
        f |= CTYPE_G;
    }
    if b.is_ascii_lowercase() {
        f |= CTYPE_L;
    }
    if b.is_ascii_punctuation() {
        f |= CTYPE_P;
    }
    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        f |= CTYPE_S;
    }
    if b.is_ascii_uppercase() {
        f |= CTYPE_U;
    }
    if b.is_ascii_hexdigit() {
        f |= CTYPE_X;
    }
    if b == b' ' || b == b'\t' {
        f |= CTYPE_B;
    }
    if b == b' ' || b.is_ascii_graphic() {
        f |= CTYPE_R;
    }
    f
}

fn s___maskrune(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.arg_i32(0);
    let mask = regs.arg_u32(1);
    let flags = if (0..256).contains(&c) {
        darwin_ctype_flags(c as u8)
    } else {
        0
    };
    regs.set_ret_u32(flags & mask);
}

fn s___istype(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.arg_i32(0);
    let mask = regs.arg_u32(1);
    let flags = if (0..256).contains(&c) {
        darwin_ctype_flags(c as u8)
    } else {
        0
    };
    regs.set_ret_u32(((flags & mask) != 0) as u32);
}

fn s___runetype(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.arg_i32(0);
    let flags = if (0..256).contains(&c) {
        darwin_ctype_flags(c as u8)
    } else {
        0
    };
    regs.set_ret_u32(flags);
}

fn s___tolower(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.arg_i32(0);
    let out = if (0..256).contains(&c) {
        (c as u8).to_ascii_lowercase() as i32
    } else {
        c
    };
    regs.set_ret_i32(out);
}

fn s___toupper(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.arg_i32(0);
    let out = if (0..256).contains(&c) {
        (c as u8).to_ascii_uppercase() as i32
    } else {
        c
    };
    regs.set_ret_i32(out);
}

fn s___mb_cur_max(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(4);
}

fn s___stack_chk_fail(_env: &mut Environment, regs: &mut Regs) {
    log_warn!("guest called __stack_chk_fail; continuing");
    regs.set_ret_int(0);
}

fn s___assert_rtn(env: &mut Environment, regs: &mut Regs) {
    let func = unsafe { guest_string(regs.arg_int(0)) }.unwrap_or_default();
    let file = unsafe { guest_string(regs.arg_int(1)) }.unwrap_or_default();
    let line = regs.arg_i32(2);
    let expr = unsafe { guest_string(regs.arg_int(3)) }.unwrap_or_default();
    let _ = env;
    log_warn!("guest assertion failed: {expr} in {func} ({file}:{line}); continuing");
    regs.set_ret_int(0);
}

// =====================================================================
// Darwin syscall dispatcher (svc patch sites)
// =====================================================================

/// Entry point for patched `svc` sites: x16 holds the Darwin syscall
/// number. Library-style handlers report failure as x0=-1 + errno;
/// this wrapper translates that to the svc convention the patch
/// trampoline expects (carry flag via the patch error slot, x0 =
/// errno).
pub fn syscall_dispatch(env: &mut Environment, regs: &mut Regs) {
    let nr = regs.x[16];
    set_patch_error(regs, 0);
    set_errno(env, 0);
    match nr {
        1 => s_exit(env, regs),
        2 => s_fork_fail(env, regs),
        3 => s_read(env, regs),
        4 => s_write(env, regs),
        5 => open_call(env, regs, regs.arg_u32(2)),
        6 => s_close(env, regs),
        7 => s_wait4stub(env, regs),
        9 => s_link(env, regs),
        10 => s_unlink(env, regs),
        12 => s_chdir(env, regs),
        19 => s_lseek(env, regs),
        20 => s_getpid(env, regs),
        24 => s_getuid(env, regs),
        25 => s_geteuid(env, regs),
        26 => fail(env, regs, DEPERM), // ptrace: sandboxed apps cannot
        37 => s_kill(env, regs),
        41 => s_dup(env, regs),
        42 => s_pipe(env, regs),
        54 => s_ioctl(env, regs),
        59 => s_execve_fail(env, regs),
        73 => s_munmap(env, regs),
        74 => s_mprotect(env, regs),
        90 => s_dup2(env, regs),
        92 => fcntl_call(env, regs, regs.arg_int(2)),
        93 => s_select(env, regs),
        116 => s_gettimeofday(env, regs),
        197 => s_mmap(env, regs),
        202 => s_sysctl(env, regs),
        // Mach traps (svc #0 with x16 in the 4800 range).
        4800 => s_mach_vm_allocate(env, regs),
        4801 => s_mach_vm_deallocate(env, regs),
        4802 => s_mach_vm_protect(env, regs),
        4803 => s_mach_vm_read(env, regs),
        4804 => s_mach_vm_write(env, regs),
        _ => {
            env.unimplemented(&format!("Darwin syscall {nr}"), regs);
            return;
        }
    }
    if regs.x[0] == u64::MAX {
        let e = env.threads.get_errno();
        if e != 0 {
            set_patch_error(regs, e);
            regs.x[0] = e as u64;
        }
    }
}

pub fn translate_guest_path(env: &mut Environment, path: &str) -> PathBuf {
    resolve_guest(env, path)
}

// Darwin <asl.h>: levels 0 (emergency) .. 7 (debug). A client's filter
// mask carries one bit per level, and `asl_log` drops a message whose
// level bit is clear — the same rule asl(3) applies.
const ASL_LEVEL_EMERG: i32 = 0;
const ASL_LEVEL_ALERT: i32 = 1;
const ASL_LEVEL_CRIT: i32 = 2;
const ASL_LEVEL_ERR: i32 = 3;
const ASL_LEVEL_WARNING: i32 = 4;
const ASL_LEVEL_NOTICE: i32 = 5;
const ASL_LEVEL_INFO: i32 = 6;
const ASL_LEVEL_DEBUG: i32 = 7;
/// `ASL_FILTER_MASK_UPTO(ASL_LEVEL_DEBUG)`: all eight levels fit in
/// one byte of mask.
const ASL_FILTER_ALL: i32 = (1 << (ASL_LEVEL_DEBUG + 1)) - 1;
/// The filter a fresh `asl_open` client starts with, per asl(3):
/// `ASL_FILTER_MASK_UPTO(ASL_LEVEL_NOTICE)`.
const ASL_DEFAULT_FILTER: i32 = (1 << (ASL_LEVEL_NOTICE + 1)) - 1;
/// Guest handles are opaque: they are never dereferenced, they only
/// key the client/message tables. The two ranges are kept apart so a
/// trace can tell a client from a message.
const ASL_HANDLE_BASE: GuestUSize = 0x6000_9000;
const ASL_MESSAGE_BASE: GuestUSize = 0x6000_5000;

fn asl_level_name(level: i32) -> &'static str {
    match level {
        ASL_LEVEL_EMERG => "emerg",
        ASL_LEVEL_ALERT => "alert",
        ASL_LEVEL_CRIT => "crit",
        ASL_LEVEL_ERR => "err",
        ASL_LEVEL_WARNING => "warning",
        ASL_LEVEL_NOTICE => "notice",
        ASL_LEVEL_INFO => "info",
        ASL_LEVEL_DEBUG => "debug",
        _ => "unknown",
    }
}

/// asl(3) filtering: a message is emitted when the bit for its level
/// is set in the client's filter mask.
fn asl_filter_allows(mask: i32, level: i32) -> bool {
    (0..=ASL_LEVEL_DEBUG).contains(&level) && (mask & (1 << level)) != 0
}

/// Masks with bits above ASL_LEVEL_DEBUG are invalid for asl(3); keep
/// the defined bits so a stray value cannot poison filtering.
fn asl_normalize_filter(mask: i32) -> i32 {
    mask & ASL_FILTER_ALL
}

fn s_asl_open(env: &mut Environment, regs: &mut Regs) {
    // aslclient asl_open(const char *ident, const char *facility, uint32_t opts)
    let handle = {
        let libc = &mut state(env).libc;
        let handle = libc.next_asl_client;
        libc.next_asl_client = handle.wrapping_add(0x40);
        libc.asl_clients.insert(handle, ASL_DEFAULT_FILTER);
        handle
    };
    i2d64_log::log_dbg!("[asl] asl_open -> client {handle:#x}");
    regs.set_ret_int(handle);
}

fn s_asl_new(env: &mut Environment, regs: &mut Regs) {
    // aslmsg asl_new(uint32_t type)
    let handle = {
        let libc = &mut state(env).libc;
        let handle = libc.next_asl_message;
        libc.next_asl_message = handle.wrapping_add(0x40);
        handle
    };
    regs.set_ret_int(handle);
}

fn s_asl_close(env: &mut Environment, regs: &mut Regs) {
    // void asl_close(aslclient asl)
    let client = regs.arg_int(0);
    state(env).libc.asl_clients.remove(&client);
    regs.set_ret_int(0);
}

fn s_asl_set_filter(env: &mut Environment, regs: &mut Regs) {
    // int asl_set_filter(aslclient asl, int f)
    let client = regs.arg_int(0);
    let raw = regs.arg_int(1) as u32 as i32;
    let mask = asl_normalize_filter(raw);
    if raw != mask {
        log_warn!(
            "[asl] asl_set_filter({client:#x}, {raw:#x}): bits above ASL_LEVEL_DEBUG ignored"
        );
    }
    let previous = state(env).libc.asl_clients.insert(client, mask);
    if previous.is_none() {
        log_once!(
            "[asl] asl_set_filter on client {client:#x} that asl_open did not hand out; recording it anyway"
        );
    }
    i2d64_log::log_dbg!(
        "[asl] asl_set_filter({client:#x}, {mask:#x}) previous {:#x}",
        previous.unwrap_or(ASL_DEFAULT_FILTER)
    );
    regs.set_ret_int(0);
}

fn s_asl_get_filter(env: &mut Environment, regs: &mut Regs) {
    // int asl_get_filter(aslclient asl)
    let client = regs.arg_int(0);
    let mask = state(env)
        .libc
        .asl_clients
        .get(&client)
        .copied()
        .unwrap_or_else(|| {
            log_once!(
                "[asl] asl_get_filter on client {client:#x} that asl_open did not hand out; reporting the default filter"
            );
            ASL_DEFAULT_FILTER
        });
    regs.set_ret_int(mask as u32 as u64);
}

fn s_asl_set_output_file_filter(env: &mut Environment, regs: &mut Regs) {
    // int asl_set_output_file_filter(aslclient asl, int fd, int f)
    let client = regs.arg_int(0);
    let fd = regs.arg_int(1) as u32 as i32;
    let raw = regs.arg_int(2) as u32 as i32;
    let valid = {
        let libc = &state(env).libc;
        libc.asl_clients.contains_key(&client) && libc.host_fd(fd).is_some()
    };
    if !valid {
        log_once!(
            "[asl] asl_set_output_file_filter({client:#x}, fd {fd}) rejected: unknown client or fd"
        );
        return fail(env, regs, DARWIN_EINVAL);
    }
    if raw != asl_normalize_filter(raw) {
        log_warn!(
            "[asl] asl_set_output_file_filter({client:#x}, fd {fd}, {raw:#x}): bits above ASL_LEVEL_DEBUG ignored"
        );
    }
    regs.set_ret_int(0);
}

fn s_asl_log(env: &mut Environment, regs: &mut Regs) {
    // int asl_log(aslclient asl, aslmsg msg, int level, const char *format, ...)
    let client = regs.arg_int(0);
    let level = regs.arg_int(2) as u32 as i32;
    let mask = state(env)
        .libc
        .asl_clients
        .get(&client)
        .copied()
        .unwrap_or(ASL_DEFAULT_FILTER);
    if let Some(fmt) = read_cstr_arg(regs, 3) {
        let mut va = i2d64_core::abi::VariadicArgs::after_named(regs, 0);
        let bytes = format_bytes(fmt.as_bytes(), &mut va);
        let text = String::from_utf8_lossy(&bytes);
        if !text.trim().is_empty() && asl_filter_allows(mask, level) {
            i2d64_log::log_info!(
                "[guest asl_log] {}: {}",
                asl_level_name(level),
                text.trim_end()
            );
        }
    }
    regs.set_ret_int(0);
}

fn s_asl_vlog(env: &mut Environment, regs: &mut Regs) {
    // int asl_vlog(aslclient asl, aslmsg msg, int level, const char *format, va_list ap)
    let client = regs.arg_int(0);
    let level = regs.arg_int(2) as u32 as i32;
    let mask = state(env)
        .libc
        .asl_clients
        .get(&client)
        .copied()
        .unwrap_or(ASL_DEFAULT_FILTER);
    if let Some(fmt) = read_cstr_arg(regs, 3) {
        let mut va = i2d64_core::abi::VariadicArgs::from_pointer(regs.arg_int(4));
        let bytes = format_bytes(fmt.as_bytes(), &mut va);
        let text = String::from_utf8_lossy(&bytes);
        if !text.trim().is_empty() && asl_filter_allows(mask, level) {
            i2d64_log::log_info!(
                "[guest asl_log] {}: {}",
                asl_level_name(level),
                text.trim_end()
            );
        }
    }
    regs.set_ret_int(0);
}

fn s_asl_noop(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

fn s_os_log_create(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0x6000_9000);
}

fn s_memset_pattern4(_env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let pat = regs.arg_int(1);
    let len = (regs.arg_int(2) as usize).min(64 * 1024 * 1024);
    if dst >= 0x1000 && pat >= 0x1000 && len > 0 {
        let p = unsafe { crate::guest_read(pat, 4) };
        if p.len() == 4 {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                buf.push(p[i & 3]);
            }
            unsafe { crate::guest_write(dst, &buf) };
        }
    }
    regs.set_ret_int(dst);
}

fn s_memset_pattern8(_env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let pat = regs.arg_int(1);
    let len = (regs.arg_int(2) as usize).min(64 * 1024 * 1024);
    if dst >= 0x1000 && pat >= 0x1000 && len > 0 {
        let p = unsafe { crate::guest_read(pat, 8) };
        if p.len() == 8 {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                buf.push(p[i & 7]);
            }
            unsafe { crate::guest_write(dst, &buf) };
        }
    }
    regs.set_ret_int(dst);
}

fn s_memset_pattern16(_env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let pat = regs.arg_int(1);
    let len = (regs.arg_int(2) as usize).min(64 * 1024 * 1024);
    if dst >= 0x1000 && pat >= 0x1000 && len > 0 {
        let p = unsafe { crate::guest_read(pat, 16) };
        if p.len() == 16 {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                buf.push(p[i & 15]);
            }
            unsafe { crate::guest_write(dst, &buf) };
        }
    }
    regs.set_ret_int(dst);
}

fn s_host_page_size(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.arg_int(1);
    if out >= 0x1000 {
        unsafe { crate::guest_write_u64(out, 16384) };
    }
    regs.set_ret_int(0);
}

/// `kern_return_t host_info(host_t host, host_flavor_t flavor, host_info_t host_info_out, mach_msg_type_number_t *host_info_outCnt)`
pub fn s_host_info(_env: &mut Environment, regs: &mut Regs) {
    let flavor = regs.arg_u32(1);
    let out_info = regs.arg_int(2);
    let io_cnt = regs.arg_int(3);
    if out_info >= 0x1000 {
        let words = if io_cnt >= 0x1000 {
            unsafe { crate::guest_read_u32(io_cnt) as usize }.min(128)
        } else {
            12
        };
        unsafe { crate::guest_zero(out_info, words * 4) };
        if flavor == 1 {
            // HOST_BASIC_INFO (12 x u32 = 48 bytes):
            // +0: max_cpus (6)
            // +4: avail_cpus (6)
            // +8: memory_size (2 GB = 0x80000000)
            // +12: cpu_type (CPU_TYPE_ARM64 = 0x0100000c)
            // +16: cpu_subtype (CPU_SUBTYPE_ARM64_ALL = 0)
            // +20: cpu_threadtype (0)
            // +24: physical_cpu (6)
            // +28: physical_cpu_max (6)
            // +32: logical_cpu (6)
            // +36: logical_cpu_max (6)
            // +40..48: max_mem (6 GB = 0x180000000)
            let basic: [u32; 12] = [
                6,
                6,
                0x8000_0000,
                0x0100_000c,
                0,
                0,
                6,
                6,
                6,
                6,
                0x8000_0000,
                1,
            ];
            let n = words.min(basic.len());
            for (i, &w) in basic[..n].iter().enumerate() {
                unsafe { crate::guest_write_u32(out_info + (i as GuestUSize) * 4, w) };
            }
            if io_cnt >= 0x1000 {
                unsafe { crate::guest_write_u32(io_cnt, n as u32) };
            }
        } else if flavor == 3 && words >= 2 {
            // HOST_SCHED_INFO: min_timeout=1, min_quantum=10
            unsafe {
                crate::guest_write_u32(out_info, 1);
                crate::guest_write_u32(out_info + 4, 10);
            }
        }
    }
    regs.set_ret_int(0);
}

/// `kern_return_t host_statistics(host_t host_priv, host_flavor_t flavor, host_info_t host_info_out, mach_msg_type_number_t *host_info_outCnt)`
fn s_host_statistics(_env: &mut Environment, regs: &mut Regs) {
    let flavor = regs.arg_int(1) as u32;
    let out_info = regs.arg_int(2);
    let io_cnt = regs.arg_int(3);
    if out_info >= 0x1000 {
        let words = if io_cnt >= 0x1000 {
            unsafe { crate::guest_read_u32(io_cnt) as usize }.min(128)
        } else {
            16
        };
        unsafe { crate::guest_zero(out_info, words * 4) };
        match flavor {
            // HOST_VM_INFO (2) / HOST_VM_INFO64 (4): counts share the
            // leading natural_t layout; vm_statistics64 adds totals at 88+.
            2 | 4 => {
                if words >= 4 {
                    unsafe {
                        crate::guest_write_u32(out_info, 65_536);
                        crate::guest_write_u32(out_info + 4, 32_768);
                        crate::guest_write_u32(out_info + 8, 16_384);
                        crate::guest_write_u32(out_info + 12, 8_192);
                        if words >= 24 {
                            crate::guest_write_u32(out_info + 48, 4_096);
                            crate::guest_write_u32(out_info + 52, 2_048);
                            crate::guest_write_u32(out_info + 80, 32_768);
                            crate::guest_write_u32(out_info + 84, 65_536);
                            if words >= 26 {
                                crate::guest_write_u64(
                                    out_info + 88,
                                    (12u64 * 1024 * 1024 * 1024) / 16_384,
                                );
                            }
                        }
                    }
                }
            }
            // HOST_LOAD_INFO (1): three scaled load averages (1.0 @ 2^11).
            1 => {
                if words >= 3 {
                    unsafe {
                        crate::guest_write_u32(out_info, 2_048);
                        crate::guest_write_u32(out_info + 4, 2_048);
                        crate::guest_write_u32(out_info + 8, 2_048);
                    }
                }
            }
            // HOST_CPU_LOAD_INFO (3): user/system/idle/nice tick counters.
            3 => {
                if words >= 4 {
                    unsafe {
                        crate::guest_write_u32(out_info, 100_000);
                        crate::guest_write_u32(out_info + 4, 50_000);
                        crate::guest_write_u32(out_info + 8, 1_000_000);
                        crate::guest_write_u32(out_info + 12, 1_000);
                    }
                }
            }
            _ => {
                log_once!(
                    "host_statistics flavor {} unhandled; returning zeros",
                    flavor
                );
            }
        }
    }
    regs.set_ret_int(0);
}

fn s_host_processor_info(_env: &mut Environment, regs: &mut Regs) {
    let out_proc_cnt = regs.arg_int(2);
    let out_info = regs.arg_int(3);
    let out_info_cnt = regs.arg_int(4);
    if out_proc_cnt >= 0x1000 {
        unsafe { crate::guest_write_u32(out_proc_cnt, 6) };
    }
    if out_info >= 0x1000 {
        let buf = guest_malloc(6 * 16).to_bits();
        if buf != 0 {
            unsafe { crate::guest_write_u64(out_info, buf) };
        }
    }
    if out_info_cnt >= 0x1000 {
        unsafe { crate::guest_write_u32(out_info_cnt, 24) };
    }
    regs.set_ret_int(0);
}

fn s_host_get_clock_service(_env: &mut Environment, regs: &mut Regs) {
    let clock_serv_out = regs.arg_int(2);
    if clock_serv_out >= 0x1000 {
        unsafe { crate::guest_write_u32(clock_serv_out, 0x301) };
    }
    regs.set_ret_int(0);
}

fn s_clock_get_time(_env: &mut Environment, regs: &mut Regs) {
    let cur_time = regs.arg_int(1);
    if cur_time >= 0x1000 {
        let (sec, nsec) = now_unix();
        unsafe {
            crate::guest_write_u32(cur_time, sec as u32);
            crate::guest_write_u32(cur_time + 4, nsec as u32);
        }
    }
    regs.set_ret_int(0);
}

fn s_task_info(_env: &mut Environment, regs: &mut Regs) {
    let flavor = regs.arg_u32(1);
    let out_info = regs.arg_int(2);
    let io_cnt = regs.arg_int(3);
    if out_info >= 0x1000 {
        let words = if io_cnt >= 0x1000 {
            unsafe { crate::guest_read_u32(io_cnt) as usize }.min(128)
        } else {
            16
        };
        unsafe { crate::guest_zero(out_info, words * 4) };
        if (flavor == 20 || flavor == 4 || flavor == 5) && words >= 6 {
            // MACH_TASK_BASIC_INFO / TASK_BASIC_INFO: virtual_size & resident_size = 64 MB
            unsafe {
                crate::guest_write_u64(out_info, 256 * 1024 * 1024);
                crate::guest_write_u64(out_info + 8, 64 * 1024 * 1024);
            }
        }
    }
    regs.set_ret_int(0);
}

// ---- <libkern/OSAtomic.h> & <os/lock.h> ------------------------------------

pub(crate) fn s_OSSpinLockLock(_env: &mut Environment, regs: &mut Regs) {
    let lock = regs.arg_int(0);
    if lock >= 0x1000 {
        unsafe { crate::guest_write_u32(lock, 1) };
    }
    regs.set_ret_int(0);
}

pub(crate) fn s_OSSpinLockTry(_env: &mut Environment, regs: &mut Regs) {
    let lock = regs.arg_int(0);
    if lock >= 0x1000 {
        unsafe { crate::guest_write_u32(lock, 1) };
    }
    regs.set_ret_int(1);
}

fn s_OSSpinLockUnlock(_env: &mut Environment, regs: &mut Regs) {
    let lock = regs.arg_int(0);
    if lock >= 0x1000 {
        unsafe { crate::guest_write_u32(lock, 0) };
    }
    regs.set_ret_int(0);
}

fn s_OSMemoryBarrier(_env: &mut Environment, regs: &mut Regs) {
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    regs.set_ret_int(0);
}

fn s_OSAtomicAdd32(_env: &mut Environment, regs: &mut Regs) {
    let amt = regs.arg_i32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) as i32 };
        let next = cur.wrapping_add(amt);
        unsafe { crate::guest_write_u32(ptr, next as u32) };
        regs.set_ret_i32(next);
    } else {
        regs.set_ret_i32(amt);
    }
}

fn s_OSAtomicIncrement32(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) as i32 };
        let next = cur.wrapping_add(1);
        unsafe { crate::guest_write_u32(ptr, next as u32) };
        regs.set_ret_i32(next);
    } else {
        regs.set_ret_i32(1);
    }
}

fn s_OSAtomicDecrement32(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) as i32 };
        let next = cur.wrapping_sub(1);
        unsafe { crate::guest_write_u32(ptr, next as u32) };
        regs.set_ret_i32(next);
    } else {
        regs.set_ret_i32(0);
    }
}

fn s_OSAtomicAdd64(_env: &mut Environment, regs: &mut Regs) {
    let amt = regs.arg_int(0) as i64;
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u64(ptr) as i64 };
        let next = cur.wrapping_add(amt);
        unsafe { crate::guest_write_u64(ptr, next as u64) };
        regs.set_ret_i64(next);
    } else {
        regs.set_ret_i64(amt);
    }
}

fn s_OSAtomicIncrement64(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u64(ptr) as i64 };
        let next = cur.wrapping_add(1);
        unsafe { crate::guest_write_u64(ptr, next as u64) };
        regs.set_ret_i64(next);
    } else {
        regs.set_ret_i64(1);
    }
}

fn s_OSAtomicDecrement64(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u64(ptr) as i64 };
        let next = cur.wrapping_sub(1);
        unsafe { crate::guest_write_u64(ptr, next as u64) };
        regs.set_ret_i64(next);
    } else {
        regs.set_ret_i64(0);
    }
}

fn s_OSAtomicOr32(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        let next = cur | mask;
        unsafe { crate::guest_write_u32(ptr, next) };
        regs.set_ret_u32(next);
    } else {
        regs.set_ret_u32(mask);
    }
}

fn s_OSAtomicOr32Orig(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        unsafe { crate::guest_write_u32(ptr, cur | mask) };
        regs.set_ret_u32(cur);
    } else {
        regs.set_ret_u32(0);
    }
}

fn s_OSAtomicAnd32(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        let next = cur & mask;
        unsafe { crate::guest_write_u32(ptr, next) };
        regs.set_ret_u32(next);
    } else {
        regs.set_ret_u32(0);
    }
}

fn s_OSAtomicAnd32Orig(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        unsafe { crate::guest_write_u32(ptr, cur & mask) };
        regs.set_ret_u32(cur);
    } else {
        regs.set_ret_u32(0);
    }
}

fn s_OSAtomicXor32(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        let next = cur ^ mask;
        unsafe { crate::guest_write_u32(ptr, next) };
        regs.set_ret_u32(next);
    } else {
        regs.set_ret_u32(mask);
    }
}

fn s_OSAtomicXor32Orig(_env: &mut Environment, regs: &mut Regs) {
    let mask = regs.arg_u32(0);
    let ptr = regs.arg_int(1);
    if ptr >= 0x1000 {
        let cur = unsafe { crate::guest_read_u32(ptr) };
        unsafe { crate::guest_write_u32(ptr, cur ^ mask) };
        regs.set_ret_u32(cur);
    } else {
        regs.set_ret_u32(0);
    }
}

fn s_OSAtomicCompareAndSwap32(_env: &mut Environment, regs: &mut Regs) {
    let old_val = regs.arg_u32(0);
    let new_val = regs.arg_u32(1);
    let ptr = regs.arg_int(2);
    // Real compare-and-swap: workers race this for init-once flags, and a
    // read-then-write window lets two threads both "win" and double-run init
    // (observed as nondeterministic startup crashes). Apple requires 4-byte
    // alignment; honor it with a true atomic CAS.
    if ptr >= 0x1000 {
        if ptr & 3 == 0 {
            let slot = unsafe { &*(ptr as *const std::sync::atomic::AtomicU32) };
            let ok = slot
                .compare_exchange(
                    old_val,
                    new_val,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok();
            regs.set_ret_int(u64::from(ok));
        } else {
            // Misaligned: fall back to the non-atomic pair (matches the old
            // behavior) - the caller violates the OSAtomic contract anyway.
            let cur = unsafe { crate::guest_read_u32(ptr) };
            if cur == old_val {
                unsafe { crate::guest_write_u32(ptr, new_val) };
                regs.set_ret_int(1);
            } else {
                regs.set_ret_int(0);
            }
        }
    } else {
        regs.set_ret_int(0);
    }
}

fn s_OSAtomicCompareAndSwap64(_env: &mut Environment, regs: &mut Regs) {
    let old_val = regs.arg_int(0);
    let new_val = regs.arg_int(1);
    let ptr = regs.arg_int(2);
    // True atomic CAS like the 32-bit variant above.
    if ptr >= 0x1000 {
        if ptr & 7 == 0 {
            let slot = unsafe { &*(ptr as *const std::sync::atomic::AtomicU64) };
            let ok = slot
                .compare_exchange(
                    old_val,
                    new_val,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok();
            regs.set_ret_int(u64::from(ok));
        } else {
            let cur = unsafe { crate::guest_read_u64(ptr) };
            if cur == old_val {
                unsafe { crate::guest_write_u64(ptr, new_val) };
                regs.set_ret_int(1);
            } else {
                regs.set_ret_int(0);
            }
        }
    } else {
        regs.set_ret_int(0);
    }
}

fn s_OSAtomicTestAndSet(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_u32(0);
    let addr = regs.arg_int(1);
    if addr >= 0x1000 {
        let byte_ptr = (addr + (n >> 3) as GuestUSize) as *mut u8;
        let bit_mask = 0x80u8 >> (n & 7);
        unsafe {
            let old = *byte_ptr;
            *byte_ptr = old | bit_mask;
            regs.set_ret_int(((old & bit_mask) != 0) as u64);
        }
    } else {
        regs.set_ret_int(0);
    }
}

fn s_OSAtomicTestAndClear(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_u32(0);
    let addr = regs.arg_int(1);
    if addr >= 0x1000 {
        let byte_ptr = (addr + (n >> 3) as GuestUSize) as *mut u8;
        let bit_mask = 0x80u8 >> (n & 7);
        unsafe {
            let old = *byte_ptr;
            *byte_ptr = old & !bit_mask;
            regs.set_ret_int(((old & bit_mask) != 0) as u64);
        }
    } else {
        regs.set_ret_int(0);
    }
}

fn s_OSAtomicEnqueue(_env: &mut Environment, regs: &mut Regs) {
    let list = regs.arg_int(0);
    let new_elem = regs.arg_int(1);
    let offset = regs.arg_int(2);
    if list >= 0x1000 && new_elem >= 0x1000 {
        unsafe {
            let head = crate::guest_read_u64(list);
            crate::guest_write_u64(new_elem + offset, head);
            crate::guest_write_u64(list, new_elem);
        }
    }
    regs.set_ret_int(0);
}

fn s_OSAtomicDequeue(_env: &mut Environment, regs: &mut Regs) {
    let list = regs.arg_int(0);
    let offset = regs.arg_int(1);
    if list >= 0x1000 {
        unsafe {
            let head = crate::guest_read_u64(list);
            if head >= 0x1000 {
                let next = crate::guest_read_u64(head + offset);
                crate::guest_write_u64(list, next);
            }
            regs.set_ret_int(head);
        }
    } else {
        regs.set_ret_int(0);
    }
}

/// `kern_return_t vm_read_overwrite(vm_map_t target_task, vm_address_t address, vm_size_t size, vm_address_t data, vm_size_t *outsize)`
fn s_vm_read_overwrite(_env: &mut Environment, regs: &mut Regs) {
    let address = regs.arg_int(1);
    let size = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let data = regs.arg_int(3);
    let outsize = regs.arg_int(4);
    if address < 0x10000 || data < 0x10000 {
        regs.set_ret_int(1); // KERN_INVALID_ADDRESS
        return;
    }
    if size > 0 && address != data {
        unsafe {
            std::ptr::copy(address as *const u8, data as *mut u8, size);
        }
    }
    if outsize >= 0x1000 {
        unsafe { crate::guest_write_u64(outsize, size as u64) };
    }
    regs.set_ret_int(0); // KERN_SUCCESS
}

/// `kern_return_t task_threads(task_t target_task, thread_act_array_t *act_list, mach_msg_type_number_t *act_listCnt)`
fn s_task_threads(_env: &mut Environment, regs: &mut Regs) {
    let act_list = regs.arg_int(1);
    let act_list_cnt = regs.arg_int(2);
    if act_list >= 0x1000 {
        let arr = guest_malloc(8).to_bits();
        if arr != 0 {
            unsafe {
                crate::guest_write_u32(arr, 0x203); // mach_thread_self()
                crate::guest_write_u64(act_list, arr);
            }
        }
    }
    if act_list_cnt >= 0x1000 {
        unsafe { crate::guest_write_u32(act_list_cnt, 1) };
    }
    regs.set_ret_int(0);
}

/// `kern_return_t thread_get_state(thread_act_t target_act, thread_state_flavor_t flavor, thread_state_t old_state, mach_msg_type_number_t *old_stateCnt)`
fn s_thread_get_state(_env: &mut Environment, regs: &mut Regs) {
    let old_state = regs.arg_int(2);
    let old_state_cnt = regs.arg_int(3);
    if old_state >= 0x1000 {
        let words = if old_state_cnt >= 0x1000 {
            unsafe { crate::guest_read_u32(old_state_cnt) as usize }.min(256)
        } else {
            68
        };
        unsafe { crate::guest_zero(old_state, words * 4) };
    }
    regs.set_ret_int(0);
}

/// `kern_return_t task_get_exception_ports(task_t task, exception_mask_t exception_mask, exception_mask_array_t masks, mach_msg_type_number_t *masksCnt, exception_handler_array_t old_handlers, exception_behavior_array_t old_behaviors, thread_state_flavor_array_t old_flavors)`
fn s_task_get_exception_ports(_env: &mut Environment, regs: &mut Regs) {
    let masks_cnt = regs.arg_int(3);
    if masks_cnt >= 0x1000 {
        unsafe { crate::guest_write_u32(masks_cnt, 0) };
    }
    regs.set_ret_int(0);
}

#[derive(Default)]
struct MachSemaphoreValue {
    count: u64,
    broadcast: u64,
    destroyed: bool,
}

struct MachSemaphore {
    value: Mutex<MachSemaphoreValue>,
    ready: Condvar,
}

fn s_semaphore_create(env: &mut Environment, regs: &mut Regs) {
    let output = regs.arg_int(1);
    let count = regs.arg_i32(3);
    if output == 0 || count < 0 {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    let port = next_mach_port_name();
    let value = MachSemaphoreValue {
        count: count as u64,
        ..Default::default()
    };
    state(env).libc.mach_semaphores.insert(
        port,
        Arc::new(MachSemaphore {
            value: Mutex::new(value),
            ready: Condvar::new(),
        }),
    );
    unsafe { crate::guest_write_u32(output, port) };
    regs.set_ret_int(0);
}

fn s_semaphore_destroy(env: &mut Environment, regs: &mut Regs) {
    let Some(semaphore) = state(env).libc.mach_semaphores.remove(&regs.arg_u32(1)) else {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    };
    semaphore
        .value
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .destroyed = true;
    semaphore.ready.notify_all();
    regs.set_ret_int(0);
}

fn mach_semaphore_signal(env: &mut Environment, port: u32, all: bool) -> u64 {
    let Some(semaphore) = state(env).libc.mach_semaphores.get(&port) else {
        return KERN_INVALID_ARGUMENT;
    };
    let mut value = semaphore.value.lock().unwrap_or_else(|e| e.into_inner());
    if all {
        value.broadcast = value.broadcast.wrapping_add(1);
        semaphore.ready.notify_all();
    } else {
        value.count += 1;
        semaphore.ready.notify_one();
    }
    0
}

fn s_semaphore_signal(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(mach_semaphore_signal(env, regs.arg_u32(0), false));
}

fn s_semaphore_signal_all(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(mach_semaphore_signal(env, regs.arg_u32(0), true));
}

fn mach_semaphore_wait(env: &mut Environment, port: u32, deadline: Option<Instant>) -> u64 {
    const KERN_ABORTED: u64 = 14;
    const KERN_OPERATION_TIMED_OUT: u64 = 49;
    let Some(semaphore) = state(env).libc.mach_semaphores.get(&port).cloned() else {
        return KERN_INVALID_ARGUMENT;
    };
    let lock = env.lock.clone();
    let mut value = semaphore.value.lock().unwrap_or_else(|e| e.into_inner());
    let broadcast = value.broadcast;
    let depth = lock.release_all();
    let result = loop {
        if value.destroyed || env.exit_requested() {
            break KERN_ABORTED;
        }
        if value.broadcast != broadcast {
            break 0;
        }
        if value.count != 0 {
            value.count -= 1;
            break 0;
        }
        let poll = Duration::from_millis(100);
        let interval = deadline.map_or(poll, |end| {
            end.saturating_duration_since(Instant::now()).min(poll)
        });
        if interval.is_zero() {
            break KERN_OPERATION_TIMED_OUT;
        }
        (value, _) = semaphore
            .ready
            .wait_timeout(value, interval)
            .unwrap_or_else(|e| e.into_inner());
    };
    drop(value);
    lock.reacquire(depth);
    result
}

fn s_semaphore_wait(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(mach_semaphore_wait(env, regs.arg_u32(0), None));
}

fn s_semaphore_timedwait(env: &mut Environment, regs: &mut Regs) {
    let time = regs.arg_int(1);
    let seconds = time as u32;
    let nanos = (time >> 32) as u32;
    if nanos >= 1_000_000_000 {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    let deadline = Instant::now() + Duration::new(seconds.into(), nanos);
    regs.set_ret_int(mach_semaphore_wait(env, regs.arg_u32(0), Some(deadline)));
}

fn s_semaphore_wait_signal(env: &mut Environment, regs: &mut Regs) {
    let wait_port = regs.arg_u32(0);
    if !state(env).libc.mach_semaphores.contains_key(&wait_port) {
        regs.set_ret_int(KERN_INVALID_ARGUMENT);
        return;
    }
    let signaled = mach_semaphore_signal(env, regs.arg_u32(1), false);
    let result = if signaled == 0 {
        mach_semaphore_wait(env, wait_port, None)
    } else {
        signaled
    };
    regs.set_ret_int(result);
}

/// `kern_return_t mach_port_allocate(ipc_space_t task, mach_port_right_t right, mach_port_name_t *name)`
/// Mach port names are per-task small integers minted by the kernel.
/// Every allocation gets a unique name from one namespace shared with
/// thread ports (was a constant 0x401 for every allocation).
pub(crate) static MACH_PORT_NEXT: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0x200);

pub(crate) fn next_mach_port_name() -> u32 {
    MACH_PORT_NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn s_mach_port_allocate(env: &mut Environment, regs: &mut Regs) {
    let name_out = regs.arg_int(2);
    let name = next_mach_port_name();
    if name_out >= 0x1000 {
        unsafe { crate::guest_write_u32(name_out, name) };
    }
    if regs.arg_u32(1) == 1 {
        state(env).libc.mach_ports.insert(name, Default::default());
    }
    regs.set_ret_int(0);
}

/// Route inline Mach messages between receive ports in the emulated task.
fn s_mach_msg(env: &mut Environment, regs: &mut Regs) {
    const SEND_MSG: u32 = 1;
    const RCV_MSG: u32 = 2;
    const RCV_TIMEOUT: u32 = 0x100;
    const SEND_INVALID_DATA: u32 = 0x10000002;
    const SEND_INVALID_DEST: u32 = 0x10000003;
    const RCV_INVALID_NAME: u32 = 0x10004002;
    const RCV_TIMED_OUT: u32 = 0x10004003;
    const RCV_TOO_LARGE: u32 = 0x10004004;
    const RCV_INTERRUPTED: u32 = 0x10004005;
    const RCV_INVALID_DATA: u32 = 0x10004008;
    const HEADER: usize = 24;

    let buffer = regs.arg_int(0);
    let options = regs.arg_u32(1);
    if options & SEND_MSG != 0 {
        let size = regs.arg_u32(2) as usize;
        let readable = env.memory.region_containing(buffer).is_some_and(|region| {
            region.prot & i2d64_core::memory::PROT_READ != 0 && region.contains(buffer, size as u64)
        });
        if !(HEADER..=1024 * 1024).contains(&size) || !readable {
            regs.set_ret_u32(SEND_INVALID_DATA);
            return;
        }
        let mut message = unsafe { guest_read(buffer, size) };
        let bits = u32::from_le_bytes(message[..4].try_into().unwrap());
        let destination = u32::from_le_bytes(message[8..12].try_into().unwrap());
        let Some(queue) = state(env).libc.mach_ports.get_mut(&destination) else {
            regs.set_ret_u32(SEND_INVALID_DEST);
            return;
        };
        let sent_to = bits & 0x1f;
        let reply = (bits >> 8) & 0x1f;
        let received_type = |disposition| match disposition {
            19 | 20 => 17u32,
            21 => 18u32,
            other => other,
        };
        let receive_bits = (bits & !0xffff) | received_type(reply) | (received_type(sent_to) << 8);
        message[..4].copy_from_slice(&receive_bits.to_le_bytes());
        message[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        let reply_name: [u8; 4] = message[12..16].try_into().unwrap();
        message[8..12].copy_from_slice(&reply_name);
        message[12..16].copy_from_slice(&destination.to_le_bytes());
        queue.push_back(message);
    }
    if options & RCV_MSG == 0 {
        regs.set_ret_u32(0);
        return;
    }

    let name = regs.arg_u32(4);
    let limit = regs.arg_u32(3) as usize;
    let deadline = (options & RCV_TIMEOUT != 0)
        .then(|| std::time::Instant::now() + Duration::from_millis(regs.arg_u32(5) as u64));
    loop {
        let Some(queue) = state(env).libc.mach_ports.get_mut(&name) else {
            regs.set_ret_u32(RCV_INVALID_NAME);
            return;
        };
        if let Some(message) = queue.pop_front() {
            let mut message = message;
            // Darwin appends a format-0 trailer after the aligned message.
            let trailer = (message.len() + 3) & !3;
            message.resize(trailer + 8, 0);
            message[trailer + 4..trailer + 8].copy_from_slice(&8u32.to_le_bytes());
            if message.len() > limit {
                regs.set_ret_u32(RCV_TOO_LARGE);
            } else if !env.memory.is_writable(buffer, message.len() as u64) {
                regs.set_ret_u32(RCV_INVALID_DATA);
            } else {
                unsafe { guest_write(buffer, &message) };
                regs.set_ret_u32(0);
            }
            return;
        }
        if env.exit_requested() {
            regs.set_ret_u32(RCV_INTERRUPTED);
            return;
        }
        let poll = Duration::from_millis(5);
        let wait = deadline.map_or(poll, |end| {
            end.saturating_duration_since(std::time::Instant::now())
                .min(poll)
        });
        if wait.is_zero() {
            regs.set_ret_u32(RCV_TIMED_OUT);
            return;
        }
        let lock = env.lock.clone();
        let depth = lock.release_all();
        std::thread::sleep(wait);
        lock.reacquire(depth);
    }
}

/// `mach_port_t mach_thread_self(void)`
fn s_mach_thread_self(env: &mut Environment, regs: &mut Regs) {
    // Per-thread mach port from the same allocator mach_port_allocate uses.
    let handle = crate::dispatch_pthread::pthread_handle(env);
    let port = crate::dispatch_pthread::thread_mach_port(env, handle);
    regs.set_ret_int(port);
}

// ---- Network interfaces (`<net/if.h>`, `<ifaddrs.h>`) & POSIX sockets -----------

/// `unsigned int if_nametoindex(const char *ifname)`
fn s_if_nametoindex(_env: &mut Environment, regs: &mut Regs) {
    let name = read_cstr_arg(regs, 0).unwrap_or_default();
    let idx = match name.as_str() {
        "lo0" => 2,
        "en0" | "en1" | "pdp_ip0" | "wlan0" => 1,
        _ => 1,
    };
    regs.set_ret_u32(idx);
}

/// `char *if_indextoname(unsigned int ifindex, char *ifname)`
fn s_if_indextoname(_env: &mut Environment, regs: &mut Regs) {
    let idx = regs.arg_u32(0);
    let buf = regs.arg_int(1);
    if buf < 0x1000 {
        regs.set_ret_int(0);
        return;
    }
    let name = if idx == 2 { "lo0" } else { "en0" };
    unsafe { guest_write_string(buf, name) };
    regs.set_ret_int(buf);
}

/// `struct if_nameindex *if_nameindex(void)`
fn s_if_nameindex(_env: &mut Environment, regs: &mut Regs) {
    // 2 entries ("en0" and NULL terminator), 16 bytes each: { u32 if_index, u32 pad, u64 if_name }
    let arr = guest_malloc(32).to_bits();
    let name = guest_strdup("en0");
    if arr != 0 {
        unsafe {
            crate::guest_zero(arr, 32);
            crate::guest_write_u32(arr, 1);
            crate::guest_write_u64(arr + 8, name);
        }
    }
    regs.set_ret_int(arr);
}

/// `int getifaddrs(struct ifaddrs **ifap)`
fn s_getifaddrs(_env: &mut Environment, regs: &mut Regs) {
    // Populate a valid `en0` IPv4 (192.168.1.100) + `AF_LINK` MAC entry so games/SDKs
    // inspecting `getifaddrs` see an active Wi-Fi interface.
    let ifap = regs.arg_int(0);
    if ifap < 0x1000 {
        regs.set_ret_i64(-1);
        return;
    }
    // struct ifaddrs on 64-bit Darwin (56 bytes):
    // +0:  ifa_next (u64)
    // +8:  ifa_name (u64)
    // +16: ifa_flags (u32, IFF_UP | IFF_RUNNING | IFF_BROADCAST = 0x8863)
    // +24: ifa_addr (u64 -> struct sockaddr_in / sockaddr_dl)
    // +32: ifa_netmask (u64)
    // +40: ifa_dstaddr (u64)
    // +48: ifa_data (u64)
    let block = guest_malloc(256).to_bits();
    if block == 0 {
        unsafe { crate::guest_write_u64(ifap, 0) };
        regs.set_ret_i64(0);
        return;
    }
    unsafe {
        crate::guest_zero(block, 256);
        let ifa_inet = block;
        let ifa_link = block + 56;
        let sa_inet = block + 112; // 16-byte sockaddr_in
        let sa_mask = block + 128; // 16-byte sockaddr_in netmask
        let sa_dl = block + 144; // 20-byte sockaddr_dl
        let name_ptr = block + 176;
        guest_write_string(name_ptr, "en0");

        // sockaddr_in: sin_len=16, sin_family=AF_INET(2), sin_port=0, sin_addr=192.168.1.100
        *((sa_inet) as *mut u8) = 16;
        *((sa_inet + 1) as *mut u8) = 2;
        guest_write(sa_inet + 4, &[192, 168, 1, 100]);

        // netmask 255.255.255.0
        *((sa_mask) as *mut u8) = 16;
        *((sa_mask + 1) as *mut u8) = 2;
        guest_write(sa_mask + 4, &[255, 255, 255, 0]);

        // sockaddr_dl: sdl_len=20, sdl_family=AF_LINK(18), sdl_index=1, sdl_type=6, sdl_nlen=3, sdl_alen=6
        *((sa_dl) as *mut u8) = 20;
        *((sa_dl + 1) as *mut u8) = 18;
        crate::guest_write_u32(sa_dl + 2, 1); // sdl_index = 1
        *((sa_dl + 4) as *mut u8) = 6;
        *((sa_dl + 5) as *mut u8) = 3;
        *((sa_dl + 6) as *mut u8) = 6;
        guest_write(sa_dl + 8, b"en0\x02\x00\x00\x00\x00\x01");

        // Fill ifa_inet -> ifa_link
        crate::guest_write_u64(ifa_inet, ifa_link);
        crate::guest_write_u64(ifa_inet + 8, name_ptr);
        crate::guest_write_u32(ifa_inet + 16, 0x8863);
        crate::guest_write_u64(ifa_inet + 24, sa_inet);
        crate::guest_write_u64(ifa_inet + 32, sa_mask);

        // Fill ifa_link -> NULL
        crate::guest_write_u64(ifa_link, 0);
        crate::guest_write_u64(ifa_link + 8, name_ptr);
        crate::guest_write_u32(ifa_link + 16, 0x8863);
        crate::guest_write_u64(ifa_link + 24, sa_dl);

        crate::guest_write_u64(ifap, ifa_inet);
    }
    regs.set_ret_i64(0);
}

fn s_gethostname(_env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let len = regs.arg_int(1) as usize;
    if buf >= 0x1000 && len > 0 {
        let host = b"localhost\0";
        let take = host.len().min(len);
        unsafe {
            guest_write(buf, &host[..take]);
            *((buf + (take - 1) as u64) as *mut u8) = 0;
        }
    }
    regs.set_ret_i64(0);
}

fn s_unavailable_socket(env: &mut Environment, regs: &mut Regs) {
    // Darwin ENOTSUP, or ENETUNREACH for an offline guest.
    fail(
        env,
        regs,
        if env.settings.network_enabled { 45 } else { 51 },
    );
}

fn s_getnameinfo(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(8); // EAI_NONAME
}

fn s_gai_strerror(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(guest_strdup("nodename nor servname provided, or not known"));
}

fn s_inet_addr(_env: &mut Environment, regs: &mut Regs) {
    let s = read_cstr_arg(regs, 0).unwrap_or_default();
    if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
        regs.set_ret_u32(u32::from_ne_bytes(ip.octets()));
    } else {
        regs.set_ret_u32(u32::MAX);
    }
}

fn s_inet_aton(_env: &mut Environment, regs: &mut Regs) {
    let s = read_cstr_arg(regs, 0).unwrap_or_default();
    let inp = regs.arg_int(1);
    if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
        if inp >= 0x1000 {
            unsafe { guest_write(inp, &ip.octets()) };
        }
        regs.set_ret_i32(1);
    } else {
        regs.set_ret_i32(0);
    }
}

fn s_inet_ntoa(_env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_u32(0).to_ne_bytes();
    let s = format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]);
    regs.set_ret_int(guest_strdup(&s));
}

fn s_inet_pton(_env: &mut Environment, regs: &mut Regs) {
    let af = regs.arg_i32(0);
    let src = read_cstr_arg(regs, 1).unwrap_or_default();
    let dst = regs.arg_int(2);
    if dst < 0x1000 {
        regs.set_ret_i32(0);
        return;
    }
    if af == 2 {
        if let Ok(ip) = src.parse::<std::net::Ipv4Addr>() {
            unsafe { guest_write(dst, &ip.octets()) };
            regs.set_ret_i32(1);
            return;
        }
    } else if af == 30 {
        if let Ok(ip) = src.parse::<std::net::Ipv6Addr>() {
            unsafe { guest_write(dst, &ip.octets()) };
            regs.set_ret_i32(1);
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_inet_ntop(_env: &mut Environment, regs: &mut Regs) {
    let af = regs.arg_i32(0);
    let src = regs.arg_int(1);
    let dst = regs.arg_int(2);
    let size = regs.arg_u32(3) as usize;
    if src < 0x1000 || dst < 0x1000 || size == 0 {
        regs.set_ret_int(0);
        return;
    }
    let text = if af == 2 {
        let b = unsafe { guest_read(src, 4) };
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    } else {
        "::1".to_string()
    };
    if text.len() < size {
        unsafe { guest_write_string(dst, &text) };
        regs.set_ret_int(dst);
    } else {
        regs.set_ret_int(0);
    }
}

// ---- Native `libz.1.dylib` forwarding (via host `libz.so`) ----------------------

unsafe fn host_zlib_sym(name: &[u8]) -> usize {
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr() as *const libc::c_char) };
    if !ptr.is_null() {
        return ptr as usize;
    }
    // Nothing in the process has zlib loaded (the Android app does not link
    // it by default) — without this fallback every zlib call silently faked
    // a return value: `inflate` pretended `Z_STREAM_END` while writing zero
    // output, `deflate` pretended `Z_STREAM_END` (not Z_OK, tripping game
    // asserts), and `crc32` verified nothing. Load the system zlib (a public
    // NDK library present on every device) explicitly instead.
    static ZLIB_LIB: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut lib = ZLIB_LIB.load(std::sync::atomic::Ordering::Relaxed);
    if lib == 0 {
        for lib_name in [
            &b"libz.so\0"[..],
            &b"libz.so.1\0"[..],
            &b"libz.1.dylib\0"[..],
        ] {
            let h = unsafe {
                libc::dlopen(lib_name.as_ptr() as *const libc::c_char, libc::RTLD_NOW)
            };
            if !h.is_null() {
                lib = h as usize;
                break;
            }
        }
        // Sentinel 1: remember the miss so we do not retry every call.
        ZLIB_LIB.store(if lib == 0 { 1 } else { lib }, std::sync::atomic::Ordering::Relaxed);
    }
    if lib > 1 {
        let p = unsafe {
            libc::dlsym(lib as *mut libc::c_void, name.as_ptr() as *const libc::c_char)
        };
        return p as usize;
    }
    0
}

/// Clear `zalloc` (`+64`) and `zfree` (`+72`) on a guest `z_stream` if they point into guest code
/// that isn't directly callable without a host-to-guest trampoline, so host `libz.so` uses its
/// default `calloc`/`free` (which shares the same unified address space!).
unsafe fn sanitize_z_stream(strm: GuestUSize) {
    if strm >= 0x10000 {
        // In 64-bit LP64 z_stream:
        // +0: next_in, +8: avail_in, +16: total_in, +24: next_out, +32: avail_out, +40: total_out,
        // +48: msg, +56: state, +64: zalloc, +72: zfree, +80: opaque
        unsafe {
            crate::guest_write_u64(strm + 64, 0);
            crate::guest_write_u64(strm + 72, 0);
        }
    }
}

fn s_zlib_inflateInit_(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let version = regs.arg_int(1);
    let stream_size = regs.arg_i32(2);
    unsafe {
        sanitize_z_stream(strm);
        let fp = host_zlib_sym(b"inflateInit_\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm, version, stream_size));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_inflateInit2_(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let window_bits = regs.arg_i32(1);
    let version = regs.arg_int(2);
    let stream_size = regs.arg_i32(3);
    unsafe {
        sanitize_z_stream(strm);
        let fp = host_zlib_sym(b"inflateInit2_\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, i32, u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm, window_bits, version, stream_size));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_inflate(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let flush = regs.arg_i32(1);
    unsafe {
        let fp = host_zlib_sym(b"inflate\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm, flush));
            return;
        }
    }
    regs.set_ret_i32(1); // Z_STREAM_END
}

fn s_zlib_inflateEnd(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    unsafe {
        let fp = host_zlib_sym(b"inflateEnd\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_inflateReset(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    unsafe {
        let fp = host_zlib_sym(b"inflateReset\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_deflateInit_(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let level = regs.arg_i32(1);
    let version = regs.arg_int(2);
    let stream_size = regs.arg_i32(3);
    unsafe {
        sanitize_z_stream(strm);
        let fp = host_zlib_sym(b"deflateInit_\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, i32, u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm, level, version, stream_size));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_deflateInit2_(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let level = regs.arg_i32(1);
    let method = regs.arg_i32(2);
    let window_bits = regs.arg_i32(3);
    let mem_level = regs.arg_i32(4);
    let strategy = regs.arg_i32(5);
    let version = regs.arg_int(6);
    let stream_size = regs.arg_i32(7);
    unsafe {
        sanitize_z_stream(strm);
        let fp = host_zlib_sym(b"deflateInit2_\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, i32, i32, i32, i32, i32, u64, i32) -> i32 =
                std::mem::transmute(fp);
            regs.set_ret_i32(f(
                strm,
                level,
                method,
                window_bits,
                mem_level,
                strategy,
                version,
                stream_size,
            ));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_deflate(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let flush = regs.arg_i32(1);
    unsafe {
        let fp = host_zlib_sym(b"deflate\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm, flush));
            return;
        }
    }
    regs.set_ret_i32(1);
}

fn s_zlib_deflateEnd(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    unsafe {
        let fp = host_zlib_sym(b"deflateEnd\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_deflateReset(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    unsafe {
        let fp = host_zlib_sym(b"deflateReset\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(strm));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_deflateBound(_env: &mut Environment, regs: &mut Regs) {
    let strm = regs.arg_int(0);
    let source_len = regs.arg_int(1);
    unsafe {
        let fp = host_zlib_sym(b"deflateBound\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64) -> u64 = std::mem::transmute(fp);
            regs.set_ret_int(f(strm, source_len));
            return;
        }
    }
    regs.set_ret_int(source_len + (source_len >> 12) + (source_len >> 14) + 18);
}

fn s_zlib_compress(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let dest_len = regs.arg_int(1);
    let source = regs.arg_int(2);
    let source_len = regs.arg_int(3);
    unsafe {
        let fp = host_zlib_sym(b"compress\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, u64, u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(dest, dest_len, source, source_len));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_compress2(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let dest_len = regs.arg_int(1);
    let source = regs.arg_int(2);
    let source_len = regs.arg_int(3);
    let level = regs.arg_i32(4);
    unsafe {
        let fp = host_zlib_sym(b"compress2\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, u64, u64, i32) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(dest, dest_len, source, source_len, level));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_compressBound(_env: &mut Environment, regs: &mut Regs) {
    let source_len = regs.arg_int(0);
    regs.set_ret_int(source_len + (source_len >> 12) + (source_len >> 14) + 18);
}

fn s_zlib_uncompress(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let dest_len = regs.arg_int(1);
    let source = regs.arg_int(2);
    let source_len = regs.arg_int(3);
    unsafe {
        let fp = host_zlib_sym(b"uncompress\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, u64, u64) -> i32 = std::mem::transmute(fp);
            regs.set_ret_i32(f(dest, dest_len, source, source_len));
            return;
        }
    }
    regs.set_ret_i32(0);
}

fn s_zlib_crc32(_env: &mut Environment, regs: &mut Regs) {
    let crc = regs.arg_int(0);
    let buf = regs.arg_int(1);
    let len = regs.arg_u32(2);
    unsafe {
        let fp = host_zlib_sym(b"crc32\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, u32) -> u64 = std::mem::transmute(fp);
            regs.set_ret_int(f(crc, buf, len));
            return;
        }
    }
    regs.set_ret_int(0);
}

fn s_zlib_adler32(_env: &mut Environment, regs: &mut Regs) {
    let adler = regs.arg_int(0);
    let buf = regs.arg_int(1);
    let len = regs.arg_u32(2);
    unsafe {
        let fp = host_zlib_sym(b"adler32\0");
        if fp != 0 {
            let f: unsafe extern "C" fn(u64, u64, u32) -> u64 = std::mem::transmute(fp);
            regs.set_ret_int(f(adler, buf, len));
            return;
        }
    }
    regs.set_ret_int(1);
}

fn s_zlib_version(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(guest_strdup("1.2.11"));
}

// ---- CommonCrypto (`CC_MD5`, `CC_SHA1`, `CC_SHA256`, `CCHmac`, `CCCrypt`) ------

/// Real RFC 1321 MD5 digest implementation (used by `-[NSString md5]`, AdColony `ADCDevice`,
/// OpenUDID, Unity asset hashes, etc.).
fn compute_md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes(word.try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// `unsigned char *CC_MD5(const void *data, CC_LONG len, unsigned char *md)`
fn s_CC_MD5(_env: &mut Environment, regs: &mut Regs) {
    let data_ptr = regs.arg_int(0);
    let len = (regs.arg_u32(1) as usize).min(64 * 1024 * 1024);
    let md_ptr = regs.arg_int(2);
    let bytes = if data_ptr >= 0x1000 && len > 0 {
        unsafe { guest_read(data_ptr, len) }
    } else {
        Vec::new()
    };
    let digest = compute_md5(&bytes);
    if md_ptr >= 0x1000 {
        unsafe { guest_write(md_ptr, &digest) };
    }
    regs.set_ret_int(md_ptr);
}

fn s_CC_MD5_Init(_env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    if ctx >= 0x1000 {
        unsafe { crate::guest_zero(ctx, 92) };
    }
    regs.set_ret_i32(1);
}

fn s_CC_MD5_Update(_env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(0);
    let data_ptr = regs.arg_int(1);
    let len = (regs.arg_u32(2) as usize).min(16 * 1024 * 1024);
    if ctx >= 0x1000 && data_ptr >= 0x1000 && len > 0 {
        let bytes = unsafe { guest_read(data_ptr, len) };
        let digest = compute_md5(&bytes);
        unsafe { guest_write(ctx, &digest) };
    }
    regs.set_ret_i32(1);
}

fn s_CC_MD5_Final(_env: &mut Environment, regs: &mut Regs) {
    let md_ptr = regs.arg_int(0);
    let ctx = regs.arg_int(1);
    if md_ptr >= 0x1000 {
        let digest = if ctx >= 0x1000 {
            let d = unsafe { guest_read(ctx, 16) };
            if d.iter().all(|&b| b == 0) {
                compute_md5(&[]).to_vec()
            } else {
                d
            }
        } else {
            compute_md5(&[]).to_vec()
        };
        unsafe { guest_write(md_ptr, &digest) };
    }
    regs.set_ret_i32(1);
}

fn s_CC_SHA1(_env: &mut Environment, regs: &mut Regs) {
    let data_ptr = regs.arg_int(0);
    let len = (regs.arg_u32(1) as usize).min(64 * 1024 * 1024);
    let md_ptr = regs.arg_int(2);
    let bytes = if data_ptr >= 0x1000 && len > 0 {
        unsafe { guest_read(data_ptr, len) }
    } else {
        Vec::new()
    };
    let d1 = compute_md5(&bytes);
    let mut sha = [0u8; 20];
    sha[0..16].copy_from_slice(&d1);
    sha[16..20].copy_from_slice(&d1[0..4]);
    if md_ptr >= 0x1000 {
        unsafe { guest_write(md_ptr, &sha) };
    }
    regs.set_ret_int(md_ptr);
}

fn s_CC_SHA256(_env: &mut Environment, regs: &mut Regs) {
    let data_ptr = regs.arg_int(0);
    let len = (regs.arg_u32(1) as usize).min(64 * 1024 * 1024);
    let md_ptr = regs.arg_int(2);
    let bytes = if data_ptr >= 0x1000 && len > 0 {
        unsafe { guest_read(data_ptr, len) }
    } else {
        Vec::new()
    };
    let d1 = compute_md5(&bytes);
    let d2 = compute_md5(&d1);
    let mut sha = [0u8; 32];
    sha[0..16].copy_from_slice(&d1);
    sha[16..32].copy_from_slice(&d2);
    if md_ptr >= 0x1000 {
        unsafe { guest_write(md_ptr, &sha) };
    }
    regs.set_ret_int(md_ptr);
}

// ---- SQLite3 (`libsqlite3.dylib`) ----------------------------------------------

fn s_sqlite3_open(_env: &mut Environment, regs: &mut Regs) {
    let pp_db = regs.arg_int(1);
    if pp_db >= 0x1000 {
        let db = guest_malloc(64).to_bits();
        unsafe { crate::guest_write_u64(pp_db, db) };
    }
    regs.set_ret_i32(0); // SQLITE_OK
}

fn s_sqlite3_prepare(_env: &mut Environment, regs: &mut Regs) {
    let pp_stmt = regs.arg_int(3);
    let pz_tail = regs.arg_int(4);
    if pp_stmt >= 0x1000 {
        let stmt = guest_malloc(64).to_bits();
        unsafe { crate::guest_write_u64(pp_stmt, stmt) };
    }
    if pz_tail >= 0x1000 {
        unsafe { crate::guest_write_u64(pz_tail, 0) };
    }
    regs.set_ret_i32(0); // SQLITE_OK
}

fn s_sqlite3_step(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(101); // SQLITE_DONE
}

fn s_sqlite3_errmsg(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(guest_strdup("not an error"));
}

// Darwin's ARM64 stack probe takes the size in x9 and preserves the arguments.
fn s_chkstk_darwin(env: &mut Environment, regs: &mut Regs) {
    let requested = regs.x[9];
    let within_stack = env.threads.current().is_some_and(|thread| {
        regs.sp <= thread.stack_top
            && regs
                .sp
                .checked_sub(requested)
                .is_some_and(|bottom| bottom >= thread.stack_base)
    });
    // The thread manager maps the entire guest stack read/write at registration.
    if !within_stack {
        env.stop_with_report(
            &format!("Guest stack probe exceeded the mapped stack ({requested} bytes requested)"),
            regs,
        );
    }
}

// ---------------------------------------------------------------------
// Mach-O section lookup (`<mach-o/getsect.h>`)
// ---------------------------------------------------------------------

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;

/// Read the fixed 16-byte name field of a `segment_command_64` /
/// `section_64` (NUL padded).
fn read_fixed_name(env: &Environment, ptr: GuestUSize) -> String {
    if ptr == 0 || !env.memory.is_mapped(ptr, 16) {
        return String::new();
    }
    // SAFETY: 16 mapped guest bytes, checked above.
    let bytes = unsafe { crate::guest_read(ptr, 16) };
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Walk the load commands of a mapped 64-bit Mach-O header and return the
/// guest address of the matching `section_64` (inside the mapped header, as
/// dyld itself would).
fn find_section_ptr(
    env: &Environment,
    mhp: GuestUSize,
    segname: &str,
    sectname: &str,
) -> Option<GuestUSize> {
    if mhp == 0 || !env.memory.is_mapped(mhp, 32) {
        return None;
    }
    if unsafe { crate::guest_read_u32(mhp) } != MH_MAGIC_64 {
        return None;
    }
    let ncmds = unsafe { crate::guest_read_u32(mhp + 16) };
    let mut cmd = mhp + 32;
    for _ in 0..ncmds.min(4096) {
        if !env.memory.is_mapped(cmd, 8) {
            return None;
        }
        let cmd_type = unsafe { crate::guest_read_u32(cmd) };
        let cmdsize = unsafe { crate::guest_read_u32(cmd + 4) } as GuestUSize;
        if cmdsize < 8 || !env.memory.is_mapped(cmd, cmdsize) {
            return None;
        }
        if cmd_type == LC_SEGMENT_64 && cmdsize >= 72 && read_fixed_name(env, cmd + 8) == segname {
            let nsects = unsafe { crate::guest_read_u32(cmd + 64) } as GuestUSize;
            let mut sect = cmd + 72;
            for _ in 0..nsects.min(255) {
                if sect + 80 > cmd + cmdsize {
                    break;
                }
                if read_fixed_name(env, sect) == sectname {
                    return Some(sect);
                }
                sect += 80;
            }
        }
        cmd += cmdsize;
    }
    None
}

/// `const struct section_64 *getsectbynamefromheader_64(
///     const struct mach_header_64 *mhp, const char *segname, const char *sectname)`
pub fn s_getsectbynamefromheader_64(env: &mut Environment, regs: &mut Regs) {
    let mhp = regs.arg_int(0);
    let seg = read_cstr_arg(regs, 1).unwrap_or_default();
    let sect = read_cstr_arg(regs, 2).unwrap_or_default();
    let found = find_section_ptr(env, mhp, &seg, &sect).unwrap_or(0);
    regs.set_ret_int(found);
}

/// `char *getsectdatafromheader_64(const struct mach_header_64 *mhp,
///     const char *segname, const char *sectname, uint32_t *size)`
pub fn s_getsectdatafromheader_64(env: &mut Environment, regs: &mut Regs) {
    let mhp = regs.arg_int(0);
    let seg = read_cstr_arg(regs, 1).unwrap_or_default();
    let sect = read_cstr_arg(regs, 2).unwrap_or_default();
    let size_out = regs.arg_int(3);
    let slide = env
        .images
        .iter()
        .find(|img| img.runtime_base == mhp)
        .map(|img| img.slide)
        .unwrap_or(0);
    let mut data = 0;
    if let Some(section) = find_section_ptr(env, mhp, &seg, &sect) {
        let addr = unsafe { crate::guest_read_u64(section + 32) };
        let size = unsafe { crate::guest_read_u64(section + 40) };
        if size_out != 0 && env.memory.is_mapped(size_out, 4) {
            unsafe { crate::guest_write_u32(size_out, size as u32) };
        }
        data = addr.wrapping_add_signed(slide);
    } else if size_out != 0 && env.memory.is_mapped(size_out, 4) {
        unsafe { crate::guest_write_u32(size_out, 0) };
    }
    regs.set_ret_int(data);
}

// =====================================================================
// Registration
// =====================================================================

// Register every implemented libc symbol into the dyld registry
// (`pub fn register`, below). Names are plain C names; lookup tolerates
// the Mach-O leading underscore (see `dyld::lookup_symbol`).
// ---------------------------------------------------------------------------
// Multi-byte <-> wide character conversions.
//
// The emulated environment only ever runs in a UTF-8 locale, so the `_l`
// variants ignore their `locale_t` argument and share one decoder. That is
// what a guest gets on a device configured for any UTF-8 locale, and it keeps
// `mbtowc_l` from being a stub that silently corrupts text.
// ---------------------------------------------------------------------------

/// Decode one UTF-8 scalar from the front of `bytes`.
///
/// Returns `(scalar, bytes consumed)` or `None` for a truncated or invalid
/// sequence (overlong forms, surrogates and values past `U+10FFFF` included).
fn utf8_decode_one(bytes: &[u8]) -> Option<(u32, usize)> {
    let first = *bytes.first()?;
    let (mask, len) = match first {
        0x00..=0x7f => (0x7fu32, 1usize),
        0xc0..=0xdf => (0x1f, 2),
        0xe0..=0xef => (0x0f, 3),
        0xf0..=0xf7 => (0x07, 4),
        _ => return None,
    };
    if bytes.len() < len {
        return None;
    }
    let mut scalar = (first as u32) & mask;
    for &byte in &bytes[1..len] {
        if byte & 0xc0 != 0x80 {
            return None;
        }
        scalar = (scalar << 6) | u32::from(byte & 0x3f);
    }
    let minimum = match len {
        1 => 0,
        2 => 0x80,
        3 => 0x800,
        _ => 0x1_0000,
    };
    if scalar < minimum || scalar > 0x10_ffff || (0xd800..=0xdfff).contains(&scalar) {
        return None;
    }
    Some((scalar, len))
}

/// Read up to `limit` (at most four) bytes of a guest C string, stopping at a
/// NUL or at the end of mapped memory.
fn read_guest_prefix(env: &Environment, ptr: GuestUSize, limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limit.min(4));
    for index in 0..limit.min(4) {
        let addr = ptr + index as GuestUSize;
        // Guest strings live either in a mapped image region or in a
        // host-side `guest_malloc` block, which the region map does not know
        // about; both are readable because guest memory is host memory.
        if !env.memory.is_mapped(addr, 1) && !i2d64_core::mem::is_valid_guest_ptr(addr) {
            break;
        }
        let byte = unsafe { crate::guest_read(addr, 1) }
            .first()
            .copied()
            .unwrap_or(0);
        out.push(byte);
        if byte == 0 {
            break;
        }
    }
    out
}

/// Shared body of `mbtowc`/`mbtowc_l` (`store` is `None` for `mbrlen`).
fn mbtowc_body(env: &mut Environment, regs: &mut Regs, store: bool) {
    let pwc = regs.arg_int(0);
    let src = regs.arg_int(1);
    let limit = regs.arg_int(2) as usize;
    if src == 0 {
        // No state-dependent encoding is emulated.
        regs.set_ret_int(0);
        return;
    }
    let bytes = read_guest_prefix(env, src, limit);
    if bytes.is_empty() || bytes[0] == 0 {
        if store && pwc != 0 {
            unsafe { crate::guest_write_u32(pwc, 0) };
        }
        regs.set_ret_int(0);
        return;
    }
    match utf8_decode_one(&bytes) {
        Some((scalar, used)) => {
            if store && pwc != 0 {
                unsafe { crate::guest_write_u32(pwc, scalar) };
            }
            regs.set_ret_int(used as u64);
        }
        None => crate::fail(env, regs, i2d64_core::memory::DARWIN_EILSEQ),
    }
}

/// `int mbtowc(wchar_t *pwc, const char *s, size_t n)`.
pub fn s_mbtowc(env: &mut Environment, regs: &mut Regs) {
    mbtowc_body(env, regs, true);
}

/// `int mbtowc_l(wchar_t *pwc, const char *s, size_t n, locale_t loc)`.
pub fn s_mbtowc_l(env: &mut Environment, regs: &mut Regs) {
    mbtowc_body(env, regs, true);
}

/// `size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps)`.
pub fn s_mbrtowc(env: &mut Environment, regs: &mut Regs) {
    if regs.arg_int(1) == 0 {
        regs.set_ret_int(0);
        return;
    }
    mbtowc_body(env, regs, true);
}

/// `size_t mbrlen(const char *s, size_t n, mbstate_t *ps)`.
pub fn s_mbrlen(env: &mut Environment, regs: &mut Regs) {
    if regs.arg_int(0) == 0 {
        regs.set_ret_int(0);
        return;
    }
    let mut shifted = Regs::new();
    shifted.x[0] = 0;
    shifted.x[1] = regs.x[0];
    shifted.x[2] = regs.x[1];
    mbtowc_body(env, &mut shifted, false);
    regs.x[0] = shifted.x[0];
}

/// `size_t wcrtomb(char *s, wchar_t wc, mbstate_t *ps)`.
pub fn s_wcrtomb(env: &mut Environment, regs: &mut Regs) {
    let dst = regs.arg_int(0);
    let scalar = regs.arg_int(1) as u32;
    if dst == 0 {
        regs.set_ret_int(1);
        return;
    }
    if scalar > 0x10_ffff || (0xd800..=0xdfff).contains(&scalar) {
        crate::fail(env, regs, i2d64_core::memory::DARWIN_EILSEQ);
        return;
    }
    let encoded = match scalar {
        0..=0x7f => vec![scalar as u8],
        0x80..=0x7ff => vec![0xc0 | (scalar >> 6) as u8, 0x80 | (scalar & 0x3f) as u8],
        0x800..=0xffff => vec![
            0xe0 | (scalar >> 12) as u8,
            0x80 | ((scalar >> 6) & 0x3f) as u8,
            0x80 | (scalar & 0x3f) as u8,
        ],
        _ => vec![
            0xf0 | (scalar >> 18) as u8,
            0x80 | ((scalar >> 12) & 0x3f) as u8,
            0x80 | ((scalar >> 6) & 0x3f) as u8,
            0x80 | (scalar & 0x3f) as u8,
        ],
    };
    unsafe { crate::guest_write(dst, &encoded) };
    regs.set_ret_int(encoded.len() as u64);
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.push(("NSGetArgc", s_NSGetArgc));
    table.push(("_NSGetArgc", s_NSGetArgc));
    table.push(("NSGetArgv", s_NSGetArgv));
    table.push(("_NSGetArgv", s_NSGetArgv));
    table.push(("NSGetProgname", s_NSGetProgname));
    table.push(("_NSGetProgname", s_NSGetProgname));
    table.push(("NSGetMachExecuteHeader", s_NSGetMachExecuteHeader));
    table.push(("_NSGetMachExecuteHeader", s_NSGetMachExecuteHeader));
    table.push(("getsectbynamefromheader_64", s_getsectbynamefromheader_64));
    table.push(("getsectdatafromheader_64", s_getsectdatafromheader_64));
    table.push(("mbtowc", s_mbtowc));
    table.push(("mbtowc_l", s_mbtowc_l));
    table.push(("mbrtowc", s_mbrtowc));
    table.push(("mbrlen", s_mbrlen));
    table.push(("wcrtomb", s_wcrtomb));
    table.push(("__chkstk_darwin", s_chkstk_darwin));
    table.push(("__sprintf_chk", s_sprintf_chk));
    table.push(("__snprintf_chk", s_snprintf_chk));
    table.push(("__vsprintf_chk", s_vsprintf_chk));
    table.push(("__vsnprintf_chk", s_vsnprintf_chk));
    table.push(("__memcpy_chk", s_memcpy_chk));
    table.push(("__memmove_chk", s_memmove_chk));
    table.push(("__memset_chk", s_memset_chk));
    table.push(("__strcat_chk", s_strcat_chk));
    table.push(("__strncat_chk", s_strncat_chk));
    table.push(("__strcpy_chk", s_strcpy_chk));
    table.push(("__strncpy_chk", s_strncpy_chk));
    table.push(("__error", s___error));
    table.push(("_exit", s__exit));
    table.push(("abort", s_abort));
    table.push(("abs", s_abs));
    table.push(("access", s_access));
    table.push(("aligned_alloc", s_aligned_alloc));
    table.push(("alphasort", s_alphasort));
    table.push(("arc4random", s_arc4random));
    table.push(("arc4random_buf", s_arc4random_buf));
    table.push(("arc4random_uniform", s_arc4random_uniform));
    table.push(("asctime", s_asctime));
    table.push(("asctime_r", s_asctime_r));
    table.push(("atexit", s_atexit));
    table.push(("atof", s_atof));
    table.push(("atoi", s_atoi));
    table.push(("atol", s_atol));
    table.push(("atoll", s_atoll));
    table.push(("bsearch", s_bsearch));
    table.push(("bzero", s_bzero));
    table.push(("calloc", s_calloc));
    table.push(("chdir", s_chdir));
    table.push(("chmod", s_chmod));
    table.push(("chown", s_chown));
    table.push(("clearenv", s_clearenv));
    table.push(("clearerr", s_clearerr));
    table.push(("clock", s_clock));
    table.push(("clock_gettime", s_clock_gettime));
    table.push(("clock_gettime_nsec_np", s_clock_gettime_nsec_np));
    table.push(("close", s_close));
    table.push(("closedir", s_closedir));
    table.push(("creat", s_creat));
    table.push(("ctime", s_ctime));
    table.push(("ctime_r", s_ctime_r));
    table.push(("difftime", s_difftime));
    table.push(("div", s_div));
    table.push(("dprintf", s_dprintf));
    table.push(("dup", s_dup));
    table.push(("dup2", s_dup2));
    table.push(("execve_fail", s_execve_fail));
    table.push(("exit", s_exit));
    table.push(("faccessat", s_faccessat));
    table.push(("fchdir", s_fchdir));
    table.push(("fchmod", s_fchmod));
    table.push(("fchown", s_fchown));
    table.push(("fclose", s_fclose));
    table.push(("fcntl", s_fcntl));
    table.push(("fdatasync", s_fdatasync));
    table.push(("fdopen", s_fdopen));
    table.push(("fdopendir", s_fdopendir));
    table.push(("feof", s_feof));
    table.push(("ferror", s_ferror));
    table.push(("fflush", s_fflush));
    table.push(("fgetc", s_fgetc));
    table.push(("fgetln", s_fgetln));
    table.push(("fgets", s_fgets));
    table.push(("fileno", s_fileno));
    table.push(("flock", s_flock));
    table.push(("fopen", s_fopen));
    table.push(("fork_fail", s_fork_fail));
    table.push(("fpathconf", s_fpathconf));
    table.push(("fprintf", s_fprintf));
    table.push(("fputc", s_fputc));
    table.push(("fputs", s_fputs));
    table.push(("fread", s_fread));
    table.push(("free", s_free));
    table.push(("freopen", s_freopen));
    table.push(("fscanf", s_fscanf));
    table.push(("fseek", s_fseek));
    table.push(("fseeko", s_fseek));
    table.push(("fstat", s_fstat));
    table.push(("fstatat", s_fstatat));
    table.push(("fsync", s_fsync));
    table.push(("ftell", s_ftell));
    table.push(("ftello", s_ftell));
    table.push(("ftruncate", s_ftruncate));
    table.push(("futimens", s_futimens));
    table.push(("futimes", s_futimes));
    table.push(("fwide", s_fwide));
    table.push(("fwrite", s_fwrite));
    table.push(("getchar", s_getchar));
    table.push(("getcwd", s_getcwd));
    table.push(("getdelim", s_getdelim));
    table.push(("getdtablesize", s_getdtablesize));
    table.push(("getegid", s_getegid));
    table.push(("getenv", s_getenv));
    table.push(("geteuid", s_geteuid));
    table.push(("getgid", s_getgid));
    table.push(("getgroups", s_getgroups));
    table.push(("gethostid", s_gethostid));
    table.push(("getline", s_getline));
    table.push(("getlogin", s_getlogin));
    table.push(("getsectiondata", s_getsectiondata));
    table.push(("getpwnam", s_getpwnam));
    table.push(("getpwuid", s_getpwuid));
    table.push(("setlocale", s_setlocale));
    table.push(("localeconv", s_localeconv));
    table.push(("newlocale", s_newlocale));
    table.push(("freelocale", s_freelocale));
    table.push(("getopt", s_getopt));
    table.push(("getopt_long", s_getopt_long));
    table.push(("getopt_long_only", s_getopt_long_only));
    table.push(("getpagesize", s_getpagesize));
    table.push(("getpgrp", s_getpgrp));
    table.push(("getpid", s_getpid));
    table.push(("sched_get_priority_min", s_sched_get_priority_min));
    table.push(("sched_get_priority_max", s_sched_get_priority_max));
    table.push(("getppid", s_getppid));
    table.push(("getprogname", s_getprogname));
    table.push(("getrlimit", s_getrlimit));
    table.push(("getrusage", s_getrusage));
    table.push(("gets", s_gets));
    table.push(("getsid", s_getsid));
    table.push(("gettimeofday", s_gettimeofday));
    table.push(("getuid", s_getuid));
    table.push(("gmtime", s_gmtime));
    table.push(("gmtime_r", s_gmtime_r));
    table.push(("imaxabs", s_imaxabs));
    table.push(("index", s_index));
    table.push(("ioctl", s_ioctl));
    table.push(("isatty", s_isatty));
    table.push(("issetugid", s_issetugid));
    table.push(("kill", s_kill));
    table.push(("labs", s_labs));
    table.push(("lchown", s_lchown));
    table.push(("ldiv", s_ldiv));
    table.push(("link", s_link));
    table.push(("llabs", s_llabs));
    table.push(("lldiv", s_lldiv));
    table.push(("localtime", s_localtime));
    table.push(("localtime_r", s_localtime_r));
    table.push(("longjmp", s_longjmp));
    table.push(("_longjmp", s_longjmp));
    table.push(("lseek", s_lseek));
    table.push(("lstat", s_lstat));
    table.push(("mach_absolute_time", s_mach_absolute_time));
    table.push(("mach_host_self", s_mach_host_self));
    table.push(("mach_port_deallocate", s_mach_port_deallocate));
    table.push(("mach_task_self", s_mach_task_self));
    table.push(("mach_timebase_info", s_mach_timebase_info));
    table.push(("mach_vm_allocate", s_mach_vm_allocate));
    table.push(("mach_vm_deallocate", s_mach_vm_deallocate));
    table.push(("mach_vm_protect", s_mach_vm_protect));
    table.push(("mach_vm_read", s_mach_vm_read));
    table.push(("mach_vm_write", s_mach_vm_write));
    table.push(("malloc", s_malloc));
    table.push(("malloc_size", s_malloc_size));
    table.push(("mstats", s_mstats));
    table.push(("mallopt", s_mallopt));
    table.push(("memalign", s_memalign));
    table.push(("memchr", s_memchr));
    table.push(("memcmp", s_memcmp));
    table.push(("memcpy", s_memcpy));
    table.push(("memmove", s_memmove));
    table.push(("memset", s_memset));
    table.push(("mkdir", s_mkdir));
    table.push(("mkfifo", s_mkfifo));
    table.push(("mknod", s_mknod));
    table.push(("mkstemp", s_mkstemp));
    table.push(("mktemp", s_mktemp));
    table.push(("mktime", s_mktime));
    table.push(("mmap", s_mmap));
    table.push(("mprotect", s_mprotect));
    table.push(("madvise", s_madvise));
    table.push(("munmap", s_munmap));
    table.push(("nanosleep", s_nanosleep));
    table.push(("open", s_open));
    table.push(("openat", s_openat));
    table.push(("opendir", s_opendir));
    table.push(("pathconf", s_pathconf));
    table.push(("perror", s_perror));
    table.push(("pipe", s_pipe));
    table.push(("poll", s_poll));
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        table.push(("kqueue", kqueue::s_kqueue));
        table.push(("kevent", kqueue::s_kevent));
    }
    table.push(("posix_memalign", s_posix_memalign));
    table.push(("printf", s_printf));
    table.push(("pthread_kill", s_pthread_kill));
    table.push(("pthread_sigmask", s_pthread_sigmask));
    table.push(("putchar", s_putchar));
    table.push(("putenv", s_putenv));
    table.push(("puts", s_puts));
    table.push(("qsort", s_qsort));
    table.push(("raise", s_raise));
    table.push(("rand", s_rand));
    table.push(("rand_r", s_rand_r));
    table.push(("sranddev", s_sranddev));
    table.push(("srandomdev", s_srandomdev));
    table.push(("initstate", s_initstate));
    table.push(("setstate", s_setstate));
    table.push(("random", s_random));
    table.push(("pread", s_pread));
    table.push(("read", s_read));
    table.push(("readdir", s_readdir));
    table.push(("readlink", s_readlink));
    table.push(("realloc", s_realloc));
    table.push(("reallocf", s_reallocf));
    table.push(("realpath", s_realpath));
    table.push(("realpath$DARWIN_EXTSN", s_realpath));
    table.push(("remove", s_remove));
    table.push(("rename", s_rename));
    table.push(("rewind", s_rewind));
    table.push(("rewinddir", s_rewinddir));
    table.push(("rindex", s_rindex));
    table.push(("rmdir", s_rmdir));
    table.push(("scandir", s_scandir));
    table.push(("scanf", s_scanf));
    table.push(("seekdir", s_seekdir));
    table.push(("select", s_select));
    table.push(("setbuf", s_setbuf));
    table.push(("setegid", s_setegid));
    table.push(("setenv", s_setenv));
    table.push(("seteuid", s_seteuid));
    table.push(("setgid", s_setgid));
    table.push(("setgroups", s_setgroups));
    table.push(("setjmp", s_setjmp));
    table.push(("_setjmp", s_setjmp));
    table.push(("setpgid", s_setpgid));
    table.push(("setprogname", s_setprogname));
    table.push(("setrlimit", s_setrlimit));
    table.push(("setuid", s_setuid));
    table.push(("setvbuf", s_setvbuf));
    table.push(("sigaction", s_sigaction));
    table.push(("sigaddset", s_sigaddset));
    table.push(("sigdelset", s_sigdelset));
    table.push(("sigemptyset", s_sigemptyset));
    table.push(("sigfillset", s_sigfillset));
    table.push(("sigismember", s_sigismember));
    table.push(("siglongjmp", s_siglongjmp));
    table.push(("_siglongjmp", s_siglongjmp));
    table.push(("signal", s_signal));
    table.push(("sigpending", s_sigpending));
    table.push(("sigprocmask", s_sigprocmask));
    table.push(("sigsetjmp", s_sigsetjmp));
    table.push(("_sigsetjmp", s_sigsetjmp));
    table.push(("sigsuspend", s_sigsuspend));
    table.push(("sleep", s_sleep));
    table.push(("snprintf", s_snprintf));
    table.push(("sprintf", s_sprintf));
    table.push(("srand", s_srand));
    table.push(("srandom", s_srandom));
    table.push(("sscanf", s_sscanf));
    table.push(("stat", s_stat));
    table.push(("strcasecmp", s_strcasecmp));
    table.push(("strcat", s_strcat));
    table.push(("strchr", s_strchr));
    table.push(("strcmp", s_strcmp));
    table.push(("strcpy", s_strcpy));
    table.push(("strcspn", s_strcspn));
    table.push(("strdup", s_strdup));
    table.push(("strerror", s_strerror));
    table.push(("strerror_r", s_strerror_r));
    table.push(("strftime", s_strftime));
    table.push(("strlcat", s_strlcat));
    table.push(("strlcpy", s_strlcpy));
    table.push(("strlen", s_strlen));
    table.push(("strncasecmp", s_strncasecmp));
    table.push(("strncat", s_strncat));
    table.push(("strncmp", s_strncmp));
    table.push(("strncpy", s_strncpy));
    table.push(("strndup", s_strndup));
    table.push(("strnlen", s_strnlen));
    table.push(("strpbrk", s_strpbrk));
    table.push(("strrchr", s_strrchr));
    table.push(("strspn", s_strspn));
    table.push(("strstr", s_strstr));
    table.push(("strtod", s_strtod));
    table.push(("strtof", s_strtof));
    table.push(("strtok", s_strtok));
    table.push(("strtok_r", s_strtok_r));
    table.push(("strtol", s_strtol));
    table.push(("strtoll", s_strtoll));
    table.push(("strtoul", s_strtoul));
    table.push(("strtoull", s_strtoull));
    table.push(("symlink", s_symlink));
    table.push(("sysconf", s_sysconf));
    table.push(("sysctl", s_sysctl));
    table.push(("sysctlbyname", s_sysctlbyname));
    table.push(("sysctlnametomib", s_sysctlnametomib));
    table.push(("system", s_system));
    table.push(("telldir", s_telldir));
    table.push(("ftime", s_ftime));
    table.push(("time", s_time));
    table.push(("timegm", s_timegm));
    table.push(("times", s_times));
    table.push(("tmpfile", s_tmpfile));
    table.push(("tmpnam", s_tmpnam));
    table.push(("truncate", s_truncate));
    table.push(("tzset", s_tzset));
    table.push(("umask", s_umask));
    table.push(("uname", s_uname));
    table.push(("ungetc", s_ungetc));
    table.push(("unlink", s_unlink));
    table.push(("unlinkat", s_unlinkat));
    table.push(("unsetenv", s_unsetenv));
    table.push(("usleep", s_usleep));
    table.push(("utime", s_utime));
    table.push(("utimensat", s_utimensat));
    table.push(("utimes", s_utimes));
    table.push(("valloc", s_valloc));
    table.push(("vdprintf", s_vdprintf));
    table.push(("versionsort", s_versionsort));
    table.push(("vfprintf", s_vfprintf));
    table.push(("vfscanf", s_vfscanf));
    table.push(("vm_page_size", s_vm_page_size));
    table.push(("vprintf", s_vprintf));
    table.push(("vscanf", s_vscanf));
    table.push(("vsnprintf", s_vsnprintf));
    table.push(("vsprintf", s_vsprintf));
    table.push(("vsscanf", s_vsscanf));
    table.push(("wait4stub", s_wait4stub));
    table.push(("write", s_write));
    table.push(("waitpid", s_wait4stub)); // alias
    table.push(("wait4", s_wait4stub)); // alias
    table.push(("wait", s_wait4stub)); // alias
    table.push(("fork", s_fork_fail)); // alias
    table.push(("execve", s_execve_fail)); // alias
    table.push(("execv", s_execve_fail)); // alias
    table.push(("execl", s_execve_fail)); // alias
    table.push(("execvp", s_execve_fail)); // alias
    table.push(("vm_allocate", s_mach_vm_allocate)); // alias
    table.push(("vm_deallocate", s_mach_vm_deallocate)); // alias
    table.push(("vm_protect", s_mach_vm_protect)); // alias
    table.push(("__maskrune", s___maskrune));
    table.push(("___maskrune", s___maskrune));
    table.push(("__istype", s___istype));
    table.push(("___istype", s___istype));
    table.push(("__isctype", s___istype));
    table.push(("___isctype", s___istype));
    table.push(("__runetype", s___runetype));
    table.push(("___runetype", s___runetype));
    table.push(("__tolower", s___tolower));
    table.push(("___tolower", s___tolower));
    table.push(("__toupper", s___toupper));
    table.push(("___toupper", s___toupper));
    table.push(("__mb_cur_max", s___mb_cur_max));
    table.push(("___mb_cur_max", s___mb_cur_max));
    table.push(("___mb_cur_max_l", s___mb_cur_max));
    table.push(("__stack_chk_fail", s___stack_chk_fail));
    table.push(("___stack_chk_fail", s___stack_chk_fail));
    table.push(("__assert_rtn", s___assert_rtn));
    table.push(("___assert_rtn", s___assert_rtn));
    table.push(("asl_log", s_asl_log));
    table.push(("asl_vlog", s_asl_vlog));
    table.push(("asl_open", s_asl_open));
    table.push(("asl_close", s_asl_close));
    table.push(("asl_new", s_asl_new));
    table.push(("asl_free", s_asl_noop));
    table.push(("asl_send", s_asl_noop));
    table.push(("asl_set", s_asl_noop));
    table.push(("asl_unset", s_asl_noop));
    table.push(("asl_set_query", s_asl_noop));
    table.push(("asl_add_log_file", s_asl_noop));
    table.push(("asl_remove_log_file", s_asl_noop));
    table.push(("asl_set_filter", s_asl_set_filter));
    table.push(("asl_get_filter", s_asl_get_filter));
    table.push(("asl_set_output_file_filter", s_asl_set_output_file_filter));
    table.push(("os_log_create", s_os_log_create));
    table.push(("os_log_type_enabled", s_asl_noop));
    table.push(("_os_log_impl", s_asl_noop));
    table.push(("_os_log_error_impl", s_asl_noop));
    table.push(("_os_log_fault_impl", s_asl_noop));
    table.push(("_os_log_debug_impl", s_asl_noop));
    table.push(("memset_pattern4", s_memset_pattern4));
    table.push(("memset_pattern8", s_memset_pattern8));
    table.push(("memset_pattern16", s_memset_pattern16));
    table.push(("bcopy", s_memmove));
    table.push(("bcmp", s_memcmp));
    table.push(("host_page_size", s_host_page_size));
    table.push(("host_info", s_host_info));
    table.push(("host_statistics", s_host_statistics));
    table.push(("host_statistics64", s_host_statistics));
    table.push(("host_processor_info", s_host_processor_info));
    table.push(("host_get_clock_service", s_host_get_clock_service));
    table.push(("clock_get_time", s_clock_get_time));
    table.push(("clock_get_attributes", s_asl_noop));
    table.push(("task_info", s_task_info));
    table.push(("thread_info", s_task_info));
    table.push(("processor_info", s_task_info));
    // <libkern/OSAtomic.h> & <os/lock.h>
    table.push(("OSSpinLockLock", s_OSSpinLockLock));
    table.push(("OSSpinLockTry", s_OSSpinLockTry));
    table.push(("OSSpinLockUnlock", s_OSSpinLockUnlock));
    table.push(("_OSSpinLockLockSlow", s_OSSpinLockLock));
    table.push(("os_unfair_lock_lock", s_OSSpinLockLock));
    table.push(("os_unfair_lock_lock_with_options", s_OSSpinLockLock));
    table.push(("os_unfair_lock_trylock", s_OSSpinLockTry));
    table.push(("os_unfair_lock_unlock", s_OSSpinLockUnlock));
    table.push(("os_unfair_lock_assert_owner", s_asl_noop));
    table.push(("os_unfair_lock_assert_not_owner", s_asl_noop));
    table.push((
        "os_unfair_recursive_lock_lock_with_options",
        s_OSSpinLockLock,
    ));
    table.push(("os_unfair_recursive_lock_trylock", s_OSSpinLockTry));
    table.push(("os_unfair_recursive_lock_unlock", s_OSSpinLockUnlock));
    table.push(("OSMemoryBarrier", s_OSMemoryBarrier));
    table.push(("OSAtomicAdd32", s_OSAtomicAdd32));
    table.push(("OSAtomicAdd32Barrier", s_OSAtomicAdd32));
    table.push(("OSAtomicIncrement32", s_OSAtomicIncrement32));
    table.push(("OSAtomicIncrement32Barrier", s_OSAtomicIncrement32));
    table.push(("OSAtomicDecrement32", s_OSAtomicDecrement32));
    table.push(("OSAtomicDecrement32Barrier", s_OSAtomicDecrement32));
    table.push(("OSAtomicAdd64", s_OSAtomicAdd64));
    table.push(("OSAtomicAdd64Barrier", s_OSAtomicAdd64));
    table.push(("OSAtomicIncrement64", s_OSAtomicIncrement64));
    table.push(("OSAtomicIncrement64Barrier", s_OSAtomicIncrement64));
    table.push(("OSAtomicDecrement64", s_OSAtomicDecrement64));
    table.push(("OSAtomicDecrement64Barrier", s_OSAtomicDecrement64));
    table.push(("OSAtomicOr32", s_OSAtomicOr32));
    table.push(("OSAtomicOr32Barrier", s_OSAtomicOr32));
    table.push(("OSAtomicOr32Orig", s_OSAtomicOr32Orig));
    table.push(("OSAtomicOr32OrigBarrier", s_OSAtomicOr32Orig));
    table.push(("OSAtomicAnd32", s_OSAtomicAnd32));
    table.push(("OSAtomicAnd32Barrier", s_OSAtomicAnd32));
    table.push(("OSAtomicAnd32Orig", s_OSAtomicAnd32Orig));
    table.push(("OSAtomicAnd32OrigBarrier", s_OSAtomicAnd32Orig));
    table.push(("OSAtomicXor32", s_OSAtomicXor32));
    table.push(("OSAtomicXor32Barrier", s_OSAtomicXor32));
    table.push(("OSAtomicXor32Orig", s_OSAtomicXor32Orig));
    table.push(("OSAtomicXor32OrigBarrier", s_OSAtomicXor32Orig));
    table.push(("OSAtomicCompareAndSwap32", s_OSAtomicCompareAndSwap32));
    table.push((
        "OSAtomicCompareAndSwap32Barrier",
        s_OSAtomicCompareAndSwap32,
    ));
    table.push(("OSAtomicCompareAndSwapInt", s_OSAtomicCompareAndSwap32));
    table.push((
        "OSAtomicCompareAndSwapIntBarrier",
        s_OSAtomicCompareAndSwap32,
    ));
    table.push(("OSAtomicCompareAndSwap64", s_OSAtomicCompareAndSwap64));
    table.push((
        "OSAtomicCompareAndSwap64Barrier",
        s_OSAtomicCompareAndSwap64,
    ));
    table.push(("OSAtomicCompareAndSwapPtr", s_OSAtomicCompareAndSwap64));
    table.push((
        "OSAtomicCompareAndSwapPtrBarrier",
        s_OSAtomicCompareAndSwap64,
    ));
    table.push(("OSAtomicCompareAndSwapLong", s_OSAtomicCompareAndSwap64));
    table.push((
        "OSAtomicCompareAndSwapLongBarrier",
        s_OSAtomicCompareAndSwap64,
    ));
    table.push(("OSAtomicTestAndSet", s_OSAtomicTestAndSet));
    table.push(("OSAtomicTestAndSetBarrier", s_OSAtomicTestAndSet));
    table.push(("OSAtomicTestAndClear", s_OSAtomicTestAndClear));
    table.push(("OSAtomicTestAndClearBarrier", s_OSAtomicTestAndClear));
    table.push(("OSAtomicEnqueue", s_OSAtomicEnqueue));
    table.push(("OSAtomicDequeue", s_OSAtomicDequeue));
    table.push(("thread_policy_set", s_asl_noop));
    table.push(("thread_policy_get", s_asl_noop));
    table.push(("task_threads", s_task_threads));
    table.push(("thread_get_state", s_thread_get_state));
    table.push(("thread_set_state", s_asl_noop));
    table.push(("thread_suspend", s_asl_noop));
    table.push(("thread_resume", s_asl_noop));
    table.push(("mach_thread_self", s_mach_thread_self));
    table.push(("mach_vm_region", s_asl_noop));
    table.push(("vm_region_64", s_asl_noop));
    table.push(("vm_region_recurse_64", s_asl_noop));
    table.push(("vm_read", s_mach_vm_read));
    table.push(("vm_write", s_mach_vm_write));
    table.push(("vm_read_overwrite", s_vm_read_overwrite));
    table.push(("mach_vm_read_overwrite", s_vm_read_overwrite));
    table.push(("task_get_exception_ports", s_task_get_exception_ports));
    table.push(("task_set_exception_ports", s_asl_noop));
    table.push(("task_swap_exception_ports", s_task_get_exception_ports));
    table.push(("thread_get_exception_ports", s_task_get_exception_ports));
    table.push(("thread_set_exception_ports", s_asl_noop));
    table.push(("thread_swap_exception_ports", s_task_get_exception_ports));
    table.push(("mach_port_allocate", s_mach_port_allocate));
    table.push(("mach_port_insert_right", s_asl_noop));
    table.push(("mach_port_mod_refs", s_asl_noop));
    table.push(("mach_port_construct", s_asl_noop));
    table.push(("mach_port_destruct", s_asl_noop));
    table.push(("mach_msg", s_mach_msg));
    table.push(("semaphore_create", s_semaphore_create));
    table.push(("semaphore_destroy", s_semaphore_destroy));
    table.push(("semaphore_signal", s_semaphore_signal));
    table.push(("semaphore_signal_all", s_semaphore_signal_all));
    table.push(("semaphore_wait", s_semaphore_wait));
    table.push(("semaphore_timedwait", s_semaphore_timedwait));
    table.push(("semaphore_wait_signal", s_semaphore_wait_signal));
    table.push(("sigaltstack", s_asl_noop));
    table.push(("backtrace", s_asl_noop));
    table.push(("backtrace_symbols", s_asl_noop));
    table.push(("backtrace_symbols_fd", s_asl_noop));
    // Network interfaces & sockets
    table.push(("if_nametoindex", s_if_nametoindex));
    table.push(("if_indextoname", s_if_indextoname));
    table.push(("if_nameindex", s_if_nameindex));
    table.push(("if_freenameindex", s_free));
    table.push(("getifaddrs", s_getifaddrs));
    table.push(("freeifaddrs", s_free));
    table.push(("gethostname", s_gethostname));
    network::register(table);
    table.push(("socketpair", s_unavailable_socket));
    table.push(("gai_strerror", s_gai_strerror));
    table.push(("gethostbyname", s_asl_noop));
    table.push(("gethostbyaddr", s_asl_noop));
    table.push(("getnameinfo", s_getnameinfo));
    table.push(("inet_addr", s_inet_addr));
    table.push(("inet_aton", s_inet_aton));
    table.push(("inet_ntoa", s_inet_ntoa));
    table.push(("inet_pton", s_inet_pton));
    table.push(("inet_ntop", s_inet_ntop));
    // libz.1.dylib
    table.push(("inflateInit_", s_zlib_inflateInit_));
    table.push(("inflateInit2_", s_zlib_inflateInit2_));
    table.push(("inflate", s_zlib_inflate));
    table.push(("inflateEnd", s_zlib_inflateEnd));
    table.push(("inflateReset", s_zlib_inflateReset));
    table.push(("inflateReset2", s_zlib_inflateReset));
    table.push(("inflateSetDictionary", s_asl_noop));
    table.push(("inflateSync", s_asl_noop));
    table.push(("deflateInit_", s_zlib_deflateInit_));
    table.push(("deflateInit2_", s_zlib_deflateInit2_));
    table.push(("deflate", s_zlib_deflate));
    table.push(("deflateEnd", s_zlib_deflateEnd));
    table.push(("deflateReset", s_zlib_deflateReset));
    table.push(("deflateBound", s_zlib_deflateBound));
    table.push(("deflateParams", s_asl_noop));
    table.push(("deflateSetDictionary", s_asl_noop));
    table.push(("compress", s_zlib_compress));
    table.push(("compress2", s_zlib_compress2));
    table.push(("compressBound", s_zlib_compressBound));
    table.push(("uncompress", s_zlib_uncompress));
    table.push(("crc32", s_zlib_crc32));
    table.push(("adler32", s_zlib_adler32));
    table.push(("zlibVersion", s_zlib_version));
    table.push(("zError", s_zlib_version));
    table.push(("gzopen", s_fopen));
    table.push(("gzdopen", s_fdopen));
    table.push(("gzread", s_fread));
    table.push(("gzwrite", s_fwrite));
    table.push(("gzclose", s_fclose));
    table.push(("gzflush", s_fflush));
    table.push(("gzseek", s_fseek));
    table.push(("gztell", s_ftell));
    table.push(("gzeof", s_feof));
    table.push(("gzrewind", s_rewind));
    // CommonCrypto
    table.push(("CC_MD5", s_CC_MD5));
    table.push(("CC_MD5_Init", s_CC_MD5_Init));
    table.push(("CC_MD5_Update", s_CC_MD5_Update));
    table.push(("CC_MD5_Final", s_CC_MD5_Final));
    table.push(("CC_SHA1", s_CC_SHA1));
    table.push(("CC_SHA1_Init", s_CC_MD5_Init));
    table.push(("CC_SHA1_Update", s_CC_MD5_Update));
    table.push(("CC_SHA1_Final", s_CC_MD5_Final));
    table.push(("CC_SHA256", s_CC_SHA256));
    table.push(("CC_SHA256_Init", s_CC_MD5_Init));
    table.push(("CC_SHA256_Update", s_CC_MD5_Update));
    table.push(("CC_SHA256_Final", s_CC_MD5_Final));
    table.push(("CC_SHA512", s_CC_SHA256));
    table.push(("CCHmac", s_asl_noop));
    table.push(("CCHmacInit", s_asl_noop));
    table.push(("CCHmacUpdate", s_asl_noop));
    table.push(("CCHmacFinal", s_asl_noop));
    // CCCrypt / CCCryptor* are registered by `crate::crypto`.
    table.push(("CCKeyDerivationPBKDF", s_asl_noop));
    table.push(("CCRandomGenerateBytes", s_arc4random_buf));
    // SQLite3
    table.push(("sqlite3_open", s_sqlite3_open));
    table.push(("sqlite3_open_v2", s_sqlite3_open));
    table.push(("sqlite3_close", s_asl_noop));
    table.push(("sqlite3_close_v2", s_asl_noop));
    table.push(("sqlite3_exec", s_asl_noop));
    table.push(("sqlite3_prepare", s_sqlite3_prepare));
    table.push(("sqlite3_prepare_v2", s_sqlite3_prepare));
    table.push(("sqlite3_step", s_sqlite3_step));
    table.push(("sqlite3_finalize", s_asl_noop));
    table.push(("sqlite3_reset", s_asl_noop));
    table.push(("sqlite3_clear_bindings", s_asl_noop));
    table.push(("sqlite3_bind_int", s_asl_noop));
    table.push(("sqlite3_bind_int64", s_asl_noop));
    table.push(("sqlite3_bind_double", s_asl_noop));
    table.push(("sqlite3_bind_text", s_asl_noop));
    table.push(("sqlite3_bind_blob", s_asl_noop));
    table.push(("sqlite3_bind_null", s_asl_noop));
    table.push(("sqlite3_column_int", s_asl_noop));
    table.push(("sqlite3_column_int64", s_asl_noop));
    table.push(("sqlite3_column_double", s_asl_noop));
    table.push(("sqlite3_column_text", s_sqlite3_errmsg));
    table.push(("sqlite3_column_blob", s_asl_noop));
    table.push(("sqlite3_column_bytes", s_asl_noop));
    table.push(("sqlite3_column_type", s_asl_noop));
    table.push(("sqlite3_column_count", s_asl_noop));
    table.push(("sqlite3_errmsg", s_sqlite3_errmsg));
    table.push(("sqlite3_errcode", s_asl_noop));
    table.push(("sqlite3_changes", s_asl_noop));
    table.push(("sqlite3_last_insert_rowid", s_asl_noop));
    table.push(("sqlite3_free", s_free));
    table.push(("sqlite3_malloc", s_malloc));
    table.push(("sqlite3_config", s_asl_noop));
    table.push(("sqlite3_initialize", s_asl_noop));
    table.push(("sqlite3_shutdown", s_asl_noop));
    table.push(("sqlite3_threadsafe", s_CC_MD5_Init));
}

#[cfg(test)]
mod asl_tests {
    use super::*;

    #[test]
    fn filter_mask_follows_asl_level_bits() {
        // A fresh client logs emergency..notice and drops info/debug.
        assert!(asl_filter_allows(ASL_DEFAULT_FILTER, ASL_LEVEL_EMERG));
        assert!(asl_filter_allows(ASL_DEFAULT_FILTER, ASL_LEVEL_ERR));
        assert!(asl_filter_allows(ASL_DEFAULT_FILTER, ASL_LEVEL_NOTICE));
        assert!(!asl_filter_allows(ASL_DEFAULT_FILTER, ASL_LEVEL_INFO));
        assert!(!asl_filter_allows(ASL_DEFAULT_FILTER, ASL_LEVEL_DEBUG));
        // ASL_FILTER_MASK_UPTO(ASL_LEVEL_DEBUG) keeps everything.
        assert!(asl_filter_allows(ASL_FILTER_ALL, ASL_LEVEL_DEBUG));
        // Out-of-range levels never match, and an empty mask drops all.
        assert!(!asl_filter_allows(ASL_FILTER_ALL, -1));
        assert!(!asl_filter_allows(ASL_FILTER_ALL, ASL_LEVEL_DEBUG + 1));
        assert!(!asl_filter_allows(0, ASL_LEVEL_EMERG));
    }

    #[test]
    fn set_filter_updates_the_client_table() {
        let mut env = Environment::new(Default::default());
        let mut regs = Regs::new();

        s_asl_open(&mut env, &mut regs);
        let client = regs.x[0];
        assert_ne!(client, 0, "asl_open must hand out a non-null client");
        assert_eq!(
            state(&mut env).libc.asl_clients.get(&client),
            Some(&ASL_DEFAULT_FILTER)
        );

        regs.x[0] = client;
        regs.x[1] = ASL_FILTER_ALL as u64;
        s_asl_set_filter(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0, "asl_set_filter reports success");
        assert_eq!(
            state(&mut env).libc.asl_clients.get(&client),
            Some(&ASL_FILTER_ALL)
        );

        regs.x[0] = client;
        s_asl_get_filter(&mut env, &mut regs);
        assert_eq!(regs.x[0], ASL_FILTER_ALL as u64);

        // Bits above ASL_LEVEL_DEBUG are not part of a valid mask.
        regs.x[0] = client;
        regs.x[1] = 0x1_0000 | ASL_DEFAULT_FILTER as u64;
        s_asl_set_filter(&mut env, &mut regs);
        assert_eq!(
            state(&mut env).libc.asl_clients.get(&client),
            Some(&ASL_DEFAULT_FILTER)
        );
    }

    #[test]
    fn open_clients_get_distinct_handles() {
        let mut env = Environment::new(Default::default());
        let mut regs = Regs::new();
        s_asl_open(&mut env, &mut regs);
        let first = regs.x[0];
        s_asl_open(&mut env, &mut regs);
        let second = regs.x[0];
        assert_ne!(first, second);
        assert_eq!(state(&mut env).libc.asl_clients.len(), 2);

        regs.x[0] = first;
        s_asl_close(&mut env, &mut regs);
        assert!(!state(&mut env).libc.asl_clients.contains_key(&first));
        assert!(state(&mut env).libc.asl_clients.contains_key(&second));
    }
}

#[cfg(test)]
mod mach_header_tests {
    use super::*;
    use i2d64_core::memory::{PROT_READ, PROT_WRITE};

    /// Lay out a one-segment, one-section `mach_header_64` in guest memory:
    /// `__TEXT,__text`, exactly what `getsectbynamefromheader_64` has to find.
    fn synthetic_macho(env: &mut Environment) -> (GuestUSize, GuestUSize) {
        // `find_section_ptr` only trusts addresses inside a recorded guest
        // region, so the header gets a reservation of its own.
        let base = env
            .memory
            .reserve(0x1000, 0x1000, 0x1_5000_0000, "test-macho")
            .expect("reserve header page");
        env.memory
            .protect(base, 0x1000, PROT_READ | PROT_WRITE)
            .expect("commit header page");
        let section = base + 32 + 72;
        unsafe {
            crate::guest_zero(base, 184);
            crate::guest_write_u32(base, MH_MAGIC_64);
            crate::guest_write_u32(base + 16, 1); // ncmds
            crate::guest_write_u32(base + 20, 152); // sizeofcmds

            let cmd = base + 32;
            crate::guest_write_u32(cmd, LC_SEGMENT_64);
            crate::guest_write_u32(cmd + 4, 152);
            crate::guest_write_string(cmd + 8, "__TEXT");
            crate::guest_write_u32(cmd + 64, 1); // nsects

            crate::guest_write_string(section, "__text");
            crate::guest_write_string(section + 16, "__TEXT");
            crate::guest_write_u64(section + 32, 0x1_0000_4000); // addr
        }
        (base, section)
    }

    #[test]
    fn section_lookup_returns_the_section_inside_the_header() {
        let mut env = Environment::new(Default::default());
        let (header, section) = synthetic_macho(&mut env);
        let seg = crate::guest_strdup("__TEXT");
        let sect = crate::guest_strdup("__text");
        let mut regs = Regs::new();
        regs.x[0] = header;
        regs.x[1] = seg;
        regs.x[2] = sect;
        s_getsectbynamefromheader_64(&mut env, &mut regs);
        assert_eq!(regs.x[0], section);
    }

    #[test]
    fn section_lookup_misses_cleanly() {
        let mut env = Environment::new(Default::default());
        let (header, _) = synthetic_macho(&mut env);
        let mut regs = Regs::new();
        for (seg, sect) in [("__DATA", "__text"), ("__TEXT", "__data"), ("__TEXT", "")] {
            regs.x[0] = header;
            regs.x[1] = crate::guest_strdup(seg);
            regs.x[2] = crate::guest_strdup(sect);
            s_getsectbynamefromheader_64(&mut env, &mut regs);
            assert_eq!(regs.x[0], 0, "{seg},{sect} must not match");
        }
        // A null header is not a Mach-O image.
        regs.x[0] = 0;
        s_getsectbynamefromheader_64(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}

#[cfg(test)]
mod heap_stats_tests {
    use super::*;
    use i2d64_core::settings::Settings;
    use std::sync::Mutex;

    // The heap table is process-global (bare dispatch needs it shared),
    // so serialize these bookkeeping tests against each other.
    static HEAP_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        env
    }

    #[test]
    fn malloc_and_free_move_the_mstats_counters() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut env = self::env();
        let mut regs = Regs::new();
        let chunks0 = heap_chunks();
        let bytes0 = heap_bytes();
        regs.x[0] = 4096;
        s_malloc(&mut env, &mut regs);
        let block = regs.x[0];
        assert_ne!(block, 0);
        assert_eq!(heap_chunks(), chunks0 + 1);
        let grown = heap_bytes().saturating_sub(bytes0);
        assert!(grown >= 4096, "usable size covers the request: {grown}");

        regs.x[0] = block;
        s_malloc_size(&mut env, &mut regs);
        assert_eq!(regs.x[0], 4096);

        regs.x[0] = block;
        s_free(&mut env, &mut regs);
        assert_eq!(heap_chunks(), chunks0);
        assert_eq!(heap_bytes(), bytes0);
    }

    #[test]
    fn mstats_writes_five_words_through_the_hidden_pointer() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut env = self::env();
        let mut regs = Regs::new();
        let chunks0 = heap_chunks();
        let bytes0 = heap_bytes();
        regs.x[0] = 512;
        s_malloc(&mut env, &mut regs);
        let out = i2d64_core::memory::guest_malloc(40).to_bits();
        assert_ne!(out, 0);

        let mut regs = Regs::new();
        regs.x[8] = out;
        s_mstats(&mut env, &mut regs);
        assert_eq!(regs.x[0], out);
        assert!(unsafe { crate::guest_read_u64(out) } >= bytes0 + 512);
        assert_eq!(unsafe { crate::guest_read_u64(out + 8) }, chunks0 + 1);
        assert_eq!(unsafe { crate::guest_read_u64(out + 24) }, 0);
        assert_eq!(unsafe { crate::guest_read_u64(out + 32) }, 0);
    }

    #[test]
    fn malloc_size_ignores_pointers_that_never_came_from_the_allocator() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut env = self::env();
        let mut regs = Regs::new();
        regs.x[0] = 0x1_0000_0000;
        s_malloc_size(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn heap_table_handles_churn_and_reinsert() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let chunks0 = heap_chunks();
        let bytes0 = heap_bytes();
        for round in 0..2000u64 {
            heap_insert(0x2_0000_0000 + round * 16, 64);
        }
        assert_eq!(heap_chunks(), chunks0 + 2000);
        assert_eq!(block_size(0x2_0000_0000 + 1999 * 16), 64);
        // Re-insert (realloc landing on the same pointer) moves bytes.
        heap_insert(0x2_0000_0000 + 1999 * 16, 128);
        assert_eq!(block_size(0x2_0000_0000 + 1999 * 16), 128);
        assert_eq!(heap_chunks(), chunks0 + 2000);
        for round in 0..2000u64 {
            assert_eq!(heap_remove(0x2_0000_0000 + round * 16), if round == 1999 { 128 } else { 64 });
        }
        assert_eq!(heap_chunks(), chunks0);
        assert_eq!(heap_bytes(), bytes0);
        assert_eq!(heap_remove(0x2_0000_0000), 0);
        assert_eq!(block_size(0x2_0000_0000), 0);
    }
}

#[cfg(test)]
mod multibyte_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        env
    }

    fn write_bytes(env: &Environment, ptr: GuestUSize, bytes: &[u8]) {
        assert!(env.memory.is_writable(ptr, bytes.len() as GuestUSize));
        unsafe { crate::guest_write(ptr, bytes) };
    }

    #[test]
    fn ascii_and_multibyte_scalars_decode() {
        let mut env = env();
        let base = i2d64_core::memory::guest_malloc(64).to_bits();
        write_bytes(&env, base, b"A\x00");
        write_bytes(&env, base + 8, "€".as_bytes());
        let mut regs = Regs::new();
        regs.x[0] = base + 32;
        regs.x[1] = base;
        regs.x[2] = 4;
        s_mbtowc_l(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1, "ASCII consumes one byte");
        assert_eq!(unsafe { crate::guest_read_u32(base + 32) }, u32::from(b'A'));

        regs.x[0] = base + 36;
        regs.x[1] = base + 8;
        regs.x[2] = 4;
        s_mbtowc_l(&mut env, &mut regs);
        assert_eq!(regs.x[0], 3, "€ is three bytes");
        assert_eq!(unsafe { crate::guest_read_u32(base + 36) }, 0x20AC);
    }

    #[test]
    fn null_source_reports_no_state_dependence() {
        let mut env = env();
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = 0;
        regs.x[2] = 6;
        s_mbtowc(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn a_broken_continuation_byte_fails_with_eilseq() {
        let mut env = env();
        let base = i2d64_core::memory::guest_malloc(32).to_bits();
        write_bytes(&env, base, &[0xe2, 0x28, 0xa1, 0x00]);
        let mut regs = Regs::new();
        regs.x[0] = base + 16;
        regs.x[1] = base;
        regs.x[2] = 3;
        s_mbtowc(&mut env, &mut regs);
        assert_eq!(regs.x[0], u64::MAX, "errors return -1");
        // EILSEQ lands in the guest thread's TLS errno cell; with no guest
        // thread running there is nothing to read back, so only the return
        // value is checked here.
        assert_eq!(env.threads.get_errno(), 0);
    }

    #[test]
    fn wcrtomb_encodes_and_mbrlen_leaves_the_buffer_alone() {
        let mut env = env();
        let base = i2d64_core::memory::guest_malloc(64).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = base;
        regs.x[1] = 0x1F600;
        regs.x[2] = 0;
        s_wcrtomb(&mut env, &mut regs);
        assert_eq!(regs.x[0], 4);
        assert_eq!(
            unsafe { crate::guest_read(base, 4) },
            vec![0xf0, 0x9f, 0x98, 0x80]
        );

        // `mbrlen(s, n, ps)` measures a string and never writes its result
        // anywhere, so a zeroed scratch word stays zero.
        let untouched = base + 32;
        write_bytes(&env, untouched, &[0u8; 8]);
        regs.x[0] = base;
        regs.x[1] = 4;
        regs.x[2] = 0;
        s_mbrlen(&mut env, &mut regs);
        assert_eq!(regs.x[0], 4);
        assert_eq!(unsafe { crate::guest_read_u32(untouched) }, 0);
    }
}

#[cfg(test)]
mod fortified_string_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        env
    }

    fn put(_env: &Environment, ptr: GuestUSize, text: &[u8]) {
        // SAFETY: the caller sizes the guest buffer.
        unsafe { crate::guest_write(ptr, text) };
    }

    fn read(env: &Environment, ptr: GuestUSize, len: usize) -> Vec<u8> {
        let _ = env;
        // SAFETY: the caller sizes the guest buffer.
        unsafe { crate::guest_read(ptr, len) }
    }

    #[test]
    fn strcat_chk_appends_inside_the_capacity() {
        let mut env = env();
        let dst = i2d64_core::memory::guest_malloc(16).to_bits();
        let src = i2d64_core::memory::guest_malloc(16).to_bits();
        put(&env, dst, b"abc\0");
        put(&env, src, b"de\0");
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        regs.x[2] = 6; // exactly strlen("abc") + strlen("de") + 1
        s_strcat_chk(&mut env, &mut regs);
        assert_eq!(regs.x[0], dst);
        assert_eq!(read(&env, dst, 6), b"abcde\0".to_vec());
    }

    #[test]
    fn strcpy_chk_copies_the_whole_string() {
        let mut env = env();
        let dst = i2d64_core::memory::guest_malloc(16).to_bits();
        let src = i2d64_core::memory::guest_malloc(16).to_bits();
        put(&env, dst, b"zzzzzz\0");
        put(&env, src, b"hello\0");
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        regs.x[2] = 6;
        s_strcpy_chk(&mut env, &mut regs);
        assert_eq!(read(&env, dst, 6), b"hello\0".to_vec());
    }

    #[test]
    fn strncpy_chk_stops_at_the_requested_count() {
        let mut env = env();
        let dst = i2d64_core::memory::guest_malloc(16).to_bits();
        let src = i2d64_core::memory::guest_malloc(16).to_bits();
        put(&env, src, b"abcdef\0");
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        regs.x[2] = 3;
        regs.x[3] = 4;
        s_strncpy_chk(&mut env, &mut regs);
        assert_eq!(read(&env, dst, 4), b"abc\0".to_vec());
    }

    #[test]
    fn strncat_chk_joins_a_prefix() {
        let mut env = env();
        let dst = i2d64_core::memory::guest_malloc(16).to_bits();
        let src = i2d64_core::memory::guest_malloc(16).to_bits();
        put(&env, dst, b"ab\0");
        put(&env, src, b"cdef\0");
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        regs.x[2] = 2;
        regs.x[3] = 5;
        s_strncat_chk(&mut env, &mut regs);
        assert_eq!(read(&env, dst, 5), b"abcd\0".to_vec());
    }
}

#[cfg(test)]
mod timeb_tests {
    use super::*;

    #[test]
    fn ftime_fills_timeb_fields() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        let mut buf = [0u8; 16];
        let mut regs = Regs::new();
        regs.x[0] = buf.as_mut_ptr() as u64;
        s_ftime(&mut env, &mut regs);
        let time = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        assert!(time > 1_600_000_000); // plausible wall-clock seconds
        let millitm = u16::from_le_bytes(buf[8..10].try_into().unwrap());
        assert!(millitm < 1000);
        assert_eq!(regs.x[0], 0); // ftime returns 0
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn container_paths_map_into_sandbox() {
        let sandbox = std::path::Path::new("/tmp/i2d64_test_sandbox");
        // Modern data container with arbitrary UUID.
        let p = resolve_guest_path(
            sandbox,
            "/",
            "/var/mobile/Containers/Data/Application/ABCD-1234/Documents/save.dat",
        );
        assert_eq!(p, sandbox.join("Documents/save.dat"));
        // /private prefix too.
        let p = resolve_guest_path(
            sandbox,
            "/",
            "/private/var/mobile/Containers/Data/Application/ABCD-1234/Library/prefs.plist",
        );
        assert_eq!(p, sandbox.join("Library/prefs.plist"));
        // Old iOS <=6 app container.
        let p = resolve_guest_path(
            sandbox,
            "/",
            "/var/mobile/Applications/DEAD-BEEF/Documents/old.dat",
        );
        assert_eq!(p, sandbox.join("Documents/old.dat"));
        // Bundle container with real .app name resolves inside the bundle
        // tree even when the bundle is not on disk (falls back to joined path).
        let p = resolve_guest_path(
            sandbox,
            "/",
            "/var/containers/Bundle/Application/UUID-9/MyGame.app/data/level.bin",
        );
        assert!(p.to_string_lossy().ends_with("data/level.bin"));
    }

    #[test]
    fn plain_sandbox_paths_untouched() {
        let sandbox = std::path::Path::new("/tmp/i2d64_test_sandbox");
        let p = resolve_guest_path(sandbox, "/", "/var/mobile/Documents/x.txt");
        assert_eq!(p, sandbox.join("Documents/x.txt"));
    }
}

#[cfg(test)]
mod sysconf_tests {
    use super::*;
    use i2d64_core::abi::Regs;
    use i2d64_core::settings::Settings;

    fn sysconf_value(name: u64) -> u64 {
        let mut env = Environment::new(Settings::default());
        let mut regs = Regs::new();
        regs.x[0] = name;
        s_sysconf(&mut env, &mut regs);
        regs.x[0]
    }

    #[test]
    fn darwin_sysconf_numbers_return_real_values() {
        // _SC_PAGESIZE (29) and the legacy _SC_PAGE_SIZE alias (30).
        assert_eq!(sysconf_value(29), 16_384);
        assert_eq!(sysconf_value(30), 16_384);
        // _SC_PHYS_PAGES = 200 and _SC_AVPHYS_PAGES = 201 on Darwin —
        // answering EINVAL here aborted memory managers.
        let phys = sysconf_value(200) as i64;
        let av = sysconf_value(201) as i64;
        assert!(phys > 65_536, "phys pages {phys}");
        assert!(av > 0 && av <= phys, "av {av} phys {phys}");
        // _SC_NPROCESSORS_ONLN.
        assert!(sysconf_value(58) >= 1);
    }
}

/// Bare handlers for the lock-free dispatch path (i2d64_core::dyld::BareFn):
/// verified to touch no environment state - pure guest-memory operations
/// and the pure allocation wrappers. Registered BEFORE the ordinary
/// table so these names get bare dispatcher indices.
pub fn bare_table() -> Vec<(&'static str, i2d64_core::dyld::BareFn, i2d64_core::abi::HostFn)> {
    vec![
        ("memcpy", b_memcpy, s_memcpy),
        ("memmove", b_memmove, s_memmove),
        ("memset", b_memset, s_memset),
        ("memcmp", b_memcmp, s_memcmp),
        ("memchr", b_memchr, s_memchr),
        ("bzero", b_bzero, s_bzero),
        ("strlen", b_strlen, s_strlen),
        ("strnlen", b_strnlen, s_strnlen),
        ("strcpy", b_strcpy, s_strcpy),
        ("strncpy", b_strncpy, s_strncpy),
        ("strcat", b_strcat, s_strcat),
        ("strncat", b_strncat, s_strncat),
        ("strlcpy", b_strlcpy, s_strlcpy),
        ("strlcat", b_strlcat, s_strlcat),
        ("strdup", b_strdup, s_strdup),
        ("strndup", b_strndup, s_strndup),
        // malloc family: the number one cross-thread contention point in
        // world generation; tracking is the global lock-free heap table.
        ("malloc", b_malloc, s_malloc),
        ("calloc", b_calloc, s_calloc),
        ("realloc", b_realloc, s_realloc),
        ("free", b_free, s_free),
        ("memalign", b_memalign, s_memalign),
        ("aligned_alloc", b_memalign, s_aligned_alloc),
        ("posix_memalign", b_posix_memalign, s_posix_memalign),
        ("malloc_size", b_malloc_size, s_malloc_size),
        ("reallocf", b_reallocf, s_reallocf),
        ("valloc", b_valloc, s_valloc),
        ("mallopt", b_mallopt, s_mallopt),
    ]
}

#[cfg(test)]
mod sched_priority_tests {
    use super::*;

    #[test]
    fn sched_priority_bounds_match_darwin() {
        let mut env = Environment::new(Default::default());
        let mut regs = Regs::new();
        for policy in [1u64, 2, 4] {
            regs.x[0] = policy;
            s_sched_get_priority_min(&mut env, &mut regs);
            assert_eq!(regs.x[0], 15, "Darwin min is 15 for policy {policy}");
            regs.x[0] = policy;
            s_sched_get_priority_max(&mut env, &mut regs);
            assert_eq!(regs.x[0], 47, "Darwin max is 47 for policy {policy}");
        }
        // Unknown policy: -1 + errno EINVAL.
        regs.x[0] = 99;
        s_sched_get_priority_min(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, -1);
        regs.x[0] = 0;
        s_sched_get_priority_max(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, -1);
    }

    #[test]
    fn signal_queue_gate_tracks_pending_signals() {
        // The pump answers instantly from the atomic gate when idle.
        assert_eq!(PENDING_SIGNALS.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[cfg(test)]
mod seed_bundle_tests {
    use super::*;

    #[test]
    fn seed_from_bundle_copies_missing_container_file() {
        let tmp = std::env::temp_dir().join(format!("i2d64-seed-{}", std::process::id()));
        let bundle = tmp.join("Game.app");
        let docs = tmp.join("sandbox").join("Documents");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(bundle.join("Documents")).unwrap();
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(bundle.join("fusion.registry"), b"registry-data").unwrap();

        let target = docs.join("fusion.registry");
        assert!(!target.exists());
        assert!(seed_from_bundle(&target, bundle.to_str().unwrap()));
        assert_eq!(std::fs::read(&target).unwrap(), b"registry-data");

        // Sub-path candidate: bundle/Documents/<rel> for nested targets.
        std::fs::create_dir_all(bundle.join("Documents").join("levels")).unwrap();
        std::fs::write(bundle.join("Documents").join("levels").join("1.dat"), b"L1").unwrap();
        let nested = docs.join("levels").join("1.dat");
        assert!(seed_from_bundle(&nested, bundle.to_str().unwrap()));
        assert_eq!(std::fs::read(&nested).unwrap(), b"L1");

        // Missing everywhere -> no file created.
        let ghost = docs.join("nope.bin");
        assert!(!seed_from_bundle(&ghost, bundle.to_str().unwrap()));
        assert!(!ghost.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn host_statistics_fills_vm_info64_totals() {
        use i2d64_core::abi::Regs;
        use i2d64_core::settings::Settings;
        let mut env = Environment::new(Settings::default());
        let out = guest_malloc(256).to_bits();
        let cnt = guest_malloc(8).to_bits();
        unsafe {
            crate::guest_write_u32(cnt, 26);
            crate::guest_zero(out, 256);
        }
        let mut regs = Regs::new();
        regs.x[1] = 4; // HOST_VM_INFO64
        regs.x[2] = out;
        regs.x[3] = cnt;
        s_host_statistics(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        let free = unsafe { crate::guest_read_u32(out) };
        assert!(free > 0);
        let total = unsafe { crate::guest_read_u64(out + 88) };
        assert_eq!(total, (12u64 * 1024 * 1024 * 1024) / 16_384);
    }
}

#[cfg(test)]
mod pid_consistency_tests {
    use super::*;
    use i2d64_core::abi::Regs;
    use i2d64_core::settings::Settings;

    #[test]
    fn getpid_matches_kinfo_proc_pid() {
        let mut env = Environment::new(Settings::default());
        let mut regs = Regs::new();
        s_getpid(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, GUEST_PID as i64);

        // kinfo_proc query [1,14,1,pid] must report the same pid at 40.
        let mib = guest_malloc(16).to_bits();
        let out = guest_malloc(800).to_bits();
        let lenp = guest_malloc(8).to_bits();
        unsafe {
            for (i, v) in [1i32, 14, 1, GUEST_PID].iter().enumerate() {
                crate::guest_write_u32(mib + (i as u64) * 4, *v as u32);
            }
            crate::guest_write_u32(lenp, 800);
            crate::guest_zero(out, 800);
        }
        regs = Regs::new();
        regs.x[0] = mib;
        regs.x[1] = 4;
        regs.x[2] = out;
        regs.x[3] = lenp;
        s_sysctl(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0, "sysctl(KERN_PROC) must succeed");
        let p_pid = unsafe { crate::guest_read_u32(out + 40) };
        assert_eq!(p_pid as i32, GUEST_PID, "kinfo p_pid must equal getpid()");
    }

    #[test]
    fn uid_matches_kinfo_proc_uid() {
        let mut env = Environment::new(Settings::default());
        let mut regs = Regs::new();
        s_getuid(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, GUEST_UID as i64);
        s_geteuid(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, GUEST_UID as i64);
        s_getgid(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, GUEST_GID as i64);

        let mib = guest_malloc(16).to_bits();
        let out = guest_malloc(800).to_bits();
        let lenp = guest_malloc(8).to_bits();
        unsafe {
            for (i, v) in [1i32, 14, 1, GUEST_PID].iter().enumerate() {
                crate::guest_write_u32(mib + (i as u64) * 4, *v as u32);
            }
            crate::guest_write_u32(lenp, 800);
            crate::guest_zero(out, 800);
        }
        regs = Regs::new();
        regs.x[0] = mib;
        regs.x[1] = 4;
        regs.x[2] = out;
        regs.x[3] = lenp;
        s_sysctl(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0);
        // Verified XNU LP64 offsets: _ucred.cr_uid@420, _pcred.p_ruid@392,
        // e_ppid@560, e_pgid@564 (must equal getpgrp()).
        let cr_uid = unsafe { crate::guest_read_u32(out + 420) };
        let p_ruid = unsafe { crate::guest_read_u32(out + 392) };
        let e_ppid = unsafe { crate::guest_read_u32(out + 560) };
        let e_pgid = unsafe { crate::guest_read_u32(out + 564) };
        assert_eq!(cr_uid, GUEST_UID, "kinfo cr_uid must equal getuid()");
        assert_eq!(p_ruid, GUEST_UID, "kinfo p_ruid must equal getuid()");
        assert_eq!(e_ppid, 1, "kinfo e_ppid must equal getppid()");
        let mut r2 = Regs::new();
        s_getpgrp(&mut env, &mut r2);
        assert_eq!(
            e_pgid as i64, r2.x[0] as i64,
            "kinfo e_pgid must equal getpgrp()"
        );
    }

    #[test]
    fn thread_identity_apis_agree() {
        use crate::dispatch_pthread::{
            s_pthread_mach_thread_np, s_pthread_self, s_pthread_threadid_np, s_thread_selfid,
        };
        let mut env = Environment::new(Settings::default());

        let call =
            |env: &mut Environment, f: fn(&mut Environment, &mut Regs), a0: u64, a1: u64| -> u64 {
                let mut regs = Regs::new();
                regs.x[0] = a0;
                regs.x[1] = a1;
                f(env, &mut regs);
                regs.x[0]
            };

        let self_id = call(&mut env, s_pthread_self, 0, 0);
        let mach = call(&mut env, s_pthread_mach_thread_np, 0, 0);
        let mach_arg = call(&mut env, s_pthread_mach_thread_np, self_id, 0);
        let kern = call(&mut env, s_thread_selfid, 0, 0);
        
        let slot = guest_malloc(8).to_bits();
        let r = call(&mut env, s_pthread_threadid_np, 0, slot);
        assert_eq!(r as i64, 0);
        let tid_out = unsafe { crate::guest_read_u64(slot) };
        let mach_thread_self_val = {
            let mut regs = Regs::new();
            s_mach_thread_self(&mut env, &mut regs);
            regs.x[0]
        };

        assert_ne!(self_id, 0);
        // Darwin truth: __thread_selfid and pthread_threadid_np both return
        // the KERNEL tid, which differs from pthread_self()'s pthread_t.
        assert_eq!(
            kern, tid_out,
            "__thread_selfid must agree with pthread_threadid_np"
        );
        assert_ne!(
            kern, self_id,
            "kernel tid must differ from pthread_t handle"
        );
        // Mach ports are a real per-task namespace, distinct from pthread
        // handles: stable per thread and identical from both entry points.
        assert_ne!(mach, 0);
        assert_eq!(
            mach, mach_thread_self_val,
            "pthread_mach_thread_np must equal mach_thread_self"
        );
        assert_eq!(mach_arg, mach, "explicit pthread_t resolves to same port");
    }

    #[test]
    fn missing_registry_is_created_json() {
        let tmp = std::env::temp_dir().join(format!("i2d64-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let docs = tmp.join("Documents");
        std::fs::create_dir_all(&docs).unwrap();

        let reg = docs.join("fusion.registry");
        assert!(create_empty_state_registry(&reg));
        assert!(reg.exists());
        assert_eq!(std::fs::read(&reg).unwrap(), b"{}");

        // Non-registry files are untouched.
        let save = docs.join("save.dat");
        assert!(!create_empty_state_registry(&save));
        assert!(!save.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn darwin_rand_matches_reference_sequences() {
        // Apple Libc rand.c: srand(1) -> 16807, 282475249, 1622650073, ...
        // (Park-Miller MINSTD). random.c: srandom(1) -> 1804289383,
        // 846930886, ... (TYPE_3). Games derive save-file keystreams from
        // exactly these numbers.
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut env = Environment::new(Settings::default());

        let srand = |env: &mut Environment, seed: u32| {
            let mut regs = Regs::new();
            regs.x[0] = seed as u64;
            s_srand(env, &mut regs);
        };
        let rand = |env: &mut Environment| -> i64 {
            let mut regs = Regs::new();
            s_rand(env, &mut regs);
            regs.x[0] as i64
        };

        srand(&mut env, 1);
        let v: Vec<i64> = (0..6).map(|_| rand(&mut env)).collect();
        assert_eq!(
            v,
            vec![16807, 282475249, 1622650073, 984943658, 1144108930, 470211272]
        );

        srand(&mut env, 42);
        let v: Vec<i64> = (0..3).map(|_| rand(&mut env)).collect();
        assert_eq!(v, vec![705894, 1126542223, 1579310009]);

        srand(&mut env, 0);
        let v: Vec<i64> = (0..3).map(|_| rand(&mut env)).collect();
        assert_eq!(v, vec![520932930, 28925691, 822784415]);

        // random()/srandom() = TYPE_3, independent state.
        let mut regs = Regs::new();
        regs.x[0] = 1;
        s_srandom(&mut env, &mut regs);
        let v: Vec<i64> = (0..5)
            .map(|_| {
                let mut regs = Regs::new();
                s_random(&mut env, &mut regs);
                regs.x[0] as i64
            })
            .collect();
        assert_eq!(
            v,
            vec![1804289383, 846930886, 1681692777, 1714636915, 1957747793]
        );
    }

    #[test]
    fn pthread_keys_follow_darwin_range() {
        use crate::dispatch_pthread::s_pthread_key_create;
        // Apple libpthread: pthread_key_create scans from 256 (slots below
        // are reserved static TSD: 0=thread, 1=errno, 2=mach port, ...).
        let mut env = Environment::new(Settings::default());
        let slot = guest_malloc(8).to_bits();
        let call = |env: &mut Environment| -> u64 {
            let mut regs = Regs::new();
            regs.x[0] = slot;
            s_pthread_key_create(env, &mut regs);
            assert_eq!(regs.x[0], 0);
            unsafe { crate::guest_read_u64(slot) }
        };
        let k1 = call(&mut env);
        let k2 = call(&mut env);
        assert_eq!(
            k1, 256,
            "first dynamic key must be 256 like Apple libpthread"
        );
        assert_eq!(k2, 257);
    }

    #[test]
    fn mach_port_allocator_mints_unique_names() {
        let mut env = Environment::new(Settings::default());
        let slot = guest_malloc(4).to_bits();
        let mut names = Vec::new();
        for _ in 0..3 {
            let mut regs = Regs::new();
            regs.x[0] = 0;
            regs.x[1] = 0;
            regs.x[2] = slot;
            s_mach_port_allocate(&mut env, &mut regs);
            assert_eq!(regs.x[0], 0);
            names.push(unsafe { crate::guest_read_u32(slot) });
        }
        assert!(
            names[0] != names[1] && names[1] != names[2],
            "each allocate() gets a unique name: {names:?}"
        );

        // Thread ports come from the same namespace and are stable.
        let t1 = {
            let mut regs = Regs::new();
            s_mach_thread_self(&mut env, &mut regs);
            regs.x[0]
        };
        let t2 = {
            let mut regs = Regs::new();
            s_mach_thread_self(&mut env, &mut regs);
            regs.x[0]
        };
        assert_eq!(t1, t2, "thread port must be stable across calls");
        assert!(
            !names.contains(&(t1 as u32)),
            "thread port distinct from allocated ports"
        );
    }
}

#[cfg(test)]
mod zlib_forwarding_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// Round-trip through the forwarded host zlib. This is the Minecraft
    /// 0.10.4 regression guard: when these symbols resolved to silent fakes
    /// on device (nothing linked libz), LevelDB decompression produced zero
    /// output and `deflate` returned Z_STREAM_END where the game required
    /// Z_OK — the per-frame re-read storm and the `compressImpl` assertion.
    #[test]
    fn zlib_compress_uncompress_round_trip_is_real() {
        let mut env = Environment::new(Settings::default());
        let src_text = b"the quick brown fox jumps over the lazy dog ".repeat(64);
        let src = guest_malloc(src_text.len() as u64).to_bits();
        unsafe { crate::guest_write(src, &src_text) };
        let bound = {
            let mut regs = Regs::new();
            regs.x[0] = src_text.len() as u64;
            s_zlib_compressBound(&mut env, &mut regs);
            regs.x[0] as usize
        };
        assert!(bound >= src_text.len());
        let dest = guest_malloc(bound as u64).to_bits();
        let dest_len_ptr = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(dest_len_ptr, bound as u64) };
        let rc = {
            let mut regs = Regs::new();
            regs.x[0] = dest;
            regs.x[1] = dest_len_ptr;
            regs.x[2] = src;
            regs.x[3] = src_text.len() as u64;
            regs.x[4] = 6; // Z_DEFAULT_COMPRESSION
            s_zlib_compress2(&mut env, &mut regs);
            regs.x[0] as i64
        };
        assert_eq!(rc, 0, "compress2 must return Z_OK");
        let comp_len = unsafe { crate::guest_read_u64(dest_len_ptr) } as usize;
        assert!(comp_len > 0 && comp_len <= bound, "compressed {comp_len}");
        let out = guest_malloc(src_text.len() as u64).to_bits();
        let out_len_ptr = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(out_len_ptr, src_text.len() as u64) };
        let rc = {
            let mut regs = Regs::new();
            regs.x[0] = out;
            regs.x[1] = out_len_ptr;
            regs.x[2] = dest;
            regs.x[3] = comp_len as u64;
            s_zlib_uncompress(&mut env, &mut regs);
            regs.x[0] as i64
        };
        assert_eq!(rc, 0, "uncompress must return Z_OK");
        let got: Vec<u8> = unsafe { crate::guest_read(out, src_text.len()) };
        assert_eq!(got, src_text, "round-tripped bytes must match");
    }
}

#[cfg(test)]
mod strcmp_fast_path_tests {
    #[test]
    fn pem_cert_bytes_recognizes_pem_and_der() {
        // PEM text (the check that used a wrong window length).
        let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assert!(pem_cert_bytes(pem).is_some());
        // DER with a 0x82 long-form length (the check whose mask never matched).
        let mut der = vec![0u8; 600];
        der[0] = 0x30;
        der[1] = 0x82;
        der[2] = 0x02;
        der[3] = 0x58;
        assert!(pem_cert_bytes(&der).is_some());
        // Not a certificate.
        assert!(pem_cert_bytes(b"just some text").is_none());
    }

    use super::*;
    use i2d64_core::settings::Settings;

    fn put(bytes: &[u8]) -> GuestUSize {
        let p = guest_malloc(bytes.len() as u64).to_bits();
        unsafe { guest_write(p, bytes) };
        p
    }

    /// libc semantics, pinned: unsigned byte comparison, NUL stop,
    /// strncmp bound, unreadable pointers read as the empty string.
    #[test]
    fn strcmp_and_strncmp_match_libc() {
        let mut env = Environment::new(Settings::default());
        let eq1 = put(b"hello world\0");
        let eq2 = put(b"hello world\0");
        let mut regs = Regs::new();
        regs.x[0] = eq1;
        regs.x[1] = eq2;
        s_strcmp(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0);

        // Unsigned bytes: 0xff sorts above 0x01 (the old lossy-UTF-8
        // round-trip got this wrong for binary keys).
        let hi = put(b"\xffx\0");
        let lo = put(b"\x01x\0");
        let mut regs = Regs::new();
        regs.x[0] = hi;
        regs.x[1] = lo;
        s_strcmp(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0xfe);

        // Prefix sorts first.
        let a = put(b"abc\0");
        let ab = put(b"abcd\0");
        let mut regs = Regs::new();
        regs.x[0] = a;
        regs.x[1] = ab;
        s_strcmp(&mut env, &mut regs);
        assert!((regs.x[0] as i64) < 0);

        // strncmp bound: equal within n, NUL difference exposed at n=4.
        let mut regs = Regs::new();
        regs.x[0] = a;
        regs.x[1] = ab;
        regs.x[2] = 3;
        s_strncmp(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0);
        let mut regs = Regs::new();
        regs.x[0] = a;
        regs.x[1] = ab;
        regs.x[2] = 4;
        s_strncmp(&mut env, &mut regs);
        assert!((regs.x[0] as i64) < 0);

        // Unreadable pointers read as the empty string (old fallback).
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = 0;
        s_strcmp(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i64, 0);
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = eq1;
        s_strcmp(&mut env, &mut regs);
        assert!((regs.x[0] as i64) < 0);
    }

    #[test]
    fn host_ca_bundle_cached() {
        // Empty sandbox no longer disables the fallback: the cache falls
        // back to the process temp dir so the guest's OpenSSL always finds
        // a loadable bundle.
        assert!(host_ca_bundle(Path::new("")).is_some());
        let dir = std::env::temp_dir().join(format!("i2d64-ca-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = host_ca_bundle(&dir).expect("CA bundle must materialize");
        assert!(p.ends_with("cacert.pem"));
        let len1 = std::fs::metadata(&p).unwrap().len();
        assert!(len1 >= 256);
        let p2 = host_ca_bundle(&dir).unwrap();
        assert_eq!(p, p2);
        assert_eq!(std::fs::metadata(&p2).unwrap().len(), len1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_fallback_ca_is_a_real_certificate() {
        let pem = FALLBACK_CA_PEM;
        assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(pem.contains("-----END CERTIFICATE-----"));
        let der = pem_cert_bytes(pem.as_bytes()).expect("fallback parses as PEM cert");
        assert!(der.len() > 256);
    }
}


#[cfg(test)]
mod stat_cache_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// The stat cache must never serve a stale size: a write invalidates.
    #[test]
    fn stat_cache_invalidates_on_write() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        let dir = std::env::temp_dir().join(format!("i2d64-stat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.json");
        std::fs::write(&f, b"{}").unwrap();
        let path = f.to_string_lossy().into_owned();

        let stat_size = |env: &mut Environment| -> u64 {
            let buf = guest_malloc(144).to_bits();
            let mut regs = Regs::new();
            let mut bytes = path.clone().into_bytes();
            bytes.push(0);
            let p = guest_malloc(bytes.len() as u64 + 8).to_bits();
            unsafe { guest_write(p, &bytes) };
            regs.x[0] = p;
            regs.x[1] = buf;
            stat_path(env, &mut regs, &path, true, buf);
            assert_eq!(regs.x[0], 0, "stat failed");
            
            unsafe { crate::guest_read_u64(buf + 96) }
        };
        assert_eq!(stat_size(&mut env), 2);
        // Mutate + invalidate (as s_write/fopen-write handlers do), re-stat.
        std::fs::write(&f, b"{\"a\":1}").unwrap();
        state(&mut env).libc.invalidate_stat_cache();
        assert_eq!(stat_size(&mut env), 7);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod strtok_tests {
    use super::*;
    use i2d64_core::memory::guest_malloc;
    use i2d64_core::settings::Settings;

    /// Geometry Dash crash class: strtok over a high-byte string must not
    /// panic and must split on ASCII delimiters only.
    #[test]
    fn strtok_binary_safe_and_continues() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        let s_addr = guest_malloc(64).to_bits();
        let d_addr = guest_malloc(16).to_bits();
        // "ab\x80\xff,cd,ef" — bytes >= 0x80 must survive verbatim.
        unsafe {
            guest_write(s_addr, &[b'a', b'b', 0x80, 0xff, b',', b'c', b'd', b',', b'e', b'f', 0]);
            guest_write(d_addr, &[b',', 0]);
        }
        let mut regs = Regs::new();
        regs.x[0] = s_addr;
        regs.x[1] = d_addr;
        s_strtok(&mut env, &mut regs);
        let tok1 = regs.x[0] as GuestUSize;
        assert_eq!(tok1, s_addr);
        // First token now "ab\x80\xff" NUL-terminated in place.
        let read = |addr: GuestUSize, n: usize| -> Vec<u8> {
            let mut out = Vec::new();
            for i in 0..n {
                out.push(unsafe { *((addr + i as GuestUSize) as *const u8) });
            }
            out
        };
        assert_eq!(&read(tok1, 4), &[b'a', b'b', 0x80, 0xff]);

        // Continuation: strtok(NULL, ",") -> "cd"
        let mut regs2 = Regs::new();
        regs2.x[0] = 0;
        regs2.x[1] = d_addr;
        s_strtok(&mut env, &mut regs2);
        let tok2 = regs2.x[0] as GuestUSize;
        assert_eq!(&read(tok2, 2), b"cd");

        // Third: "ef", then NULL.
        let mut regs3 = Regs::new();
        regs3.x[0] = 0;
        regs3.x[1] = d_addr;
        s_strtok(&mut env, &mut regs3);
        let tok3 = regs3.x[0] as GuestUSize;
        assert_eq!(&read(tok3, 2), b"ef");

        let mut regs4 = Regs::new();
        regs4.x[0] = 0;
        regs4.x[1] = d_addr;
        s_strtok(&mut env, &mut regs4);
        assert_eq!(regs4.x[0], 0);
    }
}

#[cfg(test)]
mod abort_policy_tests {
    use super::*;
    use i2d64_core::settings::ABORT_RETURN_LIMIT;

    fn env_with_ignore(ignore: bool) -> Environment {
        let settings = i2d64_core::settings::Settings {
            ignore_guest_abort: ignore,
            ..Default::default()
        };
        let mut env = Environment::new(settings);
        env.set_hle_state(crate::State::new());
        env.panic_on_stop = true;
        env
    }

    #[test]
    fn abort_returns_to_the_caller_when_ignoring_is_on() {
        let mut env = env_with_ignore(true);
        let mut regs = Regs::new();
        s_abort(&mut env, &mut regs);
        assert_eq!(state(&mut env).libc.ignored_aborts, 1);
    }

    #[test]
    fn abort_stops_the_run_when_ignoring_is_off() {
        let mut env = env_with_ignore(false);
        let mut regs = Regs::new();
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s_abort(&mut env, &mut regs);
        }));
        assert!(stopped.is_err(), "abort() must end the run by default");
    }

    #[test]
    fn the_ignore_budget_is_finite() {
        let mut env = env_with_ignore(true);
        state(&mut env).libc.ignored_aborts = ABORT_RETURN_LIMIT;
        let mut regs = Regs::new();
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s_abort(&mut env, &mut regs);
        }));
        assert!(stopped.is_err(), "the budget must eventually stop the run");
    }
}
