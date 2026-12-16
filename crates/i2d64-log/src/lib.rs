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
//! Logging, guest->host call tracing and crash reports.
//!
//! Like touchHLE, this crate owns the `log_*!` macros used across the
//! workspace. Every line goes to stderr, optionally to a log file, and
//! into a bounded in-memory ring so a crash report can include the last
//! lines without re-reading the file.
//!
//! The ring sizes are the ones the crash screen promises: the last 200
//! log lines and the last 64 traced calls.

#![allow(non_snake_case)]

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::time::{SystemTime, UNIX_EPOCH};

/// Version reported in crash reports. The workspace version is the single
/// source of truth so the Android shell and the core cannot disagree.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How many log lines are kept for crash reports.
pub const LOG_RING_CAPACITY: usize = 8192;
/// How many traced guest->host calls are kept for crash reports.
pub const CALL_RING_CAPACITY: usize = 1024;

/// A traced guest->host call. `Raw` entries hold the untouched register
/// file: argument strings are decoded only when the ring is printed
/// (crash time), because doing it per call cost more than many handlers
/// themselves at 100k+ calls per second.
#[derive(Clone)]
pub enum CallRec {
    /// Preformatted text (rare call sites: syscalls, unimplemented).
    Text(String),
    /// Raw registers captured at dispatch time.
    Raw(RawCall),
}

#[derive(Clone)]
pub struct RawCall {
    pub sym: String,
    pub pc: u64,
    pub x: [u64; 8],
    pub ret: u64,
    /// First bytes behind x0 at call time (crash decode: the string or
    /// buffer being parsed is long gone by the time a report runs).
    pub preview: [u8; 32],
    pub preview_len: u16,
    /// If x0 was a libc++ string object, the first bytes of its content
    /// (the document being parsed is what crash reports could never show).
    pub content: [u8; 32],
    pub content_len: u16,
    /// Guest pthread id at call time - stall triage needs per-thread tails.
    pub tid: u32,
}

impl CallRec {
    /// Compact one-line form without guest-memory decoding.
    pub fn compact(&self) -> String {
        match self {
            CallRec::Text(t) => {
                if let Some(at) = t.find(" [x") {
                    t[..at].to_string()
                } else {
                    t.clone()
                }
            }
            CallRec::Raw(r) => {
                let mut out = String::with_capacity(r.sym.len() + 96);
                out.push_str(&r.sym);
                out.push_str(" (pc ");
                out.push_str(&format!("{:#x}", r.pc));
                out.push_str(&format!(", tid {:#x})", r.tid as u64 | 0x7000_0000));
                for (i, v) in r.x[..4].iter().enumerate() {
                    out.push_str(&format!(" x{i}={v:#x}"));
                }
                if r.content_len > 0 {
                    let bytes = &r.content[..r.content_len as usize];
                    let printable = bytes
                        .iter()
                        .all(|b| (0x20..0x7f).contains(b) || *b == b'\n' || *b == b'\t');
                    out.push_str(" content<");
                    if printable {
                        out.push_str(&String::from_utf8_lossy(bytes));
                    } else {
                        for b in bytes.iter().take(16) {
                            out.push_str(&format!("{b:02x} "));
                        }
                    }
                    out.push('>');
                }
                out.push_str(&format!(" -> {:#x}", r.ret));
                out
            }
        }
    }
}
/// How many log lines a crash report includes at most.
pub const CRASH_LOG_LINES: usize = 200;
const DEFAULT_TRACE_HLE_CALLS: bool = false;

/// Verbosity of a log line. Ordering is by importance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    pub fn from_name(name: &str) -> Option<Level> {
        match name.to_ascii_lowercase().as_str() {
            "error" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            "trace" => Some(Level::Trace),
            "off" => None,
            _ => None,
        }
    }
}

/// Runtime logging configuration, set once by the host (desktop CLI,
/// Android JNI entry or a test) via [init].
#[derive(Clone, Debug)]
pub struct Config {
    /// Global minimum level. `None` silences everything.
    pub level: Option<Level>,
    /// Module-path prefixes for which debug logging is enabled even when
    /// the global level is below [Level::Debug], e.g. `i2d64_hle::uikit`.
    pub debug_modules: Vec<String>,
    /// Trace every guest->host HLE call into the call ring.
    pub trace_hle_calls: bool,
    /// Trace guest->host transitions (entry/exit of the dispatcher).
    pub trace_transitions: bool,
    /// Optional file every line is also written to.
    pub log_file: Option<std::path::PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            level: Some(Level::Info),
            debug_modules: Vec::new(),
            trace_hle_calls: DEFAULT_TRACE_HLE_CALLS,
            trace_transitions: false,
            log_file: None,
        }
    }
}

struct Logger {
    config: Config,
    file: Option<File>,
    lines: VecDeque<String>,
    calls: VecDeque<CallRec>,
    last_line: String,
    repeat_count: u32,
    last_call: String,
    call_repeat_count: u32,
}

impl Logger {
    fn new(config: Config) -> Logger {
        let file = config.log_file.as_ref().and_then(|path| {
            std::fs::File::create(path)
                .map_err(|err| {
                    eprintln!("i2d64-log: cannot create log file {path:?}: {err}");
                })
                .ok()
        });
        Logger {
            config,
            file,
            lines: VecDeque::with_capacity(LOG_RING_CAPACITY),
            calls: VecDeque::with_capacity(CALL_RING_CAPACITY),
            last_line: String::new(),
            repeat_count: 0,
            last_call: String::new(),
            call_repeat_count: 0,
        }
    }

    fn enabled(&self, level: Level) -> bool {
        match self.config.level {
            Some(min) => level <= min,
            None => false,
        }
    }

    fn module_debug_enabled(&self, module_path: &str) -> bool {
        if self.enabled(Level::Debug) {
            return true;
        }
        self.config
            .debug_modules
            .iter()
            .any(|prefix| module_path.starts_with(prefix.as_str()))
    }

    fn emit(&mut self, level: Level, module_path: &str, message: &str) {
        if !self.enabled(level) {
            return;
        }
        let line = format!("[{}] {}: {}", level.as_str(), module_path, message);
        if !self.last_line.is_empty() && self.last_line == line {
            self.repeat_count = self.repeat_count.saturating_add(1);
            let coalesced = format!("{line} [repeated {}x]", self.repeat_count + 1);
            if let Some(back) = self.lines.back_mut() {
                *back = coalesced;
            }
            return;
        }
        self.last_line = line.clone();
        self.repeat_count = 0;
        emit_platform_log(level, &line);
        if let Some(file) = self.file.as_mut() {
            let _ = writeln!(file, "{line}");
        }
        push_ring(&mut self.lines, LOG_RING_CAPACITY, line);
    }
}

#[cfg(not(target_os = "android"))]
fn emit_platform_log(_level: Level, line: &str) {
    eprintln!("{line}");
}

#[cfg(target_os = "android")]
fn emit_platform_log(level: Level, line: &str) {
    use std::ffi::{c_char, c_int, CString};

    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    let priority = match level {
        Level::Error => 6,
        Level::Warn => 5,
        Level::Info => 4,
        Level::Debug => 3,
        Level::Trace => 2,
    };
    if let Ok(text) = CString::new(line) {
        // Both pointers remain valid for the duration of the call.
        unsafe { __android_log_write(priority, c"i2D64".as_ptr(), text.as_ptr()) };
    }
}

fn push_ring<T>(ring: &mut VecDeque<T>, capacity: usize, value: T) {
    if capacity == 0 {
        return;
    }
    if ring.len() >= capacity {
        ring.pop_front();
    }
    ring.push_back(value);
}

static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

// ---- always-on lock-free call breadcrumbs ---------------------------------
//
// The rich call ring (record_call_raw) only fills when tracing is on -
// but crashes need the last HLE calls REGARDLESS (an untraced ABR run
// died with "no HLE calls recorded yet" and no suspect at all). This
// ring is always fed: four relaxed atomics per call, no lock, no alloc.
// The symbol names live in the process-global dyld registry (never
// freed), so the stored pointers stay valid until the crash reader
// formats them.
const FAST_CALL_SLOTS: usize = 64;
const FAST_CALL_MASK: usize = FAST_CALL_SLOTS - 1;
static FAST_CALL_PTR: [AtomicU64; FAST_CALL_SLOTS] = [const { AtomicU64::new(0) }; FAST_CALL_SLOTS];
static FAST_CALL_LEN: [AtomicU64; FAST_CALL_SLOTS] = [const { AtomicU64::new(0) }; FAST_CALL_SLOTS];
static FAST_CALL_PC: [AtomicU64; FAST_CALL_SLOTS] = [const { AtomicU64::new(0) }; FAST_CALL_SLOTS];
static FAST_CALL_AUX: [AtomicU64; FAST_CALL_SLOTS] = [const { AtomicU64::new(0) }; FAST_CALL_SLOTS];
static FAST_CALL_SEQ: AtomicU64 = AtomicU64::new(0);

/// One breadcrumb: which HLE symbol ran, from which guest PC, with what
/// return value. Cheap enough for every dispatch.
pub fn note_call_fast(sym: &str, pc: u64, ret: u64, tid: u32) {
    let seq = FAST_CALL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let i = (seq as usize) & FAST_CALL_MASK;
    // Publish the payload first; the pointer store is the publish flag.
    FAST_CALL_PC[i].store(pc, std::sync::atomic::Ordering::Relaxed);
    FAST_CALL_AUX[i].store(
        (ret & 0xffff_ffff) | ((tid as u64) << 32),
        std::sync::atomic::Ordering::Relaxed,
    );
    FAST_CALL_LEN[i].store(sym.len() as u64, std::sync::atomic::Ordering::Relaxed);
    FAST_CALL_PTR[i].store(sym.as_ptr() as u64, std::sync::atomic::Ordering::Release);
}

/// The breadcrumbs, oldest first: `symbol (pc 0x..) -> 0x.. [tid N]`.
pub fn recent_calls_fast() -> Vec<String> {
    let seq = FAST_CALL_SEQ.load(std::sync::atomic::Ordering::Relaxed);
    let n = (seq.min(FAST_CALL_SLOTS as u64)) as usize;
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let i = (seq - n as u64 + k as u64) as usize & FAST_CALL_MASK;
        let ptr = FAST_CALL_PTR[i].load(std::sync::atomic::Ordering::Acquire);
        if ptr == 0 {
            continue;
        }
        let len = (FAST_CALL_LEN[i].load(std::sync::atomic::Ordering::Relaxed) as usize).min(256);
        let pc = FAST_CALL_PC[i].load(std::sync::atomic::Ordering::Relaxed);
        let aux = FAST_CALL_AUX[i].load(std::sync::atomic::Ordering::Relaxed);
        // SAFETY: the name strings live in the process-global dyld entry
        // registry (never dropped); the length is capped above.
        let name = unsafe { std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr as *const u8, len)) };
        out.push(format!(
            "{name} (pc {pc:#x}) -> {:#x} [tid {}]",
            aux & 0xffff_ffff,
            aux >> 32
        ));
    }
    out
}

/// Fast-path flags: `debug_enabled`/`record_call` are called on very hot
/// paths (every objc_msgSend debug probe, every HLE call). When nothing is
/// enabled these atomics answer in a load instead of a mutex acquisition.
static DEBUG_ANY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TRACE_ANY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TRACE_HLE_CALLS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(DEFAULT_TRACE_HLE_CALLS);

/// Install the global logger. Calling again replaces the configuration
/// (and re-opens the log file), which is what the Android shell wants
/// when settings change between runs.
pub fn init(config: Config) {
    let trace_hle_calls = config.trace_hle_calls;
    let trace_any = config.trace_hle_calls || config.trace_transitions;
    let debug_any = config.level.map(|min| Level::Debug <= min).unwrap_or(false)
        || !config.debug_modules.is_empty();
    let mut guard = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.as_mut() {
        // `log_file: None` means "no opinion", not "close the file": the
        // Android settings bridge re-inits the logger on every settings
        // apply without a path, and it must not tear down the save-log
        // file a session already opened (that broke verbose logging).
        let mut config = config;
        if config.log_file.is_none() {
            config.log_file = existing.config.log_file.clone();
        }
        if config.log_file != existing.config.log_file {
            existing.file = config
                .log_file
                .as_ref()
                .and_then(|path| std::fs::File::create(path).ok());
        }
        existing.config = config;
    } else {
        *guard = Some(Logger::new(config));
    }
    DEBUG_ANY.store(debug_any, std::sync::atomic::Ordering::Relaxed);
    TRACE_ANY.store(trace_any, std::sync::atomic::Ordering::Relaxed);
    TRACE_HLE_CALLS.store(trace_hle_calls, std::sync::atomic::Ordering::Relaxed);
}

fn with_logger<R>(f: impl FnOnce(&mut Logger) -> R) -> Option<R> {
    let mut guard = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(logger) => Some(f(logger)),
        None => {
            // Logging before init (early startup, tests) still goes to
            // stderr so nothing is silently lost.
            *guard = Some(Logger::new(Config::default()));
            guard.as_mut().map(f)
        }
    }
}

/// Implementation detail of the `log_*!` macros. Do not call directly.
#[doc(hidden)]
pub fn emit(level: Level, module_path: &str, message: String) {
    let _ = with_logger(|logger| logger.emit(level, module_path, &message));
}

/// Implementation detail of `log_dbg!`.
#[doc(hidden)]
pub fn debug_enabled(module_path: &str) -> bool {
    if !DEBUG_ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    with_logger(|logger| logger.module_debug_enabled(module_path)).unwrap_or(false)
}

/// Monotonic guest->host call counter — liveness signal for the boot
/// watchdog (a busy-but-slow Unity boot is alive; a frozen one is not).
/// Batched per thread (see [note_guest_call]): the value is exact modulo
/// at most 255 calls per in-flight thread, which a liveness signal does
/// not care about.
static CALL_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Total HLE/syscall entries observed this process.
pub fn call_count() -> u64 {
    let local = CALL_BATCH.with(|c| c.get());
    CALL_COUNT.load(std::sync::atomic::Ordering::Relaxed) + local
}

thread_local! {
    /// Per-thread call batch. The shared counter used to take a cache
    /// line to itself on EVERY guest->host call, across every thread -
    /// at Minecraft's million-calls-per-second worker rates that was a
    /// real contention point. Batched 256-deep, the amortized cost is
    /// ~zero and the total stays monotonic.
    static CALL_BATCH: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Mark a guest-to-host call even when tracing is disabled.
pub fn note_guest_call() {
    CALL_BATCH.with(|c| {
        let n = c.get().wrapping_add(1);
        c.set(n);
        if n & 255 == 0 {
            CALL_COUNT.fetch_add(256, std::sync::atomic::Ordering::Relaxed);
            c.set(0);
        }
    });
}

/// Allocator / lifecycle boilerplate that floods the trace ring without
/// ever being the interesting signal (hundreds of entries per frame).
/// Lock/unlock pairs and the TLV bootstrap are included: they fire at
/// hundreds of thousands per second, the guest locks carry no state to
/// inspect, and every access is identical to the last. Condition waits,
/// once/init/destroy, I/O, syscalls, rand and string *algorithms* stay
/// in.
pub fn trace_is_noise(sym: &str) -> bool {
    if sym == "free" {
        return true;
    }
    const NOISE: &[&str] = &[
    "malloc",
    "_Znwm",
    "_ZdlPv",
    "_ZdaPv",
    "mutex4lockEv",
    "mutex6unlockEv",
    "mutex8try_lockEv",
    "__shared_weak_count",
    "tlv_bootstrap",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
    "pthread_mutex_trylock",
    "memcpy",
    "memmove",
    "memcmp",
    "memset",
    "bzero",
    "strcmp",
    "strncmp",
    "push_backEc",
    "calloc",
    "__cxa_atexit",
    "glDrawElements",
    "glDrawArrays",
    "glBindTexture",
    "glBindBuffer",
    "glUniform",
    "glTexImage",
    "glTexSubImage",
    "glTexParameteri",
    "glVertexAttribPointer",
];
    if NOISE.iter().any(|n| sym.contains(n)) {
        return true;
    }
    // libc++ string lifecycle only - keep find/resize/append/reserve/substr.
    if sym.contains("basic_string") {
        return sym.contains("D1Ev")
            || sym.contains("C1ERKS5_")
            || sym.contains("C1Ev")
            || sym.contains("__initEPKc")
            || sym.contains("aSERKS5_");
    }
    false
}

/// One-time-per-selector log for messages that dispatch to the silent nil
/// fallback - a missing `-[Class sel]` returning 0 looks exactly like a
/// working no-op from the guest side and froze games invisibly.
static MISSING_OBJC: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn log_missing_objc_method(class: &str, sel: &str, is_class_method: bool) {
    let mut seen = MISSING_OBJC.lock().unwrap_or_else(|e| e.into_inner());
    if seen.iter().any(|(c, s2)| c == class && s2 == sel) {
        return;
    }
    if seen.len() >= 96 {
        return;
    }
    seen.push((class.to_string(), sel.to_string()));
    let sign = if is_class_method { "+" } else { "-" };
    log_info!(
        "objc: no implementation for {sign}[{class} {sel}] - returning nil (further missing selectors are silent)"
    );
}

/// Record one traced guest->host call (symbol name + guest caller).
pub fn record_call(description: String) {
    if !TRACE_ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let sym = description.split(" (").next().unwrap_or("");
    if trace_is_noise(sym.trim()) {
        return;
    }
    let _ = with_logger(|logger| {
        if logger.config.trace_hle_calls || logger.config.trace_transitions {
            if !logger.last_call.is_empty() && logger.last_call == description {
                logger.call_repeat_count = logger.call_repeat_count.saturating_add(1);
                let coalesced = format!("{description} [x{}]", logger.call_repeat_count + 1);
                if let Some(back) = logger.calls.back_mut() {
                    *back = CallRec::Text(coalesced);
                }
                return;
            }
            logger.last_call = description.clone();
            logger.call_repeat_count = 0;
            push_ring(&mut logger.calls, CALL_RING_CAPACITY, CallRec::Text(description));
        }
    });
}

/// Whether HLE call tracing is on.
pub fn trace_hle_calls_enabled() -> bool {
    TRACE_HLE_CALLS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The last `n` log lines, oldest first.
pub fn recent_lines(n: usize) -> Vec<String> {
    with_logger(|logger| {
        let skip = logger.lines.len().saturating_sub(n);
        logger.lines.iter().skip(skip).cloned().collect()
    })
    .unwrap_or_default()
}

/// Record one traced call as raw registers (the hot path). The caller has
/// already applied the noise filter; no text is built here — arguments are
/// decoded only when the ring is printed. Identical consecutive calls
/// (same symbol + regs) coalesce like the text ring.
/// Most recent Objective-C sends (class, selector). objc_msgSend is far
/// too noisy for the call ring, but when a game silently stops making
/// calls this shows exactly which message it was last working on.
static OBJC_LAST: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn record_objc_send(class: &str, sel: &str) {
    // Only when tracing is on at all - the ring exists to localize silent
    // hangs inside trace exports, and an untraced run should not pay for
    // the lock and copies on every message send.
    if !TRACE_ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut ring = OBJC_LAST.lock().unwrap_or_else(|e| e.into_inner());
    if ring.last().map(|(c, s)| c == class && s == sel).unwrap_or(false) {
        return;
    }
    if ring.len() >= 24 {
        ring.remove(0);
    }
    ring.push((class.to_string(), sel.to_string()));
}

pub fn recent_objc_sends() -> Vec<(String, String)> {
    OBJC_LAST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

/// Record a traced call. `sym` is taken by reference so flood-rate
/// coalesced calls (same signature in a row) allocate nothing at all;
/// the `String` is built only when an entry is actually pushed.
#[allow(clippy::too_many_arguments)]
pub fn record_call_raw(
    sym: &str,
    pc: u64,
    x: [u64; 8],
    ret: u64,
    preview: [u8; 32],
    preview_len: u16,
    content: [u8; 32],
    content_len: u16,
    tid: u32,
) {
    if !TRACE_ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let _ = with_logger(|logger| {
        if logger.config.trace_hle_calls || logger.config.trace_transitions {
            if let Some(CallRec::Raw(back)) = logger.calls.back_mut() {
                if back.sym == sym && back.pc == pc && back.x == x {
                    logger.call_repeat_count = logger.call_repeat_count.saturating_add(1);
                    back.ret = ret;
                    return;
                }
            }
            logger.call_repeat_count = 0;
            push_ring(
                &mut logger.calls,
                CALL_RING_CAPACITY,
                CallRec::Raw(RawCall {
                    sym: sym.to_string(),
                    pc,
                    x,
                    ret,
                    preview,
                    preview_len,
                    content,
                    content_len,
                    tid,
                }),
            );
        }
    });
}

/// The last traced calls, oldest first (compact text form).
pub fn recent_calls() -> Vec<String> {
    with_logger(|logger| logger.calls.iter().map(|c| c.compact()).collect())
        .unwrap_or_default()
}

/// The last traced calls with raw registers preserved, oldest first, for
/// crash-time argument decoding.
pub fn recent_calls_raw() -> Vec<CallRec> {
    with_logger(|logger| logger.calls.iter().cloned().collect()).unwrap_or_default()
}

/// Drop all buffered lines and traced calls (new guest run).
pub fn clear_buffers() {
    let _ = with_logger(|logger| {
        logger.lines.clear();
        logger.calls.clear();
        logger.last_line.clear();
        logger.repeat_count = 0;
        logger.last_call.clear();
        logger.call_repeat_count = 0;
    });
}

/// `log!`-style macro for errors: things that should not happen.
#[macro_export]
macro_rules! log_error {
    ($($arg:tt)+) => {
        $crate::emit($crate::Level::Error, module_path!(), format!($($arg)+))
    };
}

/// Macro for warnings: recoverable problems worth surfacing.
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)+) => {
        $crate::emit($crate::Level::Warn, module_path!(), format!($($arg)+))
    };
}

/// Macro for ordinary information.
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)+) => {
        $crate::emit($crate::Level::Info, module_path!(), format!($($arg)+))
    };
}

/// Macro for verbose debugging, only printed when the calling module is
/// enabled (see [Config::debug_modules]) or the level is Debug/Trace.
#[macro_export]
macro_rules! log_dbg {
    ($($arg:tt)+) => {
        if $crate::debug_enabled(module_path!()) {
            $crate::emit($crate::Level::Debug, module_path!(), format!($($arg)+))
        }
    };
}

/// Like [log_warn], but only the first call site evaluation prints. For
/// per-frame or per-buffer messages that would flood the log.
#[macro_export]
macro_rules! log_once {
    ($($arg:tt)+) => {{
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            $crate::log_warn!($($arg)+)
        });
    }};
}

/// Everything needed to explain a guest crash without a debugger.
///
/// The Android crash screen renders [CrashReport::summary] and offers
/// [CrashReport::to_text] for copy/share/export.
/// Per-image DWARF EH registration outcomes (`register_eh_frame`), kept
/// process-global so crash reports can show whether guest unwinding was
/// actually wired up - the one fact that decides if a C++ throw lands in
/// a guest catch block or in garbage.
static EH_REGISTRATIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Record one EH registration outcome line (load time, once per image).
pub fn note_eh_registration(line: impl Into<String>) {
    let mut v = EH_REGISTRATIONS.lock().unwrap_or_else(|e| e.into_inner());
    if v.len() < 64 {
        v.push(line.into());
    }
}

/// The recorded EH registration lines (crash reports).
pub fn eh_registrations() -> Vec<String> {
    EH_REGISTRATIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[derive(Clone, Debug, Default)]
pub struct CrashReport {
    /// Why the run stopped, in one human-readable sentence.
    pub reason: String,
    /// Faulting guest address for memory faults.
    pub fault_address: Option<u64>,
    /// Guest PC at the fault.
    pub guest_pc: Option<u64>,
    /// Nearest known symbol to the guest PC.
    pub nearest_symbol: Option<String>,
    /// Register dump at the fault (`x0`..`x28`, `fp`, `lr`, `sp`).
    pub registers: Vec<(String, u64)>,
    /// Last traced guest->host calls.
    pub traced_calls: Vec<String>,
    /// Last log lines.
    pub log_lines: Vec<String>,
    /// Loaded guest images with their slides.
    pub images: Vec<String>,
    /// Unimplemented symbols hit during the run whose calls were
    /// faked with a return of 0 (auto-stub / return-zero mode), one
    /// line per symbol with its hit count and first caller. Empty in
    /// stop-on-unimplemented mode. This list is the fastest way to
    /// see "what is still missing" after a run that kept going.
    pub auto_stubbed: Vec<String>,
    /// Guest memory map, one region per line.
    pub memory_map: Vec<String>,
    /// Per-image `__eh_frame` registration outcomes (guest C++ unwinding).
    pub eh_registration: Vec<String>,
    pub app_name: String,
    pub app_arch: String,
    pub device_info: String,
    pub version: String,
    /// Unix time in milliseconds when the report was created.
    pub timestamp_ms: u64,
}

impl CrashReport {
    pub fn new(reason: impl Into<String>) -> CrashReport {
        CrashReport {
            reason: reason.into(),
            timestamp_ms: now_ms(),
            version: VERSION.to_string(),
            ..CrashReport::default()
        }
    }

    /// One-line human-readable summary for the crash screen.
    pub fn summary(&self) -> String {
        let mut out = self.reason.clone();
        if let Some(pc) = self.guest_pc {
            out.push_str(&format!(" (guest PC {pc:#x}"));
            if let Some(sym) = &self.nearest_symbol {
                out.push_str(&format!(" in {sym}"));
            }
            out.push(')');
        }
        if let Some(fault) = self.fault_address {
            out.push_str(&format!("; fault address {fault:#x}"));
        }
        out
    }

    /// Fill in the rolling buffers from the global logger.
    pub fn capture_buffers(&mut self) {
        if self.traced_calls.is_empty() {
            let rich = recent_calls();
            self.traced_calls = if rich.is_empty() {
                recent_calls_fast()
            } else {
                rich
            };
        }
        if self.log_lines.is_empty() {
            // Pull a wide window, drop pure spam (ObjC class registration
            // storms etc.), then keep the newest useful lines.
            const SPAM: &[&str] = &[
                "registered guest ObjC class",
                "registering guest ObjC class",
            ];
            let mut lines: Vec<String> = recent_lines(4096)
                .into_iter()
                .filter(|l| !SPAM.iter().any(|s| l.contains(s)))
                .collect();
            let skip = lines.len().saturating_sub(CRASH_LOG_LINES);
            lines.drain(..skip);
            self.log_lines = lines;
        }
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("i2D64 crash report (version {})\n", self.version));
        out.push_str(&format!("time (unix ms): {}\n", self.timestamp_ms));
        out.push_str(&format!("reason: {}\n", self.reason));
        if let Some(fault) = self.fault_address {
            out.push_str(&format!("fault address: {fault:#x}\n"));
        }
        if let Some(pc) = self.guest_pc {
            out.push_str(&format!("guest PC: {pc:#x}\n"));
        }
        if let Some(sym) = &self.nearest_symbol {
            out.push_str(&format!("nearest symbol: {sym}\n"));
        }
        out.push_str(&format!("app: {} ({})\n", self.app_name, self.app_arch));
        out.push_str(&format!("device: {}\n", self.device_info));
        if !self.registers.is_empty() {
            out.push_str("\nregisters:\n");
            for (name, value) in &self.registers {
                // Zero callee-saved registers carry no information - skip
                // them to keep the report readable (core regs always print).
                if *value == 0
                    && !matches!(
                        name.as_str(),
                        "x0" | "x1" | "x2" | "x3" | "fp" | "lr" | "sp"
                    )
                {
                    continue;
                }
                out.push_str(&format!("  {name} = {value:#018x}\n"));
            }
        }
        if !self.images.is_empty() {
            out.push_str("\nloaded images:\n");
            for image in &self.images {
                out.push_str(&format!("  {image}\n"));
            }
        }
        if !self.eh_registration.is_empty() {
            out.push_str("\neh frame registration:\n");
            for line in &self.eh_registration {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if !self.auto_stubbed.is_empty() {
            out.push_str("\nunimplemented symbols faked with return 0 (auto-stub):\n");
            for symbol in &self.auto_stubbed {
                out.push_str(&format!("  {symbol}\n"));
            }
            out.push_str("  (implement these in crates/i2d64-hle to remove them from this list)\n");
        }
        if !self.memory_map.is_empty() {
            out.push_str("\nmemory map:\n");
            for region in &self.memory_map {
                out.push_str(&format!("  {region}\n"));
            }
        }
        if !self.traced_calls.is_empty() {
            out.push_str("\nlast traced calls:\n");
            for call in &self.traced_calls {
                out.push_str(&format!("  {call}\n"));
            }
        }
        // Warnings and errors never get a dedicated slot in the tail —
        // DEBUG spam from hot paths can bury them entirely. Pull them out
        // of the full recent buffer so failures (fopen paths, errno
        // reports, missing pieces) are always visible.
        let notable: Vec<String> = recent_lines(4096)
            .into_iter()
            .filter(|l| {
                l.contains("[WARN]")
                    || l.contains("[ERROR]")
                    || l.contains("[CRASH]")
                    || l.contains("panic")
                    || l.contains("fopen failed")
                    || l.contains("open failed")
            })
            .collect();
        if !notable.is_empty() {
            out.push_str("\nwarnings & errors:\n");
            let skip = notable.len().saturating_sub(16);
            for line in &notable[skip..] {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if !self.log_lines.is_empty() {
            out.push_str("\nlast log lines:\n");
            for line in &self.log_lines {
                out.push_str(&format!("  {line}\n"));
            }
        }
        out
    }

    /// Write the report to `path`, replacing any previous report there.
    pub fn write_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn fast_call_ring_keeps_crumbs() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        note_call_fast("fread", 0x1000_0234, 42, 7);
        note_call_fast("fclose", 0x1000_0468, 0, 7);
        let crumbs = recent_calls_fast();
        assert!(crumbs.iter().any(|c| c.contains("fread") && c.contains("0x10000234")));
        assert!(crumbs.iter().any(|c| c.contains("fclose")));
        assert!(crumbs.iter().any(|c| c.contains("-> 0x2a")));
    }

    #[test]
    fn ring_keeps_last_lines() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        init(Config {
            level: Some(Level::Info),
            ..Config::default()
        });
        clear_buffers();
        for i in 0..(LOG_RING_CAPACITY + 10) {
            emit(Level::Info, "test", format!("line {i}"));
        }
        let lines = recent_lines(LOG_RING_CAPACITY + 10);
        assert_eq!(lines.len(), LOG_RING_CAPACITY);
        assert!(lines[0].contains("line 10"));
        assert!(lines[lines.len() - 1].contains(&format!("line {}", LOG_RING_CAPACITY + 9)));
    }

    #[test]
    fn level_filtering() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        init(Config {
            level: Some(Level::Warn),
            ..Config::default()
        });
        clear_buffers();
        emit(Level::Info, "test", "hidden".to_string());
        emit(Level::Error, "test", "shown".to_string());
        let lines = recent_lines(10);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("shown"));
    }

    #[test]
    fn debug_module_prefix_enables() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        init(Config {
            level: Some(Level::Info),
            debug_modules: vec!["i2d64_hle::uikit".to_string()],
            ..Config::default()
        });
        assert!(debug_enabled("i2d64_hle::uikit::ui_view"));
        assert!(!debug_enabled("i2d64_hle::foundation"));
    }

    #[test]
    fn crash_report_text_contains_sections() {
        let mut report = CrashReport::new("test crash");
        report.guest_pc = Some(0x1000_4000);
        report.nearest_symbol = Some("_main".to_string());
        report.fault_address = Some(0xdead);
        report.registers = vec![("x0".to_string(), 42), ("lr".to_string(), 0x1000_4010)];
        report.images = vec!["MyApp slide=0x0".to_string()];
        report.auto_stubbed =
            vec!["_someMissingFunc x3 (first from MyApp+0x10 pc 0x10000010)".to_string()];
        let text = report.to_text();
        assert!(text.contains("test crash"));
        assert!(text.contains("0x10004000"));
        assert!(text.contains("_main"));
        assert!(text.contains("x0 = 0x000000000000002a"));
        assert!(text.contains("_someMissingFunc x3"));
        assert!(text.contains("unimplemented symbols faked with return 0"));
        assert!(report.summary().contains("_main"));
    }
}

#[cfg(test)]
mod noise_filter_tests {
    use super::trace_is_noise;

    /// The dispatch layer skips building trace lines for symbols this
    /// filter drops; both sides must agree exactly.
    #[test]
    fn noise_filter_pinned() {
        assert!(trace_is_noise("malloc"));
        assert!(trace_is_noise("free"));
        assert!(trace_is_noise("calloc"));
        assert!(trace_is_noise("_Znwm"));
        assert!(trace_is_noise("memset"));
        assert!(trace_is_noise("__shared_weak_count16__release_sharedEv"));
        assert!(trace_is_noise("_tlv_bootstrap"));
        assert!(trace_is_noise("_ZNSt3__15mutex4lockEv"));
        assert!(trace_is_noise("_ZNSt3__15mutex6unlockEv"));
        assert!(trace_is_noise("_ZNSt3__115recursive_mutex4lockEv"));
        assert!(trace_is_noise("_ZNSt3__15mutex8try_lockEv"));
        assert!(trace_is_noise("pthread_mutex_lock"));
        assert!(trace_is_noise("pthread_mutex_unlock"));
        assert!(trace_is_noise("pthread_mutex_trylock"));
        assert!(trace_is_noise("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev"));
        assert!(trace_is_noise("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_"));
        // Pure-function and render-state floods are dropped.
        assert!(trace_is_noise("strcmp"));
        assert!(trace_is_noise("strncmp"));
        assert!(trace_is_noise("memcmp"));
        assert!(trace_is_noise("memcpy"));
        assert!(trace_is_noise("memmove"));
        assert!(trace_is_noise("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc"));
        assert!(trace_is_noise("glDrawElements"));
        assert!(trace_is_noise("glVertexAttribPointer"));
        assert!(trace_is_noise("glUniformMatrix4fv"));
        assert!(trace_is_noise("glTexImage2D"));
        // Signal stays in: condvars, lock lifecycle, math, I/O, rare GL.
        assert!(!trace_is_noise("sin"));
        assert!(!trace_is_noise("fopen"));
        assert!(!trace_is_noise("_ZNSt3__118condition_variable4waitERNS_11unique_lockINS_5mutexEEE"));
        assert!(!trace_is_noise("pthread_mutex_init"));
        assert!(!trace_is_noise("pthread_mutex_destroy"));
        assert!(!trace_is_noise("pthread_cond_wait"));
        assert!(!trace_is_noise("usleep"));
        assert!(!trace_is_noise("semaphore_wait"));
        assert!(!trace_is_noise("glLinkProgram"));
        assert!(!trace_is_noise("glCreateShader"));
    }
}

// ---------------------------------------------------------------------------
// Crash persistence: the game runs in a separate process that can die hard
// (a fault in native guest code, panic, abort). The ring dies with it, so a
// black screen used to leave no diagnostics at all. These helpers pre-open a
// crash file and dump the ring from signal/panic handlers.
// ---------------------------------------------------------------------------

/// Raw fd of the pre-opened crash file (opened before any crash can happen,
/// so the handler only needs `write`).
static CRASH_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// A formatted snapshot of recent log + objc traffic, for crash dumps and
/// the Logs tab. Allocation-based: fine for panic hooks and best-effort in
/// signal handlers.
pub fn crash_snapshot(max_lines: usize) -> String {
    let mut out = String::with_capacity(16 * 1024);
    out.push_str("=== CRASH SNAPSHOT (oldest first) ===\n");
    for line in recent_lines(max_lines) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("== LAST OBJC SENDS ==\n");
    let mut sends = recent_objc_sends();
    let skip = sends.len().saturating_sub(32);
    for (class, sel) in sends.drain(skip..) {
        out.push_str(&class);
        out.push(' ');
        out.push_str(&sel);
        out.push('\n');
    }
    out
}

fn write_all_fd(fd: i32, bytes: &[u8]) {
    extern "C" {
        fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    }
    let mut off = 0usize;
    while off < bytes.len() {
        let n = unsafe { write(fd, bytes[off..].as_ptr(), bytes.len() - off) };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

/// Dump the snapshot to the pre-opened crash file. Does nothing when
/// [install_crash_handlers] has not run.
pub fn dump_crash_snapshot(header: &str) {
    let fd = CRASH_FD.load(std::sync::atomic::Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    let mut text = String::from("\n===== ");
    text.push_str(header);
    text.push_str(" =====\n");
    text.push_str(&crash_snapshot(600));
    write_all_fd(fd, text.as_bytes());
}

/// Install fatal-signal handlers and a panic hook that leave the recent log
/// behind in `crash_path` before the process dies. The file is created and
/// held open here so the handler never depends on the allocator being
/// healthy. Idempotent.
/// Local-time YYYYMMDD-HHMMSS stamp (no external date crate).
pub fn timestamp_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Convert to UTC civil date (Hinnant's algorithm) - good enough for
    // file naming and consistent across devices.
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

/// Rotate `crash-*.log` history: keep the newest `keep` files.
pub fn prune_crash_history(dir: &std::path::Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut old: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crash-") && n.ends_with(".log"))
        })
        .collect();
    old.sort();
    while old.len() > keep {
        if let Some(oldest) = old.first().cloned() {
            let _ = std::fs::remove_file(&oldest);
            old.remove(0);
        } else {
            break;
        }
    }
}

pub fn install_crash_handlers(crash_path: &std::path::Path) {
    if CRASH_FD.load(std::sync::atomic::Ordering::Relaxed) >= 0 {
        return;
    }
    if let Some(parent) = crash_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // A non-empty crash.log is PREVIOUS crash evidence - rotate it aside
    // instead of truncating. `File::create` used to silently destroy the
    // last crash on the next launch ("when the game crashes nothing is
    // saved"), because the very first thing a relaunch did was wipe it.
    if std::fs::metadata(crash_path).map(|m| m.len() > 0).unwrap_or(false) {
        if let Some(dir) = crash_path.parent() {
            let rotated = dir.join(format!("crash-{}.log", timestamp_stamp()));
            let _ = std::fs::rename(crash_path, &rotated);
            prune_crash_history(dir, 5);
        }
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crash_path)
    {
        Ok(f) => {
            use std::os::unix::io::AsRawFd;
            let fd = f.as_raw_fd();
            std::mem::forget(f); // keep the fd for the process lifetime
            CRASH_FD.store(fd, std::sync::atomic::Ordering::Relaxed);
        }
        Err(_) => return,
    }

    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
        fn raise(sig: i32) -> i32;
    }
    extern "C" fn fatal_handler(sig: i32) {
        dump_crash_snapshot(&format!("FATAL SIGNAL {sig}"));
        // Restore the default disposition and re-raise so the platform
        // records the real termination status.
        unsafe {
            signal(sig, 0 /* SIG_DFL */);
            raise(sig);
        }
    }
    for sig in [4, 5, 6, 7, 8, 11, 12] {
        // SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGSYS
        unsafe { signal(sig, fatal_handler as *const () as usize) };
    }

    // Panic hook: preserve previous behaviour after dumping.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        dump_crash_snapshot(&format!("RUST PANIC: {info}"));
        previous(info);
    }));
}
