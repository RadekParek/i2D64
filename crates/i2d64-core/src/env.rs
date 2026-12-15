/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! [Environment]: the per-run state every host function receives.
//!
//! This mirrors touchHLE's `Environment`: one struct threaded through
//! every HLE call, holding the memory manager, the dyld registry, the
//! loaded images, the thread table and (type-erased, to avoid a crate
//! cycle) the HLE layer's own state.
//!
//! Dispatch is serialized with a reentrant lock: guest threads run
//! truly in parallel, but HLE implementations are written in
//! touchHLE's single-threaded style (`&mut Environment`). The lock is
//! reentrant because HLE code calls back into guest code (callbacks,
//! `objc_msgSend` to a guest IMP) which may re-enter HLE on the same
//! thread. This is a correctness-first v1 trade-off; see
//! LIMITATIONS.md.

use crate::abi::{HostFn, Regs};
use crate::dyld::DyldRegistry;
use crate::loader::LoadedImage;
use crate::macho::MachO;
use crate::mem::GuestUSize;
use crate::memory::MemoryManager;
use crate::patcher::{PatchKind, PatchSite, TrampolinePool, PATCH_INDEX_TAG};
use crate::settings::{Settings, UnimplementedBehavior};
use crate::thread::ThreadManager;
use i2d64_log::{log_dbg, log_error, log_once, log_warn, CrashReport};
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, Weak};

/// Panic payload used when an unimplemented-symbol stop must unwind
/// instead of exiting the process (tests and the desktop runner).
#[derive(Debug)]
pub struct GuestStop {
    pub reason: String,
    /// `Some(code)` when the stop is a guest `exit(code)` request,
    /// `None` for an unimplemented-symbol / fatal stop.
    pub exit_code: Option<i32>,
}

/// Outcome of a guest run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// Guest entry returned this exit code.
    Exited(i32),
    /// Guest called `exit(code)` (HLE requested process termination
    /// but a handler intercepted it).
    GuestExit(i32),
    /// Stopped on an unimplemented symbol / fatal HLE error.
    Stopped(String),
}

/// Monotonic tick counter for per-call perf accounting. On aarch64 this
/// is `cntvct_el0` (readable from EL0, ~5ns vs clock_gettime's ~20ns);
/// elsewhere a plain monotonic clock with ticks == nanoseconds.
#[inline(always)]
pub fn perf_now_ticks() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ticks: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nomem, nostack));
        ticks
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
    }
}

/// Convert a small tick DELTA to nanoseconds (fixed-point; only valid for
/// deltas well below 2^32 ticks, which per-call spans always are).
#[inline(always)]
pub fn perf_elapsed_ns(t0: u64) -> u64 {
    let delta = perf_now_ticks().wrapping_sub(t0);
    #[cfg(target_arch = "aarch64")]
    {
        use std::sync::atomic::Ordering::Relaxed;
        static NS_TICK_Q32: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut mul = NS_TICK_Q32.load(Relaxed);
        if mul == 0 {
            let freq: u64;
            unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
            if freq == 0 {
                return 0;
            }
            mul = (((1_000_000_000u128) << 32) / freq as u128) as u64;
            NS_TICK_Q32.store(mul, Relaxed);
        }
        ((delta as u128 * mul as u128) >> 32) as u64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        delta
    }
}

/// Monotonic per-thread tag for the lock fast path (tags are never reused,
/// so a dead thread's tag can never alias a live owner).
static THREAD_TAG: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

fn thread_tag() -> u32 {
    thread_local! {
        static MY_TAG: u32 = THREAD_TAG.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    MY_TAG.with(|t| *t)
}

/// A small reentrant mutex with owner tracking (see module docs).
///
/// The uncontended path is lock-free: `fast` is `(owner_tag << 32) |
/// recursion count` and acquisition is a single CAS. Only contention
/// falls through to the parking mutex + condvar. The release side clears
/// `fast` BEFORE checking `waiters`, and a parked thread re-checks `fast`
/// under the parking mutex before sleeping - together those two rules
/// make a lost wakeup impossible.
pub struct ReentrantMutex {
    fast: std::sync::atomic::AtomicU64,
    /// Parking primitive for the contended path only.
    park: Mutex<()>,
    condvar: Condvar,
    waiters: std::sync::atomic::AtomicUsize,
}

impl ReentrantMutex {
    pub fn new() -> ReentrantMutex {
        ReentrantMutex {
            fast: std::sync::atomic::AtomicU64::new(0),
            park: Mutex::new(()),
            condvar: Condvar::new(),
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn lock(&self) -> ReentrantGuard<'_> {
        self.acquire(1);
        ReentrantGuard { mutex: self }
    }

    fn acquire(&self, count: u32) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed};
        let tag = thread_tag();
        let me = (tag as u64) << 32;
        let mut cur = self.fast.load(Acquire);
        loop {
            if cur == 0 {
                match self
                    .fast
                    .compare_exchange(0, me | count as u64, AcqRel, Acquire)
                {
                    Ok(_) => return,
                    Err(actual) => {
                        cur = actual;
                        continue;
                    }
                }
            }
            if (cur >> 32) == tag as u64 {
                // Reentrant entry by the owner.
                self.fast.fetch_add(count as u64, Relaxed);
                return;
            }
            // Contended: bounded optimistic spin first (HLE handlers are
            // overwhelmingly short) before parking on the condvar.
            let mut spins = 0u32;
            while spins < 64 {
                std::hint::spin_loop();
                cur = self.fast.load(Acquire);
                if cur == 0 {
                    break;
                }
                if (cur >> 32) == tag as u64 {
                    self.fast.fetch_add(count as u64, Relaxed);
                    return;
                }
                spins += 1;
            }
            if cur == 0 {
                continue;
            }
            // Park with missed-wakeup protection: hold the parking mutex
            // across the final check and the sleep, exactly as a condvar
            // requires.
            self.waiters.fetch_add(1, AcqRel);
            let guard = self.park.lock().unwrap_or_else(|e| e.into_inner());
            let recheck = self.fast.load(Acquire);
            if recheck == 0 || (recheck >> 32) == tag as u64 {
                drop(guard);
                self.waiters.fetch_sub(1, AcqRel);
                cur = self.fast.load(Acquire);
                continue;
            }
            let guard = self.condvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            drop(guard);
            self.waiters.fetch_sub(1, AcqRel);
            cur = self.fast.load(Acquire);
        }
    }

    /// Release the lock completely and return the recursion count.
    /// Blocking HLE calls (pthread_cond_wait, queue sync waits) use
    /// this so other guest threads can enter the environment while
    /// this thread waits; [reacquire] restores the count afterwards.
    /// The caller must not touch the Environment between the two.
    pub fn release_all(&self) -> u32 {
        use std::sync::atomic::Ordering::{Acquire, Release};
        let tag = thread_tag();
        let cur = self.fast.load(Acquire);
        if (cur >> 32) != tag as u64 {
            return 0;
        }
        let count = (cur & 0xffff_ffff) as u32;
        self.fast.store(0, Release);
        self.wake_if_waiters();
        count
    }

    /// Restore a count previously returned by [release_all].
    pub fn reacquire(&self, count: u32) {
        if count != 0 {
            self.acquire(count);
        }
    }

    fn unlock(&self) {
        use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        let tag = thread_tag();
        let cur = self.fast.load(Acquire);
        if (cur >> 32) != tag as u64 {
            return;
        }
        if (cur & 0xffff_ffff) > 1 {
            self.fast.fetch_sub(1, Relaxed);
            return;
        }
        // Last release of the recursion: clear FIRST (so a waiter's
        // pre-sleep re-check sees the free lock), then notify.
        self.fast.store(0, Release);
        self.wake_if_waiters();
    }

    fn wake_if_waiters(&self) {
        if self.waiters.load(std::sync::atomic::Ordering::Acquire) != 0 {
            let _g = self.park.lock().unwrap_or_else(|e| e.into_inner());
            self.condvar.notify_one();
        }
    }
}

impl Default for ReentrantMutex {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ReentrantGuard<'a> {
    mutex: &'a ReentrantMutex,
}

impl Drop for ReentrantGuard<'_> {
    fn drop(&mut self) {
        self.mutex.unlock();
    }
}

impl std::fmt::Debug for ReentrantMutex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReentrantMutex")
    }
}

/// One unimplemented symbol that guest code hit and (in auto-stub /
/// return-zero mode) was faked with a return of 0: how often, and
/// where it was first called from. The first-hit caller is what
/// makes the log actionable; later hits only bump the counter.
#[derive(Debug, Clone)]
pub struct AutoStubHit {
    pub count: u32,
    pub first_caller: String,
    pub first_pc: u64,
}

/// The structured log block for an unimplemented-symbol hit.
///
/// Format contract (kept stable on purpose — humans skim it, agents
/// grep it): the first line is
/// `[tag] symbol=<name> action=<what> caller=<symbolicated caller> pc=<hex> image=<image>`,
/// followed by indented lines saying what happened, what was done
/// about it, and how to fix it.
/// Push `val` exactly as `format!("{:#x}")` would render it (lowercase,
/// `0x` prefix, no padding) without the temporary allocations.
fn push_hex(out: &mut String, val: u64) {
    out.push_str("0x");
    if val == 0 {
        out.push('0');
        return;
    }
    let mut shift = 60;
    while shift > 0 && (val >> shift) & 0xf == 0 {
        shift -= 4;
    }
    loop {
        let nibble = ((val >> shift) & 0xf) as u32;
        out.push(char::from_digit(nibble, 16).unwrap_or('0'));
        if shift == 0 {
            break;
        }
        shift -= 4;
    }
}

fn unimplemented_log_text(
    tag: &str,
    symbol: &str,
    action: &str,
    _consequence: &str,
    caller: &str,
    pc: u64,
    image: &str,
) -> String {
    format!("{tag} symbol={symbol} action={action} caller={caller} pc={pc:#018x} image={image}")
}

/// Zero the return registers the way a faked return of 0 does
/// (x0, x1 and the low float result register), preserving `this` (`x0`)
/// for C++ member mutators/constructors/operators that return `*this`.
fn fake_zero_return(symbol: &str, regs: &mut Regs) {
    let clean = symbol
        .strip_prefix("missing:")
        .unwrap_or(symbol)
        .trim_start_matches('_');
    let returns_this = clean.starts_with("ZN")
        && (clean.contains("6insert")
            || clean.contains("7replace")
            || clean.contains("6append")
            || clean.contains("6assign")
            || clean.contains("5erase")
            || clean.contains("C1E")
            || clean.contains("C2E")
            || clean.contains("D1E")
            || clean.contains("D2E")
            || clean.contains("aSE")
            || clean.contains("lsE")
            || clean.contains("rsE"));
    if !returns_this {
        regs.set_ret_int(0);
    }
    regs.set_ret_int2(0);
    regs.v[0] = [0, 0];
}

/// Everything one guest run needs. Constructed by the host (desktop
/// CLI, Android JNI, or a test), filled in by the loader, then handed
/// to guest code.
/// Owns a session environment while Android guest workers are alive.
pub struct GuestSession(std::cell::UnsafeCell<Environment>);

// SAFETY: the environment's reentrant lock serializes host-side access.
// Native guest code runs on each worker's own stack, outside that lock.
unsafe impl Send for GuestSession {}
unsafe impl Sync for GuestSession {}

impl GuestSession {
    pub fn new(env: Environment) -> Arc<Self> {
        let session = Arc::new(Self(std::cell::UnsafeCell::new(env)));
        unsafe { (*session.as_ptr()).worker_session = Some(Arc::downgrade(&session)) };
        session
    }

    pub fn as_ptr(&self) -> *mut Environment {
        self.0.get()
    }

    pub fn run_worker(
        &self,
        entry: u64,
        argument: u64,
        handle: u64,
        custom_stack: Option<(u64, usize)>,
    ) -> Result<u64, String> {
        let env_ptr = self.as_ptr();
        let lock = unsafe { (*env_ptr).lock.clone() };
        let stack = {
            let _guard = lock.lock();
            let env = unsafe { &mut *env_ptr };
            if !env.memory.is_mapped(entry, 4) {
                return Err(format!("invalid guest worker entry {entry:#x}"));
            }
            let registered = match custom_stack {
                Some((base, size)) => env.threads.register_current_with_stack(
                    &mut env.memory,
                    false,
                    entry,
                    argument,
                    base,
                    size,
                ),
                None => env
                    .threads
                    .register_current(&mut env.memory, false, entry, argument),
            };
            registered.map_err(|err| err.to_string())?;
            env.threads
                .current_mut()
                .expect("registered worker")
                .pthread_ptr = handle;
            env.threads.current_stack_top()
        };
        // SAFETY: this worker registered a disjoint stack and holds the session
        // owner throughout execution. The trampoline uses the same environment lock.
        unsafe { crate::abi::run_guest_worker(env_ptr, entry, argument, stack) }
    }
}

// ---------------------------------------------------------------------------
// In-session performance counters (pure telemetry, zero behavior change).
//
// Every run-loop stage and every dispatched HLE symbol accumulates wall
// time here; `Environment::report_perf_if_due` flushes a windowed summary
// into the session log as `[frameprofile]` / `[hletime]` lines. This is
// what localizes a frame stall to a run-loop stage and then to the exact
// HLE symbol inside it. All counters are plain fields: every writer holds
// `&mut Environment` (the dispatch lock serializes dispatch).
// ---------------------------------------------------------------------------

/// Run-loop stage slots for [`PerfStats::stage_ns`].
pub const STAGE_TOUCHES: usize = 0;
pub const STAGE_QUEUE: usize = 1;
pub const STAGE_LINKS: usize = 2;
pub const STAGE_AUDIO: usize = 3;
pub const STAGE_KEYBOARD: usize = 4;
pub const STAGE_COMPOSITE: usize = 5;
pub const STAGE_PACE_SLEEP: usize = 6;
pub const STAGE_PACE_REACQ: usize = 7;
const STAGE_COUNT: usize = 8;

const STAGE_NAMES: [&str; STAGE_COUNT] = [
    "touch",
    "queue",
    "links",
    "audio",
    "key",
    "comp",
    "pace_sleep",
    "pace_reacq",
];

#[derive(Default)]
pub struct PerfStats {
    /// Wall nanoseconds per run-loop stage since the last report.
    pub stage_ns: [u64; STAGE_COUNT],
    /// Wall nanoseconds / call count per HLE symbol, indexed by dyld index.
    pub hle_ns: Vec<u64>,
    pub hle_calls: Vec<u64>,
    /// Patched-import dispatches (no dyld entry of their own).
    pub patch_ns: u64,
    pub patch_calls: u64,
    /// Run-loop iterations since the last report.
    pub frames: u64,
    /// Start of the current report window.
    pub window_start: Option<std::time::Instant>,
}

pub struct Environment {
    pub settings: Settings,
    pub memory: MemoryManager,
    pub dyld: DyldRegistry,
    pub images: Vec<LoadedImage>,
    /// Paths already loaded (dedupe for recursive dylib loading).
    pub loaded_paths: HashSet<PathBuf>,
    /// Install name -> image index.
    pub images_by_install_name: HashMap<String, usize>,
    /// Defined guest symbols (name -> runtime address), from export
    /// tries and symbol tables.
    pub defined_symbols: HashMap<String, u64>,
    /// HLE-provided data symbols (name -> guest address of the
    /// variable): `environ`, `__stdinp`, `OBJC_CLASS_$_NSString`, ...
    /// Checked by the loader before the host-stub registry, since a
    /// data bind must receive the variable's address, not a stub.
    pub hle_variables: HashMap<String, GuestUSize>,
    pub patch_sites: Vec<PatchSite>,
    pub trampolines: Option<TrampolinePool>,
    /// Stub address -> host-function index.
    pub host_stubs: HashMap<u64, u32>,
    /// Missing-symbol stub index -> symbol name (for lazy binds we
    /// resolved eagerly to the unimplemented handler).
    pub missing_stub_names: HashMap<u32, String>,
    /// Unimplemented symbols hit this run (auto-stub / return-zero
    /// fakes), keyed by symbol name. See [AutoStubHit]. Listed in
    /// crash reports and drained by [Environment::log_auto_stub_summary].
    pub auto_stub_hits: HashMap<String, AutoStubHit>,
    /// Index currently being dispatched (for the missing-symbol
    /// handler; saved/restored around nested dispatch).
    pub current_dispatch_index: u32,
    /// Darwin syscall handler, registered by the HLE layer.
    pub syscall_fn: Option<HostFn>,
    /// Called after an image's fixups are applied (the HLE layer uses
    /// this to register ObjC classes/categories/protocols).
    pub on_image_loaded: Option<fn(&mut Environment, usize)>,
    /// Called by the loader when a data/class symbol might be dynamically
    /// synthesized by the HLE layer (e.g. `_OBJC_CLASS_$_*`, `_NS*`).
    pub on_resolve_hle_variable: Option<fn(&mut Environment, &str) -> Option<GuestUSize>>,
    /// Called by the loader when a *function* symbol is about to become a
    /// return-0 missing-symbol stub. Lets the HLE layer whole families of
    /// mangled names (all `std::string` operator+ overloads, for example)
    /// route to one real implementation instead of dying stub by stub.
    pub on_missing_symbol_fn: Option<fn(&str) -> Option<HostFn>>,
    /// Pending guest stop captured inside `dispatch_from_asm` when
    /// escaping an active `i2d64_call_guest_asm` frame without unwinding
    /// across assembly/Mach-O frames.
    pub pending_stop: Mutex<HashMap<std::thread::ThreadId, GuestStop>>,
    /// A noreturn host call the trampoline must tail-branch to (target,
    /// x0..x2 args) once the dispatch frames are gone - e.g. `__cxa_throw`,
    /// which must see the guest frames directly for the exception unwinder
    /// to walk from the throw site to the guest's `catch`.
    pub tail_forward: Option<(u64, [u64; 3])>,
    pub threads: ThreadManager,
    /// App sandbox root: guest paths are mapped under here.
    pub sandbox_root: PathBuf,
    /// The .app bundle directory, if known.
    pub app_bundle: Option<PathBuf>,
    /// Where crash reports go (empty = disabled).
    pub crash_report_path: Option<PathBuf>,
    /// When true, an unimplemented-symbol stop panics with
    /// [GuestStop] instead of exiting the process (tests).
    pub panic_on_stop: bool,
    /// Set when the guest asked to exit (run loop should wind down).
    pub exit_requested: std::sync::atomic::AtomicBool,
    pub exit_code: Mutex<Option<i32>>,
    /// Type-erased HLE state (i2d64-hle's `State`).
    pub hle_state: Option<Box<dyn Any + Send>>,
    /// Safe-point hook invoked at every host dispatch (HLE attaches its
    /// async signal pump here: guest signal handlers run between guest
    /// calls, never in the middle of one).
    pub dispatch_hook: Option<fn(&mut Environment)>,
    /// Re-entrancy guard for [Self::dispatch_hook].
    pub in_dispatch_hook: bool,
    /// The dispatch lock (see module docs).
    pub lock: Arc<ReentrantMutex>,
    pub perf: PerfStats,
    worker_session: Option<Weak<GuestSession>>,
    /// App metadata for crash reports.
    pub app_name: String,
    pub app_arch: String,
    /// Mach-O of the main executable (kept for symbolication helpers).
    pub main_macho: Option<MachO>,
    /// When the run started.
    pub started_at: std::time::Instant,
    /// Full crash report text captured on stop/crash for the Crash Handler UI.
    pub last_crash_report: Mutex<Option<String>>,
}

impl Environment {
    pub fn new(settings: Settings) -> Environment {
        Environment {
            settings,
            memory: MemoryManager::new(),
            dyld: DyldRegistry::new(),
            images: Vec::new(),
            loaded_paths: HashSet::new(),
            images_by_install_name: HashMap::new(),
            defined_symbols: HashMap::new(),
            hle_variables: HashMap::new(),
            patch_sites: Vec::new(),
            trampolines: None,
            host_stubs: HashMap::new(),
            missing_stub_names: HashMap::new(),
            auto_stub_hits: HashMap::new(),
            current_dispatch_index: 0,
            syscall_fn: None,
            on_image_loaded: None,
            on_resolve_hle_variable: None,
            on_missing_symbol_fn: None,
            pending_stop: Mutex::new(HashMap::new()),
            tail_forward: None,
            threads: ThreadManager::new(),
            sandbox_root: std::env::temp_dir(),
            app_bundle: None,
            crash_report_path: None,
            panic_on_stop: false,
            exit_requested: std::sync::atomic::AtomicBool::new(false),
            exit_code: Mutex::new(None),
            hle_state: None,
            dispatch_hook: None,
            in_dispatch_hook: false,
            lock: Arc::new(ReentrantMutex::new()),
            perf: PerfStats::default(),
            worker_session: None,
            app_name: String::new(),
            app_arch: String::new(),
            main_macho: None,
            started_at: std::time::Instant::now(),
            last_crash_report: Mutex::new(None),
        }
    }

    pub fn force_unlock_current_thread(&self) {
        let _ = self.lock.release_all();
    }

    pub fn take_last_crash_report(&self) -> Option<String> {
        self.last_crash_report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Borrow the HLE layer state. Panics if not installed — the host
    /// must call `i2d64_hle::register_all` before running guest code.
    pub fn hle<T: 'static>(&mut self) -> &mut T {
        self.hle_state
            .as_deref_mut()
            .and_then(|b| b.downcast_mut::<T>())
            .expect("HLE state not installed; call i2d64_hle::register_all first")
    }

    pub fn hle_opt<T: 'static>(&mut self) -> Option<&mut T> {
        self.hle_state
            .as_deref_mut()
            .and_then(|b| b.downcast_mut::<T>())
    }

    pub fn set_hle_state<T: 'static + Send>(&mut self, state: T) {
        self.hle_state = Some(Box::new(state));
    }

    pub fn lock_env(&self) -> ReentrantGuard<'_> {
        self.lock.lock()
    }

    /// Entry point from assembly trampolines: lock first, then form
    /// `&mut` references (see module docs for why).
    ///
    /// # Safety
    /// `env` must point at a live Environment for the duration of the
    /// call (the trampolines guarantee this via `I2D64_CURRENT_ENV`),
    /// and `regs` at a valid saved register file.
    pub fn worker_session(&self) -> Option<Arc<GuestSession>> {
        self.worker_session.as_ref()?.upgrade()
    }

    pub fn take_pending_stop(&self) -> Option<GuestStop> {
        self.pending_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&std::thread::current().id())
    }

    /// Dispatcher entered from the generated stubs with the environment
    /// pointer `env` the stubs were started with, a raw dispatcher `index`
    /// (plain, [crate::dyld::BARE_INDEX_TAG]- or
    /// [crate::patcher::PATCH_INDEX_TAG]-tagged) and the guest register
    /// frame `regs` the stub spilled.
    ///
    /// # Safety
    /// `env` must be the live environment pointer for the running guest
    /// instance and `regs` a valid spill frame for the current call; the
    /// assembly stubs guarantee both by construction. The returned host
    /// `sp` must only be passed to `i2d64_pop_host_sp`.
    pub unsafe fn dispatch_from_asm(env: *mut Environment, index: u32, regs: *mut Regs) -> u64 {
        // Bare handlers (pure memory ops / no-op locks): no environment
        // access, no lock, no timers. This is the volume class in C++
        // games (memcpy family at Minecraft's worker rates) and it must
        // not serialize worker threads on the environment lock. Falls
        // through to the locked path on a stale/unpublished index.
        if index & crate::dyld::BARE_INDEX_TAG != 0 {
            if let Some(f) = crate::dyld::lookup_bare(index & !crate::dyld::BARE_INDEX_TAG) {
                i2d64_log::note_guest_call();
                // SAFETY: regs is the trampoline's saved register file.
                let regs_mut = unsafe { &mut *regs };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    f(regs_mut);
                }));
                if result.is_err() {
                    // Bare handlers must not panic; if one does, stop the
                    // guest cleanly like any HLE panic.
                    let env_mut = unsafe { &mut *env };
                    if crate::abi::has_active_guest_frame() {
                        let stop = GuestStop {
                            reason: "guest HLE panic (bare handler)".to_string(),
                            exit_code: None,
                        };
                        env_mut
                            .pending_stop
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(std::thread::current().id(), stop);
                        return crate::abi::i2d64_pop_host_sp();
                    }
                    std::process::abort();
                }
                return 0;
            }
        }
        // SAFETY: forwarded from the caller contract above.
        let lock = unsafe { (*env).lock.clone() };
        let guard = lock.lock();
        // SAFETY: we hold the environment lock; no other thread is
        // inside HLE code on this environment right now.
        let env_mut = unsafe { &mut *env };
        // SAFETY: regs is the trampoline's saved register file.
        let regs_mut = unsafe { &mut *regs };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env_mut.dispatch_locked(index, regs_mut);
        })) {
            Ok(()) => {
                if let Some((target, args)) = env_mut.tail_forward.take() {
                    crate::abi::I2D64_TAIL_TARGET
                        .store(target, std::sync::atomic::Ordering::Relaxed);
                    for (slot, value) in crate::abi::I2D64_TAIL_ARGS.iter().zip(args) {
                        slot.store(value, std::sync::atomic::Ordering::Relaxed);
                    }
                    // Release the environment lock before the trampoline
                    // abandons these frames for the tail branch.
                    drop(guard);
                    return 2;
                }
                0
            }
            Err(payload) => {
                if crate::abi::has_active_guest_frame() {
                    let stop = match payload.downcast::<GuestStop>() {
                        Ok(s) => *s,
                        Err(_) => GuestStop {
                            reason: "guest HLE panic".to_string(),
                            exit_code: None,
                        },
                    };
                    env_mut
                        .pending_stop
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(std::thread::current().id(), stop);
                    return crate::abi::i2d64_pop_host_sp();
                }
                if let Some(stop) = payload.downcast_ref::<GuestStop>() {
                    if !env_mut.panic_on_stop {
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                        let _ = std::io::stderr().flush();
                        let code = stop.exit_code.unwrap_or(70);
                        // SAFETY: _exit never returns.
                        libc_exit(code)
                    }
                }
                std::panic::resume_unwind(payload);
            }
        }
    }

    /// Dispatch a host-function index (or patch index). Caller must
    /// hold the environment lock or be single-threaded (tests).
    pub fn dispatch(&mut self, index: u32, regs: &mut Regs) {
        self.dispatch_locked(index, regs);
    }

    fn dispatch_locked(&mut self, index: u32, regs: &mut Regs) {
        if index & PATCH_INDEX_TAG != 0 {
            let site_id = index & !PATCH_INDEX_TAG;
            // TLS-base reads (errno, locale caches, allocator
            // thread-locals) and counter reads (guest timers) are by far
            // the most frequent patched sites in C++ games - Minecraft
            // class titles hit them hundreds of thousands of times per
            // second. They touch no shared state, so answer them from the
            // per-thread cache / counter before ANY bookkeeping (call
            // counter, signal pump, timers).
            if let Some(kind) = self.patch_sites.get(site_id as usize).map(|site| site.kind) {
                match kind {
                    crate::patcher::PatchKind::TlsRead { rt } => {
                        if (rt as usize) < 31 {
                            let tls = crate::thread::current_guest_tls_base();
                            regs.x[rt as usize] = if tls != 0 {
                                tls
                            } else {
                                self.threads.current_tls_base()
                            };
                        }
                        return;
                    }
                    crate::patcher::PatchKind::CounterRead { rt, reg } => {
                        if (rt as usize) < 31 {
                            regs.x[rt as usize] = crate::patcher::emulated_counter_value(reg);
                        }
                        return;
                    }
                    crate::patcher::PatchKind::Syscall => {}
                }
            }
            i2d64_log::note_guest_call();
            // Async signal delivery safe point (see below).
            if let Some(hook) = self.dispatch_hook {
                if !self.in_dispatch_hook {
                    self.in_dispatch_hook = true;
                    hook(self);
                    self.in_dispatch_hook = false;
                }
            }
            let perf_t0 = perf_now_ticks();
            self.dispatch_patch(site_id, regs);
            self.perf.patch_ns += perf_elapsed_ns(perf_t0);
            self.perf.patch_calls += 1;
            return;
        }
        i2d64_log::note_guest_call();
        // Async signal delivery safe point: run queued guest handlers
        // between guest calls (skipped while a handler is already running,
        // so handlers execute with delivery blocked - like real sigmasks).
        if let Some(hook) = self.dispatch_hook {
            if !self.in_dispatch_hook {
                self.in_dispatch_hook = true;
                hook(self);
                self.in_dispatch_hook = false;
            }
        }
        let previous = self.current_dispatch_index;
        self.current_dispatch_index = index;
        let perf_t0 = perf_now_ticks();
        let trace = i2d64_log::trace_hle_calls_enabled();
        match self.dyld.entry(index).map(|e| {
            // The crash-call ring drops allocator / lifecycle boilerplate
            // (i2d64_log::trace_is_noise), lock/unlock and TLV-bootstrap
            // churn, and ObjC ARC / msgSend spam, and the debug log only
            // prints at debug level. Building the argument description
            // for those calls cost more than many handlers themselves at
            // Minecraft's 100k+ calls per second, so the text (and even
            // the name clone) is only made when something will actually
            // keep it: identical ring and verbose output, minus the
            // waste.
            let dbg_on = trace && i2d64_log::debug_enabled(module_path!());
            // Ring eligibility is precomputed per entry at registration
            // (the name matching used to run on every call in trace mode).
            let ring_wants = trace && e.ring_eligible;
            let keep = ring_wants || dbg_on;
            (keep, ring_wants, dbg_on, e.func)
        }) {
            Some((keep, ring_wants, dbg_on, func)) => {
                // Argument decoding only for the verbose debug log; the
                // crash ring stores raw registers and decodes at crash
                // time (decoding per call cost more than many handlers).
                let args = if dbg_on { self.describe_call_args(regs) } else { String::new() };
                // Snapshot the argument registers before the handler runs:
                // x0 comes back holding the return value.
                let mut x = [0u64; 8];
                x.copy_from_slice(&regs.x[..8]);
                let call_pc = regs.pc;
                // Snapshot the first bytes behind x0 now - by crash-report
                // time the caller's buffers are freed or reused.
                let mut preview = [0u8; 32];
                let mut preview_len = 0u16;
                if ring_wants && x[0] >= 0x10000 {
                    if let Some(region) = self
                        .memory
                        .region_containing(x[0])
                        .filter(|r| r.prot & crate::memory::PROT_READ != 0 && r.contains(x[0], 1))
                    {
                        let take = ((region.end() - x[0]).min(32)) as usize;
                        for (slot, off) in preview.iter_mut().zip(0..take) {
                            *slot = unsafe { *((x[0] + off as u64) as *const u8) };
                            preview_len += 1;
                        }
                    }
                }
                // When x0 is a libc++ string object, follow it to the text
                // it holds: crash reports need the document itself, and by
                // report time the buffer is freed or reused.
                let mut content = [0u8; 32];
                let mut content_len = 0u16;
                if ring_wants && preview_len >= 24 {
                    let tag = preview[23];
                    if tag & 0x80 == 0 {
                        let size = ((tag & 0x7f) as usize).min(22);
                        content[..size].copy_from_slice(&preview[..size]);
                        content_len = size as u16;
                    } else {
                        let ptr = u64::from_le_bytes(preview[0..8].try_into().unwrap_or_default());
                        let size = u64::from_le_bytes(preview[8..16].try_into().unwrap_or_default());
                        if ptr >= 0x10000 && (1..=16 * 1024 * 1024).contains(&size) {
                            if let Some(region) = self.memory.region_containing(ptr).filter(|r| {
                                r.prot & crate::memory::PROT_READ != 0 && r.contains(ptr, 1)
                            }) {
                                let take = ((region.end() - ptr).min(32).min(size)) as usize;
                                for (slot, off) in content.iter_mut().zip(0..take) {
                                    *slot = unsafe { *((ptr + off as u64) as *const u8) };
                                    content_len += 1;
                                }
                            }
                        }
                    }
                }
                func(self, regs);
                // Always-on breadcrumbs: crash-time "last HLE calls"
                // evidence even when tracing is off (the ABR null-deref
                // crash died with no call data at all). Lock-free and
                // allocation-free per call.
                if let Some(name) = self.dyld.entry(index).map(|e| e.name.as_str()) {
                    i2d64_log::note_call_fast(
                        name,
                        call_pc,
                        regs.x[0],
                        crate::thread::current_guest_thread_id() as u32,
                    );
                }
                if keep {
                    // Re-lookup for the (static) name: the entry table is
                    // immutable after registration, and this keeps the hot
                    // path free of per-call String clones.
                    if let Some(name) = self.dyld.entry(index).map(|e| e.name.as_str()) {
                    if ring_wants {
                        i2d64_log::record_call_raw(
                            name,
                            call_pc,
                            x,
                            regs.x[0],
                            preview,
                            preview_len,
                            content,
                            content_len,
                            crate::thread::current_guest_thread_id() as u32,
                        );
                    }
                    if dbg_on {
                        let mut line = String::with_capacity(name.len() + args.len() + 48);
                        line.push_str(name);
                        line.push_str(" (pc ");
                        push_hex(&mut line, regs.pc);
                        line.push(')');
                        line.push_str(&args);
                        line.push_str(" -> ");
                        push_hex(&mut line, regs.x[0]);
                        i2d64_log::log_dbg!("hle: {line}");
                    }
                    }
                }
            }
            None => {
                self.unimplemented(&format!("<host function #{index}>"), regs);
            }
        }
        let perf_ns = perf_elapsed_ns(perf_t0);
        let slot = (index & !(crate::dyld::BARE_INDEX_TAG | PATCH_INDEX_TAG)) as usize;
        if self.perf.hle_ns.len() <= slot {
            self.perf.hle_ns.resize(slot + 1, 0);
            self.perf.hle_calls.resize(slot + 1, 0);
        }
        self.perf.hle_ns[slot] += perf_ns;
        self.perf.hle_calls[slot] += 1;
        self.current_dispatch_index = previous;
    }

    /// Emit a windowed `[frameprofile]` / `[hletime]` performance report
    /// into the session log once at least two seconds have accumulated.
    /// Pure telemetry - counters only, reset every window. The frame
    /// profile localizes stalls to a run-loop stage; `hletime` names the
    /// HLE symbols that ate the window (their elapsed time includes any
    /// blocking waits inside the handler).
    pub fn report_perf_if_due(&mut self) {
        let now = std::time::Instant::now();
        let start = *self.perf.window_start.get_or_insert(now);
        let elapsed = now.duration_since(start);
        if elapsed < std::time::Duration::from_secs(2) || self.perf.frames == 0 {
            return;
        }
        let secs = elapsed.as_secs_f64();
        let frames = self.perf.frames;
        let mut stage = String::new();
        for (i, name) in STAGE_NAMES.iter().enumerate() {
            let ms = self.perf.stage_ns[i] as f64 / 1e6 / frames as f64;
            stage.push_str(&format!(" {name}={ms:.1}"));
        }
        let mut hle_calls = 0u64;
        let mut top: Vec<(u64, u64, u32)> = Vec::new();
        for (slot, ns) in self.perf.hle_ns.iter().copied().enumerate() {
            let calls = self.perf.hle_calls[slot];
            if calls == 0 {
                continue;
            }
            hle_calls += calls;
            top.push((ns, calls, slot as u32));
        }
        top.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        top.truncate(8);
        let mut top_str = String::new();
        for (ns, calls, idx) in top {
            let name = self
                .dyld
                .entry(idx)
                .map(|e| e.name.clone())
                .unwrap_or_else(|| format!("sym#{idx}"));
            let short = name.strip_prefix('_').unwrap_or(&name);
            top_str.push_str(&format!(" {short}={:.1}ms/{}", ns as f64 / 1e6, calls));
        }
        i2d64_log::log_info!(
            "[frameprofile] fps={:.1} frames={frames} | ms/frame:{stage} | hle={:.0}/s patched={:.0}/s",
            frames as f64 / secs,
            hle_calls as f64 / secs,
            self.perf.patch_calls as f64 / secs
        );
        i2d64_log::log_info!("[hletime] top in window:{top_str}");
        self.perf = PerfStats {
            window_start: Some(now),
            ..Default::default()
        };
    }

    /// Render x0-x3 for verbose call tracing: guest C strings shown as
    /// text when the pointer looks like one, everything else as hex. This
    /// is what makes the verbose log enough to reconstruct every call a
    /// game made and what it saw back.
    /// Decode a libc++ string object at `addr` (SSO or long form) and
    /// return a bounded preview of its characters. Crash-time diagnostics
    /// only; malformed objects return None.
    fn peek_string_object(&self, addr: u64, region: &crate::memory::Region) -> Option<String> {
        if !region.contains(addr, 24) {
            return None;
        }
        let read64 = |off: u64| -> u64 { unsafe { *((addr + off) as *const u64) } };
        let tag = unsafe { *((addr + 23) as *const u8) };
        let (data, size) = if tag & 0x80 != 0 {
            let ptr = read64(0);
            let size = read64(8);
            if size > 4096 || size == 0 {
                return None;
            }
            (ptr, size as usize)
        } else {
            let size = (tag & 0x7f) as usize;
            if size == 0 || size > 22 {
                return None;
            }
            (addr, size)
        };
        let region = self.memory.region_containing(data)?.clone();
        if region.prot & crate::memory::PROT_READ == 0 || !region.contains(data, size as u64)
        {
            return None;
        }
        let mut out = String::from("str<");
        let printable = (0..size)
            .take(96)
            .map(|i| unsafe { *((data + i as u64) as *const u8) })
            .all(|b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t');
        if printable {
            for i in 0..size.min(96) {
                out.push(unsafe { *((data + i as u64) as *const u8) } as char);
            }
        } else {
            for i in 0..size.min(24) {
                out.push_str(&format!("{:02x} ", unsafe {
                    *((data + i as u64) as *const u8)
                }));
            }
        }
        if size > 96 {
            out.push_str(&format!("..({size}B)"));
        }
        out.push('>');
        Some(out)
    }

    fn describe_call_args(&self, regs: &Regs) -> String {
        const KEYS: [&str; 4] = [" x0=", " x1=", " x2=", " x3="];
        let mut out = String::with_capacity(64);
        for (i, val) in regs.x[..4].iter().enumerate() {
            out.push_str(KEYS[i]);
            let untagged = val & 0x00ff_ffff_ffff_ffff;
            if let Some(region) = self.memory.region_containing(untagged).filter(|region| {
                region.prot & crate::memory::PROT_READ != 0 && region.contains(untagged, 1)
            }) {
                // Peek a bounded C string at the pointer (stack buffer:
                // this runs for every traced call).
                let mut bytes = [0u8; 120];
                let mut len = 0usize;
                let mut ok = true;
                for off in 0..(region.end() - untagged).min(120) {
                    let b = unsafe { *((untagged + off) as *const u8) };
                    if b == 0 {
                        break;
                    }
                    if !(0x20..0x7f).contains(&b) && b != b'\n' && b != b'\t' {
                        ok = false;
                        break;
                    }
                    bytes[len] = b;
                    len += 1;
                }
                if ok && len > 0 {
                    out.push('"');
                    out.push_str(&String::from_utf8_lossy(&bytes[..len]));
                    out.push('"');
                    continue;
                }
                if !ok || len == 0 {
                    // Not a C string at the address. For C++ string methods
                    // the argument is the string OBJECT (24 bytes) - decode
                    // it and preview the actual characters, which is what
                    // was being parsed/formatted when things went wrong. Long
                    // objects start with pointer bytes (non-printable), so
                    // this must run before the raw-bytes fallback too.
                    if let Some(text) = self.peek_string_object(untagged, region) {
                        out.push_str(&text);
                        continue;
                    }
                }
                if !ok {
                    // Binary buffer: show a hex preview instead of a bare
                    // address so crash logs reveal what was being parsed.
                    out.push_str("buf{");
                    for off in 0..(region.end() - untagged).min(24) {
                        let b = unsafe { *((untagged + off) as *const u8) };
                        out.push_str(&format!("{b:02x} "));
                    }
                    out.push('}');
                    continue;
                }
            }
            push_hex(&mut out, *val);
        }
        out
    }

    fn dispatch_patch(&mut self, site_id: u32, regs: &mut Regs) {
        let Some(site) = self.patch_sites.get(site_id as usize).copied() else {
            log_error!("patch dispatch for unknown site {site_id}");
            regs.set_ret_int(0);
            return;
        };
        match site.kind {
            PatchKind::Syscall => {
                let nr = regs.x[16] as u32;
                if i2d64_log::trace_hle_calls_enabled() {
                    i2d64_log::record_call(format!("syscall {nr} (guest pc {:#x})", site.addr));
                }
                match self.syscall_fn {
                    Some(func) => func(self, regs),
                    None => {
                        self.unimplemented(&format!("Darwin syscall {nr}"), regs);
                    }
                }
            }
            PatchKind::TlsRead { rt } => {
                let tls = self.threads.current_tls_base();
                if (rt as usize) < 31 {
                    regs.x[rt as usize] = tls;
                }
            }
            PatchKind::CounterRead { rt, reg } => {
                if (rt as usize) < 31 {
                    regs.x[rt as usize] = crate::patcher::emulated_counter_value(reg);
                }
            }
        }
    }

    /// Guest code called a symbol that is not implemented.
    ///
    /// Behaviour, in priority order:
    /// 1. `settings.auto_stub` on: fake a return of 0 and keep
    ///    running. Logged loudly (see [unimplemented_log_text]) and
    ///    counted in [Environment::auto_stub_hits].
    /// 2. `settings.unimplemented_behavior == ReturnZero`: same fake
    ///    return, with the same logging shape.
    /// 3. Otherwise: stop the run with a crash report.
    ///
    /// Every hit is counted before branching, so crash reports and
    /// the end-of-run summary can list exactly what is missing.
    pub fn unimplemented(&mut self, symbol: &str, regs: &mut Regs) {
        let caller = self.symbolicate(regs.pc);
        let caller_text = caller.as_deref().unwrap_or("<unknown>");
        let image = self
            .image_name_for_pc(regs.pc)
            .unwrap_or_else(|| "<unknown>".to_string());
        let hit_count = {
            let hit = self
                .auto_stub_hits
                .entry(symbol.to_string())
                .or_insert_with(|| AutoStubHit {
                    count: 0,
                    first_caller: caller_text.to_string(),
                    first_pc: regs.pc,
                });
            hit.count += 1;
            hit.count
        };
        let first_hit = hit_count == 1;

        if self.settings.auto_stub {
            if first_hit {
                log_warn!(
                    "{}",
                    unimplemented_log_text(
                        "[auto-stub]",
                        symbol,
                        "auto-stub (fake return 0)",
                        "auto-stub returned 0 (x0/x1/v0 zeroed) so the app keeps \
                         running; the real result may differ and the app may \
                         misbehave later because of this",
                        caller_text,
                        regs.pc,
                        &image,
                    )
                );
            } else {
                log_dbg!(
                    "[auto-stub] symbol={symbol} repeat hit #{hit_count} caller={caller_text} pc={:#018x} image={image}",
                    regs.pc
                );
            }
            i2d64_log::record_call(format!(
                "AUTO-STUB {symbol} from {:#x} (hit #{hit_count})",
                regs.pc
            ));
            fake_zero_return(symbol, regs);
            return;
        }

        match self.settings.unimplemented_behavior {
            UnimplementedBehavior::ReturnZero => {
                if first_hit {
                    log_warn!(
                        "{}",
                        unimplemented_log_text(
                            "[unimplemented]",
                            symbol,
                            "return-zero",
                            "returned 0 per the unimplemented_behavior setting; \
                             the real result may differ",
                            caller_text,
                            regs.pc,
                            &image,
                        )
                    );
                } else {
                    log_dbg!(
                        "[unimplemented] symbol={symbol} repeat hit #{hit_count} caller={caller_text} pc={:#018x} image={image}",
                        regs.pc
                    );
                }
                i2d64_log::record_call(format!(
                    "RETURN-ZERO {symbol} from {:#x} (hit #{hit_count})",
                    regs.pc
                ));
                fake_zero_return(symbol, regs);
            }
            UnimplementedBehavior::StopWithReport => {
                log_error!(
                    "{}",
                    unimplemented_log_text(
                        "[unimplemented]",
                        symbol,
                        "stop-with-report",
                        "the run was stopped with a crash report",
                        caller_text,
                        regs.pc,
                        &image,
                    )
                );
                i2d64_log::record_call(format!("UNIMPLEMENTED {symbol} from {:#x}", regs.pc));
                let reason = format!(
                    "Unimplemented symbol {symbol} called from {}",
                    caller.as_deref().unwrap_or("unknown code")
                );
                self.stop_with_report(&reason, regs);
            }
        }
    }

    /// Log (and clear) every unimplemented symbol that was faked
    /// with a return of 0 this run, with hit counts and first
    /// callers. Called automatically on the stop-with-report path;
    /// hosts should also call it when a run ends normally, so the
    /// log always answers "what is still missing?".
    pub fn log_auto_stub_summary(&mut self) {
        if self.auto_stub_hits.is_empty() {
            return;
        }
        let tag = if self.settings.auto_stub {
            "[auto-stub]"
        } else {
            "[unimplemented]"
        };
        let mut hits: Vec<(String, AutoStubHit)> = self.auto_stub_hits.drain().collect();
        hits.sort_by(|a, b| a.0.cmp(&b.0));
        let total: u32 = hits.iter().map(|(_, hit)| hit.count).sum();
        let mut text = format!(
            "{tag} summary: {} unique unimplemented symbol(s), {total} faked call(s) this run:",
            hits.len()
        );
        for (symbol, hit) in &hits {
            text.push_str(&format!(
                "\n  symbol={symbol} hits={} first_caller={} first_pc={:#018x}",
                hit.count, hit.first_caller, hit.first_pc
            ));
        }
        text.push_str(
            "\n  to fix: implement these symbols in crates/i2d64-hle (see LIMITATIONS.md)",
        );
        log_warn!("{text}");
    }

    /// Name of the loaded image containing `pc`, if any.
    pub fn image_name_for_pc(&self, pc: u64) -> Option<String> {
        self.images
            .iter()
            .find(|img| pc >= img.runtime_base && pc < img.runtime_base + img.size)
            .map(|img| img.name.clone())
    }

    /// Terminate the guest process with `code` (guest `exit()` /
    /// `_exit()` / `abort()` after HLE cleanup). Panics with
    /// [GuestStop] carrying the code when `panic_on_stop` (tests and
    /// the desktop runner catch it as `RunOutcome::GuestExit`);
    /// otherwise exits the host process directly — on Android the
    /// guest runs in its own process, so that is exactly right.
    pub fn exit_process(&mut self, code: i32) -> ! {
        self.request_exit(code);
        if self.panic_on_stop {
            std::panic::panic_any(GuestStop {
                reason: format!("guest exited with code {code}"),
                exit_code: Some(code),
            });
        }
        // SAFETY: _exit never returns; flush stdio explicitly
        // because _exit skips destructors (the HLE layer already
        // flushed guest stdio buffers before calling us).
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            libc_exit(code);
        }
    }

    /// Build a HyperHLE-Reborn style human-readable crash explanation
    /// for a native POSIX signal (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGTRAP`, `SIGFPE`, `SIGABRT`).
    pub fn describe_signal_crash(
        &self,
        sig: i32,
        si_code: i32,
        fault_addr: u64,
        regs: &Regs,
    ) -> String {
        let (sig_name, sig_desc) = match sig {
            4 => ("SIGILL", "Illegal Instruction"),
            5 => ("SIGTRAP", "Breakpoint / Assertion Trap"),
            6 => ("SIGABRT", "Process Aborted"),
            7 => ("SIGBUS", "Bus Error / Alignment Fault"),
            8 => ("SIGFPE", "Arithmetic Exception"),
            11 => ("SIGSEGV", "Segmentation Fault"),
            _ => ("SIGFAULT", "Fatal Signal"),
        };
        let pc_sym = self
            .symbolicate(regs.pc)
            .unwrap_or_else(|| format!("{:#x}", regs.pc));
        let lr_sym = self
            .symbolicate(regs.guest_lr)
            .unwrap_or_else(|| format!("{:#x}", regs.guest_lr));
        let why = match sig {
            11 => {
                if regs.pc == fault_addr && fault_addr < 0x10000 {
                    format!(
                        "Jumped to NULL / invalid function pointer ({:#x}), called from {lr_sym}",
                        fault_addr
                    )
                } else if regs.pc == fault_addr {
                    format!(
                        "Jumped to unmapped or non-executable address {:#x}, called from {lr_sym}",
                        fault_addr
                    )
                } else if fault_addr < 0x1000 {
                    format!(
                        "Null pointer dereference (attempted to access {:#x}) at {pc_sym} (caller: {lr_sym})",
                        fault_addr
                    )
                } else {
                    format!(
                        "Invalid memory access at unmapped address {:#x} (si_code={si_code}) at {pc_sym} (caller: {lr_sym})",
                        fault_addr
                    )
                }
            }
            7 => format!(
                "Unaligned or invalid bus address {:#x} (si_code={si_code}) at {pc_sym} (caller: {lr_sym})",
                fault_addr
            ),
            4 => {
                let insn_hex = if regs.pc >= 0x10000 && self.memory.is_mapped(regs.pc, 4) {
                    let insn = unsafe { *(regs.pc as *const u32) };
                    format!(" (opcode {:#010x})", insn)
                } else {
                    String::new()
                };
                format!(
                    "Guest executed illegal/unsupported ARM64 instruction{insn_hex} at {pc_sym} (caller: {lr_sym})"
                )
            }
            5 => format!(
                "Guest triggered assertion/trap instruction (brk) at {pc_sym} (caller: {lr_sym})"
            ),
            6 => format!("Guest called abort() at {pc_sym} (caller: {lr_sym})"),
            _ => format!(
                "{sig_name} ({sig_desc}) at address {:#x}, PC={pc_sym} (caller: {lr_sym})",
                fault_addr
            ),
        };
        format!("{sig_name} ({sig_desc}): {why}")
    }

    /// Write a crash report for `reason`, then stop the run: panic
    /// with [GuestStop] when `panic_on_stop` (tests), otherwise exit
    /// the (guest) process.
    pub fn stop_with_report(&mut self, reason: &str, regs: &Regs) -> ! {
        let mut report = self.make_crash_report(reason, regs);
        // Drain the faked-symbol list into the log before capturing
        // buffers, so the summary lines are part of the report too.
        self.log_auto_stub_summary();
        let pc_sym = self
            .symbolicate(regs.pc)
            .unwrap_or_else(|| format!("{:#x}", regs.pc));
        let lr_sym = self
            .symbolicate(regs.guest_lr)
            .unwrap_or_else(|| format!("{:#x}", regs.guest_lr));
        log_error!("=== CRASH HANDLER ===");
        log_error!("Crash Reason: {reason}");
        log_error!(
            "Fault Location: PC={:#x} ({pc_sym}) | LR={:#x} ({lr_sym}) | SP={:#x}",
            regs.pc,
            regs.guest_lr,
            regs.sp
        );
        // PCs outside every image (corrupted return addresses, wild
        // function pointers) are undiagnosable without the map - log a
        // compact image-range line so the report says what IS mapped.
        if self.symbolicate(regs.pc).is_none() && !self.images.is_empty() {
            let map = self
                .images
                .iter()
                .map(|img| {
                    format!(
                        "{} {:#x}-{:#x}",
                        img.name,
                        img.runtime_base,
                        img.runtime_base + img.size
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            log_error!("PC outside all loaded images; image map: [{map}]");
            if let Some(region) = self
                .memory
                .regions()
                .iter()
                .find(|r| r.contains(regs.pc, 1))
            {
                log_error!("PC region: {}", region.describe());
            } else {
                log_error!("PC region: UNMAPPED");
            }
        }
        log_error!(
            "Registers: x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x}",
            regs.x[0],
            regs.x[1],
            regs.x[2],
            regs.x[3],
            regs.x[4],
            regs.x[5],
            regs.x[6],
            regs.x[7]
        );
        // Decode the raw-register call ring now (crash time): the hot
        // path only stores registers, so argument strings show up here.
        let decoded: Vec<String> = i2d64_log::recent_calls_raw()
            .iter()
            .rev()
            .take(10)
            .rev()
            .map(|rec| match rec {
                i2d64_log::CallRec::Text(t) => t.clone(),
                i2d64_log::CallRec::Raw(r) => {
                    let mut fake = Regs::new();
                    fake.x[..8].copy_from_slice(&r.x);
                    let args = self.describe_call_args(&fake);
                    let mut snap = String::new();
                    if r.preview_len > 0 {
                        let bytes = &r.preview[..r.preview_len as usize];
                        let printable = bytes
                            .iter()
                            .all(|b| (0x20..0x7f).contains(b) || *b == b'\n' || *b == b'\t');
                        snap.push_str(" at-call<");
                        if printable {
                            snap.push_str(&String::from_utf8_lossy(bytes));
                        } else {
                            for b in bytes.iter().take(16) {
                                snap.push_str(&format!("{b:02x} "));
                            }
                        }
                        snap.push('>');
                    }
                    if r.content_len > 0 {
                        let bytes = &r.content[..r.content_len as usize];
                        let printable = bytes
                            .iter()
                            .all(|b| (0x20..0x7f).contains(b) || *b == b'\n' || *b == b'\t');
                        snap.push_str(" content<");
                        if printable {
                            snap.push_str(&String::from_utf8_lossy(bytes));
                        } else {
                            for b in bytes.iter().take(16) {
                                snap.push_str(&format!("{b:02x} "));
                            }
                        }
                        snap.push('>');
                    }
                    format!(
                        "{} (pc {:#x}, tid {:#x}){snap}{args} -> {:#x}",
                        r.sym,
                        r.pc,
                        r.tid as u64 | 0x7000_0000,
                        r.ret
                    )
                }
            })
            .collect();
        if !decoded.is_empty() {
            log_error!("LAST HLE CALLS (decoded): {}", decoded.join(" -> "));
        }
        let objc_sends: Vec<String> = i2d64_log::recent_objc_sends()
            .into_iter()
            .map(|(c, sel)| format!("[{c} {sel}]"))
            .collect();
        if !objc_sends.is_empty() {
            log_error!("LAST OBJC SENDS: {}", objc_sends.join(" -> "));
        }
        report.capture_buffers();
        let full_text = report.to_text();
        *self
            .last_crash_report
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(full_text);
        if self.settings.crash_reports_enabled {
            if let Some(path) = &self.crash_report_path {
                if let Err(err) = report.write_to(path) {
                    log_error!("failed to write crash report to {path:?}: {err}");
                }
            }
        }
        if self.panic_on_stop {
            std::panic::panic_any(GuestStop {
                reason: reason.to_string(),
                exit_code: None,
            });
        }
        log_error!("stopping guest process: {reason}");
        // SAFETY: _exit never returns and needs no cleanup; stdio and
        // the log file are flushed explicitly first because _exit
        // skips destructors.
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            libc_exit(70);
        }
    }

    /// Build a crash report from the current state.
    pub fn make_crash_report(&self, reason: &str, regs: &Regs) -> CrashReport {
        let mut report = CrashReport::new(reason.to_string());
        report.guest_pc = Some(regs.pc);
        report.nearest_symbol = self.symbolicate(regs.pc);
        report.app_name = self.app_name.clone();
        report.app_arch = self.app_arch.clone();
        report.device_info = format!(
            "device model {} ({})",
            self.settings.device_model().marketing_name,
            self.settings.device_model().model_identifier
        );
        let mut registers = Vec::new();
        for i in 0..29 {
            registers.push((format!("x{i}"), regs.x[i]));
        }
        registers.push(("fp".to_string(), regs.x[29]));
        registers.push(("lr".to_string(), regs.guest_lr));
        registers.push(("sp".to_string(), regs.sp));
        report.registers = registers;
        report.images = self
            .images
            .iter()
            .map(|img| {
                format!(
                    "{} base={:#x} slide={:#x} ({})",
                    img.name, img.runtime_base, img.slide, img.path
                )
            })
            .collect();
        report.memory_map = self.memory.regions().iter().map(|r| r.describe()).collect();
        report.eh_registration = i2d64_log::eh_registrations();
        report.auto_stubbed = {
            let mut hits: Vec<(&String, &AutoStubHit)> = self.auto_stub_hits.iter().collect();
            hits.sort_by(|a, b| a.0.cmp(b.0));
            hits.iter()
                .map(|(symbol, hit)| {
                    format!(
                        "{symbol} x{} (first from {} pc {:#018x})",
                        hit.count, hit.first_caller, hit.first_pc
                    )
                })
                .collect()
        };
        report
    }

    /// Best-effort "image + offset" (and defined symbol if the PC is
    /// inside one) for a guest PC.
    pub fn symbolicate(&self, pc: u64) -> Option<String> {
        if pc == 0 {
            return None;
        }
        for image in &self.images {
            if pc >= image.runtime_base && pc < image.runtime_base + image.size {
                let offset = pc - image.runtime_base;
                // Nearest defined symbol at or below pc in this image.
                let mut best: Option<(&String, u64)> = None;
                for (name, addr) in &self.defined_symbols {
                    if *addr <= pc && (best.is_none() || *addr > best.unwrap().1) {
                        // Only consider symbols from this image's range
                        // by checking the defining image implicitly via
                        // address range: defined_symbols values are
                        // runtime addresses, so the range check on the
                        // symbol itself works.
                        if *addr >= image.runtime_base {
                            best = Some((name, *addr));
                        }
                    }
                }
                return Some(match best {
                    Some((name, addr)) => {
                        format!("{}+{offset:#x} ({name}+{:#x})", image.name, pc - addr)
                    }
                    None => format!("{}+{:#x}", image.name, offset),
                });
            }
        }
        None
    }

    pub fn host_stub_index(&self, addr: u64) -> Option<u32> {
        self.host_stubs.get(&addr).copied()
    }

    /// Register an HLE data symbol at a guest address. The first
    /// registration wins (later duplicates are ignored), matching
    /// dyld's flat-namespace first-definition rule.
    pub fn register_hle_variable(&mut self, name: &str, addr: GuestUSize) {
        self.hle_variables.entry(name.to_string()).or_insert(addr);
    }

    /// Allocate (or reuse) a trampoline stub for `symbol`. Returns
    /// `None` if the symbol is not registered or the pool is full.
    pub fn current_dispatch_symbol(&self) -> Option<&str> {
        self.dyld.name_of(self.current_dispatch_index)
    }

    pub fn host_stub_for_symbol(&mut self, symbol: &str) -> Option<u64> {
        if let Some(index) = self.dyld.lookup(symbol) {
            return self.host_stub_for_index(index);
        }
        let clean = symbol.strip_prefix('_').unwrap_or(symbol);
        if clean.starts_with("objc_msgSend$") {
            if let Some(base_idx) = self.dyld.lookup("objc_msgSend") {
                if let Some(entry) = self.dyld.entry(base_idx).cloned() {
                    let idx = self.dyld.register(clean, entry.func);
                    return self.host_stub_for_index(idx);
                }
            }
        }
        if clean.starts_with("objc_msgSendSuper2$") {
            if let Some(base_idx) = self.dyld.lookup("objc_msgSendSuper2") {
                if let Some(entry) = self.dyld.entry(base_idx).cloned() {
                    let idx = self.dyld.register(clean, entry.func);
                    return self.host_stub_for_index(idx);
                }
            }
        }
        None
    }

    pub fn host_stub_for_index(&mut self, index: u32) -> Option<u64> {
        if let Some((&addr, _)) = self.host_stubs.iter().find(|(_, &i)| i == index) {
            return Some(addr);
        }
        self.trampolines.as_ref()?;
        // Allocate, growing the pool by mapping more pages after it
        // when full (the pool is mapped RWX for the whole run; see
        // loader docs for why that is acceptable here).
        let mut pool = self.trampolines.take().unwrap();
        let mut addr = pool.alloc_host_stub(index);
        if addr.is_none() {
            let old_base = pool.base();
            let old_cap = pool.capacity() as u64;
            let grow_by: u64 = 4 * 1024 * 1024;
            let grow_at = old_base + old_cap;
            if self
                .memory
                .map_fixed(
                    grow_at,
                    grow_by,
                    crate::memory::PROT_READ | crate::memory::PROT_WRITE | crate::memory::PROT_EXEC,
                    "host trampolines (grown)",
                )
                .is_ok()
            {
                pool.grow((old_cap + grow_by) as usize);
                addr = pool.alloc_host_stub(index);
            }
        }
        self.trampolines = Some(pool);
        let addr = addr?;
        self.host_stubs.insert(addr, index);
        Some(addr)
    }

    /// Create the shared host-stub trampoline pool near `hint` if it
    /// does not exist yet. Called by the loader before fixups.
    pub fn ensure_host_pool(&mut self, hint: u64) -> Result<(), crate::memory::MemError> {
        if self.trampolines.is_some() {
            return Ok(());
        }
        let size: u64 = 16 * 1024 * 1024;
        let base = self
            .memory
            .reserve(size, 0x1000, hint, "host trampolines")?;
        self.memory.map_fixed(
            base,
            size,
            crate::memory::PROT_READ | crate::memory::PROT_WRITE | crate::memory::PROT_EXEC,
            "host trampolines",
        )?;
        self.trampolines = Some(TrampolinePool::new(
            base,
            size as usize,
            crate::abi::host_entry_call_addr(),
            crate::abi::host_entry_patch_addr(),
        ));
        Ok(())
    }

    /// Request guest exit (run loop winds down, entry returns).
    pub fn request_exit(&self, code: i32) {
        *self.exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
        self.exit_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn exit_requested(&self) -> bool {
        self.exit_requested
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn take_exit_code(&self) -> Option<i32> {
        *self.exit_code.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Log once that a subsystem is unavailable in this build. Used by
    /// frameworks that honestly return "unavailable" results.
    pub fn log_unavailable_once(&self, what: &str) {
        log_once!(
            "{} is not available in this build; returning an unavailable result",
            what
        );
    }
}

#[cfg(unix)]
fn libc_exit(code: i32) -> ! {
    unsafe extern "C" {
        fn _exit(status: i32) -> !;
    }
    // SAFETY: _exit terminates the process with `code`.
    unsafe { _exit(code) }
}

#[cfg(not(unix))]
fn libc_exit(code: i32) -> ! {
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::Regs;

    fn answer(env: &mut Environment, regs: &mut Regs) {
        let _ = env;
        regs.set_ret_int(42);
    }

    #[test]
    fn dispatch_registered_function() {
        let mut env = Environment::new(Settings {
            unimplemented_behavior: UnimplementedBehavior::ReturnZero,
            ..Settings::default()
        });
        let index = env.dyld.register("answer", answer);
        let mut regs = Regs::new();
        env.dispatch(index, &mut regs);
        assert_eq!(regs.x[0], 42);
    }

    #[test]
    fn unimplemented_return_zero() {
        let mut env = Environment::new(Settings {
            unimplemented_behavior: UnimplementedBehavior::ReturnZero,
            ..Settings::default()
        });
        env.panic_on_stop = true;
        let mut regs = Regs::new();
        regs.x[0] = 123;
        env.unimplemented("definitely_missing_symbol", &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn auto_stub_fakes_return_instead_of_stopping() {
        // auto_stub must override the default StopWithReport
        // behaviour: no panic even with panic_on_stop on, return
        // registers zeroed, and the hit recorded for the summary.
        let mut env = Environment::new(Settings {
            auto_stub: true,
            ..Settings::default()
        });
        env.panic_on_stop = true;
        let mut regs = Regs::new();
        regs.x[0] = 123;
        regs.x[1] = 456;
        env.unimplemented("auto_stubbed_symbol", &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(regs.x[1], 0);
        assert_eq!(env.auto_stub_hits["auto_stubbed_symbol"].count, 1);
        env.unimplemented("auto_stubbed_symbol", &mut regs);
        assert_eq!(env.auto_stub_hits["auto_stubbed_symbol"].count, 2);
        // The summary reports each symbol once and drains the map.
        env.log_auto_stub_summary();
        assert!(env.auto_stub_hits.is_empty());
    }

    #[test]
    fn unimplemented_stop_panics_in_test_mode() {
        let mut env = Environment::new(Settings::default());
        env.panic_on_stop = true;
        env.settings.crash_reports_enabled = false;
        let mut regs = Regs::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.unimplemented("missing_stop_symbol", &mut regs);
        }));
        assert!(result.is_err());
    }

    #[test]
    fn reentrant_lock_nests() {
        let env = Environment::new(Settings::default());
        let _g1 = env.lock_env();
        let _g2 = env.lock_env();
        drop(_g2);
        drop(_g1);
    }

    #[test]
    fn reentrant_mutex_contention_stress() {
        // Many threads hammering the lock with mixed recursion and
        // release_all/reacquire cycles must make progress and never
        // deadlock (the fast path + parking protocol safety net).
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let lock = Arc::new(ReentrantMutex::new());
        let counter = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for t in 0..4 {
            let lock = Arc::clone(&lock);
            let counter = Arc::clone(&counter);
            handles.push(std::thread::spawn(move || {
                for i in 0..5000u32 {
                    let g = lock.lock();
                    counter.fetch_add(1, Ordering::Relaxed);
                    if i % 7 == t % 7 {
                        // Recursion.
                        let g2 = lock.lock();
                        counter.fetch_add(1, Ordering::Relaxed);
                        drop(g2);
                    }
                    if i % 11 == 3 {
                        // Blocking-call pattern: release fully, yield,
                        // reacquire with the saved count.
                        let count = lock.release_all();
                        std::thread::yield_now();
                        lock.reacquire(count);
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    drop(g);
                    if i % 13 == 0 {
                        std::thread::yield_now();
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 4 * 5000 base + recursion + release_all extras.
        assert!(counter.load(Ordering::Relaxed) >= 4 * 5000);
    }

    #[test]
    fn reentrant_mutex_wakes_parked_waiter() {
        // A thread that parks on a held lock must be woken by the release.
        let lock = std::sync::Arc::new(ReentrantMutex::new());
        let g = lock.lock();
        let lock2 = std::sync::Arc::clone(&lock);
        let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started2 = std::sync::Arc::clone(&started);
        let t = std::thread::spawn(move || {
            started2.store(true, std::sync::atomic::Ordering::SeqCst);
            let _g = lock2.lock();
        });
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::yield_now();
        }
        // Give the worker time to reach the contended path and park.
        std::thread::sleep(std::time::Duration::from_millis(20));
        drop(g);
        t.join().unwrap();
    }

    #[test]
    fn perf_report_smoke() {
        // The windowed perf report must survive empty tables and reset
        // its counters after flushing.
        let mut env = Environment::new(Settings {
            unimplemented_behavior: UnimplementedBehavior::ReturnZero,
            ..Settings::default()
        });
        let index = env.dyld.register("answer", answer);
        let mut regs = Regs::new();
        env.dispatch(index, &mut regs);
        assert_eq!(regs.x[0], 42);
        assert!(env.perf.hle_calls[index as usize] >= 1);
        env.perf.frames = 3;
        env.perf.window_start = Some(std::time::Instant::now() - std::time::Duration::from_secs(3));
        env.report_perf_if_due();
        assert_eq!(env.perf.frames, 0);
        assert!(env.perf.window_start.is_some());
    }

    /// Manual perf probe for the dispatch-lock handoff pattern around guest
    /// callbacks (PR #47: release/reacquire per call + notify_one) versus the
    /// old keep-locked pattern (PR #46), plus two candidate fixes. Not run in
    /// CI; start it with:
    ///   cargo test --release -p i2d64-core lock_churn -- --nocapture --ignored
    #[test]
    #[ignore]
    fn lock_churn_benchmark() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Mode {
            /// #46: lock held across the "guest call", notify_all wakeups.
            KeepLocked,
            /// #47 as shipped: release/reacquire per call, notify_one.
            NotifyOne,
            /// Release/reacquire per call, notify_all wakeups.
            NotifyAll,
            /// Release/reacquire per call, notify_all + reservation for the
            /// returning owner (anti-barging).
            NotifyAllFair,
        }

        struct BenchState {
            owner: Option<std::thread::ThreadId>,
            count: u32,
            waiters: usize,
            reserved: bool,
        }

        struct BenchMutex {
            state: Mutex<BenchState>,
            condvar: Condvar,
            mode: Mode,
        }

        struct BenchGuard<'a> {
            mutex: &'a BenchMutex,
        }

        impl BenchMutex {
            fn new(mode: Mode) -> Self {
                Self {
                    state: Mutex::new(BenchState {
                        owner: None,
                        count: 0,
                        waiters: 0,
                        reserved: false,
                    }),
                    condvar: Condvar::new(),
                    mode,
                }
            }

            fn lock(&self) -> BenchGuard<'_> {
                self.acquire(1);
                BenchGuard { mutex: self }
            }

            fn acquire(&self, count: u32) {
                let me = std::thread::current().id();
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut waited = false;
                loop {
                    if state.owner.is_none() {
                        if self.mode != Mode::NotifyAllFair || !state.reserved || waited {
                            break;
                        }
                    } else if state.owner == Some(me) {
                        break;
                    }
                    state.waiters += 1;
                    state = self.condvar.wait(state).unwrap_or_else(|e| e.into_inner());
                    state.waiters -= 1;
                    waited = true;
                }
                state.reserved = false;
                state.owner = Some(me);
                state.count += count;
            }

            fn release_all(&self) -> u32 {
                let me = std::thread::current().id();
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.owner == Some(me) {
                    let count = state.count;
                    state.owner = None;
                    state.count = 0;
                    let wake = state.waiters != 0;
                    if wake && self.mode == Mode::NotifyAllFair {
                        state.reserved = true;
                    }
                    drop(state);
                    if wake {
                        self.wake();
                    }
                    count
                } else {
                    0
                }
            }

            fn reacquire(&self, count: u32) {
                if count != 0 {
                    self.acquire(count);
                }
            }

            fn unlock(&self) {
                let me = std::thread::current().id();
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.owner == Some(me) {
                    state.count = state.count.saturating_sub(1);
                    if state.count == 0 {
                        state.owner = None;
                        let wake = state.waiters != 0;
                        if wake && self.mode == Mode::NotifyAllFair {
                            state.reserved = true;
                        }
                        drop(state);
                        if wake {
                            self.wake();
                        }
                    }
                }
            }

            fn wake(&self) {
                if self.mode == Mode::NotifyOne {
                    self.condvar.notify_one();
                } else {
                    self.condvar.notify_all();
                }
            }
        }

        impl Drop for BenchGuard<'_> {
            fn drop(&mut self) {
                self.mutex.unlock();
            }
        }

        fn tiny_payload(rounds: u32) {
            // Roughly a short host method: a few hundred ns of work.
            let mut x = 0u64;
            for i in 0..rounds {
                x = x.wrapping_add(i as u64);
            }
            std::hint::black_box(x);
        }

        fn scenario(mode: Mode, workers: usize, rounds: u32, secs: u64) -> String {
            let mtx = Arc::new(BenchMutex::new(mode));
            let stop = Arc::new(AtomicBool::new(false));
            let calls = Arc::new(AtomicU64::new(0));
            let per_call_release = mode != Mode::KeepLocked;

            let mut handles = Vec::new();
            for _ in 0..workers {
                let mtx = mtx.clone();
                let stop = stop.clone();
                let calls = calls.clone();
                handles.push(std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let guard = mtx.lock();
                        tiny_payload(rounds);
                        if per_call_release {
                            let depth = mtx.release_all();
                            tiny_payload(rounds);
                            mtx.reacquire(depth);
                        }
                        drop(guard);
                        calls.fetch_add(1, Ordering::Relaxed);
                    }
                }));
            }

            let run_mtx = mtx.clone();
            let run_stop = stop.clone();
            let run_calls = calls.clone();
            let runloop = std::thread::spawn(move || {
                let mut frames = 0u64;
                let mut lat_sum = Duration::ZERO;
                let mut lat_max = Duration::ZERO;
                let mut lat_samples = 0u64;
                while !run_stop.load(Ordering::Relaxed) {
                    // Frame work: a handful of callbacks with the call pattern.
                    for _ in 0..10 {
                        let guard = run_mtx.lock();
                        tiny_payload(rounds);
                        if per_call_release {
                            let depth = run_mtx.release_all();
                            tiny_payload(rounds);
                            run_mtx.reacquire(depth);
                        }
                        drop(guard);
                        run_calls.fetch_add(1, Ordering::Relaxed);
                    }
                    // wait_for_frame: release, sleep, reacquire - the reacquire
                    // latency is what starves the frame loop under churn.
                    let depth = run_mtx.release_all();
                    std::thread::sleep(Duration::from_millis(16));
                    let t0 = Instant::now();
                    run_mtx.reacquire(depth);
                    let lat = t0.elapsed();
                    lat_sum += lat;
                    if lat > lat_max {
                        lat_max = lat;
                    }
                    lat_samples += 1;
                    frames += 1;
                }
                (frames, lat_sum, lat_max, lat_samples)
            });

            std::thread::sleep(Duration::from_secs(secs));
            stop.store(true, Ordering::Relaxed);
            for h in handles {
                let _ = h.join();
            }
            let (frames, lat_sum, lat_max, lat_samples) = runloop.join().unwrap();
            let calls = calls.load(Ordering::Relaxed);
            let fps = frames as f64 / secs as f64;
            let mean_us = if lat_samples > 0 {
                lat_sum.as_micros() as f64 / lat_samples as f64
            } else {
                0.0
            };
            format!(
                "{mode:?}: fps={fps:.1} reacquire_mean={mean_us:.1}us reacquire_max={:.3}ms calls/s={}",
                lat_max.as_micros() as f64 / 1000.0,
                calls / secs
            )
        }

        println!("--- lock churn benchmark (workers=3, payload=32 rounds, 2s each) ---");
        println!("{}", scenario(Mode::KeepLocked, 3, 32, 2));
        println!("{}", scenario(Mode::NotifyOne, 3, 32, 2));
        println!("{}", scenario(Mode::NotifyAll, 3, 32, 2));
        println!("{}", scenario(Mode::NotifyAllFair, 3, 32, 2));
        println!("--- heavy churn (workers=7, payload=0 rounds, 2s each) ---");
        println!("{}", scenario(Mode::KeepLocked, 7, 0, 2));
        println!("{}", scenario(Mode::NotifyOne, 7, 0, 2));
        println!("{}", scenario(Mode::NotifyAll, 7, 0, 2));
        println!("{}", scenario(Mode::NotifyAllFair, 7, 0, 2));
    }
}

#[cfg(test)]
mod trace_format_tests {
    use super::*;

    /// The trace line builder must stay byte-identical to the old
    /// `format!("{:#x}")` output — crash-report readers parse it.
    #[test]
    fn push_hex_matches_format_exactly() {
        for v in [
            0u64,
            1,
            0xf,
            0x10,
            0xff,
            0x100,
            0x1403,
            0xdead_beef,
            0x1_0000_0000,
            0xb400_007a_b5a4_7b00,
            u64::MAX,
        ] {
            let mut s = String::new();
            push_hex(&mut s, v);
            assert_eq!(s, format!("{:#x}", v), "for {v:#x}");
        }
    }

    /// Argument rendering keeps its exact shape: pointers to printable
    /// C strings quote the text, everything else prints as hex.
    #[test]
    fn describe_call_args_format_is_stable() {
        let mut env = Environment::new(Settings {
            unimplemented_behavior: UnimplementedBehavior::ReturnZero,
            ..Settings::default()
        });
        env.memory
            .map_fixed(
                0x2000_0000,
                0x1000,
                crate::memory::PROT_READ | crate::memory::PROT_WRITE,
                "trace_fmt_test",
            )
            .unwrap();
        let text = b"hi\0";
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), 0x2000_0100 as *mut u8, text.len());
        }
        let mut regs = Regs::new();
        regs.x[0] = 0x2;
        regs.x[1] = 0x2000_0100;
        regs.x[2] = 0;
        regs.x[3] = 0x1403;
        assert_eq!(env.describe_call_args(&regs), " x0=0x2 x1=\"hi\" x2=0x0 x3=0x1403");
    }
}
