//! Android's POSIX synchronization objects for guest pthreads.
//! Darwin and Bionic use different object layouts, so keep the native
//! objects beside the guest state and use guest addresses as keys.

use super::{pthread_handle, DEFAULT_PRIORITY};
use crate::{guest_read_u64, guest_write_u64};
use i2d64_core::{
    abi::{HostFn, Regs},
    env::{Environment, GuestSession},
};
use std::{cell::UnsafeCell, collections::HashMap, ptr, sync::Arc, thread::JoinHandle};

type Worker = JoinHandle<Result<u64, String>>;

#[derive(Default)]
pub(super) struct Pthreads {
    workers: HashMap<u64, Worker>,
    mutexes: HashMap<u64, Arc<NativeMutex>>,
    mutex_types: HashMap<u64, i32>,
    conditions: HashMap<u64, Arc<NativeCond>>,
    rwlocks: HashMap<u64, Arc<NativeRwLock>>,
}

struct NativeMutex(UnsafeCell<libc::pthread_mutex_t>);
struct NativeCond(UnsafeCell<libc::pthread_cond_t>);
struct NativeRwLock(UnsafeCell<libc::pthread_rwlock_t>);

// SAFETY: Bionic owns the synchronization state inside these cells.
unsafe impl Send for NativeMutex {}
unsafe impl Sync for NativeMutex {}
unsafe impl Send for NativeCond {}
unsafe impl Sync for NativeCond {}
unsafe impl Send for NativeRwLock {}
unsafe impl Sync for NativeRwLock {}

impl Drop for NativeMutex {
    fn drop(&mut self) {
        unsafe { libc::pthread_mutex_destroy(self.0.get()) };
    }
}

impl Drop for NativeCond {
    fn drop(&mut self) {
        unsafe { libc::pthread_cond_destroy(self.0.get()) };
    }
}

impl Drop for NativeRwLock {
    fn drop(&mut self) {
        unsafe { libc::pthread_rwlock_destroy(self.0.get()) };
    }
}

fn native(env: &mut Environment) -> &mut Pthreads {
    &mut crate::state(env).dispatch.native
}

fn result(regs: &mut Regs, errno: i32) {
    regs.set_ret_i32(if errno == 0 {
        0
    } else {
        i2d64_core::memory::translate_errno(errno)
    });
}

/// Store a host-spawned worker handle (NSThread bodies and friends).
pub(crate) fn insert_worker(
    env: &mut Environment,
    handle: u64,
    worker: std::thread::JoinHandle<Result<u64, String>>,
) {
    native(env).workers.insert(handle, worker);
}

pub(super) fn create(
    env: &mut Environment,
    regs: &mut Regs,
    session: Arc<GuestSession>,
    handle: u64,
) {
    let (output, attr_ptr, entry, argument) = (regs.x[0], regs.x[1], regs.x[2], regs.x[3]);
    if output == 0 || entry == 0 {
        result(regs, libc::EINVAL);
        return;
    }
    // Honor `pthread_attr_setstack` custom stacks (Apple pthread.c: the
    // thread runs on the caller-mmap'd region when attrs->stackaddr is
    // set). Our PthreadAttr.stackaddr holds the HIGH end (Apple's
    // internal `t->stackaddr` convention).
    let custom_stack = crate::state(env)
        .dispatch
        .pthread_attrs
        .get(&attr_ptr)
        .and_then(|attr| {
            let top = attr.stackaddr;
            let size = if attr.stacksize != 0 {
                attr.stacksize
            } else {
                8 * 1024 * 1024
            };
            (top != 0).then(|| (top.saturating_sub(size), size as usize))
        });
    match std::thread::Builder::new()
        .name("ios-worker".to_string())
        .spawn(move || {
            // Scheduling hint only: keep emulation workers on the fast
            // CPU cluster (see perf_cpu).
            crate::perf_cpu::pin_current_thread_to_fastest_cores();
            let result = session.run_worker(entry, argument, handle, custom_stack);
            if let Err(err) = &result {
                i2d64_log::log_error!("pthread worker {handle:#x} failed: {err}");
            }
            // Thread-exit destructors: POSIX TSD destructors and C++
            // `thread_local` at-exit entries registered for this thread.
            {
                let env_ptr = session.as_ptr();
                let lock = unsafe { (*env_ptr).lock.clone() };
                let _guard = lock.lock();
                let env = unsafe { &mut *env_ptr };
                crate::dispatch_pthread::run_thread_destructors(env, handle);
            }
            result
        }) {
        Ok(worker) => {
            let state = &mut crate::state(env).dispatch;
            state.thread_priorities.insert(handle, DEFAULT_PRIORITY);
            state.native.workers.insert(handle, worker);
            unsafe { guest_write_u64(output, handle) };
            result(regs, 0);
        }
        Err(_) => result(regs, libc::EAGAIN),
    }
}

fn join(env: &mut Environment, regs: &mut Regs) {
    let (handle, output) = (regs.x[0], regs.x[1]);
    if handle == pthread_handle(env) {
        result(regs, libc::EDEADLK);
        return;
    }
    let Some(worker) = native(env).workers.remove(&handle) else {
        result(regs, libc::ESRCH);
        return;
    };
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let returned = worker.join();
    lock.reacquire(depth);
    match returned {
        Ok(Ok(value)) => {
            if output != 0 {
                unsafe { guest_write_u64(output, value) };
            }
            result(regs, 0);
        }
        _ => result(regs, libc::EINVAL),
    }
}

pub(super) fn detach(env: &mut Environment, regs: &mut Regs) {
    let removed = native(env).workers.remove(&regs.x[0]);
    result(regs, if removed.is_some() { 0 } else { libc::ESRCH });
}

fn mutex(env: &mut Environment, address: u64) -> Arc<NativeMutex> {
    native(env)
        .mutexes
        .entry(address)
        .or_insert_with(|| {
            let lock = Arc::new(NativeMutex(UnsafeCell::new(unsafe { std::mem::zeroed() })));
            unsafe { libc::pthread_mutex_init(lock.0.get(), ptr::null()) };
            lock
        })
        .clone()
}

fn condition(env: &mut Environment, address: u64) -> Arc<NativeCond> {
    native(env)
        .conditions
        .entry(address)
        .or_insert_with(|| {
            let condition = Arc::new(NativeCond(UnsafeCell::new(unsafe { std::mem::zeroed() })));
            unsafe { libc::pthread_cond_init(condition.0.get(), ptr::null()) };
            condition
        })
        .clone()
}

fn mutex_init(env: &mut Environment, regs: &mut Regs) {
    let kind = native(env)
        .mutex_types
        .get(&regs.x[1])
        .copied()
        .unwrap_or(libc::PTHREAD_MUTEX_NORMAL);
    let lock = Arc::new(NativeMutex(UnsafeCell::new(unsafe { std::mem::zeroed() })));
    let code = unsafe {
        let mut attr = std::mem::zeroed();
        let mut code = libc::pthread_mutexattr_init(&mut attr);
        if code == 0 {
            code = libc::pthread_mutexattr_settype(&mut attr, kind);
            if code == 0 {
                code = libc::pthread_mutex_init(lock.0.get(), &attr);
            }
            libc::pthread_mutexattr_destroy(&mut attr);
        }
        code
    };
    if code == 0 {
        native(env).mutexes.insert(regs.x[0], lock);
    }
    result(regs, code);
}

fn mutexattr_init(env: &mut Environment, regs: &mut Regs) {
    native(env)
        .mutex_types
        .insert(regs.x[0], libc::PTHREAD_MUTEX_NORMAL);
    result(regs, 0);
}

fn mutexattr_settype(env: &mut Environment, regs: &mut Regs) {
    let kind = match regs.arg_i32(1) {
        0 => libc::PTHREAD_MUTEX_NORMAL,
        1 => libc::PTHREAD_MUTEX_ERRORCHECK,
        2 => libc::PTHREAD_MUTEX_RECURSIVE,
        _ => return result(regs, libc::EINVAL),
    };
    let Some(current) = native(env).mutex_types.get_mut(&regs.x[0]) else {
        return result(regs, libc::EINVAL);
    };
    *current = kind;
    result(regs, 0);
}

fn mutexattr_destroy(env: &mut Environment, regs: &mut Regs) {
    native(env).mutex_types.remove(&regs.x[0]);
    result(regs, 0);
}

pub(super) fn mutex_destroy(env: &mut Environment, regs: &mut Regs) {
    native(env).mutexes.remove(&regs.x[0]);
    result(regs, 0);
}

pub(super) fn mutex_lock(env: &mut Environment, regs: &mut Regs) {
    let mutex = mutex(env, regs.x[0]);
    // Fast path: an uncontended acquisition completes while we still hold
    // the environment lock and skips the release_all/reacquire round trip
    // (that dance exists so a BLOCKING wait does not stall other guest
    // threads; uncontended locks never block). trylock is only attempted
    // here - we never block while holding the environment lock, so lock
    // ordering and the guest-call semantics are unchanged.
    if unsafe { libc::pthread_mutex_trylock(mutex.0.get()) } == 0 {
        result(regs, 0);
        return;
    }
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let code = unsafe { libc::pthread_mutex_lock(mutex.0.get()) };
    lock.reacquire(depth);
    result(regs, code);
}

fn mutex_trylock(env: &mut Environment, regs: &mut Regs) {
    let mutex = mutex(env, regs.x[0]);
    result(regs, unsafe { libc::pthread_mutex_trylock(mutex.0.get()) });
}

pub(super) fn mutex_unlock(env: &mut Environment, regs: &mut Regs) {
    let mutex = mutex(env, regs.x[0]);
    result(regs, unsafe { libc::pthread_mutex_unlock(mutex.0.get()) });
}

fn shared_ptr_mutex(_env: &mut Environment, regs: &mut Regs) {
    // Use the address of the shared_ptr as a stable key in the mutex table.
    regs.set_ret_int(regs.x[0]);
}

fn cpp_mutex_trylock(env: &mut Environment, regs: &mut Regs) {
    mutex_trylock(env, regs);
    regs.set_ret_bool(regs.x[0] == 0);
}

fn cond_init(env: &mut Environment, regs: &mut Regs) {
    native(env).conditions.remove(&regs.x[0]);
    condition(env, regs.x[0]);
    result(regs, 0);
}

pub(super) fn cond_destroy(env: &mut Environment, regs: &mut Regs) {
    native(env).conditions.remove(&regs.x[0]);
    result(regs, 0);
}

fn cond_signal(env: &mut Environment, regs: &mut Regs) {
    let cond = condition(env, regs.x[0]);
    result(regs, unsafe { libc::pthread_cond_signal(cond.0.get()) });
}

pub(super) fn cond_broadcast(env: &mut Environment, regs: &mut Regs) {
    let cond = condition(env, regs.x[0]);
    result(regs, unsafe { libc::pthread_cond_broadcast(cond.0.get()) });
}

pub(super) fn wait(
    env: &mut Environment,
    regs: &mut Regs,
    mutex_address: u64,
    deadline: Option<libc::timespec>,
) {
    if mutex_address == 0 {
        result(regs, libc::EINVAL);
        return;
    }
    let mutex = mutex(env, mutex_address);
    let cond = condition(env, regs.x[0]);
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let code = unsafe {
        match deadline.as_ref() {
            Some(deadline) => libc::pthread_cond_timedwait(cond.0.get(), mutex.0.get(), deadline),
            None => libc::pthread_cond_wait(cond.0.get(), mutex.0.get()),
        }
    };
    lock.reacquire(depth);
    result(regs, code);
}

fn cond_wait(env: &mut Environment, regs: &mut Regs) {
    wait(env, regs, regs.x[1], None);
}

fn cond_timedwait(env: &mut Environment, regs: &mut Regs) {
    let address = regs.x[2];
    if address == 0 {
        result(regs, libc::EINVAL);
        return;
    }
    let deadline = libc::timespec {
        tv_sec: unsafe { guest_read_u64(address) } as libc::time_t,
        tv_nsec: unsafe { guest_read_u64(address + 8) } as libc::c_long,
    };
    wait(env, regs, regs.x[1], Some(deadline));
}

fn cond_timedwait_relative(env: &mut Environment, regs: &mut Regs) {
    // pthread_cond_timedwait_relative_np(cond, mutex, const timespec *rel)
    let address = regs.x[2];
    if address == 0 {
        result(regs, libc::EINVAL);
        return;
    }
    let rel_secs = unsafe { guest_read_u64(address) } as libc::time_t;
    let rel_nanos = unsafe { guest_read_u64(address + 8) } as libc::c_long;
    // SAFETY: plain clock read into a stack timespec.
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) };
    let mut total = now.tv_sec as i64 + rel_secs as i64;
    let mut nanos = now.tv_nsec + rel_nanos as i64;
    if nanos >= 1_000_000_000 {
        total += 1;
        nanos -= 1_000_000_000;
    }
    let deadline = libc::timespec {
        tv_sec: total as libc::time_t,
        tv_nsec: nanos as libc::c_long,
    };
    wait(env, regs, regs.x[1], Some(deadline));
}

fn rwlock(env: &mut Environment, address: u64) -> Arc<NativeRwLock> {
    native(env)
        .rwlocks
        .entry(address)
        .or_insert_with(|| {
            let lock = Arc::new(NativeRwLock(UnsafeCell::new(unsafe { std::mem::zeroed() })));
            unsafe { libc::pthread_rwlock_init(lock.0.get(), ptr::null()) };
            lock
        })
        .clone()
}

fn rwlock_init(env: &mut Environment, regs: &mut Regs) {
    native(env).rwlocks.remove(&regs.x[0]);
    rwlock(env, regs.x[0]);
    result(regs, 0);
}

fn rwlock_destroy(env: &mut Environment, regs: &mut Regs) {
    native(env).rwlocks.remove(&regs.x[0]);
    result(regs, 0);
}

fn rwlock_block(
    env: &mut Environment,
    regs: &mut Regs,
    access: unsafe extern "C" fn(*mut libc::pthread_rwlock_t) -> i32,
    try_access: unsafe extern "C" fn(*mut libc::pthread_rwlock_t) -> i32,
) {
    let lock = rwlock(env, regs.x[0]);
    // Fast path (same discipline as mutex_lock): try first while holding
    // the environment lock; release it only for a genuinely blocking wait.
    if unsafe { try_access(lock.0.get()) } == 0 {
        result(regs, 0);
        return;
    }
    let guard = env.lock.clone();
    let depth = guard.release_all();
    let code = unsafe { access(lock.0.get()) };
    guard.reacquire(depth);
    result(regs, code);
}

fn rwlock_try(env: &mut Environment, regs: &mut Regs, try_access: unsafe extern "C" fn(*mut libc::pthread_rwlock_t) -> i32) {
    let lock = rwlock(env, regs.x[0]);
    result(regs, unsafe { try_access(lock.0.get()) });
}

fn rwlock_rdlock(env: &mut Environment, regs: &mut Regs) {
    rwlock_block(env, regs, libc::pthread_rwlock_rdlock, libc::pthread_rwlock_tryrdlock);
}

fn rwlock_tryrdlock(env: &mut Environment, regs: &mut Regs) {
    rwlock_try(env, regs, libc::pthread_rwlock_tryrdlock);
}

fn rwlock_wrlock(env: &mut Environment, regs: &mut Regs) {
    rwlock_block(env, regs, libc::pthread_rwlock_wrlock, libc::pthread_rwlock_trywrlock);
}

fn rwlock_trywrlock(env: &mut Environment, regs: &mut Regs) {
    rwlock_try(env, regs, libc::pthread_rwlock_trywrlock);
}

fn rwlock_unlock(env: &mut Environment, regs: &mut Regs) {
    let lock = rwlock(env, regs.x[0]);
    result(regs, unsafe { libc::pthread_rwlock_unlock(lock.0.get()) });
}

fn cpp_wait(env: &mut Environment, regs: &mut Regs) {
    let mutex = unsafe { guest_read_u64(regs.x[1]) };
    wait(env, regs, mutex, None);
}

fn cpp_timedwait(env: &mut Environment, regs: &mut Regs) {
    let mutex = unsafe { guest_read_u64(regs.x[1]) };
    let ns = regs.arg_i64(2).max(0);
    let deadline = libc::timespec {
        tv_sec: (ns / 1_000_000_000) as libc::time_t,
        tv_nsec: (ns % 1_000_000_000) as libc::c_long,
    };
    wait(env, regs, mutex, Some(deadline));
}

pub(crate) fn register(table: &mut Vec<(&'static str, HostFn)>) {
    let hooks: &[(&'static str, HostFn)] = &[
        ("pthread_join", join),
        ("pthread_detach", detach),
        ("pthread_mutex_init", mutex_init),
        ("pthread_mutex_destroy", mutex_destroy),
        ("pthread_mutex_lock", mutex_lock),
        ("pthread_mutexattr_init", mutexattr_init),
        ("pthread_mutexattr_settype", mutexattr_settype),
        ("pthread_mutexattr_destroy", mutexattr_destroy),
        ("pthread_mutex_trylock", mutex_trylock),
        ("pthread_mutex_unlock", mutex_unlock),
        ("pthread_cond_init", cond_init),
        ("pthread_cond_destroy", cond_destroy),
        ("pthread_cond_signal", cond_signal),
        ("pthread_cond_broadcast", cond_broadcast),
        ("pthread_cond_wait", cond_wait),
        ("pthread_cond_timedwait", cond_timedwait),
        ("pthread_cond_timedwait_relative_np", cond_timedwait_relative),
        ("pthread_rwlock_init", rwlock_init),
        ("pthread_rwlock_destroy", rwlock_destroy),
        ("pthread_rwlock_rdlock", rwlock_rdlock),
        ("pthread_rwlock_tryrdlock", rwlock_tryrdlock),
        ("pthread_rwlock_wrlock", rwlock_wrlock),
        ("pthread_rwlock_trywrlock", rwlock_trywrlock),
        ("pthread_rwlock_unlock", rwlock_unlock),
        ("_ZNSt3__15mutex4lockEv", mutex_lock),
        ("_ZNSt3__112__get_sp_mutEPKv", shared_ptr_mutex),
        ("_ZNSt3__18__sp_mut4lockEv", mutex_lock),
        ("_ZNSt3__18__sp_mut6unlockEv", mutex_unlock),
        ("_ZNSt3__15mutex6unlockEv", mutex_unlock),
        ("_ZNSt3__15mutex8try_lockEv", cpp_mutex_trylock),
        ("_ZNSt3__15mutexD1Ev", mutex_destroy),
        ("_ZNSt3__15mutexD2Ev", mutex_destroy),
        ("_ZNSt3__118condition_variable4waitERNS_11unique_lockINS_5mutexEEE", cpp_wait),
        ("_ZNSt3__118condition_variable15__do_timed_waitERNS_11unique_lockINS_5mutexEEENS_6chrono10time_pointINS5_12system_clockENS5_8durationIxNS_5ratioILl1ELl1000000000EEEEEEE", cpp_timedwait),
        ("_ZNSt3__118condition_variable10notify_oneEv", cond_signal),
        ("_ZNSt3__118condition_variable10notify_allEv", cond_broadcast),
        ("_ZNSt3__118condition_variableD1Ev", cond_destroy),
        ("_ZNSt3__118condition_variableD2Ev", cond_destroy),
    ];
    for &(name, hook) in hooks {
        if let Some((_, handler)) = table.iter_mut().find(|(symbol, _)| *symbol == name) {
            *handler = hook;
        } else {
            table.push((name, hook));
        }
    }
}
