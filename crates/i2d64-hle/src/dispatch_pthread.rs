/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Grand Central Dispatch (`libdispatch.dylib`), POSIX threads
//! (`libsystem_pthread.dylib`), dyld introspection (`libdyld.dylib`),
//! Objective-C Blocks runtime, C++ ABI (`libc++abi.dylib` / `libc++.1.dylib`),
//! and Swift runtime boundary stubs.

use crate::{
    guest_read_u32, guest_read_u64, guest_strdup, guest_string, guest_write_u32, guest_write_u64,
};
use i2d64_core::abi::{self, HostFn, Regs};
use i2d64_core::dyld::lookup_symbol;
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;
use i2d64_core::memory::{
    guest_aligned_alloc, guest_free, guest_malloc, DARWIN_EINTR, DARWIN_EINVAL,
};
use i2d64_log::log_dbg;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "libcpp_future.rs"]
pub(super) mod future;
#[path = "pthread_native.rs"]
pub(super) mod native;

pub struct QueuedBlock {
    pub block_or_ctx: GuestUSize,
    pub func: Option<GuestUSize>,
}

struct HeapBlock {
    ptr: GuestUSize,
    references: usize,
    dispose: GuestUSize,
}

impl Drop for HeapBlock {
    fn drop(&mut self) {
        guest_free(i2d64_core::mem::MutPtr::from_bits(self.ptr));
    }
}

fn copy_block(env: &mut Environment, block: GuestUSize) -> GuestUSize {
    if let Some(copy) = crate::state(env).dispatch.heap_blocks.get_mut(&block) {
        copy.references += 1;
        return block;
    }
    let Some(stack_top) = env.threads.threads().find_map(|thread| {
        (block >= thread.stack_base && block.saturating_add(32) <= thread.stack_top)
            .then_some(thread.stack_top)
    }) else {
        return block;
    };
    let descriptor = unsafe { guest_read_u64(block + 24) };
    if !env
        .memory
        .region_containing(descriptor)
        .is_some_and(|region| {
            region.prot & i2d64_core::memory::PROT_READ != 0 && region.contains(descriptor, 16)
        })
    {
        return 0;
    }
    let size = unsafe { guest_read_u64(descriptor + 8) };
    if !(32..=1024 * 1024).contains(&size) || size > stack_top - block {
        return 0;
    }
    let flags = unsafe { guest_read_u32(block + 8) };
    let (copy_helper, dispose) = if flags & (1 << 25) != 0
        && env
            .memory
            .region_containing(descriptor)
            .is_some_and(|r| r.contains(descriptor, 32))
    {
        unsafe {
            (
                guest_read_u64(descriptor + 16),
                guest_read_u64(descriptor + 24),
            )
        }
    } else {
        (0, 0)
    };
    let ptr = guest_malloc(size).to_bits();
    if ptr == 0 {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(block as *const u8, ptr as *mut u8, size as usize) };
    crate::state(env).dispatch.heap_blocks.insert(
        ptr,
        HeapBlock {
            ptr,
            references: 1,
            dispose,
        },
    );
    if copy_helper != 0 {
        let mut args = Regs::new();
        args.x[0] = ptr;
        args.x[1] = block;
        let _ = abi::call_guest_function(env, copy_helper, &mut args, &[], 0);
    }
    ptr
}

fn release_block(env: &mut Environment, block: GuestUSize) {
    let blocks = &mut crate::state(env).dispatch.heap_blocks;
    let Some(copy) = blocks.get_mut(&block) else {
        return;
    };
    copy.references -= 1;
    if copy.references == 0 {
        let copy = blocks.remove(&block).unwrap();
        if copy.dispose != 0 {
            let mut args = Regs::new();
            args.x[0] = block;
            let _ = abi::call_guest_function(env, copy.dispose, &mut args, &[], 0);
        }
    }
}

fn queued_block(env: &mut Environment, block: GuestUSize) -> QueuedBlock {
    QueuedBlock {
        block_or_ctx: copy_block(env, block),
        func: None,
    }
}

pub struct DispatchPthreadState {
    pub next_tls_key: u64,
    pub tls_values: HashMap<(u64, u64), u64>,
    native: native::Pthreads,
    pub main_queue_ptr: GuestUSize,
    pub global_queue_ptr: GuestUSize,
    pub main_queue_tasks: VecDeque<QueuedBlock>,
    heap_blocks: HashMap<GuestUSize, HeapBlock>,
    /// `dispatch_set_target_queue` edges: queue -> target queue. Every
    /// async block in this runtime drains on the main queue, so the
    /// edge is recorded for introspection (and for labels) rather than
    /// used to reschedule work.
    pub queue_targets: HashMap<GuestUSize, GuestUSize>,
    /// Queue labels handed to `dispatch_queue_create`, cached as guest
    /// C strings so `dispatch_queue_get_label` returns a stable pointer.
    pub queue_labels: HashMap<GuestUSize, GuestUSize>,
    /// Per-thread mach port names (pthread handle -> port), one namespace
    /// with mach_port_allocate.
    pub thread_mach_ports: HashMap<u64, u32>,
    /// `dispatch_queue_set_specific` values keyed by (queue, key).
    pub queue_specific: HashMap<(GuestUSize, GuestUSize), GuestUSize>,
    pub image_name_cache: HashMap<usize, GuestUSize>,
    identity_codecvt: GuestUSize,
    ascii_ctype: GuestUSize,
    num_put: GuestUSize,
    num_get: GuestUSize,
    numpunct: GuestUSize,
    collate: GuestUSize,
    fallback_facet: GuestUSize,
    locale_classic: GuestUSize,
    system_category: GuestUSize,
    generic_category: GuestUSize,
    runtime_error_vtable: GuestUSize,
    initializers: HashMap<GuestUSize, Arc<GuardInitialization>>,
    /// Counting primitives behind `dispatch_semaphore`, `dispatch_group`
    /// and POSIX `sem_t`, keyed by the guest object address.
    sems: HashMap<u64, Arc<Latch>>,
    groups: HashMap<u64, Arc<GroupState>>,
    /// `(ios_base, streambuf)` pairs recorded from `ios_base::init`, so the
    /// `basic_ostream` operators can resolve an ostream's streambuf.
    stream_ios: Vec<(u64, u64)>,
    thread_priorities: HashMap<u64, i32>,
    /// Shadow state for `pthread_attr_t` objects, keyed by the caller's
    /// attr pointer (Darwin's attr is an opaque value struct the guest
    /// owns; we track the fields games read back).
    pthread_attrs: HashMap<u64, PthreadAttr>,
    /// Worker stack bounds recorded at `pthread_create` time (handle ->
    /// (stack_top, stack_size)) so `pthread_get_stackaddr_np` answers
    /// correctly even before the worker thread has registered itself.
    worker_stacks: HashMap<u64, (u64, u64)>,
    cancellation_state: i32,
}

impl Default for DispatchPthreadState {
    fn default() -> Self {
        Self::new()
    }
}

impl DispatchPthreadState {
    pub fn new() -> Self {
        Self {
            // Apple libpthread: pthread_key_create scans from
            // __pthread_tsd_start = _INTERNAL_POSIX_THREAD_KEYS_MAX = 256
            // (slots below are reserved static TSD: 0=thread, 1=errno,
            // 2=mach thread port, ...). First allocated key is 256.
            next_tls_key: 256,
            tls_values: HashMap::new(),
            native: native::Pthreads::default(),
            main_queue_ptr: 0,
            global_queue_ptr: 0,
            main_queue_tasks: VecDeque::new(),
            heap_blocks: HashMap::new(),
            queue_targets: HashMap::new(),
            queue_labels: HashMap::new(),
            thread_mach_ports: HashMap::new(),
            queue_specific: HashMap::new(),
            image_name_cache: HashMap::new(),
            identity_codecvt: 0,
            ascii_ctype: 0,
            num_put: 0,
            num_get: 0,
            numpunct: 0,
            collate: 0,
            fallback_facet: 0,
            locale_classic: 0,
            system_category: 0,
            generic_category: 0,
            runtime_error_vtable: 0,
            initializers: HashMap::new(),
            sems: HashMap::new(),
            groups: HashMap::new(),
            stream_ios: Vec::new(),
            thread_priorities: HashMap::from([(MAIN_PTHREAD, DEFAULT_PRIORITY)]),
            pthread_attrs: HashMap::new(),
            worker_stacks: HashMap::new(),
            cancellation_state: 0,
        }
    }
}

/// Invoke an Objective-C block at `block_ptr` (`{ isa, flags, reserved, invoke, descriptor }`).
pub fn invoke_objc_block(env: &mut Environment, block_ptr: GuestUSize) {
    if block_ptr < 0x10000 {
        return;
    }
    let invoke_fn = unsafe { guest_read_u64(block_ptr + 16) };
    if invoke_fn >= 0x10000 {
        let mut regs = Regs::new();
        regs.x[0] = block_ptr;
        let stack_top = env.threads.current_stack_top();
        let _ = abi::call_guest_function(env, invoke_fn, &mut regs, &[], stack_top);
    }
}

/// Drain any queued tasks on the main GCD queue (called on each frame tick).
pub fn drain_main_queue(env: &mut Environment) {
    for _ in 0..32 {
        if !drain_one_main_task(env) {
            break;
        }
    }
}

pub fn drain_one_main_task(env: &mut Environment) -> bool {
    let Some(task) = crate::state(env).dispatch.main_queue_tasks.pop_front() else {
        return false;
    };
    if let Some(func) = task.func {
        if func >= 0x10000 {
            let mut regs = Regs::new();
            regs.x[0] = task.block_or_ctx;
            let _ = abi::call_guest_function(env, func, &mut regs, &[], 0);
        }
    } else {
        invoke_objc_block(env, task.block_or_ctx);
        release_block(env, task.block_or_ctx);
    }
    true
}

// ---------------------------------------------------------------------------
// GCD (libdispatch)
// ---------------------------------------------------------------------------

pub fn s_dispatch_get_main_queue(env: &mut Environment, regs: &mut Regs) {
    let q = crate::state(env).dispatch.main_queue_ptr;
    regs.set_ret_int(q);
}

pub fn s_dispatch_get_global_queue(env: &mut Environment, regs: &mut Regs) {
    let q = crate::state(env).dispatch.global_queue_ptr;
    regs.set_ret_int(q);
}

pub fn s_dispatch_queue_create(env: &mut Environment, regs: &mut Regs) {
    let q = create_queue(env, regs.arg_int(0));
    regs.set_ret_int(q);
}

/// `dispatch_queue_create_with_target(label, attr, target)` — the target
/// is only recorded, since all async work drains on the main queue.
pub fn s_dispatch_queue_create_with_target(env: &mut Environment, regs: &mut Regs) {
    let q = create_queue(env, regs.arg_int(0));
    let target = regs.arg_int(2);
    if q != 0 && target != 0 && target != q {
        crate::state(env).dispatch.queue_targets.insert(q, target);
    }
    regs.set_ret_int(q);
}

fn create_queue(env: &mut Environment, label_ptr: GuestUSize) -> GuestUSize {
    let q = crate::state(env).objc.alloc_object("OS_dispatch_queue");
    if q == 0 {
        return 0;
    }
    let label = crate::guest_cstring(env, label_ptr);
    if let Some(text) = label {
        let cstr = guest_strdup(&text);
        crate::state(env).dispatch.queue_labels.insert(q, cstr);
    }
    q
}

/// `dispatch_set_target_queue(queue, target)`: record the edge so
/// `dispatch_queue_get_target_queue`/labels agree. Work already runs on
/// the single serialized main queue, so serialization is unchanged.
pub fn s_dispatch_set_target_queue(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let target = regs.arg_int(1);
    if queue != 0 && target != 0 && queue != target {
        crate::state(env)
            .dispatch
            .queue_targets
            .insert(queue, target);
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_get_target_queue(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let target = crate::state(env)
        .dispatch
        .queue_targets
        .get(&queue)
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(target);
}

pub fn s_dispatch_queue_get_label(env: &mut Environment, regs: &mut Regs) {
    // `DISPATCH_CURRENT_QUEUE_LABEL` (NULL) names the queue the caller
    // runs on, which is always the main queue in this runtime.
    let queue = regs.arg_int(0);
    let queue = if queue == 0 {
        crate::state(env).dispatch.main_queue_ptr
    } else {
        queue
    };
    let cached = crate::state(env).dispatch.queue_labels.get(&queue).copied();
    if let Some(label) = cached {
        regs.set_ret_int(label);
        return;
    }
    let dispatch = &crate::state(env).dispatch;
    let text = if queue != 0 && queue == dispatch.main_queue_ptr {
        "com.apple.main-thread"
    } else if queue != 0 && queue == dispatch.global_queue_ptr {
        "com.apple.root.default-qos"
    } else {
        "i2d64.queue"
    };
    let cstr = guest_strdup(text);
    if queue != 0 {
        crate::state(env).dispatch.queue_labels.insert(queue, cstr);
    }
    regs.set_ret_int(cstr);
}

/// `void dispatch_assert_queue(dispatch_queue_t q)` and friends: guest
/// code always executes on the serialized main thread here, so the
/// assertion holds for the main queue and is advisory for the rest.
pub fn s_dispatch_assert_queue(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_dispatch_queue_set_specific(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let key = regs.arg_int(1);
    let context = regs.arg_int(2);
    crate::state(env)
        .dispatch
        .queue_specific
        .insert((queue, key), context);
    regs.set_ret_int(0);
}

pub fn s_dispatch_queue_get_specific(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let key = regs.arg_int(1);
    let context = crate::state(env)
        .dispatch
        .queue_specific
        .get(&(queue, key))
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(context);
}

/// `dispatch_get_specific(key)`: guest code runs on the main queue, so
/// the main queue's binding for `key` is the value in scope.
pub fn s_dispatch_get_specific(env: &mut Environment, regs: &mut Regs) {
    let key = regs.arg_int(0);
    let main_q = crate::state(env).dispatch.main_queue_ptr;
    let context = crate::state(env)
        .dispatch
        .queue_specific
        .get(&(main_q, key))
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(context);
}

/// `dispatch_barrier_async`: one serialized queue, so a barrier runs in
/// the same order as a plain async submission.
pub fn s_dispatch_barrier_async(env: &mut Environment, regs: &mut Regs) {
    s_dispatch_async(env, regs);
}

pub fn s_dispatch_barrier_async_f(env: &mut Environment, regs: &mut Regs) {
    s_dispatch_async_f(env, regs);
}

/// `dispatch_barrier_sync` / `dispatch_async_and_wait`: synchronous,
/// like `dispatch_sync` on the one serialized queue.
pub fn s_dispatch_barrier_sync(env: &mut Environment, regs: &mut Regs) {
    s_dispatch_sync(env, regs);
}

pub fn s_dispatch_barrier_sync_f(env: &mut Environment, regs: &mut Regs) {
    s_dispatch_sync_f(env, regs);
}

/// `dispatch_apply(count, queue, block)` is synchronous by contract:
/// run the block `count` times with its index.
pub fn s_dispatch_apply(env: &mut Environment, regs: &mut Regs) {
    let iterations = regs.arg_int(0);
    let block = regs.arg_int(2);
    for index in 0..iterations.min(1 << 20) {
        let invoke_fn = unsafe { guest_read_u64(block + 16) };
        if invoke_fn >= 0x10000 {
            let mut call_regs = Regs::new();
            call_regs.x[0] = block;
            call_regs.x[1] = index;
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, invoke_fn, &mut call_regs, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_apply_f(env: &mut Environment, regs: &mut Regs) {
    let iterations = regs.arg_int(0);
    let ctx = regs.arg_int(2);
    let func = regs.arg_int(3);
    for index in 0..iterations.min(1 << 20) {
        if func >= 0x10000 {
            let mut call_regs = Regs::new();
            call_regs.x[0] = ctx;
            call_regs.x[1] = index;
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, func, &mut call_regs, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

/// `dispatch_activate`: queues are live as soon as they are created in
/// this runtime, so activation is a no-op rather than a fake success.
pub fn s_dispatch_activate(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_dispatch_queue_attr_make_with_qos_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_dispatch_once(env: &mut Environment, regs: &mut Regs) {
    let pred = regs.arg_int(0);
    let block = regs.arg_int(1);
    if pred == 0 {
        regs.set_ret_int(0);
        return;
    }
    let predicate = unsafe { AtomicU64::from_ptr(pred as *mut u64) };
    if claim_initializer(env, regs, pred, || {
        predicate.load(Ordering::Acquire) == u64::MAX
    }) {
        invoke_objc_block(env, block);
        predicate.store(u64::MAX, Ordering::Release);
        finish_initializer(env, pred);
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_once_f(env: &mut Environment, regs: &mut Regs) {
    let pred = regs.arg_int(0);
    let ctx = regs.arg_int(1);
    let func = regs.arg_int(2);
    if pred == 0 {
        regs.set_ret_int(0);
        return;
    }
    let predicate = unsafe { AtomicU64::from_ptr(pred as *mut u64) };
    if claim_initializer(env, regs, pred, || {
        predicate.load(Ordering::Acquire) == u64::MAX
    }) {
        if func >= 0x10000 {
            let mut call_regs = Regs::new();
            call_regs.x[0] = ctx;
            let stack_top = env.threads.current_stack_top();
            if let Err(err) = abi::call_guest_function(env, func, &mut call_regs, &[], stack_top) {
                finish_initializer(env, pred);
                env.stop_with_report(&format!("dispatch_once initializer failed: {err}"), regs);
            }
        }
        predicate.store(u64::MAX, Ordering::Release);
        finish_initializer(env, pred);
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_sync(env: &mut Environment, regs: &mut Regs) {
    let block = regs.arg_int(1);
    invoke_objc_block(env, block);
    regs.set_ret_int(0);
}

pub fn s_dispatch_sync_f(env: &mut Environment, regs: &mut Regs) {
    let ctx = regs.arg_int(1);
    let func = regs.arg_int(2);
    if func >= 0x10000 {
        let mut call_regs = Regs::new();
        call_regs.x[0] = ctx;
        let stack_top = env.threads.current_stack_top();
        let _ = abi::call_guest_function(env, func, &mut call_regs, &[], stack_top);
    }
    regs.set_ret_int(0);
}

/// All queued blocks drain on the main frame tick. (Worker-thread queue
/// routing was tried and reverted: threads + the shared env lock cost more
/// frame time than they saved and broke input timing in Minecraft.)
pub fn s_dispatch_async(env: &mut Environment, regs: &mut Regs) {
    let _queue = regs.arg_int(0);
    let task = queued_block(env, regs.arg_int(1));
    crate::state(env).dispatch.main_queue_tasks.push_back(task);
    regs.set_ret_int(0);
}

fn queue_task(env: &mut Environment, _queue: GuestUSize, task: QueuedBlock) {
    crate::state(env).dispatch.main_queue_tasks.push_back(task);
}

pub fn s_dispatch_async_f(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let ctx = regs.arg_int(1);
    let func = regs.arg_int(2);
    let task = QueuedBlock {
        block_or_ctx: ctx,
        func: Some(func),
    };
    queue_task(env, queue, task);
    regs.set_ret_int(0);
}

pub fn s_dispatch_after(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let task = queued_block(env, regs.arg_int(2));
    queue_task(env, queue, task);
    regs.set_ret_int(0);
}

pub fn s_dispatch_after_f(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.arg_int(0);
    let ctx = regs.arg_int(2);
    let func = regs.arg_int(3);
    let task = QueuedBlock {
        block_or_ctx: ctx,
        func: Some(func),
    };
    queue_task(env, queue, task);
    regs.set_ret_int(0);
}

/// A counting primitive behind GCD semaphores, GCD groups and POSIX
/// `sem_t`. Guest addresses key the instances; blocking waits release the
/// emulator-wide guest lock so other guest threads can make progress.
struct Latch {
    count: Mutex<i64>,
    cond: Condvar,
}

enum Wait {
    Try,
    Forever,
    Until(Instant),
}

impl Latch {
    fn new(count: i64) -> Self {
        Self {
            count: Mutex::new(count),
            cond: Condvar::new(),
        }
    }

    /// Semaphore wait: block until the count is positive, then take one.
    fn take(&self, wait: Wait) -> bool {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *count > 0 {
                *count -= 1;
                return true;
            }
            match wait {
                Wait::Try => return false,
                Wait::Forever => {
                    count = self.cond.wait(count).unwrap_or_else(|e| e.into_inner());
                }
                Wait::Until(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    let (guard, _) = self
                        .cond
                        .wait_timeout(count, deadline - now)
                        .unwrap_or_else(|e| e.into_inner());
                    count = guard;
                }
            }
        }
    }

    /// Semaphore post: increment and wake one waiter. Returns the
    /// previous count like `dispatch_semaphore_signal`.
    fn give(&self) -> i64 {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        let previous = *count;
        *count += 1;
        self.cond.notify_one();
        previous
    }

    fn enter(&self) {
        *self.count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    }

    /// Group leave: decrement and report whether the count reached zero.
    fn leave(&self) -> bool {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count <= 0 {
            *count = 0;
            self.cond.notify_all();
            true
        } else {
            false
        }
    }

    fn is_zero(&self) -> bool {
        *self.count.lock().unwrap_or_else(|e| e.into_inner()) == 0
    }

    fn current(&self) -> i64 {
        *self.count.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Group wait: block until the count reaches zero.
    fn wait_zero(&self, wait: Wait) -> bool {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *count == 0 {
                return true;
            }
            match wait {
                Wait::Try => return false,
                Wait::Forever => {
                    count = self.cond.wait(count).unwrap_or_else(|e| e.into_inner());
                }
                Wait::Until(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    let (guard, _) = self
                        .cond
                        .wait_timeout(count, deadline - now)
                        .unwrap_or_else(|e| e.into_inner());
                    count = guard;
                }
            }
        }
    }

#[allow(dead_code)]
    fn set(&self, value: i64) {
        *self.count.lock().unwrap_or_else(|e| e.into_inner()) = value;
        self.cond.notify_all();
    }
}

struct GroupState {
    latch: Latch,
    notifies: Mutex<Vec<QueuedBlock>>,
}

// --- POSIX unnamed semaphores (`sem_t` is a pointer on Darwin) ----------------

fn posix_sem(env: &mut Environment, address: u64) -> Option<Arc<Latch>> {
    crate::state(env).dispatch.sems.get(&address).cloned()
}

fn s_sem_init(env: &mut Environment, regs: &mut Regs) {
    let (slot, _pshared, value) = (regs.x[0], regs.x[1], regs.x[2]);
    if slot == 0 {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let object = guest_malloc(16).to_bits();
    if object == 0 {
        crate::fail(env, regs, 12); // ENOMEM
        return;
    }
    crate::state(env)
        .dispatch
        .sems
        .insert(object, Arc::new(Latch::new(value as i64)));
    unsafe { guest_write_u64(slot, object) };
    regs.set_ret_i32(0);
}

fn s_sem_destroy(env: &mut Environment, regs: &mut Regs) {
    crate::state(env).dispatch.sems.remove(&regs.x[0]);
    regs.set_ret_i32(0);
}

fn s_sem_wait(env: &mut Environment, regs: &mut Regs) {
    let Some(latch) = posix_sem(env, regs.x[0]) else {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    };
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let acquired = latch.take(Wait::Forever);
    lock.reacquire(depth);
    if acquired {
        regs.set_ret_i32(0);
    } else {
        crate::fail(env, regs, DARWIN_EINTR);
    }
}

fn s_sem_trywait(env: &mut Environment, regs: &mut Regs) {
    let Some(latch) = posix_sem(env, regs.x[0]) else {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    };
    if latch.take(Wait::Try) {
        regs.set_ret_i32(0);
    } else {
        crate::fail(env, regs, 35); // EAGAIN
    }
}

fn s_sem_timedwait(env: &mut Environment, regs: &mut Regs) {
    let (sem, abstime) = (regs.x[0], regs.x[1]);
    let Some(latch) = posix_sem(env, sem) else {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    };
    if abstime == 0 {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    }
    let seconds = unsafe { guest_read_u64(abstime) } as i64;
    let nanos = unsafe { guest_read_u64(abstime + 8) } as i64;
    // `sem_timedwait` deadlines are CLOCK_REALTIME-absolute.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let deadline_ns = seconds as i128 * 1_000_000_000 + nanos as i128;
    let now_ns = now_secs.as_nanos() as i128;
    let wait = if deadline_ns <= now_ns {
        Wait::Try
    } else {
        Wait::Until(Instant::now() + Duration::from_nanos((deadline_ns - now_ns) as u64))
    };
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let acquired = latch.take(wait);
    lock.reacquire(depth);
    if acquired {
        regs.set_ret_i32(0);
    } else {
        crate::fail(env, regs, 60); // ETIMEDOUT
    }
}

fn s_sem_post(env: &mut Environment, regs: &mut Regs) {
    let Some(latch) = posix_sem(env, regs.x[0]) else {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    };
    latch.give();
    regs.set_ret_i32(0);
}

fn s_sem_getvalue(env: &mut Environment, regs: &mut Regs) {
    let (sem, out) = (regs.x[0], regs.x[1]);
    let Some(latch) = posix_sem(env, sem) else {
        crate::fail(env, regs, DARWIN_EINVAL);
        return;
    };
    if out != 0 {
        unsafe { guest_write_u64(out, latch.current() as u64) };
    }
    regs.set_ret_i32(0);
}

pub fn s_dispatch_semaphore_create(env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(1) as i64;
    let s = crate::state(env).objc.alloc_object("OS_dispatch_semaphore");
    crate::state(env)
        .dispatch
        .sems
        .insert(s, Arc::new(Latch::new(value)));
    regs.set_ret_int(s);
}

pub fn s_dispatch_semaphore_wait(env: &mut Environment, regs: &mut Regs) {
    let sem = regs.arg_int(0);
    let timeout = regs.arg_int(1);
    let Some(latch) = crate::state(env).dispatch.sems.get(&sem).cloned() else {
        regs.set_ret_int(0);
        return;
    };
    let wait = dispatch_wait_kind(timeout);
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let acquired = latch.take(wait);
    lock.reacquire(depth);
    // 0 = acquired; non-zero = timed out (DISPATCH_TIME_NOW try-waits must
    // stay distinguishable from success).
    regs.set_ret_int(if acquired {
        0
    } else if timeout == 0 {
        1
    } else {
        timeout
    });
}

pub fn s_dispatch_semaphore_signal(env: &mut Environment, regs: &mut Regs) {
    let sem = regs.arg_int(0);
    let previous = crate::state(env)
        .dispatch
        .sems
        .get(&sem)
        .map(|latch| latch.give())
        .unwrap_or(0);
    regs.set_ret_int(previous as u64);
}

pub fn s_dispatch_group_create(env: &mut Environment, regs: &mut Regs) {
    let g = crate::state(env).objc.alloc_object("OS_dispatch_group");
    crate::state(env).dispatch.groups.insert(
        g,
        Arc::new(GroupState {
            latch: Latch::new(0),
            notifies: Mutex::new(Vec::new()),
        }),
    );
    regs.set_ret_int(g);
}

pub fn s_dispatch_group_async(env: &mut Environment, regs: &mut Regs) {
    let block = regs.arg_int(2);
    invoke_objc_block(env, block);
    regs.set_ret_int(0);
}

pub fn s_dispatch_group_enter(env: &mut Environment, regs: &mut Regs) {
    let g = regs.arg_int(0);
    if let Some(group) = crate::state(env).dispatch.groups.get(&g) {
        group.latch.enter();
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_group_leave(env: &mut Environment, regs: &mut Regs) {
    let g = regs.arg_int(0);
    let drained = crate::state(env)
        .dispatch
        .groups
        .get(&g)
        .map(|group| {
            if group.latch.leave() {
                std::mem::take(&mut *group.notifies.lock().unwrap_or_else(|e| e.into_inner()))
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default();
    crate::state(env).dispatch.main_queue_tasks.extend(drained);
    regs.set_ret_int(0);
}

pub fn s_dispatch_group_notify(env: &mut Environment, regs: &mut Regs) {
    let g = regs.arg_int(0);
    let task = queued_block(env, regs.arg_int(2));
    if let Some(group) = crate::state(env)
        .dispatch
        .groups
        .get(&g)
        .filter(|group| !group.latch.is_zero())
    {
        group
            .notifies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(task);
    } else {
        crate::state(env).dispatch.main_queue_tasks.push_back(task);
    }
    regs.set_ret_int(0);
}

pub fn s_dispatch_group_wait(env: &mut Environment, regs: &mut Regs) {
    let g = regs.arg_int(0);
    let timeout = regs.arg_int(1);
    let Some(group) = crate::state(env).dispatch.groups.get(&g).cloned() else {
        regs.set_ret_int(0);
        return;
    };
    let wait = dispatch_wait_kind(timeout);
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let done = group.latch.wait_zero(wait);
    lock.reacquire(depth);
    regs.set_ret_int(if done {
        0
    } else if timeout == 0 {
        1
    } else {
        timeout
    });
}

/// `dispatch_time_t` values: 0 = `DISPATCH_TIME_NOW`, `~0` =
/// `DISPATCH_TIME_FOREVER`, otherwise an absolute deadline in
/// `mach_absolute_time` nanoseconds (which the emulation reports as
/// `CLOCK_MONOTONIC` nanoseconds).
fn dispatch_wait_kind(timeout: u64) -> Wait {
    if timeout == u64::MAX {
        Wait::Forever
    } else if timeout == 0 {
        Wait::Try
    } else {
        let now = monotonic_ns();
        if timeout <= now {
            Wait::Try
        } else {
            Wait::Until(Instant::now() + Duration::from_nanos(timeout - now))
        }
    }
}

fn monotonic_ns() -> u64 {
    // SAFETY: plain clock read into a stack timespec.
    unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) != 0 {
            return 0;
        }
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }
}

pub fn s_dispatch_time(_env: &mut Environment, regs: &mut Regs) {
    let when = regs.arg_int(0);
    let delta = regs.arg_i64(1);
    if when == u64::MAX {
        regs.set_ret_int(u64::MAX);
        return;
    }
    let base = if when == 0 { monotonic_ns() } else { when };
    regs.set_ret_int(base.wrapping_add(delta as u64));
}

pub fn s_dispatch_source_create(env: &mut Environment, regs: &mut Regs) {
    let src = crate::state(env).objc.alloc_object("OS_dispatch_source");
    regs.set_ret_int(src);
}

pub fn s_dispatch_noop(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_dispatch_retain(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    regs.set_ret_int(obj);
}

// ---------------------------------------------------------------------------
// Objective-C Blocks
// ---------------------------------------------------------------------------

pub fn s_Block_copy(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(copy_block(env, regs.arg_int(0)));
}

pub fn s_Block_release(env: &mut Environment, regs: &mut Regs) {
    release_block(env, regs.arg_int(0));
    regs.set_ret_int(0);
}

pub fn s_Block_object_assign(env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    if dest != 0 {
        let src = regs.arg_int(1);
        let captured = if regs.arg_u32(2) & 0xf == 7 {
            copy_block(env, src)
        } else {
            src
        };
        unsafe { guest_write_u64(dest, captured) };
    }
    regs.set_ret_int(0);
}

pub fn s_Block_object_dispose(env: &mut Environment, regs: &mut Regs) {
    if regs.arg_u32(1) & 0xf == 7 {
        release_block(env, regs.arg_int(0));
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// POSIX Threads (libsystem_pthread)
// ---------------------------------------------------------------------------

const MAIN_PTHREAD: u64 = 0x7000_0001;
pub(crate) const DEFAULT_PRIORITY: i32 = 31;

/// Register a host-spawned worker (e.g. an NSThread body) so thread
/// bookkeeping (priorities + join handles) matches pthread workers.
pub(crate) fn register_host_worker(
    env: &mut Environment,
    handle: u64,
    worker: std::thread::JoinHandle<Result<u64, String>>,
) {
    crate::state(env)
        .dispatch
        .thread_priorities
        .insert(handle, DEFAULT_PRIORITY);
    native::insert_worker(env, handle, worker);
}
const DARWIN_SCHED_OTHER: i32 = 1;

pub(crate) fn pthread_handle(env: &Environment) -> u64 {
    env.threads
        .current()
        .map(|thread| thread.pthread_ptr)
        .filter(|handle| *handle != 0)
        .unwrap_or(MAIN_PTHREAD)
}

/// Stable per-thread mach port: lazily minted from the shared mach port
/// namespace so `mach_port_allocate`-created ports and thread ports never
/// collide and `mach_thread_self` == `pthread_mach_thread_np(self)`.
pub(crate) fn thread_mach_port(env: &mut Environment, handle: u64) -> u64 {
    let st = &mut crate::state(env).dispatch;
    if let Some(&port) = st.thread_mach_ports.get(&handle) {
        return port as u64;
    }
    let port = crate::libc::next_mach_port_name();
    st.thread_mach_ports.insert(handle, port);
    port as u64
}

pub fn s_pthread_self(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(pthread_handle(env));
}

pub fn s_pthread_main_np(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_bool(pthread_handle(env) == MAIN_PTHREAD);
}

pub fn s_pthread_equal(_env: &mut Environment, regs: &mut Regs) {
    let a = regs.arg_int(0);
    let b = regs.arg_int(1);
    regs.set_ret_int((a == b) as u64);
}

pub fn s_pthread_once(env: &mut Environment, regs: &mut Regs) {
    let once_control = regs.arg_int(0);
    let init_routine = regs.arg_int(1);
    if once_control == 0 || init_routine < 0x10000 {
        regs.set_ret_i32(DARWIN_EINVAL);
        return;
    }
    const DARWIN_ONCE_DONE: u64 = 0x4f4e_4345;
    let signature = unsafe { AtomicU64::from_ptr(once_control as *mut u64) };
    if claim_initializer(env, regs, once_control, || {
        signature.load(Ordering::Acquire) == DARWIN_ONCE_DONE
    }) {
        let mut call_regs = Regs::new();
        let stack_top = env.threads.current_stack_top();
        if let Err(err) =
            abi::call_guest_function(env, init_routine, &mut call_regs, &[], stack_top)
        {
            finish_initializer(env, once_control);
            env.stop_with_report(&format!("pthread_once initializer failed: {err}"), regs);
        }
        signature.store(DARWIN_ONCE_DONE, Ordering::Release);
        finish_initializer(env, once_control);
    }
    regs.set_ret_int(0);
}

/// Log a TLS event once per distinct identity. `log_once!` dedups per
/// call *site*, which hid every key after the first - this keeps one line
/// per (event, key, thread) so missing keys are always visible.
fn tls_log_once(message: std::fmt::Arguments<'_>) {
    if !i2d64_log::debug_enabled(module_path!()) {
        return;
    }
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let seen = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
    let msg = message.to_string();
    if seen.insert(msg.clone()) {
        i2d64_log::log_dbg!("{}", msg);
    }
}

/// Registered TSD destructors: key -> guest destructor fn. Apple's
/// `pthread_key_create` takes `void (*)(void*)` and runs it for every
/// non-null value when the thread exits (up to 4 passes).
fn tls_destructors() -> &'static std::sync::Mutex<std::collections::HashMap<u64, u64>> {
    static TABLE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, u64>>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// C++ `thread_local` destructor registry (`__cxa_thread_atexit`): per
/// thread, an ordered list of (dtor, obj, dso) run at thread exit.
fn thread_atexit_entries(
) -> &'static std::sync::Mutex<std::collections::HashMap<u64, Vec<(u64, u64, u64)>>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, Vec<(u64, u64, u64)>>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Run every per-thread destructor for `handle` (TSD destructors + C++
/// `thread_local` at-exit list). Called when a guest worker thread
/// finishes; the main thread's run at process exit via `__cxa_finalize`.
pub fn run_thread_destructors(env: &mut Environment, handle: u64) {
    let (tdors, entries) = {
        let dtors = tls_destructors()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut per_thread = thread_atexit_entries()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (dtors, per_thread.remove(&handle).unwrap_or_default())
    };
    // C++ thread_local destructors run in reverse registration order.
    for (dtor, obj, _) in entries.iter().rev() {
        if *dtor >= 0x10000 {
            let mut call = Regs::new();
            call.x[0] = *obj;
            let stack_top = env.threads.current_stack_top();
            let _ = i2d64_core::abi::call_guest_function(env, *dtor, &mut call, &[], stack_top);
        }
    }
    // POSIX TSD destructors: up to 4 passes over non-null slots.
    for _ in 0..4 {
        let doomed: Vec<(u64, u64)> = {
            let st = &mut crate::state(env).dispatch;
            let found: Vec<(u64, u64)> = st
                .tls_values
                .iter()
                .filter(|(&(thread, key), &val)| {
                    thread == handle && val != 0 && tdors.contains_key(&key)
                })
                .map(|(&(_, key), &val)| (key, val))
                .collect();
            for (key, _) in &found {
                st.tls_values.remove(&(handle, *key));
            }
            found
        };
        if doomed.is_empty() {
            break;
        }
        for (key, val) in doomed {
            let Some(&dtor) = tdors.get(&key) else {
                continue;
            };
            if dtor >= 0x10000 {
                tls_log_once(format_args!(
                    "TLS destructor: key={key} dtor={dtor:#x} val={val:#x} thread={handle:#x}"
                ));
                let mut call = Regs::new();
                call.x[0] = val;
                let stack_top = env.threads.current_stack_top();
                let _ = i2d64_core::abi::call_guest_function(env, dtor, &mut call, &[], stack_top);
            }
        }
    }
}

fn s_tlv_bootstrap(env: &mut Environment, regs: &mut Regs) {
    let desc = regs.arg_int(0);
    let offset = unsafe { guest_read_u64(desc + 16) };
    let base = env.threads.current_tls_base();
    regs.set_ret_int(if base == 0 { 0 } else { base + offset });
}

pub fn s_pthread_key_create(env: &mut Environment, regs: &mut Regs) {
    let key_ptr = regs.arg_int(0);
    let destructor = regs.arg_int(1);
    let st = &mut crate::state(env).dispatch;
    if st.next_tls_key >= 768 {
        // _INTERNAL_POSIX_THREAD_KEYS_END: key space exhausted (EAGAIN).
        regs.set_ret_int(i2d64_core::memory::DARWIN_EAGAIN as u64);
        return;
    }
    let key = st.next_tls_key;
    st.next_tls_key += 1;
    if key_ptr != 0 {
        unsafe { guest_write_u64(key_ptr, key) };
    }
    if destructor != 0 {
        tls_destructors()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, destructor);
    }
    tls_log_once(format_args!(
        "TLS key_create: key={key} (out {key_ptr:#x}) dtor={destructor:#x}"
    ));
    regs.set_ret_int(0);
}

pub fn s_pthread_key_delete(env: &mut Environment, regs: &mut Regs) {
    let key = regs.arg_int(0);
    crate::state(env)
        .dispatch
        .tls_values
        .retain(|&(_, stored_key), _| stored_key != key);
    tls_destructors()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    regs.set_ret_int(0);
}

/// `int __cxa_thread_atexit(void (*)(void*), void*, void*)` and the
/// `_impl` spelling: register a C++ `thread_local` destructor for the
/// calling thread.
fn s_tlv_atexit(env: &mut Environment, regs: &mut Regs) {
    regs.x[2] = 0;
    s_cxa_thread_atexit(env, regs);
}

pub fn s_cxa_thread_atexit(env: &mut Environment, regs: &mut Regs) {
    let (dtor, obj, dso) = (regs.arg_int(0), regs.arg_int(1), regs.arg_int(2));
    if dtor >= 0x10000 {
        let handle = pthread_handle(env);
        thread_atexit_entries()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(handle)
            .or_default()
            .push((dtor, obj, dso));
    }
    regs.set_ret_int(0);
}

/// `void __cxa_finalize(void *dso)`: run (and drop) the calling thread's
/// registered destructors whose DSO matches (`dso == NULL` = all).
pub fn s_cxa_finalize(env: &mut Environment, regs: &mut Regs) {
    let dso = regs.arg_int(0);
    let handle = pthread_handle(env);
    let taken: Vec<(u64, u64, u64)> = {
        let mut table = thread_atexit_entries()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(list) = table.get_mut(&handle) else {
            regs.set_ret_int(0);
            return;
        };
        let mut kept = Vec::new();
        let mut run = Vec::new();
        for entry in list.drain(..) {
            if dso == 0 || entry.2 == dso {
                run.push(entry);
            } else {
                kept.push(entry);
            }
        }
        *list = kept;
        run
    };
    for (dtor, obj, _) in taken.iter().rev() {
        if *dtor >= 0x10000 {
            let mut call = Regs::new();
            call.x[0] = *obj;
            let stack_top = env.threads.current_stack_top();
            let _ = i2d64_core::abi::call_guest_function(env, *dtor, &mut call, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// libc++ `std::__1::__thread_struct` / `__thread_local_data` (thread_local
// machinery). Real semantics: `__thread_local_data()` returns a stable
// per-thread `__thread_struct*&` slot; the caller lazily constructs a
// `__thread_struct` there and registers `thread_local` destructors via
// `__push_back(fn, arg)`, which the destructor runs in reverse order.
// The old stubs returned a pthread handle where the slot reference belongs,
// so guests wrote `__thread_struct*` values through a handle-as-address and
// corrupted memory (AB SW2 ParseError, MC worker aborts).
// ---------------------------------------------------------------------------

fn thread_struct_lists(
) -> &'static std::sync::Mutex<std::collections::HashMap<u64, Vec<(u64, u64)>>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, Vec<(u64, u64)>>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn thread_local_slots() -> &'static std::sync::Mutex<std::collections::HashMap<u64, u64>> {
    static TABLE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, u64>>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// `std::__1::__thread_struct::__thread_struct()` / complete-object variant:
/// start a fresh destructor list for the object at `this`.
pub fn s_libcpp_thread_struct_ctor(_env: &mut Environment, regs: &mut Regs) {
    let this = regs.arg_int(0);
    if this >= 0x10000 {
        thread_struct_lists()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(this, Vec::new());
    }
    regs.set_ret_int(this);
}

/// `~__thread_struct()`: run the registered destructors in reverse
/// registration order (libc++ semantics), then drop the list.
pub fn s_libcpp_thread_struct_dtor(env: &mut Environment, regs: &mut Regs) {
    let this = regs.arg_int(0);
    if this < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    let list = thread_struct_lists()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&this)
        .unwrap_or_default();
    for (func, arg) in list.iter().rev() {
        if *func >= 0x10000 {
            let mut call = Regs::new();
            call.x[0] = *arg;
            let stack_top = env.threads.current_stack_top();
            let _ = i2d64_core::abi::call_guest_function(env, *func, &mut call, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

/// `__thread_struct::__push_back(void (*)(void*), void*)` — register a
/// `thread_local` destructor for this thread's `__thread_struct`.
pub fn s_libcpp_thread_struct_push_back(_env: &mut Environment, regs: &mut Regs) {
    let this = regs.arg_int(0);
    let func = regs.arg_int(1);
    let arg = regs.arg_int(2);
    if this >= 0x10000 {
        thread_struct_lists()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(this)
            .or_default()
            .push((func, arg));
    }
    regs.set_ret_int(0);
}

/// `std::__1::__thread_local_data()` returns `__thread_struct*&` — a
/// reference to the calling thread's `__thread_struct*` slot. The slot
/// lives in guest memory (one stable 8-byte cell per thread) so guests can
/// read and write it with ordinary loads/stores.
pub fn s_libcpp_thread_local_data(env: &mut Environment, regs: &mut Regs) {
    let handle = pthread_handle(env);
    let slot = {
        let mut slots = thread_local_slots()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&s) = slots.get(&handle) {
            s
        } else {
            let cell = guest_malloc(8).to_bits();
            if cell == 0 {
                regs.set_ret_int(0);
                return;
            }
            unsafe { crate::guest_write_u64(cell, 0) };
            slots.insert(handle, cell);
            cell
        }
    };
    regs.set_ret_int(slot);
}

pub fn s_pthread_setspecific(env: &mut Environment, regs: &mut Regs) {
    let key = regs.arg_int(0);
    let val = regs.arg_int(1);
    let thread = pthread_handle(env);
    crate::state(env)
        .dispatch
        .tls_values
        .insert((thread, key), val);
    tls_log_once(format_args!(
        "TLS set: key={key} ptr={val:#x} thread={thread:#x}"
    ));
    regs.set_ret_int(0);
}

pub fn s_pthread_getspecific(env: &mut Environment, regs: &mut Regs) {
    let key = regs.arg_int(0);
    let thread = pthread_handle(env);
    let val = crate::state(env)
        .dispatch
        .tls_values
        .get(&(thread, key))
        .copied()
        .unwrap_or(0);
    // One line per (key, thread): misses are the classic pre-abort
    // signature, hits tell us which key each accessor reads.
    tls_log_once(format_args!(
        "TLS get: key={key} thread={thread:#x} -> {:#x}",
        val
    ));
    regs.set_ret_int(val);
}

/// Stable kernel-style thread id for a pthread handle. On Darwin the
/// tid (`pthread_threadid_np`, `__thread_selfid`) is the *kernel* thread
/// id and is never equal to the `pthread_t` pointer - games that pair
/// `pthread_self()` with `pthread_threadid_np()` and assert they differ
/// abort when the two come back identical. Minted from one small counter
/// so ids look like real Darwin tids (main thread 0x1f03-like) and stay
/// stable per thread for the whole process.
pub(crate) fn thread_kernel_tid(handle: u64) -> u64 {
    static TIDS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, u64>>> =
        std::sync::OnceLock::new();
    let t = TIDS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut t = t.lock().unwrap_or_else(|e| e.into_inner());
    let next = t.len() as u64;
    // Main thread keeps Darwin's classic main-thread tid look-alike.
    *t.entry(handle).or_insert_with(|| {
        if handle == MAIN_PTHREAD {
            0x1f03
        } else {
            0x2a03 + next * 0x1000
        }
    })
}

/// `int pthread_threadid_np(pthread_t, uint64_t*)` — writes the kernel
/// thread id of `thread` (0 = current) and returns 0. Games use the tid
/// for logging, keys, and thread affinity bookkeeping.
pub fn s_pthread_threadid_np(env: &mut Environment, regs: &mut Regs) {
    let thread = regs.arg_int(0);
    let out = regs.arg_int(1);
    let handle = if thread != 0 {
        thread
    } else {
        pthread_handle(env)
    };
    let tid = thread_kernel_tid(handle);
    if out != 0 {
        unsafe { guest_write_u64(out, tid) };
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_ok(_env: &mut Environment, regs: &mut Regs) {
    b_pthread_ok(regs);
}

/// Bare twin of [s_pthread_ok]: the guest lock/attr/cond no-op family
/// touches nothing and is registered lock-free - these fire at hundreds
/// of thousands per second in Minecraft's worker loops.
pub fn b_pthread_ok(regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// Bare handlers contributed by this module.
pub fn bare_table() -> Vec<(&'static str, i2d64_core::dyld::BareFn, i2d64_core::abi::HostFn)> {
    use i2d64_core::dyld::BareFn;
    let ok_bare: BareFn = b_pthread_ok;
    let ok_locked: i2d64_core::abi::HostFn = s_pthread_ok;
    let mut t: Vec<(&'static str, BareFn, i2d64_core::abi::HostFn)> = Vec::new();
    for name in [
        "pthread_mutex_init",
        "pthread_mutex_lock",
        "pthread_mutex_trylock",
        "pthread_mutex_unlock",
        "pthread_mutex_destroy",
        "pthread_mutexattr_init",
        "pthread_mutexattr_settype",
        "pthread_mutexattr_setpshared",
        "pthread_mutexattr_setprotocol",
        "pthread_mutexattr_destroy",
        "pthread_rwlock_init",
        "pthread_rwlock_rdlock",
        "pthread_rwlock_tryrdlock",
        "pthread_rwlock_wrlock",
        "pthread_rwlock_trywrlock",
        "pthread_rwlock_unlock",
        "pthread_rwlock_destroy",
    ] {
        t.push((name, ok_bare, ok_locked));
    }
    // C++ runtime hot paths: std::string family, shared_ptr refcounts,
    // operator new/delete - pure guest-memory work at game rates.
    t.push(("_ZNSt3__119__shared_weak_count12__add_sharedEv", b_cpp_add_shared as BareFn, s_cpp_add_shared as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__119__shared_weak_count10__add_weakEv", b_cpp_add_weak as BareFn, s_cpp_add_weak as i2d64_core::abi::HostFn));
    t.push(("_ZdlPvSt11align_val_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPvSt11align_val_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdlPvmSt11align_val_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPvmSt11align_val_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdlPvSt11align_val_tRKSt9nothrow_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPvSt11align_val_tRKSt9nothrow_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdlPv", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPv", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdlPvRKSt9nothrow_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPvRKSt9nothrow_t", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdlPvm", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZdaPvm", b_cpp_delete as BareFn, s_cpp_delete as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__119__shared_weak_count4lockEv", b_cpp_lock_weak as BareFn, s_cpp_lock_weak as i2d64_core::abi::HostFn));
    t.push(("_Znwm", b_cpp_new as BareFn, s_cpp_new as i2d64_core::abi::HostFn));
    t.push(("_Znam", b_cpp_new as BareFn, s_cpp_new as i2d64_core::abi::HostFn));
    t.push(("_ZnwmRKSt9nothrow_t", b_cpp_new as BareFn, s_cpp_new as i2d64_core::abi::HostFn));
    t.push(("_ZnamRKSt9nothrow_t", b_cpp_new as BareFn, s_cpp_new as i2d64_core::abi::HostFn));
    t.push(("_ZnwmSt11align_val_tRKSt9nothrow_t", b_cpp_new_aligned_nothrow as BareFn, s_cpp_new_aligned_nothrow as i2d64_core::abi::HostFn));
    t.push(("_ZnamSt11align_val_tRKSt9nothrow_t", b_cpp_new_aligned_nothrow as BareFn, s_cpp_new_aligned_nothrow as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEmc", b_libcpp_string_append_mc as BareFn, s_libcpp_string_append_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc", b_libcpp_string_append_pkc as BareFn, s_libcpp_string_append_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm", b_libcpp_string_append_pkcm as BareFn, s_libcpp_string_append_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_", b_libcpp_string_append_str as BareFn, s_libcpp_string_append_str as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_mm", b_libcpp_string_append_substr as BareFn, s_libcpp_string_append_substr as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSEc", b_libcpp_string_assign_c as BareFn, s_libcpp_string_assign_c as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEmc", b_libcpp_string_assign_mc as BareFn, s_libcpp_string_assign_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSEPKc", b_libcpp_string_assign_pkc as BareFn, s_libcpp_string_assign_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc", b_libcpp_string_assign_pkc as BareFn, s_libcpp_string_assign_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm", b_libcpp_string_assign_pkcm as BareFn, s_libcpp_string_assign_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignERKS5_mm", b_libcpp_string_assign_substr as BareFn, s_libcpp_string_assign_substr as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE2atEm", b_libcpp_string_at as BareFn, s_libcpp_string_at as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE2atEm", b_libcpp_string_at as BareFn, s_libcpp_string_at as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5clearEv", b_libcpp_string_clear as BareFn, s_libcpp_string_clear as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKc", b_libcpp_string_compare_mm_pkc as BareFn, s_libcpp_string_compare_mm_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm", b_libcpp_string_compare_mm_pkcm as BareFn, s_libcpp_string_compare_mm_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEPKc", b_libcpp_string_compare_pkc as BareFn, s_libcpp_string_compare_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareERKS5_", b_libcpp_string_compare_str as BareFn, s_libcpp_string_compare_str as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_", b_libcpp_string_copy as BareFn, s_libcpp_string_copy as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSEOS5_", b_libcpp_string_copy as BareFn, s_libcpp_string_copy as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignERKS5_", b_libcpp_string_copy as BareFn, s_libcpp_string_copy as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_", b_libcpp_string_copy_ctor as BareFn, s_libcpp_string_copy_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_", b_libcpp_string_copy_ctor as BareFn, s_libcpp_string_copy_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1EOS5_", b_libcpp_string_copy_ctor as BareFn, s_libcpp_string_copy_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2EOS5_", b_libcpp_string_copy_ctor as BareFn, s_libcpp_string_copy_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4copyEPcmm", b_libcpp_string_copy_out as BareFn, s_libcpp_string_copy_out as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1EPKc", b_libcpp_string_ctor_pkc as BareFn, s_libcpp_string_ctor_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2EPKc", b_libcpp_string_ctor_pkc as BareFn, s_libcpp_string_ctor_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1Ev", b_libcpp_string_dtor as BareFn, s_libcpp_string_dtor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2Ev", b_libcpp_string_dtor as BareFn, s_libcpp_string_dtor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev", b_libcpp_string_dtor as BareFn, s_libcpp_string_dtor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev", b_libcpp_string_dtor as BareFn, s_libcpp_string_dtor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5eraseEmm", b_libcpp_string_erase_mm as BareFn, s_libcpp_string_erase_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEcm", b_libcpp_string_find_c_m as BareFn, s_libcpp_string_find_c_m as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17find_first_not_ofEPKcmm", b_libcpp_string_find_first_not_of_pkc_mm as BareFn, s_libcpp_string_find_first_not_of_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13find_first_ofEPKcmm", b_libcpp_string_find_first_of_pkc_mm as BareFn, s_libcpp_string_find_first_of_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE16find_last_not_ofEPKcmm", b_libcpp_string_find_last_not_of_pkc_mm as BareFn, s_libcpp_string_find_last_not_of_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE12find_last_ofEPKcmm", b_libcpp_string_find_last_of_pkc_mm as BareFn, s_libcpp_string_find_last_of_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEPKcmm", b_libcpp_string_find_pkc_mm as BareFn, s_libcpp_string_find_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEmc", b_libcpp_string_init_mc as BareFn, s_libcpp_string_init_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1Emc", b_libcpp_string_init_mc as BareFn, s_libcpp_string_init_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2Emc", b_libcpp_string_init_mc as BareFn, s_libcpp_string_init_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm", b_libcpp_string_init_pkcm as BareFn, s_libcpp_string_init_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1EPKcm", b_libcpp_string_init_pkcm as BareFn, s_libcpp_string_init_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2EPKcm", b_libcpp_string_init_pkcm as BareFn, s_libcpp_string_init_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcmm", b_libcpp_string_init_pkcmm as BareFn, s_libcpp_string_init_pkcmm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmmc", b_libcpp_string_insert_mmc as BareFn, s_libcpp_string_insert_mmc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc", b_libcpp_string_insert_mpkc as BareFn, s_libcpp_string_insert_mpkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKcm", b_libcpp_string_insert_mpkcm as BareFn, s_libcpp_string_insert_mpkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmRKS5_", b_libcpp_string_insert_mstr as BareFn, s_libcpp_string_insert_mstr as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE8pop_backEv", b_libcpp_string_pop_back as BareFn, s_libcpp_string_pop_back as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc", b_libcpp_string_push_back as BareFn, s_libcpp_string_push_back as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmmc", b_libcpp_string_replace_mm_mc as BareFn, s_libcpp_string_replace_mm_mc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmPKc", b_libcpp_string_replace_mm_pkc as BareFn, s_libcpp_string_replace_mm_pkc as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmPKcm", b_libcpp_string_replace_mm_pkcm as BareFn, s_libcpp_string_replace_mm_pkcm as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmRKS5_", b_libcpp_string_replace_mm_str as BareFn, s_libcpp_string_replace_mm_str as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm", b_libcpp_string_reserve as BareFn, s_libcpp_string_reserve as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc", b_libcpp_string_resize as BareFn, s_libcpp_string_resize as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindEcm", b_libcpp_string_rfind_c_m as BareFn, s_libcpp_string_rfind_c_m as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindEPKcmm", b_libcpp_string_rfind_pkc_mm as BareFn, s_libcpp_string_rfind_pkc_mm as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6substrEmm", b_libcpp_string_substr as BareFn, s_libcpp_string_substr as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_mmRKS4_", b_libcpp_string_substr_ctor as BareFn, s_libcpp_string_substr_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_mmRKS4_", b_libcpp_string_substr_ctor as BareFn, s_libcpp_string_substr_ctor as i2d64_core::abi::HostFn));
    t.push(("_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6substrEm", b_libcpp_string_substr_m as BareFn, s_libcpp_string_substr_m as i2d64_core::abi::HostFn));
    t
}

pub fn s_pthread_get_stackaddr_np(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.arg_int(0);
    let top = env
        .threads
        .find_by_pthread(handle)
        .map(|t| t.stack_top)
        .filter(|top| *top != 0)
        .or_else(|| {
            crate::state(env)
                .dispatch
                .worker_stacks
                .get(&handle)
                .map(|(top, _)| *top)
                .filter(|top| *top != 0)
        })
        .unwrap_or_else(|| env.threads.current_stack_top());
    regs.set_ret_int(top);
}

pub fn s_pthread_get_stacksize_np(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.arg_int(0);
    let size = env
        .threads
        .find_by_pthread(handle)
        .map(|t| t.stack_size as u64)
        .filter(|size| *size != 0)
        .or_else(|| {
            crate::state(env)
                .dispatch
                .worker_stacks
                .get(&handle)
                .map(|(_, size)| *size)
                .filter(|size| *size != 0)
        })
        .unwrap_or(8 * 1024 * 1024);
    regs.set_ret_int(size);
}

pub fn s_pthread_get_guardsize_np(env: &mut Environment, regs: &mut Regs) {
    let handle = regs.arg_int(0);
    let guard = env
        .threads
        .find_by_pthread(handle)
        .map(|_| 0x4000)
        .unwrap_or(0x4000);
    regs.set_ret_int(guard);
}

/// Tracked `pthread_attr_t` fields (games set them, read them back, and
/// hand them to `pthread_create`).
#[derive(Clone, Copy)]
pub struct PthreadAttr {
    pub stacksize: u64,
    pub stackaddr: u64,
    pub guardsize: u64,
    pub detachstate: i32,
    pub schedpolicy: i32,
    pub priority: i32,
    pub inheritsched: i32,
    pub scope: i32,
    pub qos_class: u32,
    pub qos_relative: i32,
}

impl Default for PthreadAttr {
    fn default() -> Self {
        // Defaults match Darwin secondary threads: 8 MiB stack (the value
        // pthread_get_stacksize_np reports), 4 KiB guard, joinable.
        PthreadAttr {
            stacksize: 8 * 1024 * 1024,
            stackaddr: 0,
            guardsize: 4096,
            detachstate: 1, // PTHREAD_CREATE_JOINABLE
            schedpolicy: 2, // SCHED_OTHER
            priority: 0,
            inheritsched: 2, // PTHREAD_INHERIT_SCHED? default explicit=1; use 1
            scope: 1,        // PTHREAD_SCOPE_SYSTEM? Darwin uses PROCESS=2; use 2
            qos_class: 0x15, // QOS_CLASS_UTILITY-ish default (0x19 = default)
            qos_relative: 0,
        }
    }
}

fn pthread_attr(env: &mut Environment, addr: u64) -> &mut PthreadAttr {
    let s = &mut crate::state(env).dispatch;
    s.pthread_attrs.entry(addr).or_default();
    s.pthread_attrs.get_mut(&addr).unwrap()
}

pub fn s_pthread_attr_init(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.x[0];
    if addr == 0 {
        regs.set_ret_i32(i2d64_core::memory::DARWIN_EINVAL);
        return;
    }
    *pthread_attr(env, addr) = PthreadAttr::default();
    // Real _PTHREAD_ATTR_SIG so guest code that sanity-checks the opaque
    // struct sees a valid attribute object.
    unsafe { crate::guest_write_u64(addr, 0x5448_4741) };
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_destroy(env: &mut Environment, regs: &mut Regs) {
    crate::state(env).dispatch.pthread_attrs.remove(&regs.x[0]);
    regs.set_ret_int(0);
}

macro_rules! attr_get_u64 {
    ($name:ident, $field:ident) => {
        pub fn $name(env: &mut Environment, regs: &mut Regs) {
            let value = pthread_attr(env, regs.x[0]).$field;
            let out = regs.x[1];
            if out != 0 {
                unsafe { crate::guest_write_u64(out, value) };
            }
            regs.set_ret_int(0);
        }
    };
}

macro_rules! attr_set_u64 {
    ($name:ident, $field:ident) => {
        pub fn $name(env: &mut Environment, regs: &mut Regs) {
            pthread_attr(env, regs.x[0]).$field = regs.x[1];
            regs.set_ret_int(0);
        }
    };
}

macro_rules! attr_get_i32 {
    ($name:ident, $field:ident) => {
        pub fn $name(env: &mut Environment, regs: &mut Regs) {
            let value = pthread_attr(env, regs.x[0]).$field;
            let out = regs.x[1];
            if out != 0 {
                unsafe { crate::guest_write_u64(out, value as u32 as u64) };
            }
            regs.set_ret_int(0);
        }
    };
}

macro_rules! attr_set_i32 {
    ($name:ident, $field:ident) => {
        pub fn $name(env: &mut Environment, regs: &mut Regs) {
            pthread_attr(env, regs.x[0]).$field = regs.x[1] as i32;
            regs.set_ret_int(0);
        }
    };
}

attr_set_u64!(s_pthread_attr_setstacksize, stacksize);
attr_get_u64!(s_pthread_attr_getstackaddr, stackaddr);
attr_set_u64!(s_pthread_attr_setstackaddr, stackaddr);
attr_get_u64!(s_pthread_attr_getguardsize, guardsize);
attr_set_u64!(s_pthread_attr_setguardsize, guardsize);
attr_get_i32!(s_pthread_attr_getdetachstate, detachstate);
attr_set_i32!(s_pthread_attr_setdetachstate, detachstate);
attr_get_i32!(s_pthread_attr_getschedpolicy, schedpolicy);
attr_set_i32!(s_pthread_attr_setschedpolicy, schedpolicy);
attr_get_i32!(s_pthread_attr_getinheritsched, inheritsched);
attr_set_i32!(s_pthread_attr_setinheritsched, inheritsched);
attr_get_i32!(s_pthread_attr_getscope, scope);
attr_set_i32!(s_pthread_attr_setscope, scope);

pub fn s_pthread_attr_getschedparam(env: &mut Environment, regs: &mut Regs) {
    let priority = pthread_attr(env, regs.x[0]).priority;
    let out = regs.x[1]; // struct sched_param { int sched_priority; }
    if out != 0 {
        unsafe { crate::guest_write_u64(out, priority as u32 as u64) };
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_setschedparam(env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[1];
    let priority = if out != 0 {
        unsafe { crate::guest_read_u64(out) as i64 as i32 }
    } else {
        0
    };
    pthread_attr(env, regs.x[0]).priority = priority;
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_get_qos_class_np(env: &mut Environment, regs: &mut Regs) {
    let attr = pthread_attr(env, regs.x[0]);
    let (qos, relative) = (attr.qos_class, attr.qos_relative);
    if regs.x[1] != 0 {
        unsafe { crate::guest_write_u64(regs.x[1], qos as u64) };
    }
    if regs.x[2] != 0 {
        unsafe { crate::guest_write_u64(regs.x[2], relative as u32 as u64) };
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_set_qos_class_np(env: &mut Environment, regs: &mut Regs) {
    let attr = pthread_attr(env, regs.x[0]);
    attr.qos_class = regs.x[1] as u32;
    attr.qos_relative = regs.x[2] as i32;
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_setstack(env: &mut Environment, regs: &mut Regs) {
    // Apple libpthread: SUSv3 `stackaddr` is the lowest byte; the attr
    // stores `stackaddr + stacksize` (the HIGH end, == what
    // pthread_get_stackaddr_np later reports).
    let attr = pthread_attr(env, regs.x[0]);
    let (base, size) = (regs.x[1], regs.x[2]);
    attr.stackaddr = base.wrapping_add(size);
    attr.stacksize = size;
    attr.guardsize = 0; // custom stack: no default guard page
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_getstack(env: &mut Environment, regs: &mut Regs) {
    let (out_addr, out_size) = (regs.x[1], regs.x[2]);
    let attr = pthread_attr(env, regs.x[0]);
    let size = if attr.stacksize != 0 {
        attr.stacksize
    } else {
        8 * 1024 * 1024
    };
    let base = attr.stackaddr.wrapping_sub(size);
    if out_addr != 0 {
        unsafe { crate::guest_write_u64(out_addr, base) };
    }
    if out_size != 0 {
        unsafe { crate::guest_write_u64(out_size, size) };
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_attr_getstacksize(env: &mut Environment, regs: &mut Regs) {
    let attr = pthread_attr(env, regs.x[0]);
    let size = if attr.stacksize != 0 {
        attr.stacksize
    } else {
        8 * 1024 * 1024
    };
    let out = regs.x[1];
    if out != 0 {
        unsafe { crate::guest_write_u64(out, size) };
    }
    regs.set_ret_int(0);
}

/// Condvar attribute clock selection (games that want CLOCK_MONOTONIC
/// condition variables register it here).
pub fn s_pthread_condattr_init(env: &mut Environment, regs: &mut Regs) {
    let s = &mut crate::state(env).dispatch;
    s.pthread_attrs.entry(regs.x[0]).or_default();
    // Reuse the attr map's qos slot to store the clock id (0 = realtime).
    if let Some(a) = s.pthread_attrs.get_mut(&regs.x[0]) {
        a.qos_class = 0;
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_condattr_destroy(env: &mut Environment, regs: &mut Regs) {
    crate::state(env).dispatch.pthread_attrs.remove(&regs.x[0]);
    regs.set_ret_int(0);
}

pub fn s_pthread_condattr_setclock(env: &mut Environment, regs: &mut Regs) {
    let clock = regs.x[1];
    let s = &mut crate::state(env).dispatch;
    let a = s.pthread_attrs.entry(regs.x[0]).or_default();
    a.qos_class = clock as u32;
    regs.set_ret_int(0);
}

pub fn s_pthread_condattr_getclock(env: &mut Environment, regs: &mut Regs) {
    let clock = crate::state(env)
        .dispatch
        .pthread_attrs
        .get(&regs.x[0])
        .map(|a| a.qos_class)
        .unwrap_or(0);
    if regs.x[1] != 0 {
        unsafe { crate::guest_write_u64(regs.x[1], clock as u64) };
    }
    regs.set_ret_int(0);
}

pub fn s_pthread_atfork(_env: &mut Environment, regs: &mut Regs) {
    // The emulator never forks; accept and record nothing.
    regs.set_ret_int(0);
}

pub fn s_pthread_cancel(_env: &mut Environment, regs: &mut Regs) {
    // Cooperative-only cancellation: real thread teardown is not
    // emulated, but the call must succeed so callers proceed.
    regs.set_ret_int(0);
}

pub fn s_pthread_mach_thread_np(env: &mut Environment, regs: &mut Regs) {
    // REAL per-thread mach port from the task's mach port namespace (the
    // same allocator mach_port_allocate uses). Games that allocate ports
    // and key thread structures by them need one coherent namespace.
    let thread = regs.arg_int(0);
    let handle = if thread != 0 {
        thread
    } else {
        pthread_handle(env)
    };
    let port = thread_mach_port(env, handle);
    regs.set_ret_int(port);
}

/// `long __thread_selfid(void)` — the kernel thread id. Must agree with
/// pthread_threadid_np so same-thread checks pass (and differ from
/// pthread_self(), which returns the pthread_t).
pub fn s_thread_selfid(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(thread_kernel_tid(pthread_handle(env)));
}

fn s_pthread_setcancelstate(env: &mut Environment, regs: &mut Regs) {
    let state = regs.arg_i32(0);
    if !matches!(state, 0 | 1) {
        // PTHREAD_CANCEL_ENABLE / DISABLE
        regs.set_ret_i32(i2d64_core::memory::DARWIN_EINVAL);
        return;
    }
    let previous = std::mem::replace(&mut crate::state(env).dispatch.cancellation_state, state);
    if regs.x[1] != 0 {
        unsafe { guest_write_u32(regs.x[1], previous as u32) };
    }
    regs.set_ret_i32(0);
}

fn s_pthread_getschedparam(env: &mut Environment, regs: &mut Regs) {
    let (thread, policy, param) = (regs.x[0], regs.x[1], regs.x[2]);
    let Some(&priority) = crate::state(env).dispatch.thread_priorities.get(&thread) else {
        regs.set_ret_i32(crate::libc::DESRCH);
        return;
    };
    if policy == 0 || param == 0 {
        regs.set_ret_i32(i2d64_core::memory::DARWIN_EINVAL);
        return;
    }
    unsafe {
        guest_write_u32(policy, DARWIN_SCHED_OTHER as u32);
        guest_write_u32(param, priority as u32);
        guest_write_u32(param + 4, 0); // Darwin's opaque sched_param padding
    }
    regs.set_ret_i32(0);
}

fn s_pthread_setschedparam(env: &mut Environment, regs: &mut Regs) {
    let (thread, policy, param) = (regs.x[0], regs.arg_i32(1), regs.x[2]);
    let Some(priority) = crate::state(env)
        .dispatch
        .thread_priorities
        .get_mut(&thread)
    else {
        regs.set_ret_i32(crate::libc::DESRCH);
        return;
    };
    if policy != DARWIN_SCHED_OTHER || param == 0 {
        regs.set_ret_i32(i2d64_core::memory::DARWIN_EINVAL);
        return;
    }
    // Keep the ordinary scheduling priority visible to guest queries.
    // The Android host scheduler remains in charge of thread scheduling.
    *priority = unsafe { guest_read_u32(param) } as i32;
    regs.set_ret_i32(0);
}

pub fn s_pthread_create(env: &mut Environment, regs: &mut Regs) {
    static NEXT_TID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x7000_0002);
    let thread_out = regs.arg_int(0);
    let tid = NEXT_TID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Record the attr's custom stack bounds up front: games query
    // pthread_get_stackaddr_np(handle) before the worker has registered.
    let attr_ptr = regs.arg_int(1);
    let custom = crate::state(env)
        .dispatch
        .pthread_attrs
        .get(&attr_ptr)
        .map(|attr| {
            let size = if attr.stacksize != 0 {
                attr.stacksize
            } else {
                8 * 1024 * 1024
            };
            (attr.stackaddr, size)
        })
        .filter(|(top, _)| *top != 0);
    if let Some(bounds) = custom {
        crate::state(env).dispatch.worker_stacks.insert(tid, bounds);
    }
    if let Some(session) = env.worker_session() {
        native::create(env, regs, session, tid);
        return;
    }
    crate::state(env)
        .dispatch
        .thread_priorities
        .insert(tid, DEFAULT_PRIORITY);
    if thread_out != 0 {
        unsafe { guest_write_u64(thread_out, tid) };
    }
    // Do NOT push `start_routine` onto `main_queue_tasks`: background worker
    // threads (audio, crash reporter, job pool) run infinite `while (!quit)`
    // loops that would permanently block the main UI/render runloop on frame 1.
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// dyld & dlopen / dlsym
// ---------------------------------------------------------------------------

pub fn s_dyld_image_count(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(env.images.len() as u64);
}

pub fn s_dyld_get_image_header(env: &mut Environment, regs: &mut Regs) {
    let idx = regs.arg_int(0) as usize;
    let addr = env.images.get(idx).map(|img| img.runtime_base).unwrap_or(0);
    regs.set_ret_int(addr);
}

pub fn s_dyld_get_image_vmaddr_slide(env: &mut Environment, regs: &mut Regs) {
    let idx = regs.arg_int(0) as usize;
    let slide = env.images.get(idx).map(|img| img.slide as u64).unwrap_or(0);
    regs.set_ret_int(slide);
}

pub fn s_dyld_get_image_name(env: &mut Environment, regs: &mut Regs) {
    let idx = regs.arg_int(0) as usize;
    if let Some(&cached) = crate::state(env).dispatch.image_name_cache.get(&idx) {
        regs.set_ret_int(cached);
        return;
    }
    let path = env
        .images
        .get(idx)
        .map(|img| img.path.clone())
        .unwrap_or_default();
    let ptr = guest_strdup(&path);
    crate::state(env).dispatch.image_name_cache.insert(idx, ptr);
    regs.set_ret_int(ptr);
}

pub fn s_dyld_register_func_for_add_image(env: &mut Environment, regs: &mut Regs) {
    let callback = regs.arg_int(0);
    if callback >= 0x10000 {
        let images: Vec<(GuestUSize, i64)> = env
            .images
            .iter()
            .map(|img| (img.runtime_base, img.slide))
            .collect();
        for (hdr, slide) in images {
            let mut call_regs = Regs::new();
            call_regs.x[0] = hdr;
            call_regs.x[1] = slide as u64;
            let stack_top = env.threads.current_stack_top();
            let _ = abi::call_guest_function(env, callback, &mut call_regs, &[], stack_top);
        }
    }
    regs.set_ret_int(0);
}

pub fn s_NSGetExecutablePath(env: &mut Environment, regs: &mut Regs) {
    let buf = regs.arg_int(0);
    let size_ptr = regs.arg_int(1);
    let path = env
        .images
        .iter()
        .find(|i| i.is_main)
        .map(|i| i.path.clone())
        .unwrap_or_else(|| "/App".to_string());
    let needed = (path.len() + 1) as u32;
    if size_ptr != 0 {
        let cap = unsafe { guest_read_u32(size_ptr) };
        unsafe { guest_write_u32(size_ptr, needed) };
        if buf != 0 && cap >= needed {
            unsafe { crate::guest_write_string(buf, &path) };
            regs.set_ret_int(0);
            return;
        }
    }
    regs.set_ret_i64(-1);
}

pub fn s_NSGetEnviron(env: &mut Environment, regs: &mut Regs) {
    let cell = crate::state(env).libc.environ_cell;
    regs.set_ret_int(cell);
}

pub fn s_dlopen(env: &mut Environment, regs: &mut Regs) {
    let path_ptr = regs.arg_int(0);
    let path_str = unsafe { guest_string(path_ptr) }.unwrap_or_default();
    log_dbg!("dlopen({:?})", path_str);
    // Try loading a real bundled framework/dylib if present in the app bundle.
    if !path_str.is_empty() {
        let mut candidates = vec![std::path::PathBuf::from(&path_str)];
        if let Some(bundle) = env.app_bundle.clone() {
            let rel = path_str
                .strip_prefix("@rpath/")
                .or_else(|| path_str.strip_prefix("@executable_path/"))
                .or_else(|| path_str.strip_prefix("@loader_path/"))
                .unwrap_or(&path_str);
            candidates.push(bundle.join("Frameworks").join(rel));
            candidates.push(bundle.join(rel));
        }
        for candidate in candidates {
            if candidate.is_file() {
                if let Ok(bytes) = std::fs::read(&candidate) {
                    let opts = i2d64_core::loader::LoadOptions {
                        patch_code: true,
                        app_bundle: env.app_bundle.clone(),
                    };
                    if let Ok(idx) = i2d64_core::loader::load_dylib(env, &candidate, &bytes, &opts)
                    {
                        crate::objc::run_pending_objc_loads(env);
                        let inits = env
                            .images
                            .get(idx)
                            .map(|i| i.init_functions.clone())
                            .unwrap_or_default();
                        for func in inits {
                            let mut iregs = Regs::new();
                            let stack_top = env.threads.current_stack_top();
                            let _ = abi::call_guest_function(env, func, &mut iregs, &[], stack_top);
                        }
                        regs.set_ret_int((0x5000_0000 + idx) as u64);
                        return;
                    }
                }
            }
        }
    }
    regs.set_ret_int(0x5000_0001);
}

pub fn s_dlsym(env: &mut Environment, regs: &mut Regs) {
    let _handle = regs.arg_int(0);
    let sym_ptr = regs.arg_int(1);
    let sym = unsafe { guest_string(sym_ptr) }.unwrap_or_default();
    if sym.is_empty() {
        regs.set_ret_int(0);
        return;
    }
    if let Some(&addr) = lookup_symbol(&env.defined_symbols, &sym) {
        log_dbg!("dlsym({:?}) -> {:#x} (guest)", sym, addr);
        regs.set_ret_int(addr);
        return;
    }
    if let Some(&addr) = lookup_symbol(&env.hle_variables, &sym) {
        log_dbg!("dlsym({:?}) -> {:#x} (hle var)", sym, addr);
        regs.set_ret_int(addr);
        return;
    }
    if let Some(stub) = env.host_stub_for_symbol(&sym) {
        // Auto-stubbed: log at info level - these are the calls worth
        // seeing when diagnosing startup crashes (worker init paths).
        i2d64_log::log_info!("dlsym({:?}) -> auto-stub {:#x}", sym, stub);
        regs.set_ret_int(stub);
        return;
    }
    i2d64_log::log_info!("dlsym({:?}) -> unresolved 0", sym);
    regs.set_ret_int(0);
}

pub fn s_dladdr(env: &mut Environment, regs: &mut Regs) {
    let addr = regs.arg_int(0);
    let info_ptr = regs.arg_int(1);
    if info_ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    // Dl_info: { dli_fname: u64, dli_fbase: u64, dli_sname: u64, dli_saddr: u64 }
    let base = env
        .images
        .first()
        .map(|i| i.runtime_base)
        .unwrap_or(0x1000_0000);
    let fname = guest_strdup("/App");
    unsafe {
        guest_write_u64(info_ptr, fname);
        guest_write_u64(info_ptr + 8, base);
        guest_write_u64(info_ptr + 16, fname);
        guest_write_u64(info_ptr + 24, addr);
    }
    regs.set_ret_int(1);
}

pub fn s_dlclose(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_dlerror(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// C++ ABI (libc++ / libc++abi) & Swift runtime stubs
// ---------------------------------------------------------------------------

fn s_libcpp_sort_u64(env: &mut Environment, regs: &mut Regs) {
    libcpp_sort::<u64>(env, regs);
}

fn s_libcpp_sort_u32(env: &mut Environment, regs: &mut Regs) {
    libcpp_sort::<u32>(env, regs);
}

fn libcpp_sort<T: Ord>(env: &mut Environment, regs: &mut Regs) {
    let (first, last) = (regs.x[0], regs.x[1]);
    if first == last {
        return;
    }
    let Some(bytes) = last.checked_sub(first) else {
        env.stop_with_report("libc++ sort received a reversed range", regs);
    };
    let width = std::mem::size_of::<T>() as u64;
    if first == 0 || first % width != 0 || bytes % width != 0 || bytes > isize::MAX as u64 {
        env.stop_with_report("libc++ sort received an invalid integer range", regs);
    }
    // SAFETY: libc++ passes a contiguous writable range and a stateless
    // std::__less comparator for T.
    let values =
        unsafe { std::slice::from_raw_parts_mut(first as *mut T, (bytes / width) as usize) };
    values.sort_unstable();
}

fn b_cpp_new(regs: &mut Regs) {
    let size = regs.arg_int(0).max(16);
    let ptr = guest_malloc(size).to_bits();
    regs.set_ret_int(ptr);
}

pub fn s_cpp_new(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_new(regs);
}

fn b_cpp_new_aligned_nothrow(regs: &mut Regs) {
    let alignment = regs.x[1];
    let size = regs.x[0].max(1);
    regs.set_ret_int(guest_aligned_alloc(alignment, size).to_bits());
}

fn s_cpp_new_aligned_nothrow(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_new_aligned_nothrow(regs);
}

fn s_cpp_new_aligned(env: &mut Environment, regs: &mut Regs) {
    s_cpp_new_aligned_nothrow(env, regs);
    if regs.x[0] == 0 {
        env.stop_with_report(
            "libc++ aligned operator new could not allocate memory",
            regs,
        );
    }
}

fn b_cpp_delete(regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

pub fn s_cpp_delete(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_delete(regs);
}

#[repr(C)]
struct SharedControlBlock {
    vptr: GuestUSize,
    strong_owners: AtomicI64,
    weak_owners: AtomicI64,
}

fn b_cpp_add_shared(regs: &mut Regs) {
    let block = unsafe { &*(regs.x[0] as *const SharedControlBlock) };
    block.strong_owners.fetch_add(1, Ordering::Relaxed);
}

fn s_cpp_add_shared(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_add_shared(regs);
}

fn b_cpp_add_weak(regs: &mut Regs) {
    let block = unsafe { &*(regs.x[0] as *const SharedControlBlock) };
    block.weak_owners.fetch_add(1, Ordering::Relaxed);
}

fn s_cpp_add_weak(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_add_weak(regs);
}

fn b_cpp_lock_weak(regs: &mut Regs) {
    let this = regs.x[0];
    let block = unsafe { &*(this as *const SharedControlBlock) };
    let result = block
        .strong_owners
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |owners| {
            if owners >= 0 {
                owners.checked_add(1)
            } else {
                None
            }
        });
    regs.set_ret_int(if result.is_ok() { this } else { 0 });
}

fn s_cpp_lock_weak(_env: &mut Environment, regs: &mut Regs) {
    b_cpp_lock_weak(regs);
}

fn call_shared_destructor(env: &mut Environment, regs: &Regs, slot: u64) {
    let this = regs.x[0];
    // After the complete and deleting destructors come __on_zero_shared
    // and __on_zero_shared_weak in the Itanium/ARM64 vtable.
    let func = unsafe { guest_read_u64(guest_read_u64(this) + slot * 8) };
    let mut callback = Regs::new();
    callback.x[0] = this;
    let stack_top = env.threads.current_stack_top();
    if let Err(err) = abi::call_guest_function(env, func, &mut callback, &[], stack_top) {
        env.stop_with_report(&format!("libc++ shared_ptr destructor failed: {err}"), regs);
    }
}

fn s_cpp_release_shared(env: &mut Environment, regs: &mut Regs) {
    let block = unsafe { &*(regs.x[0] as *const SharedControlBlock) };
    if block.strong_owners.fetch_sub(1, Ordering::AcqRel) == 0 {
        call_shared_destructor(env, regs, 2);
        s_cpp_release_weak(env, regs);
    }
}

fn s_cpp_release_weak(env: &mut Environment, regs: &mut Regs) {
    let block = unsafe { &*(regs.x[0] as *const SharedControlBlock) };
    if block.weak_owners.fetch_sub(1, Ordering::AcqRel) == 0 {
        call_shared_destructor(env, regs, 3);
    }
}

const ONCE_UNSET: u64 = 0;
const ONCE_PENDING: u64 = 1;
const ONCE_COMPLETE: u64 = u64::MAX;

/// How long a `call_once` waiter trusts a live initializer before
/// assuming its thread died. Signal deaths longjmp past the reset guard
/// and leave the flag PENDING forever (Minecraft's mid-game "stuck"),
/// so a stuck flag must not stall the game for the session's lifetime.
const ONCE_INIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Claim the once flag: wait out a live initializer, STEAL the flag when
/// the initializer is gone. Returns `Ok(true)` when the caller must run
/// the initializer (it holds PENDING), `Ok(false)` on COMPLETE, or the
/// bad state word on corruption. `park` sleeps BETWEEN lock releases.
fn claim_once_flag(
    flag: &std::sync::atomic::AtomicU64,
    timeout: std::time::Duration,
    mut park: impl FnMut(),
) -> Result<bool, u64> {
    use std::sync::atomic::Ordering;
    let start = std::time::Instant::now();
    loop {
        match flag.compare_exchange(ONCE_UNSET, ONCE_PENDING, Ordering::Acquire, Ordering::Acquire)
        {
            Ok(_) => return Ok(true),
            Err(ONCE_COMPLETE) => return Ok(false),
            // Another thread is initializing the object. libc++'s original
            // loop waits on the same futex; polling preserves once
            // semantics without duplicating pthread primitives.
            Err(ONCE_PENDING) => {
                if start.elapsed() >= timeout {
                    // The initializer thread is gone (its reset guard was
                    // skipped by a signal longjmp - destructors do not run
                    // on that path - or it hangs in a dead loop). Steal
                    // the flag and initialize here: a second initializer
                    // run is the lesser evil against a permanent freeze.
                    if flag
                        .compare_exchange(ONCE_PENDING, ONCE_UNSET, Ordering::Release, Ordering::Relaxed)
                        .is_ok()
                    {
                        i2d64_log::log_warn!(
                            "libc++ call_once: initializer stalled >{:?}; assuming its thread died - stealing the once flag",
                            timeout
                        );
                        continue; // retry the claim as initializer
                    }
                    // Someone else stole it first; keep parking.
                }
                park();
            }
            Err(bad) => return Err(bad),
        }
    }
}

fn s_cpp_call_once(env: &mut Environment, regs: &mut Regs) {
    use std::sync::atomic::{AtomicU64, Ordering};

    struct ResetOnUnwind<'a>(&'a AtomicU64);
    impl Drop for ResetOnUnwind<'_> {
        fn drop(&mut self) {
            let _ = self.0.compare_exchange(
                ONCE_PENDING,
                ONCE_UNSET,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }

    let flag = regs.arg_int(0);
    if !i2d64_core::mem::is_valid_guest_ptr(flag) || flag % 8 != 0 {
        env.stop_with_report("libc++ call_once received an invalid once_flag", regs);
    }
    // libc++ uses an aligned unsigned long once_flag on Darwin ARM64.
    let flag = unsafe { AtomicU64::from_ptr(flag as *mut u64) };
    match claim_once_flag(flag, ONCE_INIT_TIMEOUT, || {
        // Sleep outside the env lock so the initializer can make
        // progress (it needs the env lock for every HLE call).
        let depth = env.lock.release_all();
        std::thread::sleep(std::time::Duration::from_millis(1));
        env.lock.reacquire(depth);
    }) {
        Ok(true) => {}
        Ok(false) => return,
        Err(_) => env.stop_with_report("libc++ call_once received an invalid flag state", regs),
    }

    let _reset = ResetOnUnwind(flag);
    let mut callback = Regs::new();
    callback.x[0] = regs.arg_int(1);
    let stack_top = env.threads.current_stack_top();
    if let Err(err) = abi::call_guest_function(env, regs.arg_int(2), &mut callback, &[], stack_top)
    {
        env.stop_with_report(&format!("libc++ call_once callback failed: {err}"), regs);
    }
    flag.store(ONCE_COMPLETE, Ordering::Release);
}

/// `__cxa_throw(exception, tinfo, dtor)` - forward to the host libc++abi so
/// the exception unwinds into the GUEST's own `catch` blocks (guest frames
/// are native frames; `eh.rs` registers their `__eh_frame` with the host
/// unwinder). Only a genuinely uncaught exception ends the session, exactly
/// as on a real device. The old behavior - treating EVERY guest throw as
/// fatal - killed every game that recovers from a parse error.
pub fn s_cxa_throw(env: &mut Environment, regs: &mut Regs) {
    // Itanium ABI: __cxa_throw(void *exception, std::type_info *tinfo, void (*dtor)(void*)).
    let object = regs.arg_int(0);
    let typeinfo = regs.arg_int(1);
    let dtor = regs.arg_int(2);
    let what = unsafe { cxa_type_name(env, typeinfo) }.unwrap_or_else(|| "<unknown>".to_string());
    i2d64_log::log_error!(
        "guest threw a C++ exception {} (object {:#x}, thrown from {})",
        what,
        object,
        env.symbolicate(regs.guest_lr).unwrap_or_default()
    );
    if !crate::eh::can_forward_throws() {
        // No guest unwind info is registered: forwarding would let the
        // host unwinder run out of frames and std::terminate() aborts the
        // PROCESS (killing a game whose code CATCHES this exception).
        // Contain the throw at the guest-thread level instead - the
        // worker ends cleanly and the session reports it.
        env.stop_with_report(
            &format!(
                "guest threw a C++ exception {what} but no guest unwind info is registered ({}) - contained; see 'eh frame registration'",
                crate::eh::registration_summary()
            ),
            regs,
        );
    } else if !crate::eh::covers_pc(regs.guest_lr) {
        // Registered FDEs exist but none covers the throwing pc. The
        // unwinder would take an invented landing pad here (the garbage
        // jump class); contain the throw on this thread instead (r57).
        env.stop_with_report(
            &format!(
                "guest threw a C++ exception {what} from pc {:#x} which no registered unwind entry covers ({}) - contained",
                regs.guest_lr,
                crate::eh::registration_summary()
            ),
            regs,
        );
    }
    if let Some(eh) = crate::eh::host_eh() {
        // Tail-forward: the host __cxa_throw must run with the guest frames
        // directly under it so the exception unwinder can walk from the
        // throw site to the guest's catch. Calling it from inside this
        // dispatch frame would strand it below Rust frames with no unwind
        // info and every throw would terminate (the ABSW2 crash). The
        // trampoline performs the branch after the env lock is released.
        env.tail_forward = Some((
            eh.throw as usize as u64,
            [object, typeinfo, dtor as usize as u64],
        ));
        return;
    }
    env.stop_with_report(&format!("guest threw a C++ exception: {what}"), regs);
}

/// `__cxa_allocate_exception(size)` - real host allocation so the host
/// throw/finish machinery owns the exception header.
pub fn s_cxa_allocate_exception(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0);
    if let Some(eh) = crate::eh::host_eh() {
        let ptr = unsafe { (eh.allocate_exception)(size) };
        regs.set_ret_int(ptr as u64);
        return;
    }
    let size = size.max(64) + 128;
    let ptr = guest_malloc(size).to_bits();
    regs.set_ret_int(if ptr != 0 { ptr + 128 } else { 0 });
}

pub fn s_cxa_free_exception(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if let Some(eh) = crate::eh::host_eh() {
        unsafe { (eh.free_exception)(ptr as *mut u8) };
    }
    regs.set_ret_int(0);
}

pub fn s_cxa_begin_catch(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if let Some(eh) = crate::eh::host_eh() {
        let ret = unsafe { (eh.begin_catch)(obj as *mut u8) };
        regs.set_ret_int(ret as u64);
        return;
    }
    regs.set_ret_int(obj);
}

pub fn s_cxa_end_catch(_env: &mut Environment, regs: &mut Regs) {
    if let Some(eh) = crate::eh::host_eh() {
        unsafe { (eh.end_catch)() };
    }
    regs.set_ret_int(0);
}

pub fn s_cxa_rethrow(env: &mut Environment, regs: &mut Regs) {
    if !crate::eh::can_forward_throws() {
        env.stop_with_report(
            "guest rethrew a C++ exception but no guest unwind info is registered; contained - this guest thread stops here",
            regs,
        );
    } else if !crate::eh::covers_pc(regs.guest_lr) {
        env.stop_with_report(
            &format!(
                "guest rethrew a C++ exception from pc {:#x} which no registered unwind entry covers ({}) - contained",
                regs.guest_lr,
                crate::eh::registration_summary()
            ),
            regs,
        );
    }
    if let Some(eh) = crate::eh::host_eh() {
        // Same tail-forward as __cxa_throw: noreturn + starts unwinding.
        env.tail_forward = Some((eh.rethrow as usize as u64, [0, 0, 0]));
        return;
    }
    regs.set_ret_int(0);
}

/// The C++ unwinder's personality routine. Forward verbatim: the guest's
/// LSDA/typeinfo comparisons must run for landing pads to match.
pub fn s_gxx_personality_v0(_env: &mut Environment, regs: &mut Regs) {
    if let Some(eh) = crate::eh::host_eh() {
        let ret = unsafe {
            (eh.personality)(
                regs.arg_int(0) as i32,
                regs.arg_int(1) as i32,
                regs.arg_int(2),
                regs.arg_int(3) as *mut u8,
                regs.arg_int(4) as *mut u8,
            )
        };
        regs.set_ret_int(ret as u32 as u64);
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_cxa_get_exception_ptr(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if let Some(eh) = crate::eh::host_eh() {
        let ret = unsafe { (eh.get_exception_ptr)(obj as *mut u8) };
        regs.set_ret_int(ret as u64);
        return;
    }
    regs.set_ret_int(obj);
}

fn s_exception_ptr_copy(_env: &mut Environment, regs: &mut Regs) {
    unsafe { guest_write_u64(regs.x[0], guest_read_u64(regs.x[1])) };
}

fn s_current_exception(_env: &mut Environment, regs: &mut Regs) {
    let mut ret = 0u64;
    if let Some(eh) = crate::eh::host_eh() {
        ret = unsafe { (eh.current_exception)() } as u64;
    }
    if regs.x[8] != 0 {
        unsafe { guest_write_u64(regs.x[8], ret) };
    }
    regs.set_ret_int(ret);
}

/// `std::type_info::name()` of an Itanium-ABI type_info object.
///
/// The Itanium ABI `type_info` layout is `{vptr @ +0, name pointer @ +8}`
/// (the same layout `objc.rs` builds for runtime-minted typeinfo objects).
unsafe fn cxa_type_name(env: &Environment, typeinfo: GuestUSize) -> Option<String> {
    if typeinfo == 0 {
        return None;
    }
    let name_ptr = guest_read_u64(typeinfo.wrapping_add(8)) & !(1 << 63);
    if name_ptr == 0 {
        return None;
    }
    crate::guest_cstring(env, name_ptr)
}

/// Guard variables whose static initializer is currently running, with
/// the owning guest thread (serialized cross-thread init: losers wait).
struct GuardInitialization {
    owner: std::thread::ThreadId,
    done: Mutex<bool>,
    ready: Condvar,
}

// Guest initialization callbacks may release the environment lock. Keep their
// state pending until they complete so another guest thread cannot proceed early.
fn claim_initializer(
    env: &mut Environment,
    regs: &Regs,
    address: GuestUSize,
    is_done: impl Fn() -> bool,
) -> bool {
    let owner = std::thread::current().id();
    loop {
        if is_done() {
            return false;
        }
        let initializers = &mut crate::state(env).dispatch.initializers;
        let Some(initializer) = initializers.get(&address).cloned() else {
            initializers.insert(
                address,
                Arc::new(GuardInitialization {
                    owner,
                    done: Mutex::new(false),
                    ready: Condvar::new(),
                }),
            );
            return true;
        };
        if initializer.owner == owner {
            env.stop_with_report("Recursive initialization", regs);
        }
        let lock = env.lock.clone();
        let depth = lock.release_all();
        let done = initializer.done.lock().unwrap_or_else(|e| e.into_inner());
        let _ = initializer
            .ready
            .wait_timeout_while(done, Duration::from_millis(100), |done| !*done);
        lock.reacquire(depth);
        if env.exit_requested() {
            env.stop_with_report("Guest stopped during initialization", regs);
        }
    }
}

fn finish_initializer(env: &mut Environment, address: GuestUSize) {
    if let Some(initializer) = crate::state(env).dispatch.initializers.remove(&address) {
        *initializer.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        initializer.ready.notify_all();
    }
}

pub fn s_cxa_guard_acquire(env: &mut Environment, regs: &mut Regs) {
    let guard = regs.arg_int(0);
    let acquired = guard != 0
        && claim_initializer(env, regs, guard, || {
            unsafe { AtomicU8::from_ptr(guard as *mut u8) }.load(Ordering::Acquire) != 0
        });
    regs.set_ret_bool(acquired);
}

pub fn s_cxa_guard_release(env: &mut Environment, regs: &mut Regs) {
    let guard = regs.arg_int(0);
    if guard != 0 {
        unsafe { AtomicU8::from_ptr(guard as *mut u8) }.store(1, Ordering::Release);
        finish_initializer(env, guard);
    }
}

pub fn s_cxa_guard_abort(env: &mut Environment, regs: &mut Regs) {
    finish_initializer(env, regs.arg_int(0));
}



// ---------------------------------------------------------------------------
// Darwin ARM64 `libc++` `std::__1::basic_string<char>` (`_LIBCPP_ABI_ALTERNATE_STRING_LAYOUT`)
// ---------------------------------------------------------------------------

unsafe fn libcpp_string_read_bytes(this: GuestUSize) -> Vec<u8> {
    if this < 0x10000 {
        return Vec::new();
    }
    let tag = unsafe { *((this + 23) as *const u8) };
    if (tag & 0x80) != 0 {
        let data_ptr = unsafe { crate::guest_read_u64(this) };
        let size = unsafe { crate::guest_read_u64(this + 8) as usize }.min(16 * 1024 * 1024);
        if data_ptr >= 0x10000 && size > 0 {
            let slice = unsafe { std::slice::from_raw_parts(data_ptr as *const u8, size) };
            return slice.to_vec();
        }
        Vec::new()
    } else {
        let size = (tag & 0x7f).min(22) as usize;
        let slice = unsafe { std::slice::from_raw_parts(this as *const u8, size) };
        slice.to_vec()
    }
}

unsafe fn libcpp_string_write_bytes(this: GuestUSize, bytes: &[u8], min_cap: usize) {
    if this < 0x10000 {
        return;
    }
    let len = bytes.len();
    // If `this` is already a long string with enough capacity, write in place so
    // existing pointers/iterators and reserved capacity are preserved.
    let existing_tag = unsafe { *((this + 23) as *const u8) };
    if (existing_tag & 0x80) != 0 {
        let existing_ptr = unsafe { crate::guest_read_u64(this) };
        let existing_cap = unsafe { (crate::guest_read_u64(this + 16) & !(1u64 << 63)) as usize };
        if existing_ptr >= 0x10000
            && existing_cap > len
            && existing_cap >= min_cap
            && existing_cap <= 64 * 1024 * 1024
        {
            unsafe {
                if len > 0 {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), existing_ptr as *mut u8, len);
                }
                *((existing_ptr + len as u64) as *mut u8) = 0;
                crate::guest_write_u64(this + 8, len as u64);
            }
            return;
        }
    }
    unsafe { libcpp_string_construct(this, bytes, min_cap) };
}

/// Initialize a string in storage that may contain a previous object's bytes.
unsafe fn libcpp_string_construct(this: GuestUSize, bytes: &[u8], min_cap: usize) {
    if this < 0x10000 {
        return;
    }
    let len = bytes.len();
    if len <= 22 && min_cap <= 22 {
        unsafe {
            crate::guest_zero(this, 24);
            if len > 0 {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), this as *mut u8, len);
            }
            *((this + 23) as *mut u8) = len as u8;
        }
    } else {
        let cap = (len.max(min_cap) + 16) & !15;
        let buf = guest_malloc(cap as GuestUSize).to_bits();
        if buf != 0 {
            unsafe {
                crate::guest_zero(buf, cap);
                if len > 0 {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, len);
                }
                crate::guest_write_u64(this, buf);
                crate::guest_write_u64(this + 8, len as u64);
                crate::guest_write_u64(this + 16, (cap as u64) | (1u64 << 63));
            }
        }
    }
}

/// Zero-copy byte view of a libc++ string (SSO or long). Reads only.
///
/// # Safety
/// `this` must point at a live libc++ string object.
unsafe fn libcpp_string_view<'a>(this: GuestUSize) -> &'a [u8] {
    if this < 0x10000 {
        return &[];
    }
    let tag = unsafe { *((this + 23) as *const u8) };
    if (tag & 0x80) != 0 {
        let data_ptr = unsafe { crate::guest_read_u64(this) };
        let size = unsafe { crate::guest_read_u64(this + 8) as usize }.min(16 * 1024 * 1024);
        if data_ptr >= 0x10000 && size > 0 {
            return unsafe { std::slice::from_raw_parts(data_ptr as *const u8, size) };
        }
        &[]
    } else {
        let size = (tag & 0x7f).min(22) as usize;
        unsafe { std::slice::from_raw_parts(this as *const u8, size) }
    }
}

/// Zero-copy byte view of a NUL-terminated guest C string (raw bytes, no
/// UTF-8 round-trip — binary keys survive intact).
///
/// # Safety
/// `ptr` must be a readable guest C string (or null).
unsafe fn guest_cstr_view<'a>(ptr: GuestUSize) -> &'a [u8] {
    if ptr < 0x10000 {
        return &[];
    }
    let mut n = 0usize;
    while n < 16 * 1024 * 1024 {
        if unsafe { *((ptr + n as u64) as *const u8) } == 0 {
            break;
        }
        n += 1;
    }
    unsafe { std::slice::from_raw_parts(ptr as *const u8, n) }
}

/// Copy a libc++ string object into fresh storage (copy-ctor semantics).
/// Alias-safe (the source's 24-byte struct is read through the stack) and
/// allocation-free for SSO strings.
///
/// # Safety
/// Both addresses must be valid guest memory; `this` is fresh storage.
unsafe fn libcpp_string_copy_struct(this: GuestUSize, other: GuestUSize) {
    if this < 0x10000 || other < 0x10000 {
        return;
    }
    let mut raw = [0u8; 24];
    unsafe { std::ptr::copy_nonoverlapping(other as *const u8, raw.as_mut_ptr(), 24) };
    let tag = raw[23];
    if (tag & 0x80) == 0 {
        // Short (SSO): the struct is self-contained — copy it verbatim.
        unsafe { std::ptr::copy_nonoverlapping(raw.as_ptr(), this as *mut u8, 24) };
        return;
    }
    // Long: fresh buffer plus payload copy (copy-ctor allocates exactly
    // what the source holds; an empty long source becomes empty SSO, which
    // is what libc++ produces too).
    let size = u64::from_le_bytes(raw[8..16].try_into().unwrap_or_default()) as usize;
    let data_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap_or_default());
    let size = size.min(16 * 1024 * 1024);
    if data_ptr >= 0x10000 && size > 0 {
        let cap = (size + 16) & !15;
        let buf = guest_malloc(cap as GuestUSize).to_bits();
        if buf != 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(data_ptr as *const u8, buf as *mut u8, size);
                *((buf + size as u64) as *mut u8) = 0;
                crate::guest_write_u64(this, buf);
                crate::guest_write_u64(this + 8, size as u64);
                crate::guest_write_u64(this + 16, (cap as u64) | (1u64 << 63));
            }
            return;
        }
    }
    unsafe {
        crate::guest_zero(this, 24);
        *((this + 23) as *mut u8) = 0;
    }
}

fn s_libcpp_string_grow_by(env: &mut Environment, regs: &mut Regs) {
    let [this, old_capacity, extra_capacity, old_size, prefix, removed, inserted] = [
        regs.x[0], regs.x[1], regs.x[2], regs.x[3], regs.x[4], regs.x[5], regs.x[6],
    ];
    let Some(suffix) = old_size
        .checked_sub(prefix)
        .and_then(|n| n.checked_sub(removed))
    else {
        env.stop_with_report("Invalid libc++ string replacement range", regs);
    };
    let Some(capacity) = old_capacity
        .checked_add(extra_capacity)
        .map(|required| required.max(old_capacity.saturating_mul(2)))
        .and_then(|capacity| capacity.checked_add(16))
        .map(|capacity| capacity & !15)
    else {
        env.stop_with_report("libc++ string capacity overflow", regs);
    };
    if old_size > old_capacity
        || prefix
            .checked_add(inserted)
            .and_then(|n| n.checked_add(suffix))
            .is_none_or(|n| n >= capacity)
    {
        env.stop_with_report("Invalid libc++ string growth size", regs);
    }
    let buffer = guest_malloc(capacity).to_bits();
    if buffer == 0 {
        env.stop_with_report("Could not grow a libc++ string", regs);
    }
    unsafe {
        let long = guest_read_u64(this + 16) >> 63 != 0;
        let old = if long { guest_read_u64(this) } else { this };
        if prefix != 0 {
            std::ptr::copy_nonoverlapping(old as *const u8, buffer as *mut u8, prefix as usize);
        }
        if suffix != 0 {
            std::ptr::copy_nonoverlapping(
                (old + prefix + removed) as *const u8,
                (buffer + prefix + inserted) as *mut u8,
                suffix as usize,
            );
        }
        if long {
            guest_free(i2d64_core::mem::MutVoidPtr::from_bits(old));
        }
        // The caller fills the gap, updates the size and terminates the string.
        guest_write_u64(this, buffer);
        guest_write_u64(this + 16, capacity | (1 << 63));
    }
}

/// `std::__1::basic_string<char>::__init(char const*, unsigned long)`
fn b_libcpp_string_init_pkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let sz = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let bytes: &[u8] = if s_ptr >= 0x10000 && sz > 0 {
        unsafe { std::slice::from_raw_parts(s_ptr as *const u8, sz) }
    } else {
        &[]
    };
    unsafe { libcpp_string_construct(this, bytes, sz) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_init_pkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_init_pkcm(regs);
}

/// `std::__1::basic_string<char>::__init(char const*, unsigned long, unsigned long)`
fn b_libcpp_string_init_pkcmm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let sz = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let reserve = (regs.arg_int(3) as usize).min(16 * 1024 * 1024);
    let bytes: &[u8] = if s_ptr >= 0x10000 && sz > 0 {
        unsafe { std::slice::from_raw_parts(s_ptr as *const u8, sz) }
    } else {
        &[]
    };
    unsafe { libcpp_string_construct(this, bytes, reserve.max(sz)) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_init_pkcmm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_init_pkcmm(regs);
}

/// `std::__1::basic_string<char>::__init(unsigned long, char)`
fn b_libcpp_string_init_mc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let n = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(2) & 0xff) as u8;
    let bytes = vec![ch; n];
    unsafe { libcpp_string_construct(this, &bytes, n) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_init_mc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_init_mc(regs);
}

fn b_libcpp_string_assign_mc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let n = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(2) & 0xff) as u8;
    let bytes = vec![ch; n];
    unsafe { libcpp_string_write_bytes(this, &bytes, n) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_assign_mc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_assign_mc(regs);
}

/// `std::__1::basic_string<char>::basic_string(basic_string const&)`
fn b_libcpp_string_copy_ctor(regs: &mut Regs) {
    let this = regs.arg_int(0);
    unsafe { libcpp_string_copy_struct(this, regs.arg_int(1)) };
    regs.set_ret_int(this);
}

fn s_libcpp_string_copy_ctor(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_copy_ctor(regs);
}

/// `std::__1::basic_string<char>::operator=(basic_string const&)`
fn b_libcpp_string_copy(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    if this != other && this >= 0x10000 && other >= 0x10000 {
        let mut raw = [0u8; 24];
        unsafe { std::ptr::copy_nonoverlapping(other as *const u8, raw.as_mut_ptr(), 24) };
        let tag = raw[23];
        let bytes: &[u8] = if (tag & 0x80) == 0 {
            &raw[..(tag & 0x7f).min(22) as usize]
        } else {
            let size = u64::from_le_bytes(raw[8..16].try_into().unwrap_or_default()) as usize;
            let data_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap_or_default());
            if data_ptr >= 0x10000 && size > 0 {
                unsafe {
                    std::slice::from_raw_parts(data_ptr as *const u8, size.min(16 * 1024 * 1024))
                }
            } else {
                &[]
            }
        };
        unsafe { libcpp_string_write_bytes(this, bytes, bytes.len()) };
    }
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_copy(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_copy(regs);
}

/// `std::__1::basic_string<char>::basic_string(basic_string const&, unsigned long, unsigned long, allocator const&)`
fn b_libcpp_string_substr_ctor(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = regs.arg_int(3) as usize;
    let bytes = unsafe { libcpp_string_view(other) };
    let slice = if pos < bytes.len() {
        let end = pos.saturating_add(n).min(bytes.len());
        &bytes[pos..end]
    } else {
        &[][..]
    };
    unsafe { libcpp_string_construct(this, slice, slice.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_substr_ctor(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_substr_ctor(regs);
}

/// `std::__1::basic_string<char>::~basic_string()`
fn b_libcpp_string_dtor(regs: &mut Regs) {
    let this = regs.arg_int(0);
    if this >= 0x10000 {
        unsafe { crate::guest_zero(this, 24) };
    }
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_dtor(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_dtor(regs);
}

/// `std::__1::basic_string<char>::assign(char const*)`
fn b_libcpp_string_assign_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let s = unsafe { guest_cstr_view(s_ptr) };
    unsafe { libcpp_string_write_bytes(this, s, s.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_assign_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_assign_pkc(regs);
}

fn b_libcpp_string_ctor_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let s = unsafe { guest_cstr_view(s_ptr) };
    unsafe { libcpp_string_construct(this, s, s.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_ctor_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_ctor_pkc(regs);
}

/// `std::__1::basic_string<char>::assign(char const*, unsigned long)`
fn b_libcpp_string_assign_pkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let sz = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let bytes: &[u8] = if s_ptr >= 0x10000 && sz > 0 {
        unsafe { std::slice::from_raw_parts(s_ptr as *const u8, sz) }
    } else {
        &[]
    };
    unsafe { libcpp_string_write_bytes(this, bytes, sz) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_assign_pkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_assign_pkcm(regs);
}

/// `std::__1::basic_string<char>::append(char const*)`
fn b_libcpp_string_append_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if let Some(s) = unsafe { crate::guest_string(s_ptr) } {
        bytes.extend_from_slice(s.as_bytes());
    }
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_append_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_append_pkc(regs);
}

/// `std::__1::basic_string<char>::append(char const*, unsigned long)`
fn b_libcpp_string_append_pkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let sz = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    // In-place fast path: long string with spare capacity (or SSO with room)
    // gets a memcpy straight into storage — no Vec round-trip per call.
    if this >= 0x10000 && s_ptr >= 0x10000 && sz > 0 {
        unsafe {
            let tag = *((this + 23) as *const u8);
            if (tag & 0x80) == 0 {
                let size = (tag & 0x7f) as usize;
                if size + sz <= 22 {
                    std::ptr::copy_nonoverlapping(
                        s_ptr as *const u8,
                        (this as usize + size) as *mut u8,
                        sz,
                    );
                    *((this as usize + size + sz) as *mut u8) = 0;
                    *((this + 23) as *mut u8) = (size + sz) as u8;
                    regs.set_ret_int(this);
                    return;
                }
            } else {
                let data_ptr = crate::guest_read_u64(this);
                let size = crate::guest_read_u64(this + 8) as usize;
                let cap = (crate::guest_read_u64(this + 16) & !(1u64 << 63)) as usize;
                if data_ptr >= 0x10000
                    && size + sz < cap
                    && cap <= 64 * 1024 * 1024
                {
                    std::ptr::copy_nonoverlapping(
                        s_ptr as *const u8,
                        (data_ptr as usize + size) as *mut u8,
                        sz,
                    );
                    *((data_ptr as usize + size + sz) as *mut u8) = 0;
                    crate::guest_write_u64(this + 8, (size + sz) as u64);
                    regs.set_ret_int(this);
                    return;
                }
            }
        }
    }
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if s_ptr >= 0x10000 && sz > 0 {
        let extra = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, sz) };
        bytes.extend_from_slice(extra);
    }
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_append_pkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_append_pkcm(regs);
}

/// `std::__1::basic_string<char>::append(unsigned long, char)`
fn b_libcpp_string_append_mc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let n = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(2) & 0xff) as u8;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.resize(bytes.len() + n, ch);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_append_mc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_append_mc(regs);
}

/// `std::__1::basic_string<char>::push_back(char)`
fn b_libcpp_string_push_back(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let ch = (regs.arg_int(1) & 0xff) as u8;
    // O(1) fast path: append straight into SSO storage or spare heap
    // capacity. The old round-trip (full Vec copy + rewrite per call) was
    // O(n) per call and dominated loading-time CPU in games that build
    // strings char by char.
    if this >= 0x10000 {
        unsafe {
            let tag = *((this + 23) as *const u8);
            if (tag & 0x80) == 0 {
                let size = (tag & 0x7f) as usize;
                if size < 22 {
                    *((this as usize + size) as *mut u8) = ch;
                    // libc++ keeps a NUL after the chars for c_str().
                    *((this as usize + size + 1) as *mut u8) = 0;
                    *((this + 23) as *mut u8) = (size + 1) as u8;
                    regs.set_ret_int(0);
                    return;
                }
            } else {
                let data_ptr = crate::guest_read_u64(this);
                let size = crate::guest_read_u64(this + 8) as usize;
                let cap = (crate::guest_read_u64(this + 16) & !(1u64 << 63)) as usize;
                // Capacity reserves one byte for the trailing NUL.
                if data_ptr >= 0x10000 && size + 2 <= cap && cap <= 64 * 1024 * 1024 {
                    *((data_ptr as usize + size) as *mut u8) = ch;
                    *((data_ptr as usize + size + 1) as *mut u8) = 0;
                    crate::guest_write_u64(this + 8, (size + 1) as u64);
                    regs.set_ret_int(0);
                    return;
                }
            }
        }
    }
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.push(ch);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_push_back(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_push_back(regs);
}

/// `std::__1::basic_string<char>::reserve(unsigned long)`
fn b_libcpp_string_reserve(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let cap = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let bytes = unsafe { libcpp_string_read_bytes(this) };
    unsafe { libcpp_string_write_bytes(this, &bytes, cap) };
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_reserve(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_reserve(regs);
}

/// `std::__1::basic_string<char>::resize(unsigned long, char)`
fn b_libcpp_string_resize(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let n = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(2) & 0xff) as u8;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.resize(n, ch);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_resize(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_resize(regs);
}

/// `std::__1::basic_string<char>::compare(...)`
fn b_libcpp_string_compare_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let a = unsafe { libcpp_string_view(this) };
    let b = unsafe { guest_cstr_view(s_ptr) };
    let ord = match a.cmp(b) {
        std::cmp::Ordering::Less => -1i64 as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    regs.set_ret_int(ord);
}

pub fn s_libcpp_string_compare_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_compare_pkc(regs);
}

/// `std::__1::basic_string<char>::insert(unsigned long, char const*)`
fn b_libcpp_string_insert_mpkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let s_ptr = regs.arg_int(2);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if let Some(s) = unsafe { crate::guest_string(s_ptr) } {
        let idx = pos.min(bytes.len());
        bytes.splice(idx..idx, s.as_bytes().iter().copied());
        unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    }
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_insert_mpkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_insert_mpkc(regs);
}

/// `std::__1::basic_string<char>::insert(unsigned long, char const*, unsigned long)`
fn b_libcpp_string_insert_mpkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let s_ptr = regs.arg_int(2);
    let n = (regs.arg_int(3) as usize).min(16 * 1024 * 1024);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if s_ptr >= 0x1000 && n > 0 {
        let extra = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) };
        let idx = pos.min(bytes.len());
        bytes.splice(idx..idx, extra.iter().copied());
        unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    }
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_insert_mpkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_insert_mpkcm(regs);
}

/// `std::__1::basic_string<char>::insert(unsigned long, unsigned long, char)`
fn b_libcpp_string_insert_mmc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let n = (regs.arg_int(2) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(3) & 0xff) as u8;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let idx = pos.min(bytes.len());
    bytes.splice(idx..idx, std::iter::repeat_n(ch, n));
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_insert_mmc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_insert_mmc(regs);
}

/// `std::__1::basic_string<char>::replace(unsigned long, unsigned long, char const*, unsigned long)`
fn b_libcpp_string_replace_mm_pkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let len1 = regs.arg_int(2) as usize;
    let s_ptr = regs.arg_int(3);
    let len2 = (regs.arg_int(4) as usize).min(16 * 1024 * 1024);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let start = pos.min(bytes.len());
    let end = start.saturating_add(len1).min(bytes.len());
    let repl: Vec<u8> = if s_ptr >= 0x1000 && len2 > 0 {
        unsafe { std::slice::from_raw_parts(s_ptr as *const u8, len2).to_vec() }
    } else {
        Vec::new()
    };
    bytes.splice(start..end, repl);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_replace_mm_pkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_replace_mm_pkcm(regs);
}

/// `std::__1::basic_string<char>::replace(unsigned long, unsigned long, char const*)`
fn b_libcpp_string_replace_mm_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let len1 = regs.arg_int(2) as usize;
    let s_ptr = regs.arg_int(3);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let start = pos.min(bytes.len());
    let end = start.saturating_add(len1).min(bytes.len());
    let repl = unsafe { crate::guest_string(s_ptr) }.unwrap_or_default();
    bytes.splice(start..end, repl.as_bytes().iter().copied());
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_replace_mm_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_replace_mm_pkc(regs);
}

/// `std::__1::basic_string<char>::replace(unsigned long, unsigned long, unsigned long, char)`
fn b_libcpp_string_replace_mm_mc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let len1 = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(16 * 1024 * 1024);
    let ch = (regs.arg_int(4) & 0xff) as u8;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let start = pos.min(bytes.len());
    let end = start.saturating_add(len1).min(bytes.len());
    bytes.splice(start..end, std::iter::repeat_n(ch, n));
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_replace_mm_mc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_replace_mm_mc(regs);
}

/// `std::__1::basic_string<char>::erase(unsigned long, unsigned long)`
fn b_libcpp_string_erase_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let n = regs.arg_int(2) as usize;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if pos < bytes.len() {
        let end = pos.saturating_add(n).min(bytes.len());
        bytes.drain(pos..end);
        unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    }
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_erase_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_erase_mm(regs);
}

/// `std::__1::basic_string<char>::find(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_find_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(16 * 1024 * 1024);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if n == 0 {
        regs.set_ret_int(if pos <= hay.len() {
            pos as u64
        } else {
            u64::MAX
        });
        return;
    }
    if s_ptr >= 0x1000 && pos < hay.len() && n <= hay.len() {
        let needle = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) };
        if let Some(off) = hay[pos..].windows(n).position(|w| w == needle) {
            regs.set_ret_int((pos + off) as u64);
            return;
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_pkc_mm(regs);
}

/// Shared search core for the libc++ `find`/`rfind`/`find_*_of` family.
/// `n_cap` limits the needle length (usize::MAX = whole needle).
#[derive(Clone, Copy)]
enum StrSearch {
    Find,
    RFind,
    FirstOf,
    LastOf,
    FirstNotOf,
    LastNotOf,
}

fn str_search(kind: StrSearch, hay: &[u8], needle: &[u8], pos: usize, n_cap: usize) -> u64 {
    let needle = &needle[..needle.len().min(n_cap)];
    match kind {
        StrSearch::Find => {
            if needle.is_empty() {
                return if pos <= hay.len() {
                    pos as u64
                } else {
                    u64::MAX
                };
            }
            if pos >= hay.len() || needle.len() > hay.len() {
                return u64::MAX;
            }
            hay[pos..]
                .windows(needle.len())
                .position(|w| w == needle)
                .map(|o| (pos + o) as u64)
                .unwrap_or(u64::MAX)
        }
        StrSearch::RFind => {
            if needle.is_empty() {
                return pos.min(hay.len()) as u64;
            }
            let limit = pos.saturating_add(needle.len()).min(hay.len());
            if limit < needle.len() {
                return u64::MAX;
            }
            hay[..limit]
                .windows(needle.len())
                .rposition(|w| w == needle)
                .map(|o| o as u64)
                .unwrap_or(u64::MAX)
        }
        StrSearch::FirstOf => {
            if needle.is_empty() || pos >= hay.len() {
                return u64::MAX;
            }
            hay[pos..]
                .iter()
                .position(|b| needle.contains(b))
                .map(|o| (pos + o) as u64)
                .unwrap_or(u64::MAX)
        }
        StrSearch::LastOf => {
            if needle.is_empty() || hay.is_empty() {
                return u64::MAX;
            }
            let limit = pos.saturating_add(1).min(hay.len());
            hay[..limit]
                .iter()
                .rposition(|b| needle.contains(b))
                .map(|o| o as u64)
                .unwrap_or(u64::MAX)
        }
        StrSearch::FirstNotOf => {
            if pos >= hay.len() {
                return u64::MAX;
            }
            hay[pos..]
                .iter()
                .position(|b| !needle.contains(b))
                .map(|o| (pos + o) as u64)
                .unwrap_or(u64::MAX)
        }
        StrSearch::LastNotOf => {
            if hay.is_empty() {
                return u64::MAX;
            }
            let limit = pos.saturating_add(1).min(hay.len());
            hay[..limit]
                .iter()
                .rposition(|b| !needle.contains(b))
                .map(|o| o as u64)
                .unwrap_or(u64::MAX)
        }
    }
}

/// Generate the `(needle, pos)` / `(needle, pos, n)` search forms for one
/// libc++ family: the `const char*` and `const string&` needle spellings
/// (`find(const char*, pos)`, `find(const string&, pos, n)`, ...) that the
/// 3-arg table below does not cover. Missing overloads fell into return-0
/// stubs and silently broke every extractor that used them.
macro_rules! search_family {
    ($kind:expr, $pkc_m:ident, $str_m:ident, $str_mm:ident) => {
        pub fn $pkc_m(_env: &mut Environment, regs: &mut Regs) {
            let this = regs.arg_int(0);
            let s_ptr = regs.arg_int(1);
            let pos = regs.arg_int(2) as usize;
            let hay = unsafe { libcpp_string_read_bytes(this) };
            let needle = unsafe { crate::guest_string(s_ptr) }
                .map(String::into_bytes)
                .unwrap_or_default();
            regs.set_ret_int(str_search($kind, &hay, &needle, pos, usize::MAX));
        }
        pub fn $str_m(_env: &mut Environment, regs: &mut Regs) {
            let this = regs.arg_int(0);
            let other = regs.arg_int(1);
            let pos = regs.arg_int(2) as usize;
            let hay = unsafe { libcpp_string_read_bytes(this) };
            let needle = unsafe { libcpp_string_read_bytes(other) };
            regs.set_ret_int(str_search($kind, &hay, &needle, pos, usize::MAX));
        }
        pub fn $str_mm(_env: &mut Environment, regs: &mut Regs) {
            let this = regs.arg_int(0);
            let other = regs.arg_int(1);
            let pos = regs.arg_int(2) as usize;
            let n = regs.arg_int(3) as usize;
            let hay = unsafe { libcpp_string_read_bytes(this) };
            let needle = unsafe { libcpp_string_read_bytes(other) };
            regs.set_ret_int(str_search($kind, &hay, &needle, pos, n));
        }
    };
}

search_family!(
    StrSearch::Find,
    s_str_find_pkc_m,
    s_str_find_str_m,
    s_str_find_str_mm
);
macro_rules! search_family_char {
    ($kind:expr, $c_m:ident) => {
        pub fn $c_m(_env: &mut Environment, regs: &mut Regs) {
            let this = regs.arg_int(0);
            let ch = (regs.arg_int(1) & 0xff) as u8;
            let pos = regs.arg_int(2) as usize;
            let hay = unsafe { libcpp_string_read_bytes(this) };
            regs.set_ret_int(str_search($kind, &hay, &[ch], pos, usize::MAX));
        }
    };
}
search_family_char!(StrSearch::FirstOf, s_str_first_of_c_m);
search_family_char!(StrSearch::LastOf, s_str_last_of_c_m);
search_family_char!(StrSearch::FirstNotOf, s_str_first_not_of_c_m);
search_family_char!(StrSearch::LastNotOf, s_str_last_not_of_c_m);
search_family!(
    StrSearch::RFind,
    s_str_rfind_pkc_m,
    s_str_rfind_str_m,
    s_str_rfind_str_mm
);
search_family!(
    StrSearch::FirstOf,
    s_str_first_of_pkc_m,
    s_str_first_of_str_m,
    s_str_first_of_str_mm
);
search_family!(
    StrSearch::LastOf,
    s_str_last_of_pkc_m,
    s_str_last_of_str_m,
    s_str_last_of_str_mm
);
search_family!(
    StrSearch::FirstNotOf,
    s_str_first_not_of_pkc_m,
    s_str_first_not_of_str_m,
    s_str_first_not_of_str_mm
);
search_family!(
    StrSearch::LastNotOf,
    s_str_last_not_of_pkc_m,
    s_str_last_not_of_str_m,
    s_str_last_not_of_str_mm
);

/// `std::__1::basic_string<char>::substr(unsigned long, unsigned long) const`
/// with the 1-arg spelling `substr(pos)` -> npos length. The result string
/// is the sret pointer in `x8` (AArch64 Darwin indirect result), NOT an
/// argument - reading x2 left the caller's return slot uninitialized and
/// every `substr(pos)` slice came back as stack garbage.
fn b_libcpp_string_substr_m(regs: &mut Regs) {
    let sret = regs.x[8];
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let hay = unsafe { libcpp_string_read_bytes(this) };
    let bytes = if pos <= hay.len() {
        &hay[pos..]
    } else {
        &[][..]
    };
    let dst = if sret >= 0x10000 {
        sret
    } else {
        i2d64_core::memory::guest_malloc(24).to_bits()
    };
    unsafe { libcpp_string_construct(dst, bytes, 0) };
    regs.set_ret_int(dst);
}

pub fn s_libcpp_string_substr_m(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_substr_m(regs);
}

/// `std::__1::basic_string<char>::find(char, unsigned long) const`
fn b_libcpp_string_find_c_m(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let ch = (regs.arg_int(1) & 0xff) as u8;
    let pos = regs.arg_int(2) as usize;
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if pos < hay.len() {
        if let Some(off) = hay[pos..].iter().position(|&b| b == ch) {
            regs.set_ret_int((pos + off) as u64);
            return;
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_c_m(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_c_m(regs);
}

/// `std::__1::basic_string<char>::rfind(char, unsigned long) const`
fn b_libcpp_string_rfind_c_m(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let ch = (regs.arg_int(1) & 0xff) as u8;
    let pos = regs.arg_int(2) as usize;
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if !hay.is_empty() {
        let limit = pos.saturating_add(1).min(hay.len());
        if let Some(idx) = hay[..limit].iter().rposition(|&b| b == ch) {
            regs.set_ret_int(idx as u64);
            return;
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_rfind_c_m(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_rfind_c_m(regs);
}

/// `std::__1::basic_string<char>::rfind(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_rfind_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(16 * 1024 * 1024);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if n == 0 {
        regs.set_ret_int(pos.min(hay.len()) as u64);
        return;
    }
    if s_ptr >= 0x1000 && n <= hay.len() {
        let needle = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) };
        let max_start = pos.min(hay.len() - n);
        for i in (0..=max_start).rev() {
            if &hay[i..i + n] == needle {
                regs.set_ret_int(i as u64);
                return;
            }
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_rfind_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_rfind_pkc_mm(regs);
}

/// `std::__1::basic_string<char>::at(unsigned long)`
fn b_libcpp_string_at(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    if this < 0x10000 {
        regs.set_ret_int(0);
        return;
    }
    let tag = unsafe { *((this + 23) as *const u8) };
    let base = if (tag & 0x80) != 0 {
        unsafe { crate::guest_read_u64(this) }
    } else {
        this
    };
    regs.set_ret_int(base.wrapping_add(pos as u64));
}

pub fn s_libcpp_string_at(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_at(regs);
}

pub fn s_libcpp_chrono_now(_env: &mut Environment, regs: &mut Regs) {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1_730_000_000_000_000_000);
    regs.set_ret_int(ns);
}

/// `std::__1::thread::hardware_concurrency()`
pub fn s_libcpp_hardware_concurrency(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(4);
}

/// `std::__1::__next_prime(unsigned long)` — used by `std::__1::__hash_table` (`unordered_map` / `unordered_set`)
pub fn s_libcpp_next_prime(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(0);
    if n <= 2 {
        regs.set_ret_int(2);
        return;
    }
    let mut cand = if n % 2 == 0 { n + 1 } else { n };
    loop {
        let mut is_prime = true;
        let mut d = 3u64;
        while d.saturating_mul(d) <= cand {
            if cand % d == 0 {
                is_prime = false;
                break;
            }
            d += 2;
        }
        if is_prime {
            regs.set_ret_int(cand);
            return;
        }
        cand = cand.saturating_add(2);
    }
}

/// `std::__1::basic_string<char>::operator=(char)`
fn b_libcpp_string_assign_c(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let ch = (regs.arg_int(1) & 0xff) as u8;
    unsafe { libcpp_string_write_bytes(this, &[ch], 1) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_assign_c(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_assign_c(regs);
}

/// `std::__1::basic_string<char>::append(basic_string const&)`
fn b_libcpp_string_append_str(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let extra = unsafe { libcpp_string_read_bytes(other) };
    bytes.extend_from_slice(&extra);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_append_str(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_append_str(regs);
}

/// `std::__1::basic_string<char>::append(basic_string const&, unsigned long, unsigned long)`
fn b_libcpp_string_append_substr(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = regs.arg_int(3) as usize;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let extra = unsafe { libcpp_string_read_bytes(other) };
    if pos < extra.len() {
        let end = pos.saturating_add(n).min(extra.len());
        bytes.extend_from_slice(&extra[pos..end]);
    }
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_append_substr(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_append_substr(regs);
}

/// `std::__1::basic_string<char>::assign(basic_string const&, unsigned long, unsigned long)`
fn b_libcpp_string_assign_substr(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = regs.arg_int(3) as usize;
    let bytes = unsafe { libcpp_string_read_bytes(other) };
    let slice = if pos < bytes.len() {
        let end = pos.saturating_add(n).min(bytes.len());
        &bytes[pos..end]
    } else {
        &[][..]
    };
    unsafe { libcpp_string_write_bytes(this, slice, slice.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_assign_substr(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_assign_substr(regs);
}

/// `std::__1::basic_string<char>::insert(unsigned long, basic_string const&)`
fn b_libcpp_string_insert_mstr(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let other = regs.arg_int(2);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let extra = unsafe { libcpp_string_read_bytes(other) };
    let idx = pos.min(bytes.len());
    bytes.splice(idx..idx, extra);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_insert_mstr(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_insert_mstr(regs);
}

/// `std::__1::basic_string<char>::replace(unsigned long, unsigned long, basic_string const&)`
fn b_libcpp_string_replace_mm_str(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let len1 = regs.arg_int(2) as usize;
    let other = regs.arg_int(3);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    let repl = unsafe { libcpp_string_read_bytes(other) };
    let start = pos.min(bytes.len());
    let end = start.saturating_add(len1).min(bytes.len());
    bytes.splice(start..end, repl);
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(this);
}

pub fn s_libcpp_string_replace_mm_str(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_replace_mm_str(regs);
}

/// `std::__1::basic_string<char>::compare(basic_string const&) const`
fn b_libcpp_string_compare_str(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let other = regs.arg_int(1);
    let a = unsafe { libcpp_string_view(this) };
    let b = unsafe { libcpp_string_view(other) };
    let ord = match a.cmp(b) {
        std::cmp::Ordering::Less => -1i64 as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    regs.set_ret_int(ord);
}

pub fn s_libcpp_string_compare_str(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_compare_str(regs);
}

/// `std::__1::basic_string<char>::compare(unsigned long, unsigned long, char const*, unsigned long) const`
fn b_libcpp_string_compare_mm_pkcm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos1 = regs.arg_int(1) as usize;
    let n1 = regs.arg_int(2) as usize;
    let s_ptr = regs.arg_int(3);
    let n2 = (regs.arg_int(4) as usize).min(16 * 1024 * 1024);
    let a = unsafe { libcpp_string_view(this) };
    let start = pos1.min(a.len());
    let end = start.saturating_add(n1).min(a.len());
    let b = if s_ptr >= 0x1000 && n2 > 0 {
        unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n2) }
    } else {
        &[][..]
    };
    let ord = match a[start..end].cmp(b) {
        std::cmp::Ordering::Less => -1i64 as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    regs.set_ret_int(ord);
}

pub fn s_libcpp_string_compare_mm_pkcm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_compare_mm_pkcm(regs);
}

/// `std::__1::basic_string<char>::compare(unsigned long, unsigned long, char const*) const`
fn b_libcpp_string_compare_mm_pkc(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let pos1 = regs.arg_int(1) as usize;
    let n1 = regs.arg_int(2) as usize;
    let s_ptr = regs.arg_int(3);
    let a = unsafe { libcpp_string_view(this) };
    let start = pos1.min(a.len());
    let end = start.saturating_add(n1).min(a.len());
    let b = unsafe { guest_cstr_view(s_ptr) };
    let ord = match a[start..end].cmp(b) {
        std::cmp::Ordering::Less => -1i64 as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    regs.set_ret_int(ord);
}

pub fn s_libcpp_string_compare_mm_pkc(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_compare_mm_pkc(regs);
}

/// `std::__1::basic_string<char>::find_first_of(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_find_first_of_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(65536);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if s_ptr >= 0x1000 && pos < hay.len() && n > 0 {
        let set = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) };
        for (i, &b) in hay[pos..].iter().enumerate() {
            if set.contains(&b) {
                regs.set_ret_int((pos + i) as u64);
                return;
            }
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_first_of_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_first_of_pkc_mm(regs);
}

/// `std::__1::basic_string<char>::find_last_of(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_find_last_of_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(65536);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if s_ptr >= 0x1000 && !hay.is_empty() && n > 0 {
        let set = unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) };
        let limit = pos.saturating_add(1).min(hay.len());
        for i in (0..limit).rev() {
            if set.contains(&hay[i]) {
                regs.set_ret_int(i as u64);
                return;
            }
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_last_of_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_last_of_pkc_mm(regs);
}

/// `std::__1::basic_string<char>::find_first_not_of(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_find_first_not_of_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(65536);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if pos < hay.len() {
        let set = if s_ptr >= 0x1000 && n > 0 {
            unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) }
        } else {
            &[][..]
        };
        for (i, &b) in hay[pos..].iter().enumerate() {
            if !set.contains(&b) {
                regs.set_ret_int((pos + i) as u64);
                return;
            }
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_first_not_of_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_first_not_of_pkc_mm(regs);
}

/// `std::__1::basic_string<char>::find_last_not_of(char const*, unsigned long, unsigned long) const`
fn b_libcpp_string_find_last_not_of_pkc_mm(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let s_ptr = regs.arg_int(1);
    let pos = regs.arg_int(2) as usize;
    let n = (regs.arg_int(3) as usize).min(65536);
    let hay = unsafe { libcpp_string_read_bytes(this) };
    if !hay.is_empty() {
        let set = if s_ptr >= 0x1000 && n > 0 {
            unsafe { std::slice::from_raw_parts(s_ptr as *const u8, n) }
        } else {
            &[][..]
        };
        let limit = pos.saturating_add(1).min(hay.len());
        for i in (0..limit).rev() {
            if !set.contains(&hay[i]) {
                regs.set_ret_int(i as u64);
                return;
            }
        }
    }
    regs.set_ret_int(u64::MAX);
}

pub fn s_libcpp_string_find_last_not_of_pkc_mm(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_find_last_not_of_pkc_mm(regs);
}

/// `std::__1::basic_string<char>::substr(unsigned long, unsigned long) const` -> returns in `x8` (`sret`)
fn b_libcpp_string_substr(regs: &mut Regs) {
    let sret = regs.x[8];
    let this = regs.arg_int(0);
    let pos = regs.arg_int(1) as usize;
    let n = regs.arg_int(2) as usize;
    let bytes = unsafe { libcpp_string_read_bytes(this) };
    let slice = if pos < bytes.len() {
        let end = pos.saturating_add(n).min(bytes.len());
        &bytes[pos..end]
    } else {
        &[][..]
    };
    let dst = if sret >= 0x10000 {
        sret
    } else {
        guest_malloc(24).to_bits()
    };
    unsafe { libcpp_string_construct(dst, slice, slice.len()) };
    regs.set_ret_int(dst);
}

pub fn s_libcpp_string_substr(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_substr(regs);
}

/// `std::__1::basic_string<char>::copy(char*, unsigned long, unsigned long) const`
fn b_libcpp_string_copy_out(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let dst = regs.arg_int(1);
    let n = regs.arg_int(2) as usize;
    let pos = regs.arg_int(3) as usize;
    let bytes = unsafe { libcpp_string_read_bytes(this) };
    if dst >= 0x10000 && pos < bytes.len() {
        let count = n.min(bytes.len() - pos);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes[pos..].as_ptr(), dst as *mut u8, count);
        }
        regs.set_ret_int(count as u64);
        return;
    }
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_copy_out(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_copy_out(regs);
}

/// `std::__1::basic_string<char>::pop_back()`
fn b_libcpp_string_pop_back(regs: &mut Regs) {
    let this = regs.arg_int(0);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.pop();
    unsafe { libcpp_string_write_bytes(this, &bytes, bytes.len()) };
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_pop_back(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_pop_back(regs);
}

/// `std::__1::basic_string<char>::clear()`
fn b_libcpp_string_clear(regs: &mut Regs) {
    let this = regs.arg_int(0);
    unsafe { libcpp_string_write_bytes(this, &[], 0) };
    regs.set_ret_int(0);
}

pub fn s_libcpp_string_clear(_env: &mut Environment, regs: &mut Regs) {
    b_libcpp_string_clear(regs);
}

/// `std::__1::to_string(int / long / long long)` -> writes to `x8` (`sret`)
pub fn s_libcpp_to_string_signed(_env: &mut Environment, regs: &mut Regs) {
    let sret = regs.x[8];
    let val = regs.arg_i64(0);
    let s = val.to_string();
    let dst = if sret >= 0x10000 {
        sret
    } else {
        guest_malloc(24).to_bits()
    };
    unsafe { libcpp_string_construct(dst, s.as_bytes(), s.len()) };
    regs.set_ret_int(dst);
}

/// `std::__1::to_string(unsigned int / unsigned long / unsigned long long)` -> writes to `x8` (`sret`)
pub fn s_libcpp_to_string_unsigned(_env: &mut Environment, regs: &mut Regs) {
    let sret = regs.x[8];
    let val = regs.arg_int(0);
    let s = val.to_string();
    let dst = if sret >= 0x10000 {
        sret
    } else {
        guest_malloc(24).to_bits()
    };
    unsafe { libcpp_string_construct(dst, s.as_bytes(), s.len()) };
    regs.set_ret_int(dst);
}

/// `std::__1::to_string(float / double)` -> writes to `x8` (`sret`)
pub fn s_libcpp_to_string_float(_env: &mut Environment, regs: &mut Regs) {
    let sret = regs.x[8];
    let val = regs.arg_f64(0);
    let s = format!("{val:.6}");
    let dst = if sret >= 0x10000 {
        sret
    } else {
        guest_malloc(24).to_bits()
    };
    unsafe { libcpp_string_construct(dst, s.as_bytes(), s.len()) };
    regs.set_ret_int(dst);
}

/// `std::__1::stoi` / `stol` / `stoll`
pub fn s_libcpp_stoi(_env: &mut Environment, regs: &mut Regs) {
    let str_ptr = regs.arg_int(0);
    let bytes = unsafe { libcpp_string_read_bytes(str_ptr) };
    let text = String::from_utf8_lossy(&bytes);
    let val: i64 = text.trim().parse().unwrap_or(0);
    regs.set_ret_i64(val);
}

/// `std::__1::stof` / `stod`
pub fn s_libcpp_stod(_env: &mut Environment, regs: &mut Regs) {
    let str_ptr = regs.arg_int(0);
    let bytes = unsafe { libcpp_string_read_bytes(str_ptr) };
    let text = String::from_utf8_lossy(&bytes);
    let val: f64 = text.trim().parse().unwrap_or(0.0);
    regs.set_ret_f64(val);
}

/// `std::__1::random_device::operator()()`
pub fn s_libcpp_random_device_call(_env: &mut Environment, regs: &mut Regs) {
    static RNG: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0x1234_5678_9abc_def0);
    let mut x = RNG.fetch_add(0x9e37_79b9_7f4a_7c15, std::sync::atomic::Ordering::Relaxed);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    regs.set_ret_u32(x as u32);
}

/// `std::__1::basic_ostream` / `basic_istream` / `basic_streambuf` / `ios_base` methods returning `this` (`x0`)
const CODECVT_CHAR_ID: &str = "_ZNSt3__17codecvtIcc11__mbstate_tE2idE";
const CTYPE_CHAR_ID: &str = "_ZNSt3__15ctypeIcE2idE";
const NUMPUT_CHAR_ID: &str =
    "_ZNSt3__17num_putIcNS_19ostreambuf_iteratorIcNS_11char_traitsIcEEEEE2idE";
const NUMGET_CHAR_ID: &str =
    "_ZNSt3__17num_getIcNS_19istreambuf_iteratorIcNS_11char_traitsIcEEEEE2idE";
const NUMPUNCT_CHAR_ID: &str = "_ZNSt3__18numpunctIcE2idE";
const COLLATE_CHAR_ID: &str = "_ZNSt3__17collateIcE2idE";
/// Some titles carry the doubled-underscore alias of the same
/// `collate<char>::id` variable in their symbol tables.
const COLLATE_CHAR_ID_ALT: &str = "__ZNSt3__17collateIcE2idE";

const CODECVT_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive", // complete and deleting destructors
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive", // locale::facet::__on_zero_shared
    "i2d64_codecvt_noconv",   // do_out
    "i2d64_codecvt_noconv",   // do_in
    "i2d64_codecvt_unshift",
    "i2d64_codecvt_one", // do_encoding
    "i2d64_codecvt_one", // do_always_noconv
    "i2d64_codecvt_length",
    "i2d64_codecvt_one", // do_max_length
];

const CTYPE_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_ctype_upper",
    "i2d64_ctype_upper_range",
    "i2d64_ctype_lower",
    "i2d64_ctype_lower_range",
    "i2d64_ctype_identity", // do_widen
    "i2d64_ctype_widen_range",
    "i2d64_ctype_identity", // do_narrow
    "i2d64_ctype_narrow_range",
];

// libc++ `num_put<char, ostreambuf_iterator<char>>::do_put` overloads:
// bool, long, long long, unsigned long, unsigned long long, double,
// long double, const void*.
const NUMPUT_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_num_put_bool",
    "i2d64_num_put_i64",
    "i2d64_num_put_i64",
    "i2d64_num_put_u64",
    "i2d64_num_put_u64",
    "i2d64_num_put_f64",
    "i2d64_num_put_f128",
    "i2d64_num_put_ptr",
];

// libc++ `num_get<char, istreambuf_iterator<char>>::do_get` overloads:
// bool, long, long long, unsigned short, unsigned int, unsigned long,
// unsigned long long, float, double, long double, void*.
const NUMGET_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_num_get_bool",
    "i2d64_num_get_i64",
    "i2d64_num_get_i64",
    "i2d64_num_get_u16",
    "i2d64_num_get_u32",
    "i2d64_num_get_u64",
    "i2d64_num_get_u64",
    "i2d64_num_get_f32",
    "i2d64_num_get_f64",
    "i2d64_num_get_f128",
    "i2d64_num_get_ptr",
];

// libc++ `numpunct<char>`: do_decimal_point, do_thousands_sep, do_grouping,
// do_truename, do_falsename (grouping/truename/falsename return `string`
// through `x8` sret).
const NUMPUNCT_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_numpunct_dot",
    "i2d64_numpunct_comma",
    "i2d64_numpunct_grouping",
    "i2d64_numpunct_true",
    "i2d64_numpunct_false",
];

// libc++ `collate<char>`: do_compare (lexicographic), do_transform
// (identity for the C locale) and do_hash.
const COLLATE_VTABLE: &[&str] = &[
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_facet_keep_alive",
    "i2d64_collate_compare",
    "i2d64_collate_transform",
    "i2d64_collate_hash",
];

// Unknown `locale::facet` subclasses get an empty generic facet instead of a
// fatal error; 32 slots cover every classic-library facet's virtuals.
const FALLBACK_VTABLE: &[&str] = &["i2d64_facet_default"; 32];

#[derive(Clone, Copy)]
enum CharFacet {
    Codecvt,
    CType,
    NumPut,
    NumGet,
    Numpunct,
    Collate,
}

fn char_facet(env: &Environment, id: u64) -> Option<CharFacet> {
    [
        (CODECVT_CHAR_ID, CharFacet::Codecvt),
        (CTYPE_CHAR_ID, CharFacet::CType),
        (NUMPUT_CHAR_ID, CharFacet::NumPut),
        (NUMGET_CHAR_ID, CharFacet::NumGet),
        (NUMPUNCT_CHAR_ID, CharFacet::Numpunct),
        (COLLATE_CHAR_ID, CharFacet::Collate),
        (COLLATE_CHAR_ID_ALT, CharFacet::Collate),
    ]
    .into_iter()
    .find_map(|(name, kind)| (env.hle_variables.get(name) == Some(&id)).then_some(kind))
}

fn s_libcpp_has_facet(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_bool(char_facet(env, regs.x[1]).is_some());
}

/// `std::__1::locale::name()` — the emulation only has the classic "C"
/// locale (games check this to pick ASCII-only code paths, e.g. archive
/// header parsing). Returns the name `std::string` through `x8` sret.
fn s_libcpp_locale_name(_env: &mut Environment, regs: &mut Regs) {
    sret_string(regs, "C");
}

/// `std::__1::locale::classic()` — address of the shared classic locale.
fn s_libcpp_locale_classic(env: &mut Environment, regs: &mut Regs) {
    let dispatch = &mut crate::state(env).dispatch;
    if dispatch.locale_classic == 0 {
        dispatch.locale_classic = guest_malloc(16).to_bits();
    }
    regs.set_ret_int(dispatch.locale_classic);
}

/// `std::__1::locale::global(const locale&)` — always the classic locale,
/// so this installs nothing and returns the previous global locale
/// (a `locale` value through `x8` sret).
fn s_libcpp_locale_global(env: &mut Environment, regs: &mut Regs) {
    s_libcpp_locale_classic(env, regs);
    let previous = regs.x[0];
    let sret = regs.x[8];
    if sret >= 0x10000 {
        unsafe { guest_write_u64(sret, previous) };
        regs.set_ret_int(sret);
    }
}

fn s_libcpp_locale_eq(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_bool(true); // every emulated locale is the classic locale
}

fn s_libcpp_locale_ne(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_bool(false);
}

/// Allocate a facet object: vtable pointer at +0 pointing at
/// `object_size + 16` (two Itanium ABI metadata words precede the
/// virtual functions), stub entry per slot, then `table_size` bytes of
/// trailing facet data (`ctype::classic_table`). Returns (object, table).
fn build_libcpp_object(
    env: &mut Environment,
    regs: &mut Regs,
    vtable_symbols: &[&str],
    object_size: u64,
    table_size: u64,
) -> (GuestUSize, GuestUSize) {
    let mut slots = Vec::with_capacity(vtable_symbols.len());
    for symbol in vtable_symbols {
        let Some(stub) = env
            .dyld
            .lookup(symbol)
            .and_then(|index| env.host_stub_for_index(index))
        else {
            env.stop_with_report("Could not allocate libc++ vtable stubs", regs);
        };
        slots.push(stub);
    }
    let vtable_offset = object_size + 16;
    let table_offset = vtable_offset + (slots.len() as u64) * 8;
    let facet = guest_malloc(table_offset + table_size).to_bits();
    if facet == 0 {
        env.stop_with_report("Could not allocate a libc++ object", regs);
    }
    unsafe {
        guest_write_u64(facet, facet + vtable_offset);
        guest_write_u64(facet + object_size, 0);
        guest_write_u64(facet + object_size + 8, 0);
        for (i, stub) in slots.into_iter().enumerate() {
            guest_write_u64(facet + vtable_offset + (i as u64) * 8, stub);
        }
    }
    (facet, facet + table_offset)
}

const ERROR_CATEGORY_VTABLE: &[&str] = &[
    "_ZNSt3__114error_categoryD1Ev",
    "_ZNSt3__114error_categoryD0Ev",
    "i2d64_error_category_name",
    "i2d64_error_category_message",
    "_ZNKSt3__114error_category23default_error_conditionEi",
    "_ZNKSt3__114error_category10equivalentEiRKNS_15error_conditionE",
    "_ZNKSt3__114error_category10equivalentERKNS_10error_codeEi",
];

const RUNTIME_ERROR_VTABLE: &[&str] = &[
    "_ZNSt13runtime_errorD1Ev",
    "_ZNSt13runtime_errorD0Ev",
    "_ZNKSt13runtime_error4whatEv",
];
// libc++abi stores a pointer to the message after three words of metadata.
const EXCEPTION_STRING_HEADER: u64 = 24;

fn init_runtime_error(env: &mut Environment, regs: &mut Regs, message: GuestUSize) {
    let mut vtable = crate::state(env).dispatch.runtime_error_vtable;
    if vtable == 0 {
        let (object, _) = build_libcpp_object(env, regs, RUNTIME_ERROR_VTABLE, 8, 0);
        vtable = unsafe { guest_read_u64(object) };
        crate::state(env).dispatch.runtime_error_vtable = vtable;
    }
    unsafe {
        guest_write_u64(regs.x[0], vtable);
        guest_write_u64(regs.x[0] + 8, message);
    }
}

fn s_runtime_error_cstr(env: &mut Environment, regs: &mut Regs) {
    let message = crate::guest_cstring(env, regs.x[1]).unwrap_or_default();
    let length = message.len() as u64;
    let header = guest_malloc(EXCEPTION_STRING_HEADER + length + 1).to_bits();
    if header == 0 {
        env.stop_with_report("Could not allocate a libc++ exception message", regs);
    }
    let text = header + EXCEPTION_STRING_HEADER;
    unsafe {
        guest_write_u64(header, length);
        guest_write_u64(header + 8, length);
        guest_write_u64(header + 16, 0);
        crate::guest_write_string(text, &message);
    }
    init_runtime_error(env, regs, text);
}

fn s_runtime_error_copy(env: &mut Environment, regs: &mut Regs) {
    let message = unsafe { guest_read_u64(regs.x[1] + 8) };
    if message != 0 {
        unsafe {
            let count = message - 8;
            guest_write_u32(count, guest_read_u32(count) + 1);
        }
    }
    init_runtime_error(env, regs, message);
}

fn s_runtime_error_what(_env: &mut Environment, regs: &mut Regs) {
    regs.x[0] = unsafe { guest_read_u64(regs.x[0] + 8) };
}

fn s_runtime_error_destroy(_env: &mut Environment, regs: &mut Regs) {
    let message = unsafe { guest_read_u64(regs.x[0] + 8) };
    if message != 0 {
        unsafe {
            let count = guest_read_u32(message - 8);
            if count == 0 {
                guest_free(i2d64_core::mem::MutVoidPtr::from_bits(
                    message - EXCEPTION_STRING_HEADER,
                ));
            } else {
                guest_write_u32(message - 8, count - 1);
            }
        }
    }
}

fn s_runtime_error_delete(env: &mut Environment, regs: &mut Regs) {
    s_runtime_error_destroy(env, regs);
    guest_free(i2d64_core::mem::MutVoidPtr::from_bits(regs.x[0]));
}

fn libcpp_error_category(env: &mut Environment, regs: &mut Regs, system: bool) -> GuestUSize {
    let dispatch = &crate::state(env).dispatch;
    let cached = if system {
        dispatch.system_category
    } else {
        dispatch.generic_category
    };
    if cached != 0 {
        return cached;
    }
    let (category, _) = build_libcpp_object(env, regs, ERROR_CATEGORY_VTABLE, 16, 0);
    let name = guest_strdup(if system { "system" } else { "generic" });
    unsafe { guest_write_u64(category + 8, name) };
    let dispatch = &mut crate::state(env).dispatch;
    if system {
        dispatch.system_category = category;
    } else {
        dispatch.generic_category = category;
    }
    category
}

fn s_system_category(env: &mut Environment, regs: &mut Regs) {
    regs.x[0] = libcpp_error_category(env, regs, true);
}

fn s_generic_category(env: &mut Environment, regs: &mut Regs) {
    regs.x[0] = libcpp_error_category(env, regs, false);
}

fn s_error_category_name(_env: &mut Environment, regs: &mut Regs) {
    regs.x[0] = unsafe { guest_read_u64(regs.x[0] + 8) };
}

fn s_error_category_message(_env: &mut Environment, regs: &mut Regs) {
    let message = crate::libc::darwin_strerror(regs.x[1] as i32);
    unsafe { libcpp_string_construct(regs.x[8], message.as_bytes(), 0) };
}

fn s_error_code_message(env: &mut Environment, regs: &mut Regs) {
    // error_code contains a signed int followed by its error_category pointer.
    let value = unsafe { guest_read_u32(regs.x[0]) };
    let category = unsafe { guest_read_u64(regs.x[0] + 8) };
    if category == 0 {
        env.stop_with_report("libc++ error_code has no error category", regs);
    }
    let method = unsafe { guest_read_u64(guest_read_u64(category) + 24) };
    let mut args = *regs;
    args.x[0] = category;
    args.x[1] = value.into();
    if let Err(err) = abi::call_guest_function(env, method, &mut args, &[], 0) {
        env.stop_with_report(
            &format!("libc++ error_category::message failed: {err}"),
            regs,
        );
    }
}

fn error_condition_category(env: &mut Environment, regs: &mut Regs) -> GuestUSize {
    const DARWIN_ELAST: i32 = 107;
    let category = regs.x[0];
    if category == crate::state(env).dispatch.system_category && regs.x[1] as i32 <= DARWIN_ELAST {
        return libcpp_error_category(env, regs, false);
    }
    category
}

fn s_default_error_condition(env: &mut Environment, regs: &mut Regs) {
    let category = error_condition_category(env, regs);
    // AArch64 returns the 16-byte error_condition in x0 and x1.
    regs.x[0] = regs.x[1] as u32 as u64;
    regs.x[1] = category;
}

fn s_error_category_eq_condition(env: &mut Environment, regs: &mut Regs) {
    let category = error_condition_category(env, regs);
    let condition = regs.x[2];
    let equal = unsafe {
        guest_read_u32(condition) == regs.x[1] as u32 && guest_read_u64(condition + 8) == category
    };
    regs.set_ret_int(equal as u64);
}

fn s_error_category_eq_code(_env: &mut Environment, regs: &mut Regs) {
    let code = regs.x[1];
    let equal = unsafe {
        guest_read_u32(code) == regs.x[2] as u32 && guest_read_u64(code + 8) == regs.x[0]
    };
    regs.set_ret_int(equal as u64);
}

fn s_libcpp_use_facet(env: &mut Environment, regs: &mut Regs) {
    let id = regs.x[1];
    let Some(kind) = char_facet(env, id) else {
        // Unknown classic-library `locale::facet` subclass (collate, time_get,
        // messages, wide-character facets, ...). Return a benign empty facet
        // instead of stopping so titles can keep running; the log names the
        // `id` symbol for follow-up work.
        let name = env
            .hle_variables
            .iter()
            .find(|(_, &addr)| addr == id)
            .map_or_else(|| format!("{id:#x}"), |(name, _)| name.clone());
        i2d64_log::log_warn!(
            "libc++ locale::use_facet requested unimplemented facet {name}; returning an empty facet"
        );
        if crate::state(env).dispatch.fallback_facet != 0 {
            regs.set_ret_int(crate::state(env).dispatch.fallback_facet);
            return;
        }
        let (facet, _) = build_libcpp_object(env, regs, FALLBACK_VTABLE, 16, 0);
        crate::state(env).dispatch.fallback_facet = facet;
        regs.set_ret_int(facet);
        return;
    };

    let dispatch = &crate::state(env).dispatch;
    let (current, vtable_symbols, object_size, table_size) = match kind {
        CharFacet::Codecvt => (dispatch.identity_codecvt, CODECVT_VTABLE, 16, 0),
        CharFacet::CType => (dispatch.ascii_ctype, CTYPE_VTABLE, 32, 256 * 4),
        CharFacet::NumPut => (dispatch.num_put, NUMPUT_VTABLE, 16, 0),
        CharFacet::NumGet => (dispatch.num_get, NUMGET_VTABLE, 16, 0),
        CharFacet::Numpunct => (dispatch.numpunct, NUMPUNCT_VTABLE, 16, 0),
        CharFacet::Collate => (dispatch.collate, COLLATE_VTABLE, 16, 0),
    };
    if current != 0 {
        regs.set_ret_int(current);
        return;
    }

    let (facet, table) = build_libcpp_object(env, regs, vtable_symbols, object_size, table_size);
    if let CharFacet::CType = kind {
        unsafe {
            guest_write_u64(facet + 16, table);
            for byte in 0..=255u8 {
                guest_write_u32(
                    table + u64::from(byte) * 4,
                    crate::libc::darwin_ctype_flags(byte),
                );
            }
        }
    }
    let dispatch = &mut crate::state(env).dispatch;
    match kind {
        CharFacet::Codecvt => dispatch.identity_codecvt = facet,
        CharFacet::CType => dispatch.ascii_ctype = facet,
        CharFacet::NumPut => dispatch.num_put = facet,
        CharFacet::NumGet => dispatch.num_get = facet,
        CharFacet::Numpunct => dispatch.numpunct = facet,
        CharFacet::Collate => dispatch.collate = facet,
    }
    regs.set_ret_int(facet);
}

fn ctype_case_range(regs: &mut Regs, convert: fn(&u8) -> u8) {
    let low = regs.x[1];
    let high = regs.x[2];
    for address in low..high {
        let item = address as *mut u8;
        unsafe { item.write(convert(&item.read())) };
    }
    regs.set_ret_int(high);
}

fn ctype_copy_range(regs: &mut Regs, output: u64) {
    let low = regs.x[1];
    let high = regs.x[2];
    if high > low {
        unsafe { std::ptr::copy(low as *const u8, output as *mut u8, (high - low) as usize) };
    }
    regs.set_ret_int(high);
}

fn s_codecvt_noconv(_env: &mut Environment, regs: &mut Regs) {
    unsafe {
        guest_write_u64(regs.x[4], regs.x[2]);
        guest_write_u64(regs.x[7], regs.x[5]);
    }
    regs.set_ret_i32(3); // std::codecvt_base::noconv
}

fn s_codecvt_unshift(_env: &mut Environment, regs: &mut Regs) {
    unsafe { guest_write_u64(regs.x[4], regs.x[2]) };
    regs.set_ret_i32(3);
}

fn s_codecvt_length(_env: &mut Environment, regs: &mut Regs) {
    let available = regs.x[3].saturating_sub(regs.x[2]);
    regs.set_ret_i32(available.min(regs.x[4]).min(i32::MAX as u64) as i32);
}

// ---------------------------------------------------------------------------
// libc++ numeric facets: `num_put` / `num_get` / `numpunct<char>`
// ---------------------------------------------------------------------------
// `ios_base::fmtflags` bits (libc++ / libstdc++ layout).
const FMT_BOOLALPHA: u32 = 0x0001;
const FMT_FIXED: u32 = 0x0004;
const FMT_HEX: u32 = 0x0008;
const FMT_INTERNAL: u32 = 0x0010;
const FMT_LEFT: u32 = 0x0020;
const FMT_OCT: u32 = 0x0040;
const FMT_RIGHT: u32 = 0x0080;
const FMT_SCIENTIFIC: u32 = 0x0100;
const FMT_SHOWBASE: u32 = 0x0200;
const FMT_SHOWPOINT: u32 = 0x0400;
const FMT_SHOWPOS: u32 = 0x0800;
const FMT_UPPERCASE: u32 = 0x4000;
// ios_base layout extras (precision/width sit between fmtflags and state).
const IOS_PRECISION: u64 = 16;
const IOS_WIDTH: u64 = 24;
// ios_base::iostate bits (badbit=1, eofbit=2, failbit=4).
const IOS_EOFBIT: u32 = 2;

fn fp128_to_f64(bits: u128) -> f64 {
    let sign = (bits >> 127) & 1;
    let exp = ((bits >> 112) & 0x7fff) as i64;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0x7fff {
        return if frac != 0 {
            f64::NAN
        } else if sign == 1 {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let magnitude = if exp == 0 {
        (frac as f64) * 2f64.powi(-16382 - 112)
    } else {
        (1.0 + (frac as f64) / 2f64.powi(112)) * 2f64.powi((exp - 16383) as i32)
    };
    if sign == 1 {
        -magnitude
    } else {
        magnitude
    }
}

fn f64_to_fp128(v: f64) -> u128 {
    let bits = v.to_bits();
    let sign = u128::from(bits >> 63);
    let exp = u128::from((bits >> 52) & 0x7ff);
    let frac = u128::from(bits & 0x000f_ffff_ffff_ffff);
    if exp == 0x7ff {
        return (sign << 127) | (0x7fffu128 << 112) | if frac != 0 { 1u128 << 111 } else { 0 };
    }
    if exp == 0 {
        // Denormal `double` inputs do not occur in parsed numbers; signed
        // zero is the closest representable answer.
        return sign << 127;
    }
    (sign << 127) | ((exp + (16383 - 1023)) << 112) | (frac << 60)
}

fn num_text_signed(v: i64, flags: u32) -> String {
    if flags & (FMT_HEX | FMT_OCT) != 0 {
        // C-style unsigned conversion of the value for hex/octal output.
        return num_text_unsigned(v as u64, flags);
    }
    let mut out = String::new();
    if v < 0 {
        out.push('-');
    } else if flags & FMT_SHOWPOS != 0 {
        out.push('+');
    }
    out.push_str(&v.unsigned_abs().to_string());
    out
}

fn num_text_unsigned(v: u64, flags: u32) -> String {
    let upper = flags & FMT_UPPERCASE != 0;
    let (digits, prefix) = if flags & FMT_HEX != 0 {
        let d = format!("{v:x}");
        (
            if upper { d.to_ascii_uppercase() } else { d },
            if flags & FMT_SHOWBASE != 0 {
                if upper {
                    "0X"
                } else {
                    "0x"
                }
            } else {
                ""
            },
        )
    } else if flags & FMT_OCT != 0 {
        let d = format!("{v:o}");
        // Octal zero is written as plain "0" even with showbase.
        if d == "0" {
            return "0".to_string();
        }
        (d, if flags & FMT_SHOWBASE != 0 { "0" } else { "" })
    } else {
        (format!("{v}"), "")
    };
    format!("{prefix}{digits}")
}

fn num_text_bool(v: bool, flags: u32) -> String {
    if flags & FMT_BOOLALPHA != 0 {
        return match (v, flags & FMT_UPPERCASE != 0) {
            (true, false) => "true".to_string(),
            (true, true) => "TRUE".to_string(),
            (false, false) => "false".to_string(),
            (false, true) => "FALSE".to_string(),
        };
    }
    num_text_unsigned(u64::from(v), flags)
}

fn trim_float_zeros(text: &str, flags: u32) -> String {
    if flags & FMT_SHOWPOINT != 0 || !text.contains('.') {
        return text.to_string();
    }
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn num_text_float(v: f64, flags: u32, precision: u64) -> String {
    let upper = flags & FMT_UPPERCASE != 0;
    let mut out = String::new();
    if v.is_nan() {
        return if upper { "NAN" } else { "nan" }.to_string();
    }
    if v.is_infinite() {
        if v.is_sign_negative() {
            out.push('-');
        } else if flags & FMT_SHOWPOS != 0 {
            out.push('+');
        }
        out.push_str(if upper { "INF" } else { "inf" });
        return out;
    }
    if v.is_sign_negative() {
        out.push('-');
    } else if flags & FMT_SHOWPOS != 0 {
        out.push('+');
    }
    let a = v.abs();
    let prec = (precision as usize).min(60);
    let body = if flags & FMT_FIXED != 0 {
        format!("{a:.prec$}")
    } else if flags & FMT_SCIENTIFIC != 0 {
        format!("{a:.prec$e}")
    } else {
        // Default floatfield: `precision` significant digits, trailing
        // zeros trimmed, exponential outside [-4, precision).
        if a == 0.0 {
            trim_float_zeros(&format!("{a:.prec$}"), flags)
        } else {
            let exp = a.log10().floor() as i32;
            if exp < -4 || exp >= prec as i32 {
                let frac = prec.saturating_sub(1);
                format!("{a:.frac$e}")
            } else {
                let frac = (prec as i32 - 1 - exp).max(0) as usize;
                trim_float_zeros(&format!("{a:.frac$}"), flags)
            }
        }
    };
    out.push_str(&if upper { body.replace('e', "E") } else { body });
    out
}

fn num_put_finish(env: &mut Environment, regs: &mut Regs, body: &str) {
    let buffer = regs.x[1];
    let ios = regs.x[3];
    let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
    let width = unsafe { guest_read_u64(ios + IOS_WIDTH) };
    let fill = regs.x[4] as u8;
    let text = {
        let len = body.len() as u64;
        if width <= len {
            body.to_string()
        } else {
            let pad: String = std::iter::repeat_n(fill as char, (width - len) as usize)
                .collect();
            let adjust = flags & (FMT_INTERNAL | FMT_LEFT | FMT_RIGHT);
            if adjust == FMT_LEFT {
                format!("{body}{pad}")
            } else if adjust == FMT_INTERNAL {
                let mut split = usize::from(matches!(
                    body.as_bytes().first().copied(),
                    Some(b'+' | b'-')
                ));
                let rest = &body[split..];
                if rest.starts_with("0x") || rest.starts_with("0X") {
                    split += 2;
                }
                format!("{}{}{}", &body[..split], pad, &body[split..])
            } else {
                format!("{pad}{body}")
            }
        }
    };
    // std resets width to zero after every formatted insertion.
    unsafe { guest_write_u64(ios + IOS_WIDTH, 0) };
    if buffer != 0 && !text.is_empty() {
        put_bytes(env, regs, buffer, text.as_bytes());
    }
    regs.x[0] = buffer;
    regs.x[1] = u64::from(buffer == 0); // ostreambuf_iterator failed flag
}

fn put_bytes(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize, bytes: &[u8]) {
    let mut count = 0usize;
    while count < bytes.len() {
        let current = unsafe { guest_read_u64(buffer + 48) }; // pptr()
        let end = unsafe { guest_read_u64(buffer + 56) }; // epptr()
        let space = end
            .saturating_sub(current)
            .min((bytes.len() - count) as u64);
        if space != 0 {
            unsafe {
                std::ptr::copy(
                    bytes.as_ptr().add(count),
                    current as *mut u8,
                    space as usize,
                );
                guest_write_u64(buffer + 48, current + space);
            }
            count += space as usize;
        } else if call_streambuf(env, regs, buffer, 13, bytes[count].into()) < 0 {
            // overflow
            break;
        } else {
            count += 1;
        }
    }
}

fn s_num_put_bool(env: &mut Environment, regs: &mut Regs) {
    let flags = unsafe { guest_read_u32(regs.x[3] + IOS_FMTFLAGS) };
    let text = num_text_bool(regs.arg_int(5) != 0, flags);
    num_put_finish(env, regs, &text);
}

fn s_num_put_i64(env: &mut Environment, regs: &mut Regs) {
    let flags = unsafe { guest_read_u32(regs.x[3] + IOS_FMTFLAGS) };
    let text = num_text_signed(regs.arg_i64(5), flags);
    num_put_finish(env, regs, &text);
}

fn s_num_put_u64(env: &mut Environment, regs: &mut Regs) {
    let flags = unsafe { guest_read_u32(regs.x[3] + IOS_FMTFLAGS) };
    let text = num_text_unsigned(regs.x[5], flags);
    num_put_finish(env, regs, &text);
}

fn s_num_put_f64(env: &mut Environment, regs: &mut Regs) {
    let ios = regs.x[3];
    let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
    let precision = unsafe { guest_read_u64(ios + IOS_PRECISION) };
    let text = num_text_float(regs.arg_f64(0), flags, precision);
    num_put_finish(env, regs, &text);
}

fn s_num_put_f128(env: &mut Environment, regs: &mut Regs) {
    let ios = regs.x[3];
    let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
    let precision = unsafe { guest_read_u64(ios + IOS_PRECISION) };
    let bits = u128::from(regs.v[0][0]) | (u128::from(regs.v[0][1]) << 64);
    let text = num_text_float(fp128_to_f64(bits), flags, precision);
    num_put_finish(env, regs, &text);
}

fn s_num_put_ptr(env: &mut Environment, regs: &mut Regs) {
    let text = format!("{:#x}", regs.x[5]);
    num_put_finish(env, regs, &text);
}

// --- num_get ---------------------------------------------------------------

fn get_peek(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize) -> i32 {
    let current = unsafe { guest_read_u64(buffer + STREAM_CURRENT) };
    let end = unsafe { guest_read_u64(buffer + STREAM_END) };
    if current < end {
        i32::from(unsafe { *(current as *const u8) })
    } else {
        call_streambuf(env, regs, buffer, 9, 0) // underflow: refill the get area
    }
}

fn get_advance(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize) {
    let current = unsafe { guest_read_u64(buffer + STREAM_CURRENT) };
    let end = unsafe { guest_read_u64(buffer + STREAM_END) };
    if current < end {
        unsafe { guest_write_u64(buffer + STREAM_CURRENT, current + 1) };
    } else {
        call_streambuf(env, regs, buffer, 10, 0); // uflow: consume refilled char
    }
}

fn num_get_skip_ws(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize) -> i32 {
    loop {
        let ch = get_peek(env, regs, buffer);
        if matches!(ch, 9..=13 | 32) {
            get_advance(env, regs, buffer);
        } else {
            return ch;
        }
    }
}

/// Collect an integer token: optional sign, optional `0x` prefix in
/// hexadecimal mode, then radix digits. The terminator character is left
/// in the stream. Returns (text, hit_eof); text is empty when invalid.
fn collect_int(
    env: &mut Environment,
    regs: &mut Regs,
    buffer: GuestUSize,
    radix: u32,
) -> (String, bool) {
    let mut text = String::new();
    let mut eof = false;
    let mut seen_digit = false;
    let mut ch = num_get_skip_ws(env, regs, buffer);
    if ch < 0 {
        return (text, true);
    }
    if ch == i32::from(b'+') || ch == i32::from(b'-') {
        text.push(ch as u8 as char);
        get_advance(env, regs, buffer);
        ch = get_peek(env, regs, buffer);
    }
    loop {
        if ch < 0 {
            eof = true;
            break;
        }
        let c = ch as u8 as char;
        if c.is_digit(radix) {
            text.push(c);
            seen_digit = true;
        } else if radix == 16
            && matches!(text.as_str(), "0" | "+0" | "-0")
            && matches!(c, 'x' | 'X')
        {
            text.push(c);
            seen_digit = false;
        } else {
            break;
        }
        get_advance(env, regs, buffer);
        ch = get_peek(env, regs, buffer);
    }
    if !seen_digit {
        text.clear();
    }
    (text, eof)
}

/// Collect a floating-point token: [sign] digits [. digits] [e [sign] digits].
fn collect_float(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize) -> (String, bool) {
    let mut text = String::new();
    let mut eof = false;
    let mut seen_digit = false;
    let mut state = 0; // 0: int part, 1: frac part, 2: exp sign, 3: exp digits
    let mut ch = num_get_skip_ws(env, regs, buffer);
    if ch < 0 {
        return (text, true);
    }
    if ch == i32::from(b'+') || ch == i32::from(b'-') {
        text.push(ch as u8 as char);
        get_advance(env, regs, buffer);
        ch = get_peek(env, regs, buffer);
    }
    loop {
        if ch < 0 {
            eof = true;
            break;
        }
        let c = ch as u8 as char;
        let consumed = match state {
            0 if c.is_ascii_digit() => true,
            0 if c == '.' => {
                state = 1;
                true
            }
            0 | 1 if matches!(c, 'e' | 'E') && seen_digit => {
                state = 2;
                true
            }
            1 if c.is_ascii_digit() => true,
            2 if matches!(c, '+' | '-') => {
                state = 3;
                true
            }
            2 | 3 if c.is_ascii_digit() => {
                state = 3;
                true
            }
            _ => false,
        };
        if !consumed {
            break;
        }
        text.push(c);
        if c.is_ascii_digit() {
            seen_digit = true;
        }
        get_advance(env, regs, buffer);
        ch = get_peek(env, regs, buffer);
    }
    if !seen_digit {
        text.clear();
    }
    (text, eof)
}

fn collect_alpha(env: &mut Environment, regs: &mut Regs, buffer: GuestUSize) -> (String, bool) {
    let mut text = String::new();
    let mut eof = false;
    let mut ch = num_get_skip_ws(env, regs, buffer);
    if ch < 0 {
        return (text, true);
    }
    loop {
        if ch < 0 {
            eof = true;
            break;
        }
        let c = ch as u8 as char;
        if c.is_ascii_alphabetic() {
            text.push(c);
        } else {
            break;
        }
        get_advance(env, regs, buffer);
        ch = get_peek(env, regs, buffer);
    }
    (text, eof)
}

/// Parse a collected integer token into its bit pattern. Handles the sign
/// for every radix; hexadecimal accepts an optional `0x` prefix.
fn parse_int(text: &str, radix: u32) -> Option<u64> {
    let (neg, rest) = if let Some(r) = text.strip_prefix('-') {
        (true, r)
    } else {
        (false, text.strip_prefix('+').unwrap_or(text))
    };
    let rest = if radix == 16 {
        rest.strip_prefix("0x")
            .or_else(|| rest.strip_prefix("0X"))
            .unwrap_or(rest)
    } else {
        rest
    };
    if rest.is_empty() {
        return None;
    }
    let mag = u64::from_str_radix(rest, radix).ok()?;
    Some(if neg { mag.wrapping_neg() } else { mag })
}

fn parse_float(text: &str) -> Option<f64> {
    if text.is_empty() {
        return None;
    }
    if let Ok(v) = text.parse::<f64>() {
        return Some(v);
    }
    // Rust rejects "1.e5"; std accepts it. Insert the missing fraction digit.
    if let Ok(fixed) = text
        .replace(".e", ".0e")
        .replace(".E", ".0E")
        .parse::<f64>()
    {
        return Some(fixed);
    }
    None
}

/// Shared num_get epilogue: record `iostate` and return the advanced
/// input iterator `{sbuf, failed}`.
fn num_get_finish(regs: &mut Regs, ok: bool, eof: bool, err_cell: GuestUSize) {
    let buffer = regs.x[1];
    let err = if ok {
        if eof {
            IOS_EOFBIT
        } else {
            0
        }
    } else {
        IOS_FAIL | if eof { IOS_EOFBIT } else { 0 }
    };
    unsafe { guest_write_u32(err_cell, err) };
    regs.x[0] = buffer;
    regs.x[1] = u64::from(eof); // istreambuf_iterator exhausted flag
}

fn s_num_get_bool(env: &mut Environment, regs: &mut Regs) {
    let (buffer, ios, err_cell, dst) = (regs.x[1], regs.x[5], regs.x[6], regs.x[7]);
    let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
    let (value, eof) = if flags & FMT_BOOLALPHA != 0 {
        let (text, eof) = collect_alpha(env, regs, buffer);
        if text.eq_ignore_ascii_case("true") {
            (Some(true), eof)
        } else if text.eq_ignore_ascii_case("false") {
            (Some(false), eof)
        } else {
            (None, eof)
        }
    } else {
        let radix = if flags & FMT_HEX != 0 {
            16
        } else if flags & FMT_OCT != 0 {
            8
        } else {
            10
        };
        let (text, eof) = collect_int(env, regs, buffer, radix);
        (parse_int(&text, radix).map(|v| v != 0), eof)
    };
    if let Some(v) = value {
        unsafe { (dst as *mut u8).write(u8::from(v)) };
    }
    num_get_finish(regs, value.is_some(), eof, err_cell);
}

macro_rules! num_get_int_stubs {
    ($name:ident, $write:expr, $max:expr) => {
        fn $name(env: &mut Environment, regs: &mut Regs) {
            let (buffer, ios, err_cell, dst) = (regs.x[1], regs.x[5], regs.x[6], regs.x[7]);
            let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
            let radix = if flags & FMT_HEX != 0 {
                16
            } else if flags & FMT_OCT != 0 {
                8
            } else {
                10
            };
            let (text, eof) = collect_int(env, regs, buffer, radix);
            let value = parse_int(&text, radix).map(|v| v.min($max));
            if let Some(v) = value {
                $write(dst, v);
            }
            num_get_finish(regs, value.is_some(), eof, err_cell);
        }
    };
}

num_get_int_stubs!(
    s_num_get_i64,
    |dst, v| unsafe { guest_write_u64(dst, v) },
    u64::MAX
);
num_get_int_stubs!(
    s_num_get_u64,
    |dst, v| unsafe { guest_write_u64(dst, v) },
    u64::MAX
);
num_get_int_stubs!(
    s_num_get_u32,
    |dst, v| unsafe { guest_write_u32(dst, v as u32) },
    u64::from(u32::MAX)
);
num_get_int_stubs!(
    s_num_get_u16,
    |dst, v| unsafe { (dst as *mut u16).write(v as u16) },
    u64::from(u16::MAX)
);

macro_rules! num_get_float_stubs {
    ($name:ident, $store:expr) => {
        fn $name(env: &mut Environment, regs: &mut Regs) {
            let (buffer, _ios, err_cell, dst) = (regs.x[1], regs.x[5], regs.x[6], regs.x[7]);
            let (text, eof) = collect_float(env, regs, buffer);
            let value = parse_float(&text);
            if let Some(v) = value {
                $store(dst, v);
            }
            num_get_finish(regs, value.is_some(), eof, err_cell);
        }
    };
}

num_get_float_stubs!(s_num_get_f64, |dst, v: f64| unsafe {
    guest_write_u64(dst, v.to_bits())
});
num_get_float_stubs!(s_num_get_f32, |dst, v: f64| unsafe {
    guest_write_u32(dst, (v as f32).to_bits())
});

fn s_num_get_f128(env: &mut Environment, regs: &mut Regs) {
    let (buffer, _ios, err_cell, dst) = (regs.x[1], regs.x[5], regs.x[6], regs.x[7]);
    let (text, eof) = collect_float(env, regs, buffer);
    let value = parse_float(&text);
    if let Some(v) = value {
        let bits = f64_to_fp128(v);
        unsafe {
            guest_write_u64(dst, bits as u64);
            guest_write_u64(dst + 8, (bits >> 64) as u64);
        }
    }
    num_get_finish(regs, value.is_some(), eof, err_cell);
}

fn s_num_get_ptr(env: &mut Environment, regs: &mut Regs) {
    let (buffer, ios, err_cell, dst) = (regs.x[1], regs.x[5], regs.x[6], regs.x[7]);
    let flags = unsafe { guest_read_u32(ios + IOS_FMTFLAGS) };
    let radix = if flags & FMT_OCT != 0 { 8 } else { 16 };
    let (text, eof) = collect_int(env, regs, buffer, radix);
    let value = parse_int(&text, radix);
    if let Some(v) = value {
        unsafe { guest_write_u64(dst, v) };
    }
    num_get_finish(regs, value.is_some(), eof, err_cell);
}

// --- numpunct<char> --------------------------------------------------------

fn sret_string(regs: &mut Regs, text: &str) {
    let sret = regs.x[8];
    let dst = if sret >= 0x10000 {
        sret
    } else {
        guest_malloc(24).to_bits()
    };
    unsafe {
        // sret storage starts uninitialized; normalize before rewriting.
        crate::guest_zero(dst, 24);
        libcpp_string_construct(dst, text.as_bytes(), 0);
    }
    regs.set_ret_int(dst);
}

fn s_numpunct_dot(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(u64::from(b'.'));
}

fn s_numpunct_comma(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(u64::from(b','));
}

fn s_numpunct_grouping(_env: &mut Environment, regs: &mut Regs) {
    sret_string(regs, "");
}

fn s_numpunct_true(_env: &mut Environment, regs: &mut Regs) {
    sret_string(regs, "true");
}

fn s_numpunct_false(_env: &mut Environment, regs: &mut Regs) {
    sret_string(regs, "false");
}

/// `collate<char>::do_compare` — C-locale lexicographic compare of
/// [lo1,hi1) against [lo2,hi2): -1, 0 or 1.
fn s_facet_collate_compare(_env: &mut Environment, regs: &mut Regs) {
    let (lo1, hi1, lo2, hi2) = (regs.x[1], regs.x[2], regs.x[3], regs.x[4]);
    let a: Vec<u8> = if hi1 > lo1 && hi1 - lo1 <= 1 << 20 {
        unsafe { crate::guest_read(lo1, (hi1 - lo1) as usize) }
    } else {
        Vec::new()
    };
    let b: Vec<u8> = if hi2 > lo2 && hi2 - lo2 <= 1 << 20 {
        unsafe { crate::guest_read(lo2, (hi2 - lo2) as usize) }
    } else {
        Vec::new()
    };
    let v = a.cmp(&b);
    regs.set_ret_int(match v {
        std::cmp::Ordering::Less => (-1i64) as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    });
}

/// `collate<char>::do_transform` — identity transform for the C locale;
/// returns the range as a `std::string` through `x8` sret.
fn s_facet_collate_transform(_env: &mut Environment, regs: &mut Regs) {
    let (lo, hi) = (regs.x[1], regs.x[2]);
    let s = if hi > lo && hi - lo <= 1 << 20 {
        let bytes: Vec<u8> = unsafe { crate::guest_read(lo, (hi - lo) as usize) };
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::new()
    };
    sret_string(regs, &s);
}

/// `collate<char>::do_hash` — FNV-1a over the range, returned as `long`.
fn s_facet_collate_hash(_env: &mut Environment, regs: &mut Regs) {
    let (lo, hi) = (regs.x[1], regs.x[2]);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    if hi > lo && hi - lo <= 1 << 24 {
        let bytes: Vec<u8> = unsafe { crate::guest_read(lo, (hi - lo) as usize) };
        for b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    regs.set_ret_int(h as i64 as u64);
}

/// Generic stub for unknown `locale::facet` virtuals: returns 0, marks a
/// returned stream iterator as exhausted, and gives an `x8` sret slot an
/// empty `std::string` instead of crashing.
fn s_facet_default(_env: &mut Environment, regs: &mut Regs) {
    if regs.x[8] >= 0x10000 {
        unsafe { crate::guest_zero(regs.x[8], 24) };
    }
    regs.x[0] = 0;
    regs.x[1] = 1;
}

// ARM64 libc++ ios_base and basic_streambuf<char> layout offsets.
const IOS_FMTFLAGS: u64 = 8;
const IOS_STATE: u64 = 32;
const IOS_EXCEPTIONS: u64 = 36;
const IOS_BUFFER: u64 = 40;
const IOS_LOCALE: u64 = 48;
const IOS_SKIPWS: u32 = 0x1000;
const IOS_BAD: u32 = 1;
const IOS_FAIL: u32 = 4;
const IOS_END_AND_FAIL: u32 = 2 | IOS_FAIL;
const STREAM_CURRENT: u64 = 24;
const STREAM_END: u64 = 32;

/// `basic_string::replace(pos, len, ...)` — splice bytes back in.
fn string_replace_impl(env: &mut Environment, regs: &mut Regs, replacement: Vec<u8>) {
    let this = regs.x[0];
    let (pos, len) = (regs.x[1] as usize, regs.x[2] as usize);
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    if pos <= bytes.len() {
        let end = (pos + len).min(bytes.len());
        bytes.splice(pos..end, replacement);
        unsafe { libcpp_string_write_bytes(this, &bytes, 0) };
    }
    let _ = env;
    regs.set_ret_int(this);
}

fn s_string_replace_mmstr(env: &mut Environment, regs: &mut Regs) {
    let rep = unsafe { libcpp_string_read_bytes(regs.x[3]) };
    string_replace_impl(env, regs, rep);
}

fn s_string_replace_mmstrmm(env: &mut Environment, regs: &mut Regs) {
    let all = unsafe { libcpp_string_read_bytes(regs.x[3]) };
    let (subpos, sublen) = (regs.x[4] as usize, regs.x[5] as usize);
    let end = (subpos + sublen).min(all.len());
    let rep = if subpos <= all.len() {
        all[subpos..end].to_vec()
    } else {
        Vec::new()
    };
    string_replace_impl(env, regs, rep);
}

fn s_string_replace_mmpkc(env: &mut Environment, regs: &mut Regs) {
    let rep = crate::guest_cstring(env, regs.x[3])
        .unwrap_or_default()
        .into_bytes();
    string_replace_impl(env, regs, rep);
}

fn s_string_replace_mmpkcm(env: &mut Environment, regs: &mut Regs) {
    let n = regs.x[4] as usize;
    let rep = crate::guest_cstring(env, regs.x[3])
        .unwrap_or_default()
        .into_bytes();
    string_replace_impl(env, regs, rep[..n.min(rep.len())].to_vec());
}

fn s_string_replace_mmmc(env: &mut Environment, regs: &mut Regs) {
    let (n, ch) = (regs.x[3] as usize, regs.x[4] as u8);
    string_replace_impl(env, regs, vec![ch; n]);
}

fn s_string_swap(env: &mut Environment, regs: &mut Regs) {
    let (a, b) = (regs.x[0], regs.x[1]);
    let va = unsafe { libcpp_string_read_bytes(a) };
    let vb = unsafe { libcpp_string_read_bytes(b) };
    unsafe {
        libcpp_string_write_bytes(a, &vb, 0);
        libcpp_string_write_bytes(b, &va, 0);
    }
    let _ = env;
}

fn s_string_assign_mc(env: &mut Environment, regs: &mut Regs) {
    let (this, n, ch) = (regs.x[0], regs.x[1] as usize, regs.x[2] as u8);
    unsafe { libcpp_string_write_bytes(this, &vec![ch; n], 0) };
    let _ = env;
    regs.set_ret_int(this);
}

fn s_string_resize_n(env: &mut Environment, regs: &mut Regs) {
    let this = regs.x[0];
    let n = regs.x[1] as usize;
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.resize(n, 0);
    unsafe { libcpp_string_write_bytes(this, &bytes, 0) };
    let _ = env;
    regs.set_ret_int(this);
}

// ---- std::string family: replace/swap, operator+/-=/comparisons,
//      to_string / stoi — including a mangled-name *family resolver*
//      (`family_resolve`) that maps whole classes of future manglings onto
//      these implementations instead of dead return-0 stubs.

/// What a parameter in a libc++ string-family mangling denotes.
#[derive(Clone, Copy, PartialEq)]
enum StrArgKind {
    Str,
    CStr,
    Char,
}

fn read_str_arg(env: &mut Environment, kind: StrArgKind, value: u64) -> Vec<u8> {
    match kind {
        StrArgKind::Str => unsafe { libcpp_string_read_bytes(value) },
        StrArgKind::CStr => crate::guest_cstring(env, value)
            .unwrap_or_default()
            .into_bytes(),
        StrArgKind::Char => vec![value as u8],
    }
}

fn s_string_plus_impl(env: &mut Environment, regs: &mut Regs, ka: StrArgKind, kb: StrArgKind) {
    let sret = regs.x[8];
    let mut bytes = read_str_arg(env, ka, regs.x[0]);
    bytes.extend_from_slice(&read_str_arg(env, kb, regs.x[1]));
    if sret >= 0x1000 {
        unsafe { libcpp_string_construct(sret, &bytes, 0) };
    }
    regs.set_ret_int(sret);
}

fn s_string_cmp_impl(
    env: &mut Environment,
    regs: &mut Regs,
    ka: StrArgKind,
    kb: StrArgKind,
    op: u8,
) {
    let a = read_str_arg(env, ka, regs.x[0]);
    let b = read_str_arg(env, kb, regs.x[1]);
    let ord = a.as_slice().cmp(b.as_slice());
    let v = match op {
        0 => ord.is_eq(), // eq
        1 => ord.is_ne(), // ne
        2 => ord.is_lt(), // lt
        3 => ord.is_le(), // le
        4 => ord.is_gt(), // gt
        _ => ord.is_ge(), // ge
    };
    regs.set_ret_int(v as u64);
}

fn s_string_plus_assign_impl(env: &mut Environment, regs: &mut Regs, kb: StrArgKind) {
    let this = regs.x[0];
    let mut bytes = unsafe { libcpp_string_read_bytes(this) };
    bytes.extend_from_slice(&read_str_arg(env, kb, regs.x[1]));
    unsafe { libcpp_string_write_bytes(this, &bytes, 0) };
    regs.set_ret_int(this);
}

macro_rules! plus_wrappers {
    ($($name:ident => $ka:expr, $kb:expr;)*) => {$(
        fn $name(env: &mut Environment, regs: &mut Regs) {
            s_string_plus_impl(env, regs, $ka, $kb);
        }
    )*};
}

plus_wrappers! {
    s_str_plus_ss => StrArgKind::Str, StrArgKind::Str;
    s_str_plus_sc => StrArgKind::Str, StrArgKind::CStr;
    s_str_plus_cs => StrArgKind::CStr, StrArgKind::Str;
    s_str_plus_sq => StrArgKind::Str, StrArgKind::Char;
    s_str_plus_qs => StrArgKind::Char, StrArgKind::Str;
}

macro_rules! cmp_wrap {
    ($($name:ident => $op:expr, $ka:expr, $kb:expr;)*) => {$(
        fn $name(env: &mut Environment, regs: &mut Regs) {
            s_string_cmp_impl(env, regs, $ka, $kb, $op);
        }
    )*};
}

cmp_wrap! {
    s_str_eq_ss => 0, StrArgKind::Str, StrArgKind::Str;
    s_str_eq_sc => 0, StrArgKind::Str, StrArgKind::CStr;
    s_str_eq_cs => 0, StrArgKind::CStr, StrArgKind::Str;
    s_str_eq_sq => 0, StrArgKind::Str, StrArgKind::Char;
    s_str_eq_qs => 0, StrArgKind::Char, StrArgKind::Str;
    s_str_ne_ss => 1, StrArgKind::Str, StrArgKind::Str;
    s_str_ne_sc => 1, StrArgKind::Str, StrArgKind::CStr;
    s_str_ne_cs => 1, StrArgKind::CStr, StrArgKind::Str;
    s_str_ne_sq => 1, StrArgKind::Str, StrArgKind::Char;
    s_str_ne_qs => 1, StrArgKind::Char, StrArgKind::Str;
    s_str_lt_ss => 2, StrArgKind::Str, StrArgKind::Str;
    s_str_lt_sc => 2, StrArgKind::Str, StrArgKind::CStr;
    s_str_lt_cs => 2, StrArgKind::CStr, StrArgKind::Str;
    s_str_lt_sq => 2, StrArgKind::Str, StrArgKind::Char;
    s_str_lt_qs => 2, StrArgKind::Char, StrArgKind::Str;
    s_str_le_ss => 3, StrArgKind::Str, StrArgKind::Str;
    s_str_le_sc => 3, StrArgKind::Str, StrArgKind::CStr;
    s_str_le_cs => 3, StrArgKind::CStr, StrArgKind::Str;
    s_str_le_sq => 3, StrArgKind::Str, StrArgKind::Char;
    s_str_le_qs => 3, StrArgKind::Char, StrArgKind::Str;
    s_str_gt_ss => 4, StrArgKind::Str, StrArgKind::Str;
    s_str_gt_sc => 4, StrArgKind::Str, StrArgKind::CStr;
    s_str_gt_cs => 4, StrArgKind::CStr, StrArgKind::Str;
    s_str_gt_sq => 4, StrArgKind::Str, StrArgKind::Char;
    s_str_gt_qs => 4, StrArgKind::Char, StrArgKind::Str;
    s_str_ge_ss => 5, StrArgKind::Str, StrArgKind::Str;
    s_str_ge_sc => 5, StrArgKind::Str, StrArgKind::CStr;
    s_str_ge_cs => 5, StrArgKind::CStr, StrArgKind::Str;
    s_str_ge_sq => 5, StrArgKind::Str, StrArgKind::Char;
    s_str_ge_qs => 5, StrArgKind::Char, StrArgKind::Str;
}

macro_rules! append_wrap {
    ($($name:ident => $kb:expr;)*) => {$(
        fn $name(env: &mut Environment, regs: &mut Regs) {
            s_string_plus_assign_impl(env, regs, $kb);
        }
    )*};
}

append_wrap! {
    s_str_plus_assign_s => StrArgKind::Str;
    s_str_plus_assign_c => StrArgKind::CStr;
    s_str_plus_assign_q => StrArgKind::Char;
}

fn pick_plus(kinds: &[StrArgKind]) -> Option<i2d64_core::abi::HostFn> {
    use StrArgKind::*;
    Some(match *kinds {
        [Str, Str] => s_str_plus_ss as i2d64_core::abi::HostFn,
        [Str, CStr] => s_str_plus_sc,
        [CStr, Str] => s_str_plus_cs,
        [Str, Char] => s_str_plus_sq,
        [Char, Str] => s_str_plus_qs,
        _ => return None,
    })
}

fn pick_cmp(op: usize, kinds: &[StrArgKind]) -> Option<i2d64_core::abi::HostFn> {
    use StrArgKind::*;
    Some(match (op, kinds) {
        (0, [Str, Str]) => s_str_eq_ss as i2d64_core::abi::HostFn,
        (0, [Str, CStr]) => s_str_eq_sc,
        (0, [CStr, Str]) => s_str_eq_cs,
        (0, [Str, Char]) => s_str_eq_sq,
        (0, [Char, Str]) => s_str_eq_qs,
        (1, [Str, Str]) => s_str_ne_ss,
        (1, [Str, CStr]) => s_str_ne_sc,
        (1, [CStr, Str]) => s_str_ne_cs,
        (1, [Str, Char]) => s_str_ne_sq,
        (1, [Char, Str]) => s_str_ne_qs,
        (2, [Str, Str]) => s_str_lt_ss,
        (2, [Str, CStr]) => s_str_lt_sc,
        (2, [CStr, Str]) => s_str_lt_cs,
        (2, [Str, Char]) => s_str_lt_sq,
        (2, [Char, Str]) => s_str_lt_qs,
        (3, [Str, Str]) => s_str_le_ss,
        (3, [Str, CStr]) => s_str_le_sc,
        (3, [CStr, Str]) => s_str_le_cs,
        (3, [Str, Char]) => s_str_le_sq,
        (3, [Char, Str]) => s_str_le_qs,
        (4, [Str, Str]) => s_str_gt_ss,
        (4, [Str, CStr]) => s_str_gt_sc,
        (4, [CStr, Str]) => s_str_gt_cs,
        (4, [Str, Char]) => s_str_gt_sq,
        (4, [Char, Str]) => s_str_gt_qs,
        (5, [Str, Str]) => s_str_ge_ss,
        (5, [Str, CStr]) => s_str_ge_sc,
        (5, [CStr, Str]) => s_str_ge_cs,
        (5, [Str, Char]) => s_str_ge_sq,
        (5, [Char, Str]) => s_str_ge_qs,
        _ => return None,
    })
}

/// Parse the parameter tail of a libc++ string-family mangling. Tolerates
/// stray template/nested-name `E` terminators left over from E-count
/// uncertainty at the family-prefix boundary.
fn parse_str_params(tail: &str) -> Option<Vec<StrArgKind>> {
    let b = tail.as_bytes();
    let mut i = 0usize;
    let mut kinds = Vec::new();
    while i < b.len() {
        match b[i] {
            b'E' | b'b' | b'i' => {
                i += 1; // stray close / return type
            }
            b'c' | b'a' | b'h' => {
                kinds.push(StrArgKind::Char);
                i += 1;
            }
            b'P' => {
                if i + 2 < b.len() && &b[i..i + 3] == b"PKc" {
                    kinds.push(StrArgKind::CStr);
                    i += 3;
                } else if i + 2 < b.len() && b[i + 1] == b'K' && b[i + 2] == b'S' {
                    kinds.push(StrArgKind::CStr);
                    i += 3;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i < b.len() && b[i] == b'_' {
                        i += 1;
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            b'R' | b'O' => {
                if i + 1 < b.len() && (b[i + 1] == b'K' || b[i + 1] == b'S') {
                    let mut j = i + 1;
                    if b[j] == b'K' {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'S' {
                        j += 1;
                        while j < b.len() && b[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j < b.len() && b[j] == b'_' {
                            kinds.push(StrArgKind::Str);
                            i = j + 1;
                        } else {
                            return None;
                        }
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            b'S' => {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j < b.len() && b[j] == b'_' {
                    kinds.push(StrArgKind::Str);
                    i = j + 1;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if kinds.is_empty() {
        None
    } else {
        Some(kinds)
    }
}

const STR_PLUS_PREFIX: &str =
    "ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EE";
const STR_PLE_PREFIX: &str = "ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEpLE";
const STR_CMP_PREFIXES: [(&str, usize); 6] = [
    ("ZNSt3__1eqIcNS_11char_traitsIcEENS_9allocatorIcEEE", 0),
    ("ZNSt3__1neIcNS_11char_traitsIcEENS_9allocatorIcEEE", 1),
    ("ZNSt3__1ltIcNS_11char_traitsIcEENS_9allocatorIcEEE", 2),
    ("ZNSt3__1leIcNS_11char_traitsIcEENS_9allocatorIcEEE", 3),
    ("ZNSt3__1gtIcNS_11char_traitsIcEENS_9allocatorIcEEE", 4),
    ("ZNSt3__1geIcNS_11char_traitsIcEENS_9allocatorIcEEE", 5),
];

// ---- to_string / stoi family -------------------------------------------

fn to_string_env(env: &mut Environment, regs: &mut Regs, text: String) {
    let sret = regs.x[8];
    if sret >= 0x1000 {
        unsafe { libcpp_string_construct(sret, text.as_bytes(), 0) };
    }
    let _ = env;
    regs.set_ret_int(sret);
}

macro_rules! to_string_wrap {
    ($($name:ident => $ty:ty;)*) => {$(
        fn $name(env: &mut Environment, regs: &mut Regs) {
            to_string_env(env, regs, (regs.x[0] as $ty).to_string());
        }
    )*};
}

to_string_wrap! {
    s_to_string_i => i32;
    s_to_string_l => i64;
    s_to_string_x => i64;
    s_to_string_j => u32;
    s_to_string_m => u64;
    s_to_string_y => u64;
    s_to_string_s => i16;
    s_to_string_t => u16;
    s_to_string_a => i8;
    s_to_string_h => u8;
}

fn s_to_string_f(env: &mut Environment, regs: &mut Regs) {
    to_string_env(env, regs, (f32::from_bits(regs.v[0][0] as u32)).to_string());
}

fn s_to_string_d(env: &mut Environment, regs: &mut Regs) {
    to_string_env(env, regs, f64::from_bits(regs.v[0][0]).to_string());
}

fn stoi_impl(env: &mut Environment, regs: &mut Regs, wide: u32, signed: bool, float: bool) {
    let obj = regs.x[0];
    let endptr = regs.x[1];
    let base = regs.x[2] as u32;
    let bytes = unsafe { libcpp_string_read_bytes(obj) };
    let text = String::from_utf8_lossy(&bytes);
    let t = text.trim_start();
    let (consumed, value_f, value_i, value_u) = parse_number(t, base, float);
    // *endptr points into the string's data buffer.
    let data = unsafe {
        let first = *(obj as *const u64);
        if first & 1 == 1 {
            *(obj as *const u64).add(2)
        } else {
            obj + 1
        }
    };
    if endptr >= 0x1000 {
        let skip = text.len() - t.len();
        unsafe { crate::guest_write_u64(endptr, data + (skip + consumed) as u64) };
    }
    if float {
        regs.set_ret_f64(value_f);
    } else if signed {
        regs.set_ret_int(match wide {
            8 => value_i as i8 as i64 as u64,
            4 => value_i as i32 as u64,
            2 => value_i as i16 as u64,
            _ => value_i as u64,
        });
    } else {
        regs.set_ret_int(match wide {
            8 => value_u as u8 as u64,
            4 => value_u as u32 as u64,
            2 => value_u as u16 as u64,
            _ => value_u,
        });
    }
    let _ = env;
}

/// Parse a leading number with C `strto*` semantics; returns (bytes used,
/// f64 value, i64 value, u64 value).
fn parse_number(input: &str, base: u32, float: bool) -> (usize, f64, i64, u64) {
    let b = input.as_bytes();
    let mut i = 0usize;
    while i < b.len() && (b[i] as char).is_whitespace() {
        i += 1;
    }
    let neg = if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        let n = b[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    if float {
        let mut j = i;
        while j < b.len()
            && (b[j].is_ascii_digit()
                || b[j] == b'.'
                || b[j] == b'e'
                || b[j] == b'E'
                || ((b[j] == b'+' || b[j] == b'-') && (b[j - 1] == b'e' || b[j - 1] == b'E')))
        {
            j += 1;
        }
        let v: f64 = input[i..j].parse().unwrap_or(0.0);
        let v = if neg { -v } else { v };
        return (j, v, v as i64, v as u64);
    }
    let radix = if base == 0 {
        if i + 1 < b.len() && b[i] == b'0' && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            i += 2;
            16
        } else if i < b.len() && b[i] == b'0' {
            8
        } else {
            10
        }
    } else {
        base as usize
    };
    let mut j = i;
    let mut acc: u64 = 0;
    while j < b.len() {
        let d = match b[j] {
            c @ b'0'..=b'9' => (c - b'0') as u64,
            c @ b'a'..=b'z' => (c - b'a') as u64 + 10,
            c @ b'A'..=b'Z' => (c - b'A') as u64 + 10,
            _ => break,
        };
        if d >= radix as u64 {
            break;
        }
        acc = acc.wrapping_mul(radix as u64).wrapping_add(d);
        j += 1;
    }
    if j == i {
        return (0, 0.0, 0, 0);
    }
    let signed = if neg {
        acc.wrapping_neg() as i64
    } else {
        acc as i64
    };
    (j, signed as f64, signed, acc)
}

macro_rules! stoi_wrap {
    ($($name:ident => $wide:expr, $signed:expr, $float:expr;)*) => {$(
        fn $name(env: &mut Environment, regs: &mut Regs) {
            stoi_impl(env, regs, $wide, $signed, $float);
        }
    )*};
}

stoi_wrap! {
    s_stoi => 4, true, false;
    s_stol => 8, true, false;
    s_stoll => 8, true, false;
    s_stoul => 4, false, false;
    s_stoull => 8, false, false;
    s_stos => 2, true, false;
    s_stof => 8, true, true;
    s_stod => 8, true, true;
    s_stold => 8, true, true;
}

const STR_STOI_PREFIXES: [(&str, i2d64_core::abi::HostFn); 9] = [
    ("ZNSt3__14stoiE", s_stoi as i2d64_core::abi::HostFn),
    ("ZNSt3__14stolE", s_stol),
    ("ZNSt3__15stollE", s_stoll),
    ("ZNSt3__15stoulE", s_stoul),
    ("ZNSt3__16stoullE", s_stoull),
    ("ZNSt3__14stosE", s_stos),
    ("ZNSt3__14stofE", s_stof),
    ("ZNSt3__14stodE", s_stod),
    ("ZNSt3__15stoldE", s_stold),
];

const STR_TO_STRING_PREFIX: &str = "ZNSt3__19to_stringE";

/// Family resolver: called by the loader before a symbol becomes a dead
/// return-0 stub. Maps whole classes of libc++ `std::string` manglings
/// (every operator+/-=/comparison overload, to_string, the stoi family)
/// onto real implementations — future games with slightly different
/// substitution indices resolve without any new registrations.
pub fn family_resolve(name: &str) -> Option<i2d64_core::abi::HostFn> {
    // Tolerate the report's double-underscore spelling too.
    let name = name.trim_start_matches('_');
    if let Some(rest) = name.strip_prefix(STR_PLUS_PREFIX) {
        let kinds = parse_str_params(rest)?;
        return pick_plus(&kinds);
    }
    if let Some(rest) = name.strip_prefix(STR_PLE_PREFIX) {
        let kinds = parse_str_params(rest)?;
        return Some(match kinds.as_slice() {
            [StrArgKind::Str] => s_str_plus_assign_s as i2d64_core::abi::HostFn,
            [StrArgKind::CStr] => s_str_plus_assign_c,
            [StrArgKind::Char] => s_str_plus_assign_q,
            _ => return None,
        });
    }
    for (prefix, op) in STR_CMP_PREFIXES {
        if let Some(rest) = name.strip_prefix(prefix) {
            let kinds = parse_str_params(rest)?;
            return pick_cmp(op, &kinds);
        }
    }
    for (prefix, handler) in STR_STOI_PREFIXES {
        if name.starts_with(prefix) {
            return Some(handler);
        }
    }
    if let Some(rest) = name.strip_prefix(STR_TO_STRING_PREFIX) {
        return Some(match rest.trim_end_matches('E') {
            "i" => s_to_string_i as i2d64_core::abi::HostFn,
            "l" => s_to_string_l,
            "x" => s_to_string_x,
            "j" => s_to_string_j,
            "m" => s_to_string_m,
            "y" => s_to_string_y,
            "s" => s_to_string_s,
            "t" => s_to_string_t,
            "a" => s_to_string_a,
            "h" => s_to_string_h,
            "f" => s_to_string_f,
            "d" => s_to_string_d,
            "e" => s_to_string_d,
            _ => return None,
        });
    }
    None
}

// ---- basic_ostream operators -------------------------------------------
//
// `basic_ostream` has no storage of its own: the virtual base `basic_ios`
// (holding the streambuf pointer at IOS_BUFFER) can sit at a varying offset
// inside the stream object. `ios_base::init` records every (ios, streambuf)
// pair it initialises; an operator resolves its streambuf by locating the
// recorded ios_base within [this, this+0x280). Formatted output honours
// dec/hex/oct, showbase/showpos/uppercase, precision and width, and writes
// through the streambuf put area (falling back to the overflow virtual).

const IOS_BOOLALPHA: u32 = 1;
const IOS_DEC: u32 = 2;
const IOS_FIXED: u32 = 4;
const IOS_HEX: u32 = 8;
const IOS_LEFT: u32 = 0x20;
const IOS_OCT: u32 = 0x40;
const IOS_SCIENTIFIC: u32 = 0x100;
const IOS_SHOWBASE: u32 = 0x200;
const IOS_SHOWPOS: u32 = 0x800;
const IOS_UPPERCASE: u32 = 0x4000;

fn ostream_resolve(env: &mut Environment, ostream: u64) -> (u64, u64) {
    let recorded: Vec<(u64, u64)> = crate::state(env).dispatch.stream_ios.clone();
    for &(ios, buffer) in recorded.iter().rev() {
        if ios >= ostream && ios < ostream.wrapping_add(0x280) {
            return (ios, buffer);
        }
    }
    // Fallback: scan the object for a plausible streambuf pointer.
    for off in (8..0x280).step_by(8) {
        let word = unsafe { guest_read_u64(ostream + off) };
        if (0x10000..0x8000_0000_0000).contains(&word) {
            let pptr = unsafe { guest_read_u64(word + 48) };
            let epptr = unsafe { guest_read_u64(word + 56) };
            if pptr <= epptr && (pptr > 0 || epptr == 0) {
                return (ostream.wrapping_add(off), word);
            }
        }
    }
    (0, 0)
}

fn ostream_write(env: &mut Environment, regs: &Regs, ostream: u64, text: &[u8]) {
    let (ios, buffer) = ostream_resolve(env, ostream);
    let (flags, width) = if ios != 0 {
        (unsafe { guest_read_u32(ios + IOS_FMTFLAGS) }, unsafe {
            guest_read_u64(ios + IOS_WIDTH)
        })
    } else {
        (0, 0)
    };
    let pad = width.saturating_sub(text.len() as u64);
    let left = flags & IOS_LEFT != 0;
    let emit = |env: &mut Environment, bytes: &[u8]| {
        for &b in bytes {
            if buffer == 0 {
                break;
            }
            let pptr = unsafe { guest_read_u64(buffer + 48) };
            let epptr = unsafe { guest_read_u64(buffer + 56) };
            if pptr != 0 && pptr < epptr {
                unsafe {
                    *(pptr as *mut u8) = b;
                    guest_write_u64(buffer + 48, pptr + 1);
                }
            } else {
                call_streambuf(env, regs, buffer, 13, b.into());
            }
        }
    };
    let spaces = [b' '; 8];
    let mut chunks = if left { 0 } else { pad };
    while chunks > 0 {
        let n = chunks.min(8) as usize;
        emit(env, &spaces[..n]);
        chunks -= n as u64;
    }
    emit(env, text);
    chunks = if left { pad } else { 0 };
    while chunks > 0 {
        let n = chunks.min(8) as usize;
        emit(env, &spaces[..n]);
        chunks -= n as u64;
    }
    if ios != 0 {
        unsafe { guest_write_u64(ios + IOS_WIDTH, 0) }; // width resets after use
    }
}

fn ostream_ios(env: &mut Environment, ostream: u64) -> u64 {
    ostream_resolve(env, ostream).0
}

fn ostream_fmt_int(env: &mut Environment, regs: &Regs, ostream: u64, value: i128, signed: bool) {
    let (ios, _) = ostream_resolve(env, ostream);
    let flags = if ios != 0 {
        unsafe { guest_read_u32(ios + IOS_FMTFLAGS) }
    } else {
        IOS_DEC
    };
    let text = fmt_int(value, signed, flags);
    ostream_write(env, regs, ostream, text.as_bytes());
}

fn fmt_int(value: i128, signed: bool, flags: u32) -> String {
    let negative = signed && value < 0;
    let magnitude = if negative {
        value.unsigned_abs()
    } else {
        value as u128
    };
    let (radix, prefix) = if flags & IOS_HEX != 0 {
        (
            16,
            if flags & IOS_SHOWBASE != 0 {
                if flags & IOS_UPPERCASE != 0 {
                    "0X"
                } else {
                    "0x"
                }
            } else {
                ""
            },
        )
    } else if flags & IOS_OCT != 0 {
        (8, if flags & IOS_SHOWBASE != 0 { "0" } else { "" })
    } else {
        (10, "")
    };
    let mut digits = match radix {
        16 => format!("{magnitude:x}"),
        8 => format!("{magnitude:o}"),
        _ => format!("{magnitude}"),
    };
    if flags & IOS_UPPERCASE != 0 {
        digits = digits.to_uppercase();
    }
    let sign = if negative {
        "-"
    } else if flags & IOS_SHOWPOS != 0 && signed {
        "+"
    } else {
        ""
    };
    format!("{sign}{prefix}{digits}")
}

fn fmt_float(value: f64, precision: u64, flags: u32) -> String {
    let p = precision.min(64) as usize;
    if flags & IOS_FIXED != 0 {
        return format!("{value:.p$}");
    }
    if flags & IOS_SCIENTIFIC != 0 {
        let mut s = format!("{value:.p$e}");
        if flags & IOS_UPPERCASE != 0 {
            s = s.to_uppercase();
        }
        return s;
    }
    // defaultfloat: %g semantics
    if value == 0.0 || !value.is_finite() {
        return format!("{value:p$}");
    }
    let exp = value.abs().log10().floor() as i32;
    if exp < -4 || exp >= p as i32 {
        let mut s = format!("{value:.p$e}");
        if flags & IOS_UPPERCASE != 0 {
            s = s.to_uppercase();
        }
        s
    } else {
        // %g fixed range: trim trailing zeros, keep one significant digit.
        let mut s = format!("{value:.p$}");
        if s.contains('.') {
            while s.ends_with('0') {
                s.pop();
            }
            if s.ends_with('.') {
                s.pop();
            }
        }
        s
    }
}

fn ostream_fmt_float(env: &mut Environment, regs: &Regs, ostream: u64, value: f64) {
    let (ios, _) = ostream_resolve(env, ostream);
    let (flags, precision) = if ios != 0 {
        (unsafe { guest_read_u32(ios + IOS_FMTFLAGS) }, unsafe {
            guest_read_u64(ios + IOS_PRECISION)
        })
    } else {
        (IOS_DEC, 6)
    };
    let text = fmt_float(value, precision, flags);
    ostream_write(env, regs, ostream, text.as_bytes());
}

macro_rules! ostream_int_ops {
    ($($name:ident => $as:ty, signed=$signed:expr;)*) => {
        $(
            // One generated op (ls_x) is not yet wired into a symbol
            // table; keep the set complete.
            #[allow(dead_code)]
            fn $name(env: &mut Environment, regs: &mut Regs) {
                let ostream = regs.x[0];
                ostream_fmt_int(env, regs, ostream, regs.x[1] as $as as i128, $signed);
                regs.set_ret_int(ostream);
            }
        )*
    };
}

ostream_int_ops! {
    s_libcpp_ostream_ls_a => i8, signed=true;
    s_libcpp_ostream_ls_h => u8, signed=false;
    s_libcpp_ostream_ls_s => i16, signed=true;
    s_libcpp_ostream_ls_t => u16, signed=false;
    s_libcpp_ostream_ls_i => i32, signed=true;
    s_libcpp_ostream_ls_j => u32, signed=false;
    s_libcpp_ostream_ls_l => i64, signed=true;
    s_libcpp_ostream_ls_m => u64, signed=false;
    s_libcpp_ostream_ls_x => i64, signed=true;
    s_libcpp_ostream_ls_y => u64, signed=false;
}

fn s_libcpp_ostream_ls_bool(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let (ios, _) = ostream_resolve(env, ostream);
    let flags = if ios != 0 {
        unsafe { guest_read_u32(ios + IOS_FMTFLAGS) }
    } else {
        0
    };
    let text: &[u8] = if flags & IOS_BOOLALPHA != 0 {
        if regs.x[1] != 0 {
            b"true"
        } else {
            b"false"
        }
    } else if regs.x[1] != 0 {
        b"1"
    } else {
        b"0"
    };
    ostream_write(env, regs, ostream, text);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_char(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let byte = [regs.x[1] as u8];
    ostream_write(env, regs, ostream, &byte);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_cstr(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let text = crate::guest_cstring(env, regs.x[1]).unwrap_or_default();
    ostream_write(env, regs, ostream, text.as_bytes());
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_string(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let bytes = unsafe { libcpp_string_read_bytes(regs.x[1]) };
    ostream_write(env, regs, ostream, &bytes);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_ptr(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let text = format!("0x{:x}", regs.x[1]);
    ostream_write(env, regs, ostream, text.as_bytes());
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_float(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let value = f32::from_bits(regs.v[0][0] as u32) as f64;
    ostream_fmt_float(env, regs, ostream, value);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_double(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let value = f64::from_bits(regs.v[0][0]);
    ostream_fmt_float(env, regs, ostream, value);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_manip(env: &mut Environment, regs: &mut Regs) {
    // ostream& operator<<(ostream& (*)(ostream&))
    let (ostream, manip) = (regs.x[0], regs.x[1]);
    if manip != 0 {
        let mut callback = Regs::new();
        callback.x[0] = ostream;
        let stack_top = env.threads.current_stack_top();
        if let Err(err) = abi::call_guest_function(env, manip, &mut callback, &[], stack_top) {
            env.stop_with_report(&format!("ostream manipulator failed: {err}"), regs);
        }
    }
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_ls_ios_manip(env: &mut Environment, regs: &mut Regs) {
    // ostream& operator<<(ostream& (*)(ios_base&))
    let (ostream, manip) = (regs.x[0], regs.x[1]);
    if manip != 0 {
        let ios = ostream_ios(env, ostream);
        let mut callback = Regs::new();
        callback.x[0] = if ios != 0 { ios } else { ostream };
        let stack_top = env.threads.current_stack_top();
        if let Err(err) = abi::call_guest_function(env, manip, &mut callback, &[], stack_top) {
            env.stop_with_report(&format!("ios_base manipulator failed: {err}"), regs);
        }
    }
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_put(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let byte = [regs.x[1] as u8];
    ostream_write(env, regs, ostream, &byte);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_write(env: &mut Environment, regs: &mut Regs) {
    let (ostream, src, len) = (
        regs.x[0],
        regs.x[1],
        regs.arg_i64(2).clamp(0, 1 << 20) as usize,
    );
    let bytes = unsafe { std::slice::from_raw_parts(src as *const u8, len) };
    ostream_write(env, regs, ostream, bytes);
    regs.set_ret_int(ostream);
}

fn s_libcpp_ostream_flush(env: &mut Environment, regs: &mut Regs) {
    let ostream = regs.x[0];
    let (_ios, buffer) = ostream_resolve(env, ostream);
    if buffer != 0 {
        call_streambuf(env, regs, buffer, 6, 0); // sync()
    }
    regs.set_ret_int(ostream);
}

fn s_ios_init(env: &mut Environment, regs: &mut Regs) {
    let (ios, buffer) = (regs.x[0], regs.x[1]);
    unsafe {
        guest_write_u32(ios + IOS_FMTFLAGS, IOS_SKIPWS | 2); // dec
        guest_write_u64(ios + 16, 6); // precision
        guest_write_u64(ios + 24, 0); // width
        guest_write_u32(ios + IOS_STATE, if buffer == 0 { IOS_BAD } else { 0 });
        guest_write_u32(ios + IOS_EXCEPTIONS, 0);
        guest_write_u64(ios + IOS_BUFFER, buffer);
        guest_write_u64(ios + IOS_LOCALE, 0); // default C locale
    }
    // Record the (ios_base, streambuf) pair so `basic_ostream` operators can
    // find the streambuf inside a stream object regardless of where the
    // virtual-base `basic_ios` subobject landed.
    let dispatch = &mut crate::state(env).dispatch;
    if dispatch.stream_ios.len() >= 1024 {
        dispatch.stream_ios.remove(0);
    }
    dispatch.stream_ios.push((ios, buffer));
}

fn clear_ios_state(env: &mut Environment, regs: &Regs, ios: u64, state: u32) {
    let buffer = unsafe { guest_read_u64(ios + IOS_BUFFER) };
    let state = if buffer == 0 { state | IOS_BAD } else { state };
    unsafe {
        guest_write_u32(ios + IOS_STATE, state);
        if guest_read_u32(ios + IOS_EXCEPTIONS) & state != 0 {
            env.stop_with_report(
                "libc++ ios_base state triggered an enabled stream exception",
                regs,
            );
        }
    }
}

fn s_ios_clear(env: &mut Environment, regs: &mut Regs) {
    clear_ios_state(env, regs, regs.x[0], regs.arg_u32(1));
}

fn s_ios_getloc(_env: &mut Environment, regs: &mut Regs) {
    // A nontrivial C++ locale is returned indirectly through x8.
    unsafe { guest_write_u64(regs.x[8], guest_read_u64(regs.x[0] + IOS_LOCALE)) };
}

fn s_streambuf_init(_env: &mut Environment, regs: &mut Regs) {
    // Default locale and the six get/put area pointers. The derived
    // streambuf constructor supplies the vptr.
    unsafe { crate::guest_zero(regs.x[0] + 8, 7 * 8) };
}

fn call_streambuf(env: &mut Environment, regs: &Regs, buffer: u64, slot: u64, arg: u64) -> i32 {
    let func = unsafe { guest_read_u64(guest_read_u64(buffer) + slot * 8) };
    let mut callback = Regs::new();
    callback.x[0] = buffer;
    callback.x[1] = arg;
    let stack_top = env.threads.current_stack_top();
    if let Err(err) = abi::call_guest_function(env, func, &mut callback, &[], stack_top) {
        env.stop_with_report(
            &format!("libc++ streambuf character read failed: {err}"),
            regs,
        );
    }
    callback.x[0] as i32
}

fn s_streambuf_uflow(env: &mut Environment, regs: &mut Regs) {
    let buffer = regs.x[0];
    if call_streambuf(env, regs, buffer, 9, 0) < 0 {
        regs.set_ret_i32(-1);
        return;
    }
    let current = unsafe { guest_read_u64(buffer + STREAM_CURRENT) };
    let end = unsafe { guest_read_u64(buffer + STREAM_END) };
    if current < end {
        let value = unsafe { *(current as *const u8) };
        unsafe { guest_write_u64(buffer + STREAM_CURRENT, current + 1) };
        regs.set_ret_i32(i32::from(value));
    } else {
        regs.set_ret_i32(-1);
    }
}

fn s_streambuf_xsgetn(env: &mut Environment, regs: &mut Regs) {
    let (buffer, output, limit) = (regs.x[0], regs.x[1], regs.arg_i64(2).max(0) as u64);
    let mut count = 0;
    while count < limit {
        let current = unsafe { guest_read_u64(buffer + STREAM_CURRENT) };
        let end = unsafe { guest_read_u64(buffer + STREAM_END) };
        let available = end.saturating_sub(current).min(limit - count);
        if available != 0 {
            unsafe {
                std::ptr::copy(
                    current as *const u8,
                    (output + count) as *mut u8,
                    available as usize,
                );
                guest_write_u64(buffer + STREAM_CURRENT, current + available);
            }
            count += available;
        } else {
            let value = call_streambuf(env, regs, buffer, 10, 0);
            if value < 0 {
                break;
            }
            unsafe { ((output + count) as *mut u8).write(value as u8) };
            count += 1;
        }
    }
    regs.set_ret_int(count);
}

fn s_streambuf_xsputn(env: &mut Environment, regs: &mut Regs) {
    let (buffer, input, limit) = (regs.x[0], regs.x[1], regs.arg_i64(2).max(0) as u64);
    let mut count = 0;
    while count < limit {
        let current = unsafe { guest_read_u64(buffer + 48) }; // pptr()
        let end = unsafe { guest_read_u64(buffer + 56) }; // epptr()
        let space = end.saturating_sub(current).min(limit - count);
        if space != 0 {
            unsafe {
                std::ptr::copy(
                    (input + count) as *const u8,
                    current as *mut u8,
                    space as usize,
                );
                guest_write_u64(buffer + 48, current + space);
            }
            count += space;
        } else {
            let value = unsafe { *((input + count) as *const u8) };
            if call_streambuf(env, regs, buffer, 13, value.into()) < 0 {
                // overflow
                break;
            }
            count += 1;
        }
    }
    regs.set_ret_int(count);
}

fn s_istream_read(env: &mut Environment, regs: &mut Regs) {
    let stream = regs.x[0];
    let requested = regs.arg_i64(2);
    let offset = unsafe { guest_read_u64(guest_read_u64(stream).wrapping_sub(24)) };
    let ios = stream.wrapping_add(offset);
    let buffer = unsafe { guest_read_u64(ios + IOS_BUFFER) };
    let state = unsafe { guest_read_u32(ios + IOS_STATE) };
    let mut count = 0;
    if state == 0 && buffer != 0 && requested > 0 {
        let func = unsafe { guest_read_u64(guest_read_u64(buffer) + 11 * 8) };
        let mut args = Regs::new();
        args.x[0] = buffer;
        args.x[1] = regs.x[1];
        args.x[2] = requested as u64;
        if abi::call_guest_function(env, func, &mut args, &[], 0).is_ok() {
            count = args.x[0] as i64;
        }
    }
    unsafe { guest_write_u64(stream + 8, count as u64) };
    if count < requested {
        clear_ios_state(env, regs, ios, state | IOS_END_AND_FAIL);
    }
    regs.set_ret_int(stream);
}

fn s_istream_sentry(env: &mut Environment, regs: &mut Regs) {
    let sentry = regs.x[0];
    let stream = regs.x[1];
    // Itanium ABI virtual-base offset for basic_ios, whose first base is ios_base.
    let offset = unsafe { guest_read_u64(guest_read_u64(stream).wrapping_sub(24)) };
    let ios = stream.wrapping_add(offset);
    let state = unsafe { guest_read_u32(ios + IOS_STATE) };
    let buffer = unsafe { guest_read_u64(ios + IOS_BUFFER) };
    if state != 0 || buffer == 0 {
        // A second extraction after a successful final line changes EOF-only
        // to failure. Callers such as while (getline(...)) test failbit.
        clear_ios_state(env, regs, ios, state | IOS_FAIL);
        unsafe { (sentry as *mut u8).write(0) };
        return;
    }
    let mut ok = true;
    if !regs.arg_bool(2) && unsafe { guest_read_u32(ios + IOS_FMTFLAGS) } & IOS_SKIPWS != 0 {
        loop {
            let current = unsafe { guest_read_u64(buffer + STREAM_CURRENT) };
            let end = unsafe { guest_read_u64(buffer + STREAM_END) };
            let ch = if current < end {
                unsafe { *(current as *const u8) as i32 }
            } else {
                call_streambuf(env, regs, buffer, 9, 0) // underflow
            };
            if ch < 0 {
                clear_ios_state(env, regs, ios, IOS_END_AND_FAIL);
                ok = false;
                break;
            }
            if !matches!(ch, 9..=13 | 32) {
                break;
            }
            if current < end {
                unsafe { guest_write_u64(buffer + STREAM_CURRENT, current + 1) };
            } else if call_streambuf(env, regs, buffer, 10, 0) < 0 {
                // uflow
                clear_ios_state(env, regs, ios, IOS_END_AND_FAIL);
                ok = false;
                break;
            }
        }
    }
    unsafe { (sentry as *mut u8).write(u8::from(ok)) };
}

fn istream_extract(env: &mut Environment, regs: &mut Regs, get_number: HostFn) {
    let stream = regs.x[0];
    let mut ok = 0u8;
    let mut sentry = *regs;
    sentry.x[0] = &mut ok as *mut u8 as u64;
    sentry.x[1] = stream;
    sentry.x[2] = 0;
    s_istream_sentry(env, &mut sentry);
    if ok == 0 {
        return;
    }
    let offset = unsafe { guest_read_u64(guest_read_u64(stream).wrapping_sub(24)) };
    let ios = stream.wrapping_add(offset);
    let mut error = 0u32;
    let mut input = *regs;
    input.x[1] = unsafe { guest_read_u64(ios + IOS_BUFFER) };
    input.x[5] = ios;
    input.x[6] = &mut error as *mut u32 as u64;
    input.x[7] = regs.x[1];
    get_number(env, &mut input);
    if error != 0 {
        clear_ios_state(
            env,
            regs,
            ios,
            unsafe { guest_read_u32(ios + IOS_STATE) } | error,
        );
    }
}

#[cfg(test)]
#[test]
fn istream_sentry_sets_failbit_after_eof() {
    let mut env = Environment::new(i2d64_core::settings::Settings::default());
    let vtable = [16u64, 0, 0, 0];
    let mut stream = [0u64; 9];
    stream[0] = unsafe { vtable.as_ptr().add(3) } as u64;
    let addr = stream.as_mut_ptr() as u64;
    let ios = addr + 16;
    unsafe {
        guest_write_u32(ios + IOS_STATE, 2);
        guest_write_u64(ios + IOS_BUFFER, 1);
    }
    let mut ok = 1u8;
    let mut regs = Regs::new();
    regs.x[0] = &mut ok as *mut u8 as u64;
    regs.x[1] = addr;
    regs.x[2] = 1;
    s_istream_sentry(&mut env, &mut regs);
    assert_eq!(ok, 0);
    assert_eq!(unsafe { guest_read_u32(ios + IOS_STATE) }, IOS_END_AND_FAIL);
}

pub fn s_libcpp_stream_self(_env: &mut Environment, regs: &mut Regs) {
    let this = regs.arg_int(0);
    regs.set_ret_int(this);
}

fn s_ios_xalloc(_env: &mut Environment, regs: &mut Regs) {
    use std::sync::atomic::{AtomicI32, Ordering};
    static NEXT_INDEX: AtomicI32 = AtomicI32::new(0);
    regs.set_ret_i32(NEXT_INDEX.fetch_add(1, Ordering::Relaxed));
}

pub fn s_swift_allocObject(_env: &mut Environment, regs: &mut Regs) {
    if crate::swift::try_forward_rt("swift_allocObject", regs) {
        return;
    }
    let metadata = regs.arg_int(0);
    let required_size = regs.arg_int(1).max(64);
    let ptr = guest_malloc(required_size).to_bits();
    if ptr != 0 {
        unsafe {
            crate::guest_zero(ptr, required_size as usize);
            guest_write_u64(ptr, metadata);
            guest_write_u64(ptr + 8, 2); // inline refcount
        }
    }
    regs.set_ret_int(ptr);
}

pub fn s_swift_retain(_env: &mut Environment, regs: &mut Regs) {
    // Also serves bridge/unknownObject retain: forward to the loaded Swift
    // runtime first (retain shapes are identical across the three).
    if crate::swift::try_forward_rt("swift_retain", regs)
        || crate::swift::try_forward_rt("swift_bridgeObjectRetain", regs)
        || crate::swift::try_forward_rt("swift_unknownObjectRetain", regs)
    {
        return;
    }
    let obj = regs.arg_int(0);
    regs.set_ret_int(obj);
}

/// `swift_release` / `swift_bridgeObjectRelease` / `swift_unknownObjectRelease`.
pub fn s_swift_release(_env: &mut Environment, regs: &mut Regs) {
    if crate::swift::try_forward_rt("swift_release", regs)
        || crate::swift::try_forward_rt("swift_bridgeObjectRelease", regs)
        || crate::swift::try_forward_rt("swift_unknownObjectRelease", regs)
    {
        return;
    }
    regs.set_ret_int(0);
}

pub fn register(tables: &mut Vec<(&'static str, HostFn)>) {
    future::register(tables);
    let entries: &[(&'static str, HostFn)] = &[
        // GCD
        ("dispatch_get_main_queue", s_dispatch_get_main_queue),
        ("dispatch_get_global_queue", s_dispatch_get_global_queue),
        ("dispatch_queue_create", s_dispatch_queue_create),
        (
            "dispatch_queue_create_with_target",
            s_dispatch_queue_create_with_target,
        ),
        ("dispatch_set_target_queue", s_dispatch_set_target_queue),
        ("dispatch_get_target_queue", s_dispatch_get_target_queue),
        ("dispatch_queue_get_label", s_dispatch_queue_get_label),
        ("dispatch_assert_queue", s_dispatch_assert_queue),
        (
            "dispatch_assert_queue_barrier",
            s_dispatch_assert_queue,
        ),
        (
            "dispatch_assert_queue_not",
            s_dispatch_assert_queue,
        ),
        ("dispatch_queue_set_specific", s_dispatch_queue_set_specific),
        ("dispatch_queue_get_specific", s_dispatch_queue_get_specific),
        ("dispatch_get_specific", s_dispatch_get_specific),
        ("dispatch_barrier_async", s_dispatch_barrier_async),
        ("dispatch_barrier_async_f", s_dispatch_barrier_async_f),
        ("dispatch_barrier_sync", s_dispatch_barrier_sync),
        ("dispatch_barrier_sync_f", s_dispatch_barrier_sync_f),
        ("dispatch_async_and_wait", s_dispatch_sync),
        ("dispatch_async_and_wait_f", s_dispatch_sync_f),
        ("dispatch_apply", s_dispatch_apply),
        ("dispatch_apply_f", s_dispatch_apply_f),
        ("dispatch_activate", s_dispatch_activate),
        (
            "dispatch_queue_attr_make_initially_inactive",
            s_dispatch_queue_attr_make_with_qos_class,
        ),
        (
            "dispatch_queue_attr_make_with_qos_class",
            s_dispatch_queue_attr_make_with_qos_class,
        ),
        ("dispatch_once", s_dispatch_once),
        ("dispatch_once_f", s_dispatch_once_f),
        ("dispatch_sync", s_dispatch_sync),
        ("dispatch_sync_f", s_dispatch_sync_f),
        ("dispatch_async", s_dispatch_async),
        ("dispatch_async_f", s_dispatch_async_f),
        ("dispatch_after", s_dispatch_after),
        ("dispatch_after_f", s_dispatch_after_f),
        ("dispatch_semaphore_create", s_dispatch_semaphore_create),
        ("dispatch_semaphore_wait", s_dispatch_semaphore_wait),
        ("dispatch_semaphore_signal", s_dispatch_semaphore_signal),
        ("sem_init", s_sem_init),
        ("sem_destroy", s_sem_destroy),
        ("sem_wait", s_sem_wait),
        ("sem_trywait", s_sem_trywait),
        ("sem_timedwait", s_sem_timedwait),
        ("sem_post", s_sem_post),
        ("sem_getvalue", s_sem_getvalue),
        ("dispatch_group_create", s_dispatch_group_create),
        ("dispatch_group_async", s_dispatch_group_async),
        ("dispatch_group_enter", s_dispatch_group_enter),
        ("dispatch_group_leave", s_dispatch_group_leave),
        ("dispatch_group_notify", s_dispatch_group_notify),
        ("dispatch_group_wait", s_dispatch_group_wait),
        ("dispatch_time", s_dispatch_time),
        ("dispatch_walltime", s_dispatch_time),
        ("dispatch_source_create", s_dispatch_source_create),
        ("dispatch_source_set_timer", s_dispatch_noop),
        ("dispatch_source_set_event_handler", s_dispatch_noop),
        ("dispatch_source_cancel", s_dispatch_noop),
        ("dispatch_resume", s_dispatch_noop),
        ("dispatch_suspend", s_dispatch_noop),
        ("dispatch_retain", s_dispatch_retain),
        ("dispatch_release", s_dispatch_noop),
        // Blocks
        ("_Block_copy", s_Block_copy),
        ("_Block_release", s_Block_release),
        ("_Block_object_assign", s_Block_object_assign),
        ("_Block_object_dispose", s_Block_object_dispose),
        // Pthreads & unfair locks
        ("pthread_self", s_pthread_self),
        ("pthread_main_np", s_pthread_main_np),
        ("pthread_equal", s_pthread_equal),
        ("pthread_once", s_pthread_once),
        ("pthread_key_create", s_pthread_key_create),
        ("pthread_key_delete", s_pthread_key_delete),
        ("pthread_setspecific", s_pthread_setspecific),
        ("pthread_getspecific", s_pthread_getspecific),
        ("pthread_mutex_init", s_pthread_ok),
        ("pthread_mutex_lock", s_pthread_ok),
        ("pthread_mutex_trylock", s_pthread_ok),
        ("pthread_mutex_unlock", s_pthread_ok),
        ("pthread_mutex_destroy", s_pthread_ok),
        ("pthread_mutexattr_init", s_pthread_ok),
        ("pthread_mutexattr_settype", s_pthread_ok),
        ("pthread_mutexattr_setpshared", s_pthread_ok),
        ("pthread_mutexattr_setprotocol", s_pthread_ok),
        ("pthread_mutexattr_destroy", s_pthread_ok),
        ("pthread_rwlock_init", s_pthread_ok),
        ("pthread_rwlock_rdlock", s_pthread_ok),
        ("pthread_rwlock_tryrdlock", s_pthread_ok),
        ("pthread_rwlock_wrlock", s_pthread_ok),
        ("pthread_rwlock_trywrlock", s_pthread_ok),
        ("pthread_rwlock_unlock", s_pthread_ok),
        ("pthread_rwlock_destroy", s_pthread_ok),
        ("pthread_cond_init", s_pthread_ok),
        ("pthread_cond_wait", s_pthread_ok),
        ("pthread_cond_timedwait", s_pthread_ok),
        ("pthread_cond_timedwait_relative_np", s_pthread_ok),
        ("pthread_cond_signal", s_pthread_ok),
        ("pthread_cond_broadcast", s_pthread_ok),
        ("pthread_cond_destroy", s_pthread_ok),
        ("pthread_condattr_init", s_pthread_ok),
        ("pthread_condattr_destroy", s_pthread_ok),
        ("pthread_condattr_init", s_pthread_condattr_init),
        ("pthread_condattr_destroy", s_pthread_condattr_destroy),
        ("pthread_condattr_setclock", s_pthread_condattr_setclock),
        ("pthread_condattr_getclock", s_pthread_condattr_getclock),
        ("pthread_atfork", s_pthread_atfork),
        ("pthread_cancel", s_pthread_cancel),
        ("pthread_getschedparam", s_pthread_getschedparam),
        ("pthread_setschedparam", s_pthread_setschedparam),
        ("pthread_attr_init", s_pthread_attr_init),
        ("pthread_attr_destroy", s_pthread_attr_destroy),
        ("pthread_attr_getstacksize", s_pthread_attr_getstacksize),
        ("pthread_attr_getstack", s_pthread_attr_getstack),
        ("pthread_attr_setstacksize", s_pthread_attr_setstacksize),
        ("pthread_attr_getstackaddr", s_pthread_attr_getstackaddr),
        ("pthread_attr_setstackaddr", s_pthread_attr_setstackaddr),
        ("pthread_attr_getguardsize", s_pthread_attr_getguardsize),
        ("pthread_attr_setguardsize", s_pthread_attr_setguardsize),
        ("pthread_attr_getdetachstate", s_pthread_attr_getdetachstate),
        ("pthread_attr_setdetachstate", s_pthread_attr_setdetachstate),
        ("pthread_attr_getschedpolicy", s_pthread_attr_getschedpolicy),
        ("pthread_attr_setschedpolicy", s_pthread_attr_setschedpolicy),
        ("pthread_attr_getschedparam", s_pthread_attr_getschedparam),
        ("pthread_attr_setschedparam", s_pthread_attr_setschedparam),
        ("pthread_attr_getinheritsched", s_pthread_attr_getinheritsched),
        ("pthread_attr_setinheritsched", s_pthread_attr_setinheritsched),
        ("pthread_attr_getscope", s_pthread_attr_getscope),
        ("pthread_attr_setscope", s_pthread_attr_setscope),
        ("pthread_attr_get_qos_class_np", s_pthread_attr_get_qos_class_np),
        ("pthread_attr_set_qos_class_np", s_pthread_attr_set_qos_class_np),
        ("pthread_attr_setstack", s_pthread_attr_setstack),
        ("pthread_get_stackaddr_np", s_pthread_get_stackaddr_np),
        ("pthread_get_guardsize_np", s_pthread_get_guardsize_np),
        ("pthread_getschedparam", s_pthread_getschedparam),
        ("pthread_setcancelstate", s_pthread_setcancelstate),
        ("pthread_setschedparam", s_pthread_setschedparam),
        ("sched_yield", |_, regs| {
            std::thread::yield_now();
            regs.set_ret_i32(0);
        }),
        ("pthread_get_stacksize_np", s_pthread_get_stacksize_np),
        ("pthread_setname_np", s_pthread_ok),
        ("pthread_getname_np", s_pthread_ok),
        ("pthread_threadid_np", s_pthread_threadid_np),
        ("pthread_mach_thread_np", s_pthread_mach_thread_np),
        ("__thread_selfid", s_thread_selfid),
        ("thread_selfid", s_thread_selfid),
        ("pthread_create", s_pthread_create),
        ("pthread_join", s_pthread_ok),
        ("pthread_detach", s_pthread_ok),
        ("os_unfair_lock_lock", s_pthread_ok),
        ("os_unfair_lock_trylock", s_pthread_main_np),
        ("os_unfair_lock_unlock", s_pthread_ok),
        // dyld & dlfcn
        ("_dyld_image_count", s_dyld_image_count),
        ("_dyld_get_image_header", s_dyld_get_image_header),
        ("_dyld_get_image_vmaddr_slide", s_dyld_get_image_vmaddr_slide),
        ("_dyld_get_image_name", s_dyld_get_image_name),
        (
            "_dyld_register_func_for_add_image",
            s_dyld_register_func_for_add_image,
        ),
        ("_dyld_register_func_for_remove_image", s_pthread_ok),
        ("_NSGetExecutablePath", s_NSGetExecutablePath),
        ("_NSGetEnviron", s_NSGetEnviron),
        ("dlopen", s_dlopen),
        ("dlsym", s_dlsym),
        ("dladdr", s_dladdr),
        ("dlclose", s_dlclose),
        ("dlerror", s_dlerror),
        // C++ ABI
        ("__cxa_atexit", s_pthread_ok),
        ("__cxa_finalize", s_pthread_ok),
        ("_ZNSt3__111__call_onceERVmPvPFvS2_E", s_cpp_call_once),
        ("_ZNSt3__119__shared_weak_count14__release_weakEv", s_cpp_release_weak),
        ("_ZNSt3__119__shared_weak_count16__release_sharedEv", s_cpp_release_shared),
        // The base class owns only the counters and has no destructor work.
        ("_ZNSt3__119__shared_weak_countD2Ev", |_, _| {}),
        // Concrete control blocks override this when they own a deleter.
        ("_ZNKSt3__119__shared_weak_count13__get_deleterERKSt9type_info", |_, regs| regs.set_ret_int(0)),
        ("__cxa_guard_acquire", s_cxa_guard_acquire),
        ("__cxa_guard_release", s_cxa_guard_release),
        ("__cxa_guard_abort", s_cxa_guard_abort),
        ("_tlv_bootstrap", s_tlv_bootstrap),
        ("_tlv_atexit", s_tlv_atexit),
        ("__cxa_thread_atexit", s_cxa_thread_atexit),
        ("__cxa_thread_atexit_impl", s_cxa_thread_atexit),
        ("__cxa_finalize", s_cxa_finalize),
        ("__cxa_allocate_exception", s_cxa_allocate_exception),
        ("__cxa_free_exception", s_cxa_free_exception),
        ("_ZNSt13exception_ptrC1ERKS_", s_exception_ptr_copy),
        ("_ZNSt13exception_ptraSERKS_", s_exception_ptr_copy),
        ("_ZNSt13exception_ptrD1Ev", s_pthread_ok),
        ("_ZNSt3__114__shared_countD2Ev", s_pthread_ok),
        ("_ZSt17current_exceptionv", s_current_exception),
        ("__cxa_throw", s_cxa_throw),
        ("__cxa_begin_catch", s_cxa_begin_catch),
        ("__cxa_end_catch", s_cxa_end_catch),
        ("__cxa_get_exception_ptr", s_cxa_get_exception_ptr),
        ("__cxa_pure_virtual", s_pthread_ok),
        ("_ZNSt3__16__sortIRNS_6__lessIyyEEPyEEvT0_S5_T_", s_libcpp_sort_u64),
        ("_ZNSt3__16__sortIRNS_6__lessImmEEPmEEvT0_S5_T_", s_libcpp_sort_u64),
        ("_ZNSt3__16__sortIRNS_6__lessIjjEEPjEEvT0_S5_T_", s_libcpp_sort_u32),
        ("_ZnwmSt11align_val_t", s_cpp_new_aligned),
        ("_ZnamSt11align_val_t", s_cpp_new_aligned),
        ("_Unwind_Resume", s_pthread_ok),
        ("__gxx_personality_v0", s_gxx_personality_v0),
        // Darwin libc++ std::__1::basic_string<char>
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9__grow_byEmmmmmm",
            s_libcpp_string_grow_by,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13shrink_to_fitEv",
            s_pthread_ok,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEm",
            s_string_resize_n,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6replaceEmmRKS5_",
            s_string_replace_mmstr,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6replaceEmmPKc",
            s_string_replace_mmpkc,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6replaceEmmPKcm",
            s_string_replace_mmpkcm,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6replaceEmmRKS5_mm",
            s_string_replace_mmstrmm,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6replaceEmmmc",
            s_string_replace_mmmc,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4swapERS5_",
            s_string_swap,
        ),
        (
            "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEmc",
            s_string_assign_mc,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEPKcm",
            s_str_find_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findERKS2_m",
            s_str_find_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findERKS2_mm",
            s_str_find_str_mm,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindEPKcm",
            s_str_rfind_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindERKS2_m",
            s_str_rfind_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindERKS2_mm",
            s_str_rfind_str_mm,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13find_first_ofEcm",
            s_str_first_of_c_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13find_first_ofEPKcm",
            s_str_first_of_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13find_first_ofERKS2_m",
            s_str_first_of_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE13find_first_ofERKS2_mm",
            s_str_first_of_str_mm,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE12find_last_ofEcm",
            s_str_last_of_c_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE12find_last_ofEPKcm",
            s_str_last_of_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE12find_last_ofERKS2_m",
            s_str_last_of_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE12find_last_ofERKS2_mm",
            s_str_last_of_str_mm,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17find_first_not_ofEcm",
            s_str_first_not_of_c_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17find_first_not_ofEPKcm",
            s_str_first_not_of_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17find_first_not_ofERKS2_m",
            s_str_first_not_of_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17find_first_not_ofERKS2_mm",
            s_str_first_not_of_str_mm,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE16find_last_not_ofEcm",
            s_str_last_not_of_c_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE16find_last_not_ofEPKcm",
            s_str_last_not_of_pkc_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE16find_last_not_ofERKS2_m",
            s_str_last_not_of_str_m,
        ),
        (
            "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE16find_last_not_ofERKS2_mm",
            s_str_last_not_of_str_mm,
        ),
        // std::__1::to_string & numeric string conversions
        ("_ZNSt3__19to_stringEi", s_libcpp_to_string_signed),
        ("_ZNSt3__19to_stringEl", s_libcpp_to_string_signed),
        ("_ZNSt3__19to_stringEx", s_libcpp_to_string_signed),
        ("_ZNSt3__19to_stringEj", s_libcpp_to_string_unsigned),
        ("_ZNSt3__19to_stringEm", s_libcpp_to_string_unsigned),
        ("_ZNSt3__19to_stringEy", s_libcpp_to_string_unsigned),
        ("_ZNSt3__19to_stringEf", s_libcpp_to_string_float),
        ("_ZNSt3__19to_stringEd", s_libcpp_to_string_float),
        ("_ZNSt3__19to_stringEe", s_libcpp_to_string_float),
        (
            "_ZNSt3__14stoiERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi",
            s_libcpp_stoi,
        ),
        (
            "_ZNSt3__14stolERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi",
            s_libcpp_stoi,
        ),
        (
            "_ZNSt3__15stoulERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi",
            s_libcpp_stoi,
        ),
        (
            "_ZNSt3__15stollERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi",
            s_libcpp_stoi,
        ),
        (
            "_ZNSt3__16stoullERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi",
            s_libcpp_stoi,
        ),
        (
            "_ZNSt3__14stofERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPm",
            s_libcpp_stod,
        ),
        (
            "_ZNSt3__14stodERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPm",
            s_libcpp_stod,
        ),
        (
            "_ZNSt3__15stoldERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPm",
            s_libcpp_stod,
        ),
        // std::__1::chrono / thread / __next_prime / random_device
        (
            "_ZNSt3__16chrono12steady_clock3nowEv",
            crate::libc::s_mach_absolute_time,
        ),
        (
            "_ZNSt3__16chrono12system_clock3nowEv",
            s_libcpp_chrono_now,
        ),
        (
            "_ZNSt3__16thread20hardware_concurrencyEv",
            s_libcpp_hardware_concurrency,
        ),
        ("_ZNSt3__16thread4joinEv", s_pthread_ok),
        ("_ZNSt3__16thread6detachEv", s_pthread_ok),
        ("_ZNSt3__16threadD1Ev", s_pthread_ok),
        ("_ZNSt3__16threadD2Ev", s_pthread_ok),
        (
            "_ZNSt3__111this_thread9sleep_forERKNS_6chrono8durationIxNS_5ratioILl1ELl1000000000EEEEE",
            s_pthread_ok,
        ),
        ("_ZNSt3__115__thread_structC1Ev", s_libcpp_thread_struct_ctor),
        ("_ZNSt3__115__thread_structC2Ev", s_libcpp_thread_struct_ctor),
        ("_ZNSt3__115__thread_structD1Ev", s_libcpp_thread_struct_dtor),
        ("_ZNSt3__115__thread_structD2Ev", s_libcpp_thread_struct_dtor),
        ("_ZNSt3__115__thread_structD0Ev", s_libcpp_thread_struct_dtor),
        (
            "_ZNSt3__115__thread_struct9__push_backEPFvPvES1_",
            s_libcpp_thread_struct_push_back,
        ),
        (
            "_ZNSt3__119__thread_local_dataEv",
            s_libcpp_thread_local_data,
        ),
        ("_ZNSt3__112__next_primeEm", s_libcpp_next_prime),
        (
            "_ZNSt3__113random_deviceC1ERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE",
            s_libcpp_stream_self,
        ),
        (
            "_ZNSt3__113random_deviceC2ERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE",
            s_libcpp_stream_self,
        ),
        ("_ZNSt3__113random_deviceD1Ev", s_libcpp_stream_self),
        ("_ZNSt3__113random_deviceD2Ev", s_libcpp_stream_self),
        ("_ZNSt3__113random_deviceclEv", s_libcpp_random_device_call),
        // Darwin libc++ mutex / condition_variable / ios_base / locale / streams
        ("_ZNSt3__15mutex4lockEv", s_pthread_ok),
        ("_ZNSt3__15mutex6unlockEv", s_pthread_ok),
        ("_ZNSt3__15mutex8try_lockEv", s_pthread_main_np),
        ("_ZNSt3__15mutexD1Ev", s_pthread_ok),
        ("_ZNSt3__15mutexD2Ev", s_pthread_ok),
        ("_ZNSt3__115recursive_mutexC1Ev", s_pthread_ok),
        ("_ZNSt3__115recursive_mutexC2Ev", s_pthread_ok),
        ("_ZNSt3__115recursive_mutex4lockEv", s_pthread_ok),
        ("_ZNSt3__115recursive_mutex6unlockEv", s_pthread_ok),
        ("_ZNSt3__115recursive_mutex8try_lockEv", s_pthread_main_np),
        ("_ZNSt3__115recursive_mutexD1Ev", s_pthread_ok),
        ("_ZNSt3__115recursive_mutexD2Ev", s_pthread_ok),
        ("_ZNSt3__111timed_mutexC1Ev", s_pthread_ok),
        ("_ZNSt3__111timed_mutexC2Ev", s_pthread_ok),
        ("_ZNSt3__111timed_mutex4lockEv", s_pthread_ok),
        ("_ZNSt3__111timed_mutex6unlockEv", s_pthread_ok),
        ("_ZNSt3__111timed_mutex8try_lockEv", s_pthread_main_np),
        ("_ZNSt3__111timed_mutexD1Ev", s_pthread_ok),
        ("_ZNSt3__111timed_mutexD2Ev", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutexC1Ev", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutexC2Ev", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutex4lockEv", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutex6unlockEv", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutex8try_lockEv", s_pthread_main_np),
        ("_ZNSt3__121recursive_timed_mutexD1Ev", s_pthread_ok),
        ("_ZNSt3__121recursive_timed_mutexD2Ev", s_pthread_ok),
        // std::condition_variable is intentionally NOT stubbed here:
        // `pthread_native::register` installs the real wait/notify/dtor
        // hooks (lost wakeups from no-op notifies are the "game hangs
        // forever" bug class), and duplicate no-op entries could shadow
        // them depending on registration order.
        (
            "_ZNSt3__125notify_all_at_thread_exitERNS_18condition_variableENS_11unique_lockINS_5mutexEEE",
            s_pthread_ok,
        ),
        // ---- basic_ostream operator<< family (real formatted output) ----
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEb",
            s_libcpp_ostream_ls_bool,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEc",
            s_libcpp_ostream_ls_char,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEa",
            s_libcpp_ostream_ls_a,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEh",
            s_libcpp_ostream_ls_h,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEs",
            s_libcpp_ostream_ls_s,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEt",
            s_libcpp_ostream_ls_t,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEi",
            s_libcpp_ostream_ls_i,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEj",
            s_libcpp_ostream_ls_j,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEl",
            s_libcpp_ostream_ls_l,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEm",
            s_libcpp_ostream_ls_m,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEy",
            s_libcpp_ostream_ls_y,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEf",
            s_libcpp_ostream_ls_float,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEd",
            s_libcpp_ostream_ls_double,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEe",
            s_libcpp_ostream_ls_double,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEEls_PKc",
            s_libcpp_ostream_ls_cstr,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEEls_PKv",
            s_libcpp_ostream_ls_ptr,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPFRS3_S3_E",
            s_libcpp_ostream_ls_manip,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPFRS4_S4_E",
            s_libcpp_ostream_ls_manip,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPFRNS_8ios_baseES4_E",
            s_libcpp_ostream_ls_ios_manip,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPFRNS_8ios_baseES5_E",
            s_libcpp_ostream_ls_ios_manip,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPFRNS_8ios_baseES3_E",
            s_libcpp_ostream_ls_ios_manip,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE3putEc",
            s_libcpp_ostream_put,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5writeEPKcl",
            s_libcpp_ostream_write,
        ),
        (
            "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5flushEv",
            s_libcpp_ostream_flush,
        ),
        // free operator<< forms (string, const char*, char, pointers)
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEENS_9allocatorIcEEEERNS_13basic_ostreamIT_T0_EERKNS_12basic_stringIS6_S7_T1_EE",
            s_libcpp_ostream_ls_string,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEENS_9allocatorIcEEEERNS_13basic_ostreamIT_T0_EERKNS_12basic_stringIS5_S6_T1_EE",
            s_libcpp_ostream_ls_string,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES5_PKS3_",
            s_libcpp_ostream_ls_cstr,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES5_PKc",
            s_libcpp_ostream_ls_cstr,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES6_PKc",
            s_libcpp_ostream_ls_cstr,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES5_c",
            s_libcpp_ostream_ls_char,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES6_c",
            s_libcpp_ostream_ls_char,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES5_h",
            s_libcpp_ostream_ls_char,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES5_PKv",
            s_libcpp_ostream_ls_ptr,
        ),
        (
            "_ZNSt3__1lsIcNS_11char_traitsIcEEEERNS_13basic_ostreamIT_T0_EES6_PKv",
            s_libcpp_ostream_ls_ptr,
        ),
        ("_ZNSt3__115system_categoryEv", s_system_category),
        ("_ZNSt3__116generic_categoryEv", s_generic_category),
        ("_ZNSt3__114error_categoryD1Ev", s_pthread_ok),
        ("_ZNSt3__114error_categoryD0Ev", s_pthread_ok),
        ("i2d64_error_category_name", s_error_category_name),
        ("i2d64_error_category_message", s_error_category_message),
        ("_ZNKSt3__110error_code7messageEv", s_error_code_message),
        ("_ZNKSt3__114error_category23default_error_conditionEi", s_default_error_condition),
        ("_ZNKSt3__114error_category10equivalentEiRKNS_15error_conditionE", s_error_category_eq_condition),
        ("_ZNKSt3__114error_category10equivalentERKNS_10error_codeEi", s_error_category_eq_code),
        ("_ZNSt3__18ios_base4initEPv", s_ios_init),
        ("_ZNSt3__18ios_base6xallocEv", s_ios_xalloc),
        ("_ZNSt3__18ios_base5clearEj", s_ios_clear),
        ("_ZNSt3__18ios_baseD2Ev", s_pthread_ok),
        ("_ZNKSt3__18ios_base6getlocEv", s_ios_getloc),
        ("_ZNSt3__18ios_base5imbueERKNS_6localeE", s_libcpp_stream_self),
        (
            "_ZNSt3__18ios_base33__set_badbit_and_consider_rethrowEv",
            s_pthread_ok,
        ),
        (
            "_ZNSt3__18ios_base34__set_failbit_and_consider_rethrowEv",
            s_pthread_ok,
        ),
        ("_ZNSt3__19basic_iosIcNS_11char_traitsIcEEED2Ev", s_pthread_ok),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEEC2Ev", s_streambuf_init),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE5uflowEv", s_streambuf_uflow),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsgetnEPcl", s_streambuf_xsgetn),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsputnEPKcl", s_streambuf_xsputn),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6setbufEPcl", s_libcpp_stream_self),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE9showmanycEv", s_pthread_ok),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE4syncEv", s_pthread_ok),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE5imbueERKNS_6localeE", |_, _| {}),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE6sentryC1ERS3_b", s_istream_sentry),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE4readEPcl", s_istream_read),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERb", |env, regs| istream_extract(env, regs, s_num_get_bool)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERf", |env, regs| istream_extract(env, regs, s_num_get_f32)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERj", |env, regs| istream_extract(env, regs, s_num_get_u32)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERl", |env, regs| istream_extract(env, regs, s_num_get_i64)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERt", |env, regs| istream_extract(env, regs, s_num_get_u16)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERx", |env, regs| istream_extract(env, regs, s_num_get_i64)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEErsERy", |env, regs| istream_extract(env, regs, s_num_get_u64)),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE6sentryC2ERS3_b", s_istream_sentry),
        ("_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEED2Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEED0Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEED1Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEED2Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEi", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEj", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEl", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEm", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEx", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEy", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEf", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEd", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEb", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEPKv", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE3putEc", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5flushEv", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5writeEPKcl", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryC1ERS3_", s_libcpp_stream_self),
        ("_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryD1Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEED0Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEED1Ev", s_libcpp_stream_self),
        ("_ZNSt3__113basic_istreamIcNS_11char_traitsIcEEED2Ev", s_libcpp_stream_self),
        ("_ZNSt3__114basic_iostreamIcNS_11char_traitsIcEEED0Ev", s_libcpp_stream_self),
        ("_ZNSt3__114basic_iostreamIcNS_11char_traitsIcEEED1Ev", s_libcpp_stream_self),
        ("_ZNSt3__114basic_iostreamIcNS_11char_traitsIcEEED2Ev", s_libcpp_stream_self),
        ("_ZNSt3__16localeC1Ev", s_pthread_ok),
        ("_ZNSt3__16localeC2Ev", s_pthread_ok),
        ("_ZNSt3__16localeC1ERKS0_", s_pthread_ok),
        ("_ZNSt3__16localeC2ERKS0_", s_pthread_ok),
        ("_ZNSt3__16localeD1Ev", s_pthread_ok),
        ("_ZNSt3__16localeD2Ev", s_pthread_ok),
        ("_ZNSt3__16localeaSERKS0_", s_libcpp_stream_self),
        ("_ZNSt3__16localeC1EPKc", s_pthread_ok),
        ("_ZNSt3__16localeC2EPKc", s_pthread_ok),
        ("_ZNSt3__16localeC1ERKS0_PKci", s_pthread_ok),
        ("_ZNSt3__16localeC2ERKS0_PKci", s_pthread_ok),
        ("_ZNSt3__16locale7classicEv", s_libcpp_locale_classic),
        ("_ZNSt3__16locale6globalERKS0_", s_libcpp_locale_global),
        ("_ZNKSt3__16locale4nameEv", s_libcpp_locale_name),
        ("_ZNKSt3__16localeeqERKS0_", s_libcpp_locale_eq),
        ("_ZNKSt3__16localeneERKS0_", s_libcpp_locale_ne),
        ("_ZNKSt3__16locale9use_facetERNS0_2idE", s_libcpp_use_facet),
        ("_ZNKSt3__16locale9has_facetERNS0_2idE", s_libcpp_has_facet),
        ("i2d64_facet_keep_alive", |_, _| {}),
        ("i2d64_ctype_upper", |_, regs| regs.set_ret_u32(u32::from(regs.arg_u8(1).to_ascii_uppercase()))),
        ("i2d64_ctype_lower", |_, regs| regs.set_ret_u32(u32::from(regs.arg_u8(1).to_ascii_lowercase()))),
        ("i2d64_ctype_identity", |_, regs| regs.set_ret_u32(u32::from(regs.arg_u8(1)))),
        ("i2d64_ctype_upper_range", |_, regs| ctype_case_range(regs, u8::to_ascii_uppercase)),
        ("i2d64_ctype_lower_range", |_, regs| ctype_case_range(regs, u8::to_ascii_lowercase)),
        ("i2d64_ctype_widen_range", |_, regs| ctype_copy_range(regs, regs.x[3])),
        ("i2d64_ctype_narrow_range", |_, regs| ctype_copy_range(regs, regs.x[4])),
        ("i2d64_codecvt_noconv", s_codecvt_noconv),
        ("i2d64_codecvt_unshift", s_codecvt_unshift),
        ("i2d64_codecvt_one", |_, regs| regs.set_ret_i32(1)),
        ("i2d64_codecvt_length", s_codecvt_length),
        ("i2d64_facet_default", s_facet_default),
        ("i2d64_collate_compare", s_facet_collate_compare),
        ("i2d64_collate_transform", s_facet_collate_transform),
        ("i2d64_collate_hash", s_facet_collate_hash),
        ("i2d64_num_put_bool", s_num_put_bool),
        ("i2d64_num_put_i64", s_num_put_i64),
        ("i2d64_num_put_u64", s_num_put_u64),
        ("i2d64_num_put_f64", s_num_put_f64),
        ("i2d64_num_put_f128", s_num_put_f128),
        ("i2d64_num_put_ptr", s_num_put_ptr),
        ("i2d64_num_get_bool", s_num_get_bool),
        ("i2d64_num_get_i64", s_num_get_i64),
        ("i2d64_num_get_u16", s_num_get_u16),
        ("i2d64_num_get_u32", s_num_get_u32),
        ("i2d64_num_get_u64", s_num_get_u64),
        ("i2d64_num_get_f32", s_num_get_f32),
        ("i2d64_num_get_f64", s_num_get_f64),
        ("i2d64_num_get_f128", s_num_get_f128),
        ("i2d64_num_get_ptr", s_num_get_ptr),
        ("i2d64_numpunct_dot", s_numpunct_dot),
        ("i2d64_numpunct_comma", s_numpunct_comma),
        ("i2d64_numpunct_grouping", s_numpunct_grouping),
        ("i2d64_numpunct_true", s_numpunct_true),
        ("i2d64_numpunct_false", s_numpunct_false),
        // `numpunct<char>` non-virtual members (same ABI as the do_ virtuals).
        ("_ZNKSt3__18numpunctIcE13decimal_pointEv", s_numpunct_dot),
        ("_ZNKSt3__18numpunctIcE13thousands_sepEv", s_numpunct_comma),
        ("_ZNKSt3__18numpunctIcE8groupingEv", s_numpunct_grouping),
        ("_ZNKSt3__18numpunctIcE8truenameEv", s_numpunct_true),
        ("_ZNKSt3__18numpunctIcE9falsenameEv", s_numpunct_false),
        (
            "_ZNKSt3__120__vector_base_commonILb1EE20__throw_length_errorEv",
            s_pthread_ok,
        ),
        (
            "_ZNKSt3__120__vector_base_commonILb1EE20__throw_out_of_rangeEv",
            s_pthread_ok,
        ),
        (
            "_ZNKSt3__121__basic_string_commonILb1EE20__throw_length_errorEv",
            s_pthread_ok,
        ),
        (
            "_ZNKSt3__121__basic_string_commonILb1EE20__throw_out_of_rangeEv",
            s_pthread_ok,
        ),
        ("_ZNSt9exceptionD1Ev", s_pthread_ok),
        ("_ZNSt9exceptionD2Ev", s_pthread_ok),
        ("_ZNKSt9exception4whatEv", s_dlerror),
        ("_ZNSt11logic_errorC1EPKc", s_libcpp_stream_self),
        ("_ZNSt11logic_errorC2EPKc", s_libcpp_stream_self),
        ("_ZNSt11logic_errorD1Ev", s_pthread_ok),
        ("_ZNSt11logic_errorD2Ev", s_pthread_ok),
        ("_ZNSt13runtime_errorC1EPKc", s_runtime_error_cstr),
        ("_ZNSt13runtime_errorC2EPKc", s_runtime_error_cstr),
        ("_ZNSt13runtime_errorC1ERKS_", s_runtime_error_copy),
        ("_ZNSt13runtime_errorC2ERKS_", s_runtime_error_copy),
        ("_ZNSt13runtime_errorD0Ev", s_runtime_error_delete),
        ("_ZNSt13runtime_errorD1Ev", s_runtime_error_destroy),
        ("_ZNSt13runtime_errorD2Ev", s_runtime_error_destroy),
        ("_ZNKSt13runtime_error4whatEv", s_runtime_error_what),
        ("_ZNSt9bad_allocC1Ev", s_libcpp_stream_self),
        ("_ZNSt9bad_allocD1Ev", s_pthread_ok),
        ("__cxa_bad_cast", s_pthread_ok),
        ("__cxa_bad_typeid", s_pthread_ok),
        ("__cxa_throw_bad_array_new_length", s_cxa_throw),
        ("__cxa_rethrow", s_cxa_rethrow),
        ("__cxa_current_exception_type", s_pthread_ok),
        ("__dynamic_cast", s_swift_retain),
        // Swift runtime boundary
        ("swift_allocObject", s_swift_allocObject),
        ("swift_retain", s_swift_retain),
        ("swift_release", s_swift_release),
        ("swift_bridgeObjectRetain", s_swift_retain),
        ("swift_bridgeObjectRelease", s_swift_release),
        ("swift_unknownObjectRetain", s_swift_retain),
        ("swift_unknownObjectRelease", s_swift_release),
        ("swift_once", s_pthread_once),
        ("swift_beginAccess", s_pthread_ok),
        ("swift_endAccess", s_pthread_ok),
    ];
    tables.extend_from_slice(entries);
}

// ---------------------------------------------------------------------------
// C++ RTTI vtables
// ---------------------------------------------------------------------------

/// Names compare like `std::type_info` equality across images: pointer
/// equality first, then the mangled name (the `__name` field at +8).
/// Public for the Swift runtime's dynamic-cast type identity checks.
///
/// # Safety
/// `a` and `b` must be guest pointers to `std::type_info`-shaped objects
/// (or zero); the underlying reader probes guest memory only.
pub unsafe fn rtti_names_equal_pub(a: u64, b: u64) -> bool {
    rtti_names_equal(a, b)
}

unsafe fn rtti_names_equal(a: u64, b: u64) -> bool {
    if a == b {
        return true;
    }
    let na = crate::guest_read_u64(a + 8);
    let nb = crate::guest_read_u64(b + 8);
    if na == 0 || nb == 0 {
        return false;
    }
    crate::guest_string(na) == crate::guest_string(nb)
}

/// `__class_type_info::__do_catch(thrown, adjusted_ptr, outer)` - same type
/// only. Virtual slot 4 (vtable value + 32).
unsafe extern "C" fn rtti_class_do_catch(this: u64, thrown: u64, _adj: u64, _outer: u32) -> u32 {
    if rtti_names_equal(this, thrown) {
        1
    } else {
        0
    }
}

/// `__class_type_info::__do_upcast(dst_type, obj_ptr)` - slot 5 (+40).
unsafe extern "C" fn rtti_class_do_upcast(this: u64, dst: u64, _adj: u64) -> u32 {
    if rtti_names_equal(this, dst) {
        1
    } else {
        0
    }
}

unsafe fn rtti_virtual(up_this: u64, dst: u64, adj: u64, slot: u64) -> u32 {
    let vt = crate::guest_read_u64(up_this);
    let fn_ptr = crate::guest_read_u64(vt + slot);
    if fn_ptr < 0x10000 {
        return 0;
    }
    let f: extern "C" fn(u64, u64, u64) -> u32 = std::mem::transmute(fn_ptr);
    f(up_this, dst, adj)
}

/// `__si_class_type_info::__do_upcast` - walk the single base chain (the
/// primary base of a single-inheritance class sits at offset 0).
unsafe extern "C" fn rtti_si_do_upcast(this: u64, dst: u64, adj: u64) -> u32 {
    if rtti_names_equal(this, dst) {
        return 1;
    }
    let base = crate::guest_read_u64(this + 16);
    if base == 0 {
        return 0;
    }
    rtti_virtual(base, dst, adj, 40)
}

/// `__si_class_type_info::__do_catch` - equal type, else upcast the thrown
/// object to this base through the thrown type's own `__do_upcast`.
unsafe extern "C" fn rtti_si_do_catch(this: u64, thrown: u64, adj: u64, _outer: u32) -> u32 {
    if rtti_names_equal(this, thrown) {
        return 1;
    }
    rtti_virtual(thrown, this, adj, 40)
}

/// `__vmi_class_type_info::__do_upcast` - walk the base list honouring the
/// public bit and the recorded offsets (`offset_flags = offset<<8 | flags`).
unsafe extern "C" fn rtti_vmi_do_upcast(this: u64, dst: u64, adj: u64) -> u32 {
    if rtti_names_equal(this, dst) {
        return 1;
    }
    let count = crate::guest_read_u32(this + 20) as u64;
    if count > 16 {
        return 0;
    }
    for i in 0..count {
        let entry = this + 24 + i * 16;
        let base = crate::guest_read_u64(entry);
        let offset_flags = crate::guest_read_u64(entry + 8);
        if base == 0 || offset_flags & 2 == 0 {
            continue; // non-public base cannot be caught across the boundary
        }
        let offset = (offset_flags as i64) >> 8;
        if rtti_virtual(base, dst, adj, 40) != 0 {
            if adj != 0 && offset != 0 {
                let p = crate::guest_read_u64(adj);
                crate::guest_write_u64(adj, (p as i64).wrapping_add(offset) as u64);
            }
            return 1;
        }
    }
    0
}

unsafe extern "C" fn rtti_vmi_do_catch(this: u64, thrown: u64, adj: u64, _outer: u32) -> u32 {
    if rtti_names_equal(this, thrown) {
        return 1;
    }
    rtti_virtual(thrown, this, adj, 40)
}

unsafe extern "C" fn rtti_is_pointer(_this: u64) -> u32 {
    0
}

unsafe extern "C" fn rtti_noop(_this: u64) {}

unsafe extern "C" fn rtti_deleting_dtor(this: u64) {
    let _ = this;
}

/// Build a real vtable in guest memory: {offset-to-top, rtti, dtor, deleting
/// dtor, __is_pointer_p, __is_function_p, __do_catch, __do_upcast}. The
/// returned value is the OBJECT form (symbol + 16).
fn build_rtti_vtable(do_catch: usize, do_upcast: usize) -> GuestUSize {
    let vt = guest_malloc(128u64).to_bits();
    if vt == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(vt, 128);
        // [0] offset-to-top, [8] rtti pointer: a self-referential typeinfo
        // block is not needed by catch matching; leave the rtti slot as a
        // stable dummy typeinfo object.
        let rtti = guest_malloc(32u64).to_bits();
        if rtti != 0 {
            crate::guest_write_u64(rtti + 8, 0);
        }
        crate::guest_write_u64(vt + 8, rtti);
        crate::guest_write_u64(vt + 16, rtti_noop as *const () as usize as u64);
        crate::guest_write_u64(vt + 24, rtti_deleting_dtor as *const () as usize as u64);
        crate::guest_write_u64(vt + 32, rtti_is_pointer as *const () as usize as u64);
        crate::guest_write_u64(vt + 40, rtti_is_pointer as *const () as usize as u64);
        crate::guest_write_u64(vt + 48, do_catch as u64);
        crate::guest_write_u64(vt + 56, do_upcast as u64);
    }
    vt + 16
}

/// Resolve the HOST libc++abi's real vtable (object form = symbol + 16).
fn host_rtti_vtable(mangled: &str) -> GuestUSize {
    extern "C" {
        fn dlsym(handle: *mut core::ffi::c_void, sym: *const core::ffi::c_char)
            -> *mut core::ffi::c_void;
    }
    let cname = std::ffi::CString::new(mangled).unwrap_or_default();
    let p = unsafe { dlsym(std::ptr::null_mut(), cname.as_ptr()) } as u64;
    if p > 0x10000 {
        p + 16
    } else {
        0
    }
}

/// Register the C++ ABI RTTI vtables for guest typeinfo objects. These must
/// be REAL vtables: catch matching calls `__do_catch` through them, and the
/// previous dummy block aliased the iostream objects, so stream writes
/// corrupted the vtable and virtual calls jumped into heap buffers (the
/// ABSW2 SIGILL at a heap PC right after the JSON ParseError throw).
fn register_rtti_vtables(env: &mut Environment) {
    let kinds: [(&str, &str, u64, u64); 3] = [
        (
            "N10__cxxabiv117__class_type_infoE",
            "_ZTVN10__cxxabiv117__class_type_infoE",
            rtti_class_do_catch as *const () as usize as u64,
            rtti_class_do_upcast as *const () as usize as u64,
        ),
        (
            "N10__cxxabiv120__si_class_type_infoE",
            "_ZTVN10__cxxabiv120__si_class_type_infoE",
            rtti_si_do_catch as *const () as usize as u64,
            rtti_si_do_upcast as *const () as usize as u64,
        ),
        (
            "N10__cxxabiv121__vmi_class_type_infoE",
            "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
            rtti_vmi_do_catch as *const () as usize as u64,
            rtti_vmi_do_upcast as *const () as usize as u64,
        ),
    ];
    for (name, mangled, do_catch, do_upcast) in kinds {
        let value = host_rtti_vtable(mangled);
        let (value, src) = if value != 0 {
            (value, "host libc++abi")
        } else {
            (build_rtti_vtable(do_catch as usize, do_upcast as usize), "built-in")
        };
        if value == 0 {
            continue;
        }
        i2d64_log::log_info!("RTTI vtable for {name}: {src}");
        env.register_hle_variable(mangled, value);
        env.register_hle_variable(&format!("__{mangled}"), value);
    }
}

pub fn init(env: &mut Environment) {
    let main_q = crate::state(env).objc.alloc_object("OS_dispatch_queue");
    let global_q = crate::state(env).objc.alloc_object("OS_dispatch_queue");
    crate::state(env).dispatch.main_queue_ptr = main_q;
    crate::state(env).dispatch.global_queue_ptr = global_q;

    env.register_hle_variable("__dispatch_main_q", main_q);
    env.register_hle_variable("_dispatch_main_q", main_q);

    let blk_cls = crate::state(env)
        .objc
        .ensure_class("NSBlock", Some("NSObject"));
    env.register_hle_variable("__NSConcreteStackBlock", blk_cls);
    env.register_hle_variable("__NSConcreteGlobalBlock", blk_cls);
    env.register_hle_variable("__NSConcreteMallocBlock", blk_cls);
    env.register_hle_variable("_NSConcreteStackBlock", blk_cls);
    env.register_hle_variable("_NSConcreteGlobalBlock", blk_cls);
    env.register_hle_variable("_NSConcreteMallocBlock", blk_cls);

    // libc++ stream/locale globals + C++ ABI RTTI vtables. Every object
    // gets its OWN storage: stream state writes must never alias each
    // other or the RTTI vtables (the ABSW2 crash was a virtual call
    // through a vtable that std::cout writes had corrupted).
    let cpp_globals = guest_malloc(2048).to_bits();
    if cpp_globals != 0 {
        env.register_hle_variable(CODECVT_CHAR_ID, cpp_globals + 96);
        env.register_hle_variable(CTYPE_CHAR_ID, cpp_globals + 128);
        // Facet `locale::id` objects need distinct addresses: use_facet
        // dispatches on the id value, so aliased ids would return the
        // wrong facet.
        for sym in [
            NUMPUT_CHAR_ID,
            "__ZNSt3__17num_putIcNS_19ostreambuf_iteratorIcNS_11char_traitsIcEEEEE2idE",
        ] {
            env.register_hle_variable(sym, cpp_globals + 144);
        }
        for sym in [
            NUMGET_CHAR_ID,
            "__ZNSt3__17num_getIcNS_19istreambuf_iteratorIcNS_11char_traitsIcEEEEE2idE",
        ] {
            env.register_hle_variable(sym, cpp_globals + 176);
        }
        for sym in [NUMPUNCT_CHAR_ID, "__ZNSt3__18numpunctIcE2idE"] {
            env.register_hle_variable(sym, cpp_globals + 208);
        }
        for sym in [COLLATE_CHAR_ID, COLLATE_CHAR_ID_ALT] {
            env.register_hle_variable(sym, cpp_globals + 240);
        }
    }
    // std::cout/cerr/clog/cin: one 256-byte zeroed object each.
    for (i, names) in [
        ["__ZNSt3__14coutE", "_ZNSt3__14coutE"],
        ["__ZNSt3__14cerrE", "_ZNSt3__14cerrE"],
        ["__ZNSt3__14clogE", "_ZNSt3__14clogE"],
        ["__ZNSt3__13cinE", "_ZNSt3__13cinE"],
    ]
    .into_iter()
    .enumerate()
    {
        let obj = guest_malloc(256u64).to_bits();
        if obj == 0 {
            continue;
        }
        unsafe { crate::guest_zero(obj, 256) };
        for sym in names {
            env.register_hle_variable(sym, obj);
        }
        let _ = i;
    }
    for sym in ["__ZSt7nothrow", "_ZSt7nothrow"] {
        let obj = guest_malloc(16u64).to_bits();
        if obj != 0 {
            unsafe { crate::guest_zero(obj, 16) };
            env.register_hle_variable(sym, obj);
        }
    }
    // Real RTTI vtables (host libc++abi when available, built-in otherwise).
    register_rtti_vtables(env);
}

#[cfg(test)]
mod gcd_queue_tests {
    use super::*;
    use crate::state;

    fn new_env() -> Environment {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        init(&mut env);
        env
    }

    #[test]
    fn set_target_queue_records_the_edge() {
        let mut env = new_env();
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_dispatch_queue_create(&mut env, &mut regs);
        let queue = regs.x[0];
        let main = state(&mut env).dispatch.main_queue_ptr;

        regs.x[0] = queue;
        regs.x[1] = main;
        s_dispatch_set_target_queue(&mut env, &mut regs);

        regs.x[0] = queue;
        s_dispatch_get_target_queue(&mut env, &mut regs);
        assert_eq!(regs.x[0], main);
    }

    #[test]
    fn queue_label_matches_creation_label() {
        let mut env = new_env();
        let label = guest_strdup("com.example.work");

        let mut regs = Regs::new();
        regs.x[0] = label;
        s_dispatch_queue_create(&mut env, &mut regs);
        let queue = regs.x[0];

        s_dispatch_queue_get_label(&mut env, &mut regs);
        let first = regs.x[0];
        assert_eq!(
            unsafe { guest_string(first) }.as_deref(),
            Some("com.example.work")
        );

        // The label pointer handed out for a queue stays stable.
        regs.x[0] = queue;
        s_dispatch_queue_get_label(&mut env, &mut regs);
        assert_eq!(regs.x[0], first);
    }

    #[test]
    fn current_queue_label_names_the_main_queue() {
        let mut env = new_env();
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_dispatch_queue_get_label(&mut env, &mut regs);
        assert_eq!(
            unsafe { guest_string(regs.x[0]) }.as_deref(),
            Some("com.apple.main-thread")
        );
    }

    #[test]
    fn specific_values_are_scoped_per_queue() {
        let mut env = new_env();
        let main = state(&mut env).dispatch.main_queue_ptr;
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_dispatch_queue_create(&mut env, &mut regs);
        let other = regs.x[0];

        let key = 0x1234;
        let context = 0x5678;
        regs.x[0] = main;
        regs.x[1] = key;
        regs.x[2] = context;
        s_dispatch_queue_set_specific(&mut env, &mut regs);

        regs.x[0] = main;
        regs.x[1] = key;
        s_dispatch_queue_get_specific(&mut env, &mut regs);
        assert_eq!(regs.x[0], context);

        // Guest code runs on the main queue, so the unqualified lookup
        // resolves the main queue's binding.
        regs.x[0] = key;
        s_dispatch_get_specific(&mut env, &mut regs);
        assert_eq!(regs.x[0], context);

        regs.x[0] = other;
        regs.x[1] = key;
        s_dispatch_queue_get_specific(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}

#[cfg(test)]
mod facet_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    /// Environment with every HLE symbol registered, the libc++
    /// globals (`locale::id` objects) allocated, and the host-stub
    /// trampoline pool mapped (the loader normally does the latter).
    fn facet_env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);
        env
    }

    fn fetch_facet(env: &mut Environment, id_name: &str) -> GuestUSize {
        let id = *env.hle_variables.get(id_name).expect("id registered");
        let mut regs = Regs::new();
        regs.x[1] = id;
        s_libcpp_use_facet(env, &mut regs);
        regs.x[0]
    }

    #[test]
    fn cxa_type_name_reads_name_pointer_at_offset_8() {
        let env = Environment::new(Settings::default());
        let name = guest_malloc(16).to_bits();
        for (i, b) in b"St9exception\0".iter().enumerate() {
            unsafe { *((name + i as u64) as *mut u8) = *b };
        }
        let typeinfo = guest_malloc(16).to_bits();
        unsafe {
            // vtable pointer at +0 must not be mistaken for the name.
            guest_write_u64(typeinfo, 0xdead_beef);
            guest_write_u64(typeinfo + 8, name);
        }
        let got = unsafe { cxa_type_name(&env, typeinfo) };
        assert_eq!(got.as_deref(), Some("St9exception"));
        assert_eq!(unsafe { cxa_type_name(&env, 0) }, None);
    }

    #[test]
    fn use_facet_builds_numeric_facets_and_generic_fallback() {
        let mut env = facet_env();
        let num_put = fetch_facet(&mut env, NUMPUT_CHAR_ID);
        let num_get = fetch_facet(&mut env, NUMGET_CHAR_ID);
        let numpunct = fetch_facet(&mut env, NUMPUNCT_CHAR_ID);
        let ctype = fetch_facet(&mut env, CTYPE_CHAR_ID);
        assert!(num_put != 0 && num_get != 0 && numpunct != 0 && ctype != 0);
        assert_ne!(num_put, num_get);
        assert_ne!(num_put, numpunct);
        assert_ne!(num_put, ctype);
        // Cached: the second request returns the same facet object.
        assert_eq!(fetch_facet(&mut env, NUMPUT_CHAR_ID), num_put);
        assert_eq!(fetch_facet(&mut env, CTYPE_CHAR_ID), ctype);
        // Unknown ids get a benign generic facet instead of a fatal stop.
        let mut regs = Regs::new();
        regs.x[1] = 0x1234;
        s_libcpp_use_facet(&mut env, &mut regs);
        let fallback = regs.x[0];
        assert!(fallback != 0 && fallback != num_put && fallback != ctype);
        s_libcpp_use_facet(&mut env, &mut regs);
        assert_eq!(regs.x[0], fallback);
    }

    #[test]
    fn collate_facet_compares_transforms_and_hashes() {
        let mut env = facet_env();
        let collate = fetch_facet(&mut env, COLLATE_CHAR_ID);
        assert!(collate != 0);
        // The doubled-underscore alias resolves to the same cached facet.
        assert_eq!(fetch_facet(&mut env, COLLATE_CHAR_ID_ALT), collate);
        // Distinct from the generic fallback.
        assert_ne!(collate, fetch_facet(&mut env, CTYPE_CHAR_ID));

        // do_compare: "apple" < "banana", equal ranges compare equal.
        let a = guest_malloc(16).to_bits();
        let b = guest_malloc(16).to_bits();
        unsafe {
            crate::guest_write(a, b"apple");
            crate::guest_write(b, b"banana");
        }
        let mut regs = Regs::new();
        regs.x[1] = a;
        regs.x[2] = a + 5;
        regs.x[3] = b;
        regs.x[4] = b + 6;
        s_facet_collate_compare(&mut env, &mut regs);
        assert_eq!(regs.x[0], (-1i64) as u64);
        regs.x[3] = a;
        regs.x[4] = a + 5;
        s_facet_collate_compare(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);

        // do_transform is the C-locale identity.
        let sret = guest_malloc(32).to_bits();
        unsafe { crate::guest_zero(sret, 32) };
        regs = Regs::new();
        regs.x[1] = a;
        regs.x[2] = a + 5;
        regs.x[8] = sret;
        s_facet_collate_transform(&mut env, &mut regs);
        let bytes = unsafe { libcpp_string_read_bytes(sret) };
        assert_eq!(bytes, b"apple");

        // do_hash is deterministic and range-sensitive.
        regs = Regs::new();
        regs.x[1] = a;
        regs.x[2] = a + 5;
        s_facet_collate_hash(&mut env, &mut regs);
        let h1 = regs.x[0];
        s_facet_collate_hash(&mut env, &mut regs);
        assert_eq!(regs.x[0], h1);
        regs.x[2] = a + 4;
        s_facet_collate_hash(&mut env, &mut regs);
        assert_ne!(regs.x[0], h1);
    }

    /// streambuf with a 64-byte put area; returns (sbuf address, output buffer).
    fn put_streambuf(sbuf: &mut [u64; 8], out: &mut [u8; 64]) -> GuestUSize {
        let addr = sbuf.as_mut_ptr() as u64;
        unsafe {
            guest_write_u64(addr + 48, out.as_mut_ptr() as u64); // pptr
            guest_write_u64(addr + 56, out.as_mut_ptr() as u64 + 64); // epptr
        }
        addr
    }

    #[test]
    fn num_put_writes_signed_decimal_with_width_padding() {
        let mut env = facet_env();
        let mut sbuf = [0u64; 8];
        let mut out = [0u8; 64];
        let sbuf_addr = put_streambuf(&mut sbuf, &mut out);
        let mut ios = [0u64; 8];
        let ios_addr = ios.as_mut_ptr() as u64;
        unsafe {
            guest_write_u32(ios_addr + IOS_FMTFLAGS, 2); // dec
            guest_write_u64(ios_addr + IOS_WIDTH, 6);
        }
        let mut regs = Regs::new();
        regs.x[1] = sbuf_addr;
        regs.x[3] = ios_addr;
        regs.x[4] = u64::from(b'*');
        regs.x[5] = (-42i64) as u64;
        s_num_put_i64(&mut env, &mut regs);
        assert_eq!(&out[..6], b"***-42");
        // Width resets to zero after the insertion.
        assert_eq!(unsafe { guest_read_u64(ios_addr + IOS_WIDTH) }, 0);
        // Returned iterator keeps the streambuf and reports no failure.
        assert_eq!(regs.x[0], sbuf_addr);
        assert_eq!(regs.x[1], 0);
    }

#[allow(clippy::approx_constant)] // pinning decimal output, not pi
    #[test]
    fn num_put_formats_hex_showbase_and_floats() {
        let mut env = facet_env();
        let mut sbuf = [0u64; 8];
        let mut out = [0u8; 64];
        let sbuf_addr = put_streambuf(&mut sbuf, &mut out);
        let mut ios = [0u64; 8];
        let ios_addr = ios.as_mut_ptr() as u64;
        // hex | showbase | uppercase
        unsafe {
            guest_write_u32(
                ios_addr + IOS_FMTFLAGS,
                FMT_HEX | FMT_SHOWBASE | FMT_UPPERCASE,
            )
        };
        let mut regs = Regs::new();
        regs.x[1] = sbuf_addr;
        regs.x[3] = ios_addr;
        regs.x[4] = u64::from(b' ');
        regs.x[5] = 255;
        s_num_put_u64(&mut env, &mut regs);
        assert_eq!(&out[..4], b"0XFF");

        let mut out = [0u8; 64];
        let sbuf_addr = put_streambuf(&mut sbuf, &mut out);
        unsafe {
            guest_write_u32(ios_addr + IOS_FMTFLAGS, 0); // default floatfield
            guest_write_u64(ios_addr + IOS_PRECISION, 6);
        }
        let mut regs = Regs::new();
        regs.x[1] = sbuf_addr;
        regs.x[3] = ios_addr;
        regs.x[4] = u64::from(b' ');
        regs.v[0][0] = 3.14159f64.to_bits();
        s_num_put_f64(&mut env, &mut regs);
        assert_eq!(&out[..7], b"3.14159");
    }

    #[test]
    fn num_get_parses_signed_decimal_and_leaves_terminator() {
        let mut env = facet_env();
        let mut sbuf = [0u64; 8];
        let input = *b"  -1234x";
        let sbuf_addr = sbuf.as_mut_ptr() as u64;
        unsafe {
            guest_write_u64(sbuf_addr + 24, input.as_ptr() as u64); // gptr
            guest_write_u64(sbuf_addr + 32, input.as_ptr() as u64 + 8); // egptr
        }
        let mut ios = [0u64; 8];
        let ios_addr = ios.as_mut_ptr() as u64;
        unsafe { guest_write_u32(ios_addr + IOS_FMTFLAGS, 2) }; // dec
        let mut dst = 0u64;
        let mut err = 0xffff_ffffu32;
        let mut regs = Regs::new();
        regs.x[1] = sbuf_addr;
        regs.x[5] = ios_addr;
        regs.x[6] = &mut err as *mut u32 as u64;
        regs.x[7] = &mut dst as *mut u64 as u64;
        s_num_get_i64(&mut env, &mut regs);
        assert_eq!(dst, (-1234i64) as u64);
        assert_eq!(err, 0); // goodbit
                            // The 'x' terminator stays in the get area for the next extraction.
        assert_eq!(
            unsafe { guest_read_u64(sbuf_addr + 24) },
            input.as_ptr() as u64 + 7
        );
        // Returned iterator keeps the streambuf and is not exhausted.
        assert_eq!(regs.x[0], sbuf_addr);
        assert_eq!(regs.x[1], 0);
    }

    #[test]
    fn num_get_reports_failbit_on_garbage() {
        let mut env = facet_env();
        let mut sbuf = [0u64; 8];
        let input = *b"xyz\0\0\0\0\0";
        let sbuf_addr = sbuf.as_mut_ptr() as u64;
        unsafe {
            guest_write_u64(sbuf_addr + 24, input.as_ptr() as u64);
            guest_write_u64(sbuf_addr + 32, input.as_ptr() as u64 + 8);
        }
        let mut ios = [0u64; 8];
        let mut dst = 0x55u64;
        let mut err = 0u32;
        let mut regs = Regs::new();
        regs.x[1] = sbuf_addr;
        regs.x[5] = ios.as_mut_ptr() as u64;
        regs.x[6] = &mut err as *mut u32 as u64;
        regs.x[7] = &mut dst as *mut u64 as u64;
        s_num_get_i64(&mut env, &mut regs);
        assert_eq!(err, IOS_FAIL);
        assert_eq!(dst, 0x55); // value untouched on failure
    }
}

#[cfg(test)]
mod locale_name_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);
        env
    }

    #[test]
    fn locale_name_writes_classic_c_to_sret() {
        let mut env = env();
        // The exact missing symbol from the Minecraft crash report must
        // resolve (double-underscore prefix tolerance).
        let report_symbol = "__ZNKSt3__16locale4nameEv";
        assert!(env.dyld.lookup(report_symbol).is_some());
        let mut regs = Regs::new();
        let slot = guest_malloc(24).to_bits();
        regs.x[8] = slot;
        s_libcpp_locale_name(&mut env, &mut regs);
        assert_eq!(regs.x[0], slot); // sret convention
        assert_eq!(unsafe { libcpp_string_read_bytes(slot) }, b"C");
    }

    #[test]
    fn locale_classic_global_and_comparison() {
        let mut env = env();
        let mut regs = Regs::new();
        s_libcpp_locale_classic(&mut env, &mut regs);
        let classic = regs.x[0];
        assert!(classic != 0);
        regs.x[8] = guest_malloc(24).to_bits();
        s_libcpp_locale_global(&mut env, &mut regs);
        assert_eq!(regs.x[0], regs.x[8]);
        assert_eq!(unsafe { guest_read_u64(regs.x[8]) }, classic);
        s_libcpp_locale_eq(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
        s_libcpp_locale_ne(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}

#[cfg(test)]
mod semaphore_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        Environment::new(Settings::default())
    }

    #[test]
    fn latch_take_give_and_timeout() {
        let latch = Latch::new(1);
        assert!(latch.take(Wait::Try));
        assert!(!latch.take(Wait::Try));
        let deadline = Instant::now() + Duration::from_millis(1);
        assert!(!latch.take(Wait::Until(deadline)));
        latch.give();
        assert!(latch.take(Wait::Try));
    }

    #[test]
    fn latch_wakes_blocked_waiter() {
        let latch = Arc::new(Latch::new(0));
        let waiter = {
            let latch = latch.clone();
            std::thread::spawn(move || latch.take(Wait::Forever))
        };
        std::thread::sleep(Duration::from_millis(30));
        latch.give();
        assert!(waiter.join().unwrap());
    }

    #[test]
    fn dispatch_semaphore_wait_signal() {
        let mut env = env();
        let mut regs = Regs::new();
        regs.x[1] = 1;
        s_dispatch_semaphore_create(&mut env, &mut regs);
        let sem = regs.x[0];
        assert!(sem != 0);
        // Consumes the initial count.
        regs.x[0] = sem;
        regs.x[1] = 0;
        s_dispatch_semaphore_wait(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        // Try-wait on an empty semaphore returns the timeout unchanged.
        regs.x[0] = sem;
        regs.x[1] = 0;
        s_dispatch_semaphore_wait(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0);
        regs.x[0] = sem;
        s_dispatch_semaphore_signal(&mut env, &mut regs);
        regs.x[0] = sem;
        regs.x[1] = 0;
        s_dispatch_semaphore_wait(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn dispatch_group_enter_leave_wait() {
        let mut env = env();
        let mut regs = Regs::new();
        s_dispatch_group_create(&mut env, &mut regs);
        let group = regs.x[0];
        assert!(group != 0);
        regs.x[0] = group;
        s_dispatch_group_enter(&mut env, &mut regs);
        regs.x[0] = group;
        s_dispatch_group_enter(&mut env, &mut regs);
        regs.x[0] = group;
        regs.x[1] = 0;
        s_dispatch_group_wait(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0); // still pending
        regs.x[0] = group;
        s_dispatch_group_leave(&mut env, &mut regs);
        regs.x[0] = group;
        regs.x[1] = 0;
        s_dispatch_group_wait(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0);
        regs.x[0] = group;
        s_dispatch_group_leave(&mut env, &mut regs);
        regs.x[0] = group;
        regs.x[1] = 0;
        s_dispatch_group_wait(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0); // drained
    }

    #[test]
    fn posix_sem_lifecycle() {
        let mut env = env();
        let slot = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = slot;
        regs.x[2] = 1;
        s_sem_init(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        let sem = unsafe { guest_read_u64(slot) };
        assert!(sem != 0);
        regs.x[0] = sem;
        s_sem_wait(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        regs.x[0] = sem;
        s_sem_trywait(&mut env, &mut regs);
        assert_ne!(regs.x[0], 0); // drained: EAGAIN
        regs.x[0] = sem;
        s_sem_post(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        regs.x[0] = sem;
        s_sem_trywait(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        regs.x[0] = sem;
        regs.x[1] = guest_malloc(8).to_bits();
        s_sem_getvalue(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(unsafe { guest_read_u64(regs.x[1]) }, 0);
        regs.x[0] = sem;
        s_sem_destroy(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}

#[cfg(test)]
mod ostream_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);
        env
    }

    /// Build an ostream-shaped block whose virtual-base `basic_ios` sits at
    /// +0x40 (contains the ios_base) backed by a mock streambuf whose put
    /// area is `capacity` bytes. Returns (ostream, ios, buffer, out_ptr).
    fn make_stream(capacity: usize) -> (u64, u64, u64, u64) {
        let ostream = guest_malloc(0x100).to_bits();
        let ios = ostream + 0x40;
        let buffer = guest_malloc(64).to_bits();
        let out = guest_malloc(capacity as u64).to_bits();
        unsafe {
            crate::guest_zero(ostream, 0x100);
            crate::guest_zero(buffer, 64);
            guest_write_u64(buffer + 48, out); // pptr
            guest_write_u64(buffer + 56, out + capacity as u64); // epptr
            guest_write_u64(buffer + 8, out); // pbase
            guest_write_u64(buffer + 40, out + capacity as u64); // epptr-side base
        }
        (ostream, ios, buffer, out)
    }

    fn out_text(out: u64, capacity: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for i in 0..capacity {
            bytes.push(unsafe { *((out + i as u64) as *const u8) });
        }
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(capacity);
        bytes.truncate(len);
        bytes
    }

    #[test]
    fn ostream_ushort_and_chaining() {
        let mut env = env();
        let (ostream, ios, _buffer, out) = make_stream(64);
        let mut regs = Regs::new();
        regs.x[0] = ios;
        regs.x[1] = 0; // no external streambuf; registered below
        s_ios_init(&mut env, &mut regs);
        // Register the buffer now (ios_base::init with buffer)
        let mut regs = Regs::new();
        regs.x[0] = ios;
        regs.x[1] = _buffer;
        s_ios_init(&mut env, &mut regs);

        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = 42;
        s_libcpp_ostream_ls_t(&mut env, &mut regs);
        assert_eq!(regs.x[0], ostream); // chaining
        assert_eq!(out_text(out, 64), b"42");
    }

    #[test]
    fn ostream_hex_showbase_and_width() {
        let mut env = env();
        let (ostream, ios, buffer, out) = make_stream(64);
        let mut regs = Regs::new();
        regs.x[0] = ios;
        regs.x[1] = buffer;
        s_ios_init(&mut env, &mut regs);
        unsafe {
            guest_write_u32(ios + IOS_FMTFLAGS, IOS_HEX | IOS_SHOWBASE);
            guest_write_u64(ios + IOS_WIDTH, 8);
        }
        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = 42;
        s_libcpp_ostream_ls_j(&mut env, &mut regs);
        assert_eq!(out_text(out, 64), b"    0x2a"); // width 8: 4 spaces + "0x2a"
                                                    // width is consumed after one insertion
        assert_eq!(unsafe { guest_read_u64(ios + IOS_WIDTH) }, 0);
    }

    #[test]
    fn ostream_cstr_float_and_bool() {
        let mut env = env();
        let (ostream, ios, buffer, out) = make_stream(128);
        let mut regs = Regs::new();
        regs.x[0] = ios;
        regs.x[1] = buffer;
        s_ios_init(&mut env, &mut regs);

        let text = guest_malloc(16).to_bits();
        for (i, b) in b"v=1.5\0".iter().enumerate() {
            unsafe { *((text + i as u64) as *mut u8) = *b };
        }
        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = text;
        s_libcpp_ostream_ls_cstr(&mut env, &mut regs);

        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.v[0][0] = f64::to_bits(1.5);
        s_libcpp_ostream_ls_double(&mut env, &mut regs);

        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = 1;
        s_libcpp_ostream_ls_bool(&mut env, &mut regs);

        assert_eq!(out_text(out, 128), b"v=1.51.51");
    }

    #[test]
    fn ostream_put_write_and_boolalpha() {
        let mut env = env();
        let (ostream, ios, buffer, out) = make_stream(64);
        let mut regs = Regs::new();
        regs.x[0] = ios;
        regs.x[1] = buffer;
        s_ios_init(&mut env, &mut regs);
        unsafe { guest_write_u32(ios + IOS_FMTFLAGS, IOS_BOOLALPHA) };

        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = b'[' as u64;
        s_libcpp_ostream_put(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = 0;
        s_libcpp_ostream_ls_bool(&mut env, &mut regs);
        let data = guest_malloc(4).to_bits();
        for (i, b) in b"]!".iter().enumerate() {
            unsafe { *((data + i as u64) as *mut u8) = *b };
        }
        let mut regs = Regs::new();
        regs.x[0] = ostream;
        regs.x[1] = data;
        regs.x[2] = 2;
        s_libcpp_ostream_write(&mut env, &mut regs);
        assert_eq!(out_text(out, 64), b"[false]!");
    }
}

#[cfg(test)]
mod string_family_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn env() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        crate::register_all(&mut env);
        env
    }

    fn make_string(text: &[u8]) -> u64 {
        let obj = guest_malloc(32).to_bits();
        unsafe { libcpp_string_write_bytes(obj, text, 0) };
        obj
    }

    fn read_string(obj: u64) -> Vec<u8> {
        unsafe { libcpp_string_read_bytes(obj) }
    }

    #[test]
    fn resolves_minecraft_crash_mangling() {
        // The exact missing symbol from the Minecraft crash report —
        // including the report's double-underscore spelling.
        let m = "_ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_";
        assert!(family_resolve(m).is_some());
        assert!(family_resolve(&format!("_{m}")).is_some());
        // The 1st arg is a const char* and the 2nd a const string& — which
        // is what the crash registers showed (x0 = literal in __TEXT,
        // x1 = static string in __DATA).
        let _ = family_resolve(m).unwrap();
    }

    #[test]
    fn operator_plus_all_shapes() {
        let mut env = env();
        let world = make_string(b"world");
        let hello = guest_malloc(16).to_bits();
        for (i, b) in b"hello \0".iter().enumerate() {
            unsafe { *((hello as *mut u8).add(i)) = *b };
        }
        let sret = make_string(b"");

        // const char* + const string&  (the Minecraft crash shape)
        let mut regs = Regs::new();
        regs.x[0] = hello;
        regs.x[1] = world;
        regs.x[8] = sret;
        s_str_plus_cs(&mut env, &mut regs);
        assert_eq!(regs.x[0], sret);
        assert_eq!(read_string(sret), b"hello world");

        // const string& + const char*
        let mut regs = Regs::new();
        regs.x[0] = world;
        regs.x[1] = hello;
        regs.x[8] = sret;
        s_str_plus_sc(&mut env, &mut regs);
        assert_eq!(read_string(sret), b"worldhello ");

        // string + string
        let bang = make_string(b"!");
        let mut regs = Regs::new();
        regs.x[0] = world;
        regs.x[1] = bang;
        regs.x[8] = sret;
        s_str_plus_ss(&mut env, &mut regs);
        assert_eq!(read_string(sret), b"world!");

        // string + char
        let mut regs = Regs::new();
        regs.x[0] = world;
        regs.x[1] = b'?' as u64;
        regs.x[8] = sret;
        s_str_plus_sq(&mut env, &mut regs);
        assert_eq!(read_string(sret), b"world?");

        // char + string
        let mut regs = Regs::new();
        regs.x[0] = b'>' as u64;
        regs.x[1] = world;
        regs.x[8] = sret;
        s_str_plus_qs(&mut env, &mut regs);
        assert_eq!(read_string(sret), b">world");
    }

    #[test]
    fn comparisons_and_plus_assign() {
        let mut env = env();
        let a = make_string(b"apple");
        let b = make_string(b"banana");
        let mut regs = Regs::new();
        regs.x[0] = a;
        regs.x[1] = b;
        s_str_lt_ss(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
        regs.x[0] = a;
        regs.x[1] = a;
        s_str_eq_ss(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
        regs.x[0] = a;
        regs.x[1] = b;
        s_str_ge_ss(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);

        // operator+=(const string&)
        let tail = make_string(b"sauce");
        regs.x[0] = a;
        regs.x[1] = tail;
        s_str_plus_assign_s(&mut env, &mut regs);
        assert_eq!(regs.x[0], a);
        assert_eq!(read_string(a), b"applesauce");
    }

    #[test]
    fn replace_swap_resize() {
        let mut env = env();
        let s = make_string(b"hello world");
        let mut regs = Regs::new();
        regs.x[0] = s;
        regs.x[1] = 6;
        regs.x[2] = 5;
        regs.x[3] = make_string(b"rust");
        s_string_replace_mmstr(&mut env, &mut regs);
        assert_eq!(read_string(s), b"hello rust");

        let t = make_string(b"other");
        regs.x[0] = s;
        regs.x[1] = t;
        s_string_swap(&mut env, &mut regs);
        assert_eq!(read_string(s), b"other");
        assert_eq!(read_string(t), b"hello rust");

        regs.x[0] = s;
        regs.x[1] = 3;
        s_string_resize_n(&mut env, &mut regs);
        assert_eq!(read_string(s), b"oth");
    }

    #[test]
    fn to_string_and_stoi() {
        let mut env = env();
        let sret = make_string(b"");
        let mut regs = Regs::new();
        regs.x[0] = 42;
        regs.x[8] = sret;
        s_to_string_i(&mut env, &mut regs);
        assert_eq!(read_string(sret), b"42");

        let mut regs = Regs::new();
        regs.x[0] = u64::MAX - 7; // -8 as i64
        regs.x[8] = sret;
        s_to_string_l(&mut env, &mut regs);
        assert_eq!(read_string(sret), b"-8");

        let input = make_string(b"  123abc");
        let endptr = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = input;
        regs.x[1] = endptr;
        regs.x[2] = 10;
        s_stoi(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i32, 123);
        let end = unsafe { crate::guest_read_u64(endptr) };
        let data = input + 1; // short-string data
        assert_eq!(end - data, 5); // "  123" consumed

        // hex with base 0
        let input = make_string(b"0x2a?");
        let mut regs = Regs::new();
        regs.x[0] = input;
        regs.x[1] = 0;
        regs.x[2] = 0;
        s_stoi(&mut env, &mut regs);
        assert_eq!(regs.x[0] as i32, 42);
    }

    #[test]
    fn future_mangling_shapes_resolve() {
        // Rvalue-overload spellings and unknown substitution indices must
        // route through the same family. (operator+(string&&, string&&)
        // still *returns* basic_string by value; the `O` marks the params.)
        let plus_rvalue =
            "_ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEOS6_OS6_";
        assert!(family_resolve(plus_rvalue).is_some());
        let eq_form = "_ZNSt3__1eqIcNS_11char_traitsIcEENS_9allocatorIcEEEbRKS3_S7_";
        assert!(family_resolve(eq_form).is_some());
        let tostr = "_ZNSt3__19to_stringEd";
        assert!(family_resolve(tostr).is_some());
        assert!(family_resolve(
            "_ZNSt3__15stollERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEEPmi"
        )
        .is_some());
    }
}

#[cfg(test)]
mod threadid_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    #[test]
    fn pthread_threadid_np_writes_stable_tid() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");

        let out = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = 0; // current thread
        regs.x[1] = out;
        s_pthread_threadid_np(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        let tid = unsafe { crate::guest_read_u64(out) };
        assert_ne!(tid, 0);

        // Stable across calls.
        let mut regs = Regs::new();
        regs.x[1] = out;
        s_pthread_threadid_np(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, tid);
        // Darwin truth: the kernel tid is never the pthread_t pointer.
        // Games pair pthread_self() with pthread_threadid_np() and abort
        // when they come back identical.
        let mut regs = Regs::new();
        s_pthread_self(&mut env, &mut regs);
        assert_ne!(regs.x[0], tid, "kernel tid must differ from pthread_t");
        assert_eq!(thread_kernel_tid(regs.x[0]), tid);

        // A different thread handle gets its own, different kernel tid.
        let mut regs = Regs::new();
        regs.x[0] = 0x7000_0442;
        regs.x[1] = out;
        s_pthread_threadid_np(&mut env, &mut regs);
        let other = unsafe { crate::guest_read_u64(out) };
        assert_ne!(other, tid);
        assert_eq!(other, thread_kernel_tid(0x7000_0442));
    }
}

#[cfg(test)]
mod attr_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    #[test]
    fn attr_getset_roundtrip_and_outparams() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let attr = guest_malloc(64).to_bits();
        let out = guest_malloc(8).to_bits();

        let mut regs = Regs::new();
        regs.x[0] = attr;
        s_pthread_attr_init(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);

        // The Minecraft crash shape: getguardsize writes the out param.
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = out;
        s_pthread_attr_getguardsize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 4096);

        // setstacksize -> getstacksize roundtrip.
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = 0x80_0000; // 8 MiB like the Minecraft report
        s_pthread_attr_setstacksize(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = out;
        s_pthread_attr_getstacksize(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 0x80_0000);

        // guardsize set/get.
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = 16 * 1024;
        s_pthread_attr_setguardsize(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = out;
        s_pthread_attr_getguardsize(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 16 * 1024);

        // detachstate roundtrip.
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = 2; // PTHREAD_CREATE_DETACHED
        s_pthread_attr_setdetachstate(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = out;
        s_pthread_attr_getdetachstate(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 2);

        // Unknown attr pointer still yields sane defaults (games that
        // memset their own storage must not get garbage back).
        let mut regs = Regs::new();
        regs.x[0] = 0x7000_ABC0;
        regs.x[1] = out;
        s_pthread_attr_getguardsize(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 4096);
    }

    #[test]
    fn condattr_clock_roundtrip() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let attr = guest_malloc(64).to_bits();
        let out = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = attr;
        s_pthread_condattr_init(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = 6; // CLOCK_MONOTONIC
        s_pthread_condattr_setclock(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = attr;
        regs.x[1] = out;
        s_pthread_condattr_getclock(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 6);
    }
}

#[cfg(test)]
mod pthread_stack_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    #[test]
    fn attr_setstack_follows_apple_convention() {
        // Apple libpthread: SUSv3 setstack(low, size) stores low+size as
        // the attr's stackaddr (the high end, == pthread_get_stackaddr_np).
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let attr_addr = guest_malloc(64).to_bits();

        let mut regs = Regs::new();
        regs.x[0] = attr_addr;
        regs.x[1] = 0x5000_0000;
        regs.x[2] = 0x4_0000;
        s_pthread_attr_setstack(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);

        let out = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = attr_addr;
        regs.x[1] = out;
        s_pthread_attr_getstackaddr(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 0x5004_0000);

        let out = guest_malloc(16).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = attr_addr;
        regs.x[1] = out;
        regs.x[2] = out + 8;
        s_pthread_attr_getstack(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 0x5000_0000);
        assert_eq!(unsafe { crate::guest_read_u64(out + 8) }, 0x4_0000);
    }

    #[test]
    fn get_stackaddr_np_honors_the_thread_handle() {
        // MC 1.17.0 shape: mmap a custom stack, setstack it on the attr,
        // create the worker, then query the worker's stack bounds before
        // the worker has run a single instruction.
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let attr_addr = guest_malloc(64).to_bits();

        let mut regs = Regs::new();
        regs.x[0] = attr_addr;
        regs.x[1] = 0x5000_0000;
        regs.x[2] = 0x4_0000;
        s_pthread_attr_setstack(&mut env, &mut regs);

        let out = guest_malloc(8).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = out;
        regs.x[1] = attr_addr;
        regs.x[2] = 0;
        regs.x[3] = 0;
        s_pthread_create(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        let handle = unsafe { crate::guest_read_u64(out) };
        assert_ne!(handle, 0);

        let mut regs = Regs::new();
        regs.x[0] = handle;
        s_pthread_get_stackaddr_np(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0x5004_0000);

        let mut regs = Regs::new();
        regs.x[0] = handle;
        s_pthread_get_stacksize_np(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0x4_0000);

        // Main thread keeps the default 8 MiB stack.
        let mut regs = Regs::new();
        regs.x[0] = MAIN_PTHREAD;
        s_pthread_get_stacksize_np(&mut env, &mut regs);
        assert_eq!(regs.x[0], 8 * 1024 * 1024);
    }

    #[test]
    fn attr_getstacksize_defaults_to_8mib() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let attr_addr = guest_malloc(64).to_bits();
        let out = guest_malloc(8).to_bits();

        let mut regs = Regs::new();
        regs.x[0] = attr_addr;
        regs.x[1] = out;
        s_pthread_attr_getstacksize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 8 * 1024 * 1024);
    }
}

#[cfg(test)]
mod thread_struct_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    #[test]
    fn thread_local_data_returns_stable_per_thread_slot() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");

        // The slot is a real guest-memory cell: writing the __thread_struct*
        // through it must be readable back (the old stub returned a pthread
        // handle here and guests wrote through it as an address).
        let mut regs = Regs::new();
        s_libcpp_thread_local_data(&mut env, &mut regs);
        let slot = regs.x[0];
        assert!(
            slot >= 0x10000,
            "slot must be a guest address, got {slot:#x}"
        );
        assert_eq!(unsafe { crate::guest_read_u64(slot) }, 0);
        unsafe { crate::guest_write_u64(slot, 0x1234_0000) };
        assert_eq!(unsafe { crate::guest_read_u64(slot) }, 0x1234_0000);

        // Stable across calls for the same thread.
        let mut regs = Regs::new();
        s_libcpp_thread_local_data(&mut env, &mut regs);
        assert_eq!(regs.x[0], slot);
        assert_eq!(unsafe { crate::guest_read_u64(slot) }, 0x1234_0000);

        // Slots are keyed per thread handle: a second handle gets its own
        // cell, so thread_local state can never alias across threads.
        let handle_a = pthread_handle(&env);
        let slot_a = thread_local_slots().lock().unwrap()[&handle_a];
        thread_local_slots()
            .lock()
            .unwrap()
            .insert(0x7000_0555, 0x6677_0000);
        let slot_b = thread_local_slots().lock().unwrap()[&0x7000_0555];
        assert_ne!(slot_a, slot_b);
    }

    #[test]
    fn thread_struct_tracks_and_frees_dtor_list() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let this = guest_malloc(32).to_bits();

        // ctor: fresh list.
        let mut regs = Regs::new();
        regs.x[0] = this;
        s_libcpp_thread_struct_ctor(&mut env, &mut regs);
        assert!(thread_struct_lists()
            .lock()
            .unwrap()
            .get(&this)
            .unwrap()
            .is_empty());

        // __push_back(func, arg) appends in order.
        for i in 0..3u64 {
            let mut regs = Regs::new();
            regs.x[0] = this;
            regs.x[1] = 0x10_0000 + i * 4; // dummy guest fns
            regs.x[2] = 0x4000 + i;
            s_libcpp_thread_struct_push_back(&mut env, &mut regs);
        }
        assert_eq!(
            thread_struct_lists()
                .lock()
                .unwrap()
                .get(&this)
                .unwrap()
                .len(),
            3
        );

        // dtor drains the list (and runs entries - dummy fns are unmapped
        // so the calls fail softly; the bookkeeping must still clear).
        let mut regs = Regs::new();
        regs.x[0] = this;
        s_libcpp_thread_struct_dtor(&mut env, &mut regs);
        assert!(thread_struct_lists().lock().unwrap().get(&this).is_none());
    }

    #[test]
    fn thread_struct_ctor_reinitializes() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        let this = guest_malloc(32).to_bits();

        let mut regs = Regs::new();
        regs.x[0] = this;
        s_libcpp_thread_struct_ctor(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = this;
        regs.x[1] = 0x20_0000;
        regs.x[2] = 1;
        s_libcpp_thread_struct_push_back(&mut env, &mut regs);
        // Re-constructing resets the list (fresh __thread_struct).
        let mut regs = Regs::new();
        regs.x[0] = this;
        s_libcpp_thread_struct_ctor(&mut env, &mut regs);
        assert!(thread_struct_lists()
            .lock()
            .unwrap()
            .get(&this)
            .unwrap()
            .is_empty());
    }
}


#[cfg(test)]
mod string_fast_path_tests {
    use super::*;
    use i2d64_core::settings::Settings;

    fn setup() -> Environment {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("trampoline pool");
        env
    }

    #[test]
    fn copy_ctor_short_is_verbatim_struct_copy() {
        let mut env = setup();
        let src = guest_malloc(24).to_bits();
        let dst = guest_malloc(24).to_bits();
        unsafe {
            crate::guest_zero(src, 24);
            std::ptr::copy_nonoverlapping(b"hello".as_ptr(), src as *mut u8, 5);
            *((src + 23) as *mut u8) = 5; // SSO size tag
        }
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        s_libcpp_string_copy_ctor(&mut env, &mut regs);
        assert_eq!(regs.x[0], dst);
        unsafe {
            let bytes = libcpp_string_view(dst);
            assert_eq!(bytes, b"hello");
            let tag = *((dst + 23) as *const u8);
            assert_eq!(tag & 0x80, 0, "copy of a short string stays short");
        }
    }

    #[test]
    fn copy_ctor_long_roundtrips_binary_bytes() {
        let mut env = setup();
        let payload: Vec<u8> = (0..64u8).map(|i| i | 0x80).collect(); // >= 0x80 bytes
        let src = guest_malloc(24).to_bits();
        let dst = guest_malloc(24).to_bits();
        unsafe { libcpp_string_construct(src, &payload, payload.len()) };
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        s_libcpp_string_copy_ctor(&mut env, &mut regs);
        unsafe {
            assert_eq!(libcpp_string_view(dst), payload.as_slice());
            let tag = *((dst + 23) as *const u8);
            assert_ne!(tag & 0x80, 0, "copy of a long string is long");
        }
    }

    #[test]
    fn assign_handles_self_and_cross_layout() {
        let mut env = setup();
        let long = guest_malloc(24).to_bits();
        let short = guest_malloc(24).to_bits();
        unsafe {
            libcpp_string_construct(long, b"012345678901234567890123456789", 30);
            libcpp_string_construct(short, b"abc", 3);
        }
        // long <- short
        let mut regs = Regs::new();
        regs.x[0] = long;
        regs.x[1] = short;
        s_libcpp_string_copy(&mut env, &mut regs);
        assert_eq!(unsafe { libcpp_string_view(long) }, b"abc");
        // short <- long
        let mut regs = Regs::new();
        regs.x[0] = short;
        regs.x[1] = long;
        s_libcpp_string_copy(&mut env, &mut regs);
        assert_eq!(unsafe { libcpp_string_view(short) }, b"abc");
        // self-assign is a no-op
        let mut regs = Regs::new();
        regs.x[0] = short;
        regs.x[1] = short;
        s_libcpp_string_copy(&mut env, &mut regs);
        assert_eq!(unsafe { libcpp_string_view(short) }, b"abc");
    }

    #[test]
    fn compare_uses_raw_bytes_not_utf8() {
        let mut env = setup();
        let a = guest_malloc(24).to_bits();
        unsafe {
            crate::guest_zero(a, 24);
            std::ptr::copy_nonoverlapping(b"a\xff".as_ptr(), a as *mut u8, 2);
            *((a + 23) as *mut u8) = 2;
        }
        let cstr = guest_malloc(8).to_bits();
        unsafe {
            std::ptr::copy_nonoverlapping(b"ab\0".as_ptr(), cstr as *mut u8, 3);
        }
        // "a\xff" > "ab" by raw byte order (0xff > 'b'); a lossy UTF-8
        // round-trip would corrupt the 0xff and change the result.
        let mut regs = Regs::new();
        regs.x[0] = a;
        regs.x[1] = cstr;
        s_libcpp_string_compare_pkc(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
    }

    #[test]
    fn ctor_pkc_preserves_binary_keys() {
        let mut env = setup();
        let cstr = guest_malloc(8).to_bits();
        unsafe {
            std::ptr::copy_nonoverlapping(b"k\x80\x90\0".as_ptr(), cstr as *mut u8, 4);
        }
        let dst = guest_malloc(24).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = cstr;
        s_libcpp_string_ctor_pkc(&mut env, &mut regs);
        assert_eq!(unsafe { libcpp_string_view(dst) }, b"k\x80\x90");
    }
}


#[cfg(test)]
mod string_pushback_fastpath_tests {
    use super::*;
    use i2d64_core::abi::Regs;
    use i2d64_core::memory::guest_malloc;
    use i2d64_core::settings::Settings;

    /// push_back/append fast paths must produce byte-identical strings to
    /// the slow path, including the SSO -> heap growth boundary.
    #[test]
    fn push_back_grows_sso_and_heap() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        let this = guest_malloc(24).to_bits();
        unsafe { crate::guest_zero(this, 24) };
        // 30 push_backs: 22 SSO + 8 past the SSO boundary (slow-path grow).
        for i in 0..30u64 {
            let mut regs = Regs::new();
            regs.x[0] = this;
            regs.x[1] = b'a' as u64 + (i % 26);
            s_libcpp_string_push_back(&mut env, &mut regs);
        }
        let bytes = unsafe { libcpp_string_read_bytes(this) };
        let expect: Vec<u8> = (0..30u64).map(|i| b'a' + (i % 26) as u8).collect();
        assert_eq!(bytes, expect);
        // append fast path onto the now-heap string with spare capacity.
        let extra = guest_malloc(8).to_bits();
        unsafe { crate::guest_write(extra, b"xyz") };
        let mut regs = Regs::new();
        regs.x[0] = this;
        regs.x[1] = extra;
        regs.x[2] = 3;
        s_libcpp_string_append_pkcm(&mut env, &mut regs);
        let mut expect2 = expect.clone();
        expect2.extend_from_slice(b"xyz");
        assert_eq!(unsafe { libcpp_string_read_bytes(this) }, expect2);
    }

    /// libc++ strings keep a NUL at data[size] for c_str() - the fast
    /// paths must too, and must never write past the reserved byte.
    #[test]
    fn push_back_keeps_cstr_nul_after_shrink() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        let this = guest_malloc(24).to_bits();
        unsafe { crate::guest_zero(this, 24) };
        let push = |env: &mut Environment, ch: u8| {
            let mut regs = Regs::new();
            regs.x[0] = this;
            regs.x[1] = ch as u64;
            s_libcpp_string_push_back(env, &mut regs);
        };
        // Build 12 chars (SSO), verify NUL after every push.
        for i in 0..12u64 {
            push(&mut env, b'A' + i as u8);
            let bytes = unsafe { libcpp_string_read_bytes(this) };
            assert_eq!(bytes.len() as u64, i + 1);
            // c_str() NUL: raw byte right after the last char.
            let raw_at = |off: u64| -> u8 { unsafe { *((this + off) as *const u8) } };
            assert_eq!(raw_at(i + 1), 0, "SSO NUL missing after push {i}");
        }
        // Shrink to 3 chars (stale tail "DEFGHIJKL" must be cut + NULled).
        let mut regs = Regs::new();
        regs.x[0] = this;
        regs.x[1] = 3;
        regs.x[2] = 0;
        s_libcpp_string_resize(&mut env, &mut regs);
        assert_eq!(unsafe { libcpp_string_read_bytes(this) }, b"ABC".to_vec());
        // Push again: without the NUL fix this reads the stale tail.
        push(&mut env, b'Z');
        assert_eq!(unsafe { libcpp_string_read_bytes(this) }, b"ABCZ".to_vec());
        let raw_at = |off: u64| -> u8 { unsafe { *((this + off) as *const u8) } };
        assert_eq!(raw_at(4), 0, "SSO NUL missing after shrink+push");
        // Cross into the heap path and verify the NUL there too.
        for _ in 0..40 {
            push(&mut env, b'q');
        }
        let bytes = unsafe { libcpp_string_read_bytes(this) };
        assert_eq!(bytes.len(), 44);
        assert!(bytes.ends_with(b"Z") || bytes.ends_with(b"q"));
        let tag = unsafe { *((this + 23) as *const u8) };
        assert!(tag & 0x80 != 0, "expected heap string");
        let dp = unsafe { crate::guest_read_u64(this) };
        let sz = unsafe { crate::guest_read_u64(this + 8) };
        assert_eq!(unsafe { *((dp + sz) as *const u8) }, 0, "heap NUL missing");
    }
}

#[cfg(test)]
mod call_once_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn first_caller_claims_unset_flag() {
        let flag = AtomicU64::new(ONCE_UNSET);
        assert_eq!(
            claim_once_flag(&flag, std::time::Duration::from_secs(60), || {}),
            Ok(true)
        );
        assert_eq!(flag.load(Ordering::Acquire), ONCE_PENDING);
    }

    #[test]
    fn waiter_returns_on_complete() {
        let flag = AtomicU64::new(ONCE_COMPLETE);
        assert_eq!(
            claim_once_flag(&flag, std::time::Duration::from_secs(60), || {}),
            Ok(false)
        );
    }

    #[test]
    fn waiter_steals_flag_abandoned_by_dead_initializer() {
        // A signal-death exit longjmps past the reset guard and leaves
        // PENDING behind forever - the waiter must steal it (r57).
        let flag = AtomicU64::new(ONCE_PENDING);
        assert_eq!(
            claim_once_flag(&flag, std::time::Duration::ZERO, || {}),
            Ok(true)
        );
        assert_eq!(flag.load(Ordering::Acquire), ONCE_PENDING);
    }

    #[test]
    fn waiter_parks_until_initializer_completes() {
        let flag = std::sync::Arc::new(AtomicU64::new(ONCE_PENDING));
        let init = std::sync::Arc::clone(&flag);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            init.store(ONCE_COMPLETE, Ordering::Release);
        });
        assert_eq!(
            claim_once_flag(&flag, std::time::Duration::from_secs(60), || {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }),
            Ok(false)
        );
    }

    #[test]
    fn corrupt_flag_reports_error() {
        let flag = AtomicU64::new(7);
        assert_eq!(
            claim_once_flag(&flag, std::time::Duration::ZERO, || {}),
            Err(7)
        );
    }
}
