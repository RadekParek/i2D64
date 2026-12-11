/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Darwin libc++ shared future state, including state created by guest templates.

use super::{
    build_libcpp_object, call_shared_destructor, guest_free, guest_malloc, guest_read_u32,
    guest_read_u64, guest_write_u32, guest_write_u64, native, Environment, HostFn, Regs,
};
use i2d64_core::mem::MutVoidPtr;
use std::sync::atomic::{AtomicI64, Ordering};

// __shared_count is followed by exception_ptr, pthread_mutex_t, and pthread_cond_t.
const OWNERS: u64 = 8;
const EXCEPTION: u64 = 16;
const MUTEX: u64 = 24;
const CONDITION: u64 = 88;
const FLAGS: u64 = 136;
const STATE_SIZE: u64 = 144;
const VALUE: u32 = 1;
const HAS_FUTURE: u32 = 2;
const READY: u32 = 4;
const DEFERRED: u32 = 8;
pub(crate) const VTABLE: &str = "__ZTVNSt3__117__assoc_sub_stateE";
const VTABLE_SYMBOLS: &[&str] = &[
    "_ZNSt3__117__assoc_sub_stateD1Ev",
    "_ZNSt3__117__assoc_sub_stateD0Ev",
    "i2d64_assoc_sub_state_release",
    "_ZNSt3__117__assoc_sub_state9__executeEv",
];

pub(crate) fn vtable(env: &mut Environment, regs: &mut Regs) -> u64 {
    if let Some(&address) = env.hle_variables.get(VTABLE) {
        return address;
    }
    let (object, _) = build_libcpp_object(env, regs, VTABLE_SYMBOLS, 8, 0);
    let address_point = unsafe { guest_read_u64(object) };
    env.register_hle_variable(VTABLE, address_point - 16);
    address_point - 16
}

fn sync(env: &mut Environment, regs: &Regs, function: HostFn, address: u64) {
    let mut call = *regs;
    call.x[0] = address;
    function(env, &mut call);
    if call.x[0] != 0 {
        env.stop_with_report("libc++ future synchronization failed", regs);
    }
}

fn wait_ready(env: &mut Environment, regs: &Regs, state: u64) -> bool {
    let flags = unsafe { guest_read_u32(state + FLAGS) };
    if flags & READY == 0 && flags & DEFERRED != 0 {
        unsafe { guest_write_u32(state + FLAGS, flags & !DEFERRED) };
        sync(env, regs, native::mutex_unlock, state + MUTEX);
        let mut call = *regs;
        call.x[0] = state;
        call_shared_destructor(env, &call, 3); // __execute
        return false;
    }
    while unsafe { guest_read_u32(state + FLAGS) } & READY == 0 {
        let mut wait = *regs;
        wait.x[0] = state + CONDITION;
        native::wait(env, &mut wait, state + MUTEX, None);
        if wait.x[0] != 0 {
            sync(env, regs, native::mutex_unlock, state + MUTEX);
            env.stop_with_report("libc++ future wait failed", regs);
        }
    }
    true
}

fn s_wait(env: &mut Environment, regs: &mut Regs) {
    let state = regs.x[0];
    sync(env, regs, native::mutex_lock, state + MUTEX);
    if wait_ready(env, regs, state) {
        sync(env, regs, native::mutex_unlock, state + MUTEX);
    }
}

fn s_sub_wait(env: &mut Environment, regs: &mut Regs) {
    if !wait_ready(env, regs, regs.x[0]) {
        unsafe { *((regs.x[1] + 8) as *mut u8) = 0 };
    }
}

fn s_execute(env: &mut Environment, regs: &mut Regs) {
    env.stop_with_report("libc++ cannot execute a future with no deferred task", regs);
}

fn s_state_destroy(env: &mut Environment, regs: &mut Regs) {
    sync(env, regs, native::cond_destroy, regs.x[0] + CONDITION);
    sync(env, regs, native::mutex_destroy, regs.x[0] + MUTEX);
}

fn s_state_delete(env: &mut Environment, regs: &mut Regs) {
    s_state_destroy(env, regs);
    guest_free(MutVoidPtr::from_bits(regs.x[0]));
}

fn release(env: &mut Environment, regs: &Regs, state: u64) {
    let owners = unsafe { AtomicI64::from_ptr((state + OWNERS) as *mut i64) };
    if owners.fetch_sub(1, Ordering::AcqRel) == 0 {
        let mut call = *regs;
        call.x[0] = state;
        call_shared_destructor(env, &call, 2);
    }
}

fn s_future_destroy(env: &mut Environment, regs: &mut Regs) {
    let state = unsafe { guest_read_u64(regs.x[0]) };
    if state != 0 {
        release(env, regs, state);
    }
}

fn s_promise_construct(env: &mut Environment, regs: &mut Regs) {
    let state = guest_malloc(STATE_SIZE).to_bits();
    let vtable = vtable(env, regs);
    if state == 0 {
        env.stop_with_report("Could not allocate a libc++ future", regs);
    }
    unsafe {
        crate::guest_zero(state, STATE_SIZE as usize);
        guest_write_u64(state, vtable + 16);
        guest_write_u64(regs.x[0], state);
    }
}

fn promise_state(env: &mut Environment, regs: &Regs) -> u64 {
    let state = unsafe { guest_read_u64(regs.x[0]) };
    if state == 0 {
        env.stop_with_report("libc++ promise has no shared state", regs);
    }
    state
}

fn s_get_future(env: &mut Environment, regs: &mut Regs) {
    let state = promise_state(env, regs);
    sync(env, regs, native::mutex_lock, state + MUTEX);
    let flags = unsafe { guest_read_u32(state + FLAGS) };
    if flags & HAS_FUTURE != 0 {
        sync(env, regs, native::mutex_unlock, state + MUTEX);
        env.stop_with_report("libc++ promise future already retrieved", regs);
    }
    unsafe {
        AtomicI64::from_ptr((state + OWNERS) as *mut i64).fetch_add(1, Ordering::Relaxed);
        guest_write_u32(state + FLAGS, flags | HAS_FUTURE);
        guest_write_u64(regs.x[8], state);
    }
    sync(env, regs, native::mutex_unlock, state + MUTEX);
}

fn complete(env: &mut Environment, regs: &Regs, state: u64, exception: Option<u64>) {
    sync(env, regs, native::mutex_lock, state + MUTEX);
    let flags = unsafe { guest_read_u32(state + FLAGS) };
    if flags & READY != 0 {
        sync(env, regs, native::mutex_unlock, state + MUTEX);
        env.stop_with_report("libc++ promise already satisfied", regs);
    }
    unsafe {
        guest_write_u64(state + EXCEPTION, exception.unwrap_or(0));
        guest_write_u32(
            state + FLAGS,
            flags | READY | if exception.is_none() { VALUE } else { 0 },
        );
    }
    sync(env, regs, native::cond_broadcast, state + CONDITION);
    sync(env, regs, native::mutex_unlock, state + MUTEX);
}

fn s_set_value(env: &mut Environment, regs: &mut Regs) {
    let state = promise_state(env, regs);
    complete(env, regs, state, None);
}

fn s_set_exception(env: &mut Environment, regs: &mut Regs) {
    let exception = unsafe { guest_read_u64(regs.x[1]) };
    complete(env, regs, regs.x[0], Some(exception));
}

fn s_promise_destroy(env: &mut Environment, regs: &mut Regs) {
    let state = unsafe { guest_read_u64(regs.x[0]) };
    if state == 0 {
        return;
    }
    let flags = unsafe { guest_read_u32(state + FLAGS) };
    if flags & (HAS_FUTURE | READY) == HAS_FUTURE {
        // Wake the consumer of an abandoned promise. The exception runtime can
        // report a broken promise when the consumer retrieves the result.
        complete(env, regs, state, Some(0));
    }
    release(env, regs, state);
}

pub(super) fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.extend([
        (
            "_ZNSt3__117__assoc_sub_stateD1Ev",
            s_state_destroy as HostFn,
        ),
        ("_ZNSt3__117__assoc_sub_stateD0Ev", s_state_delete),
        ("i2d64_assoc_sub_state_release", s_state_delete),
        ("_ZNSt3__117__assoc_sub_state9__executeEv", s_execute),
        ("_ZNSt3__117__assoc_sub_state4waitEv", s_wait),
        (
            "_ZNSt3__117__assoc_sub_state10__sub_waitERNS_11unique_lockINS_5mutexEEE",
            s_sub_wait,
        ),
        (
            "_ZNSt3__117__assoc_sub_state13set_exceptionESt13exception_ptr",
            s_set_exception,
        ),
        ("_ZNSt3__17promiseIvEC1Ev", s_promise_construct),
        ("_ZNSt3__17promiseIvED1Ev", s_promise_destroy),
        ("_ZNSt3__17promiseIvE10get_futureEv", s_get_future),
        ("_ZNSt3__17promiseIvE9set_valueEv", s_set_value),
        ("_ZNSt3__16futureIvED1Ev", s_future_destroy),
        ("_ZNSt3__113shared_futureIvED1Ev", s_future_destroy),
    ]);
}
