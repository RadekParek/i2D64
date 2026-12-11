/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Darwin kevent read and write filters backed by epoll on Android/Linux.

use super::{
    fail, guest_read, guest_write, host_errno_darwin, state, Environment, GuestUSize, Regs,
};
use super::{DARWIN_EBADF, DARWIN_EINTR, DARWIN_EINVAL, DARWIN_ENOENT, DEFAULT};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

const EV_ADD: u16 = 0x0001;
const EV_DELETE: u16 = 0x0002;
const EV_ONESHOT: u16 = 0x0010;
const EV_CLEAR: u16 = 0x0020;
const EV_EOF: u16 = 0x8000;
const EVFILT_READ: i16 = -1;
const EVFILT_WRITE: i16 = -2;
const KEVENT_SIZE: usize = 32;

struct Registration {
    descriptor: i32,
    filter: i16,
    flags: u16,
    user_data: u64,
    fd: OwnedFd,
}

#[derive(Default)]
pub(super) struct EventQueue {
    identity: Arc<()>,
    next_token: u64,
    registrations: HashMap<u64, Registration>,
}

fn duplicate(fd: i32) -> Result<OwnedFd, i32> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(host_errno_darwin());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

impl EventQueue {
    fn remove(&mut self, epoll: i32, token: u64) {
        if let Some(registration) = self.registrations.remove(&token) {
            unsafe {
                libc::epoll_ctl(
                    epoll,
                    libc::EPOLL_CTL_DEL,
                    registration.fd.as_raw_fd(),
                    std::ptr::null_mut(),
                );
            }
        }
    }

    pub(super) fn remove_descriptor(&mut self, epoll: i32, descriptor: i32) {
        for filter in [EVFILT_READ, EVFILT_WRITE] {
            if let Some(token) = self.find(descriptor, filter) {
                self.remove(epoll, token);
            }
        }
    }

    fn find(&self, descriptor: i32, filter: i16) -> Option<u64> {
        self.registrations
            .iter()
            .find_map(|(&token, registration)| {
                (registration.descriptor == descriptor && registration.filter == filter)
                    .then_some(token)
            })
    }
}

pub(super) fn s_kqueue(env: &mut Environment, regs: &mut Regs) {
    let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epoll < 0 {
        let error = host_errno_darwin();
        fail(env, regs, error);
        return;
    }
    let libc = &mut state(env).libc;
    let queue = libc.alloc_guest_fd(epoll);
    libc.event_queues.insert(queue, EventQueue::default());
    regs.set_ret_i32(queue);
}

fn change(libc: &mut super::LibcState, queue_fd: i32, epoll: i32, bytes: &[u8]) -> Result<(), i32> {
    let ident = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let descriptor = i32::try_from(ident).map_err(|_| DARWIN_EBADF)?;
    let filter = i16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let flags = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let user_data = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let mut events = match filter {
        EVFILT_READ => libc::EPOLLIN | libc::EPOLLRDHUP,
        EVFILT_WRITE => libc::EPOLLOUT,
        _ => return Err(DARWIN_EINVAL),
    };
    let fd = libc.host_fd(descriptor).ok_or(DARWIN_EBADF)?;
    let queue = libc.event_queues.get_mut(&queue_fd).unwrap();
    let existing = queue.find(descriptor, filter);
    if flags & EV_DELETE != 0 {
        queue.remove(epoll, existing.ok_or(DARWIN_ENOENT)?);
        return Ok(());
    }
    if flags & EV_ADD == 0
        || flags & !(EV_ADD | EV_ONESHOT | EV_CLEAR) != 0
        || descriptor == queue_fd
    {
        return Err(DARWIN_EINVAL);
    }
    if flags & EV_CLEAR != 0 {
        events |= libc::EPOLLET;
    }
    if flags & EV_ONESHOT != 0 {
        events |= libc::EPOLLONESHOT;
    }
    let (token, registered_fd, operation) = if let Some(token) = existing {
        (token, None, libc::EPOLL_CTL_MOD)
    } else {
        queue.next_token += 1;
        (queue.next_token, Some(duplicate(fd)?), libc::EPOLL_CTL_ADD)
    };
    let watched = registered_fd
        .as_ref()
        .unwrap_or_else(|| &queue.registrations[&token].fd);
    let mut event = libc::epoll_event {
        events: events as u32,
        u64: token,
    };
    if unsafe { libc::epoll_ctl(epoll, operation, watched.as_raw_fd(), &mut event) } < 0 {
        return Err(host_errno_darwin());
    }
    if let Some(fd) = registered_fd {
        queue.registrations.insert(
            token,
            Registration {
                descriptor,
                filter,
                flags,
                user_data,
                fd,
            },
        );
    } else if let Some(registration) = queue.registrations.get_mut(&token) {
        registration.flags = flags;
        registration.user_data = user_data;
    }
    Ok(())
}

fn wait(
    env: &mut Environment,
    queue_fd: i32,
    epoll: i32,
    ready: &mut [libc::epoll_event],
    timeout: Option<Duration>,
) -> Result<usize, i32> {
    let identity = state(env).libc.event_queues[&queue_fd].identity.clone();
    let epoll = duplicate(epoll)?;
    let started = Instant::now();
    loop {
        let remaining = timeout.map_or(Duration::from_millis(100), |t| {
            t.saturating_sub(started.elapsed())
        });
        let millis = remaining.as_nanos().div_ceil(1_000_000).min(100) as i32;
        let lock = env.lock.clone();
        let depth = lock.release_all();
        let count = unsafe {
            libc::epoll_wait(
                epoll.as_raw_fd(),
                ready.as_mut_ptr(),
                ready.len() as i32,
                millis,
            )
        };
        let error = (count < 0).then(host_errno_darwin);
        lock.reacquire(depth);
        if let Some(error) = error {
            return Err(error);
        }
        let still_open = state(env)
            .libc
            .event_queues
            .get(&queue_fd)
            .is_some_and(|q| Arc::ptr_eq(&identity, &q.identity));
        if !still_open {
            return Err(DARWIN_EBADF);
        }
        if count != 0 || timeout.is_some_and(|t| started.elapsed() >= t) {
            return Ok(count as usize);
        }
        if env.exit_requested() {
            return Err(DARWIN_EINTR);
        }
    }
}

pub(super) fn s_kevent(env: &mut Environment, regs: &mut Regs) {
    match kevent(env, regs) {
        Ok(count) => regs.set_ret_i32(count as i32),
        Err(error) => fail(env, regs, error),
    }
}

fn kevent(env: &mut Environment, regs: &Regs) -> Result<usize, i32> {
    let queue_fd = regs.arg_i32(0);
    let changes = regs.arg_int(1);
    let change_count = usize::try_from(regs.arg_i32(2)).map_err(|_| DARWIN_EINVAL)?;
    let output = regs.arg_int(3);
    let output_count = usize::try_from(regs.arg_i32(4)).map_err(|_| DARWIN_EINVAL)?;
    if (changes == 0 && change_count > 0) || (output == 0 && output_count > 0) {
        return Err(DEFAULT);
    }
    let timeout_ptr = regs.arg_int(5);
    let timeout = if timeout_ptr == 0 {
        None
    } else {
        let raw = unsafe { guest_read(timeout_ptr, 16) };
        let secs = i64::from_le_bytes(raw[..8].try_into().unwrap());
        let nanos = i64::from_le_bytes(raw[8..].try_into().unwrap());
        if secs < 0 || !(0..1_000_000_000).contains(&nanos) {
            return Err(DARWIN_EINVAL);
        }
        Some(Duration::new(secs as u64, nanos as u32))
    };
    let libc = &mut state(env).libc;
    let epoll = libc
        .host_fd(queue_fd)
        .filter(|_| libc.event_queues.contains_key(&queue_fd))
        .ok_or(DARWIN_EBADF)?;
    for index in 0..change_count {
        let bytes =
            unsafe { guest_read(changes + (index * KEVENT_SIZE) as GuestUSize, KEVENT_SIZE) };
        change(libc, queue_fd, epoll, &bytes)?;
    }
    if output_count == 0 {
        return Ok(0);
    }
    let mut ready = vec![libc::epoll_event { events: 0, u64: 0 }; output_count.min(4096)];
    let count = wait(env, queue_fd, epoll, &mut ready, timeout)?;
    let queue = state(env).libc.event_queues.get_mut(&queue_fd).unwrap();
    let mut written = 0;
    for event in ready.into_iter().take(count) {
        let token = event.u64;
        let Some(registration) = queue.registrations.get(&token) else {
            continue;
        };
        let mut flags = registration.flags & (EV_ONESHOT | EV_CLEAR);
        if event.events & (libc::EPOLLHUP | libc::EPOLLRDHUP | libc::EPOLLERR) as u32 != 0 {
            flags |= EV_EOF;
        }
        let mut available = 0i32;
        if registration.filter == EVFILT_READ {
            unsafe { libc::ioctl(registration.fd.as_raw_fd(), libc::FIONREAD, &mut available) };
        }
        let mut bytes = [0u8; KEVENT_SIZE];
        bytes[..8].copy_from_slice(&(registration.descriptor as u64).to_le_bytes());
        bytes[8..10].copy_from_slice(&registration.filter.to_le_bytes());
        bytes[10..12].copy_from_slice(&flags.to_le_bytes());
        bytes[16..24].copy_from_slice(&(available as i64).to_le_bytes());
        bytes[24..].copy_from_slice(&registration.user_data.to_le_bytes());
        unsafe { guest_write(output + (written * KEVENT_SIZE) as GuestUSize, &bytes) };
        written += 1;
        if flags & EV_ONESHOT != 0 {
            queue.remove(epoll, token);
        }
    }
    Ok(written)
}
