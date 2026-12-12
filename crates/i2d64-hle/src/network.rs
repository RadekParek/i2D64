/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Darwin IPv4 and IPv6 sockets backed by the host, with guest fd and address translation.

use super::{fail, host_errno_darwin, state, Environment, HostFn, Regs};
use crate::{guest_read_u32, guest_read_u64, guest_write_u32};
use ::libc as host;
use std::ptr;

const DARWIN_ENETUNREACH: i32 = 51;
const DARWIN_EAFNOSUPPORT: i32 = 47;
const DARWIN_EINVAL: i32 = 22;
const DARWIN_EBADF: i32 = 9;

fn host_family(darwin: i32) -> Option<i32> {
    match darwin {
        0 => Some(host::AF_UNSPEC),
        2 => Some(host::AF_INET),
        30 => Some(host::AF_INET6),
        _ => None,
    }
}

fn guest_fd(env: &mut Environment, fd: i32) -> Result<i32, i32> {
    if !env.settings.network_enabled {
        return Err(DARWIN_ENETUNREACH);
    }
    state(env).libc.host_fd(fd).ok_or(DARWIN_EBADF)
}

fn blocking_call(env: &Environment, operation: impl FnOnce() -> i64) -> Result<i64, i32> {
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let returned = operation();
    let result = if returned < 0 {
        Err(host_errno_darwin())
    } else {
        Ok(returned)
    };
    lock.reacquire(depth);
    result
}

fn finish(env: &mut Environment, regs: &mut Regs, result: Result<i64, i32>) {
    match result {
        Ok(value) => regs.set_ret_i64(value),
        Err(error) => fail(env, regs, error),
    }
}

struct SocketAddress {
    storage: host::sockaddr_storage,
    len: host::socklen_t,
}

impl SocketAddress {
    fn output() -> Self {
        Self {
            storage: unsafe { std::mem::zeroed() },
            len: std::mem::size_of::<host::sockaddr_storage>() as host::socklen_t,
        }
    }

    fn as_ptr(&self) -> *const host::sockaddr {
        ptr::from_ref(&self.storage).cast()
    }

    fn as_mut_ptr(&mut self) -> *mut host::sockaddr {
        ptr::from_mut(&mut self.storage).cast()
    }

    fn from_guest(address: u64, length: u32) -> Result<Self, i32> {
        if address == 0 || length < 2 {
            return Err(DARWIN_EINVAL);
        }
        let family = unsafe { *((address + 1) as *const u8) };
        let size = match family {
            2 => 16,
            30 => 28,
            _ => return Err(DARWIN_EAFNOSUPPORT),
        };
        if length < size {
            return Err(DARWIN_EINVAL);
        }
        let mut output = Self::output();
        output.len = size as host::socklen_t;
        let dst = output.as_mut_ptr();
        unsafe {
            ptr::copy_nonoverlapping(address as *const u8, dst.cast(), size as usize);
            (*dst).sa_family = host_family(i32::from(family)).unwrap() as host::sa_family_t;
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            {
                (*dst).sa_len = size as u8;
            }
        }
        Ok(output)
    }
}

fn darwin_address(addr: *const host::sockaddr, len: host::socklen_t) -> Option<Vec<u8>> {
    if addr.is_null() || len < 2 {
        return None;
    }
    let (size, family) = match unsafe { (*addr).sa_family as i32 } {
        host::AF_INET => (16, 2),
        host::AF_INET6 => (28, 30),
        _ => return None,
    };
    if (len as usize) < size {
        return None;
    }
    let mut result = unsafe { std::slice::from_raw_parts(addr.cast::<u8>(), size) }.to_vec();
    result[0] = size as u8;
    result[1] = family;
    Some(result)
}

fn write_address(address: &SocketAddress, output: u64, length: u64) {
    if output == 0 || length == 0 {
        return;
    }
    if let Some(bytes) = darwin_address(address.as_ptr(), address.len) {
        let count = (unsafe { guest_read_u32(length) } as usize).min(bytes.len());
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), output as *mut u8, count);
            guest_write_u32(length, bytes.len() as u32);
        }
    }
}

fn socket(env: &mut Environment, regs: &mut Regs) {
    if !env.settings.network_enabled {
        fail(env, regs, DARWIN_ENETUNREACH);
        return;
    }
    let Some(domain @ (host::AF_INET | host::AF_INET6)) = host_family(regs.arg_i32(0)) else {
        fail(env, regs, DARWIN_EAFNOSUPPORT);
        return;
    };
    let kind = regs.arg_i32(1);
    if !matches!(kind, host::SOCK_STREAM | host::SOCK_DGRAM) {
        fail(env, regs, DARWIN_EAFNOSUPPORT);
        return;
    }
    let raw = unsafe { host::socket(domain, kind, regs.arg_i32(2)) };
    if raw >= 0 {
        let fd = state(env).libc.alloc_guest_fd(raw);
        regs.set_ret_i32(fd);
    } else {
        fail(env, regs, host_errno_darwin());
    }
}

fn on_socket(
    env: &mut Environment,
    regs: &mut Regs,
    operation: impl FnOnce(&Environment, &Regs, i32) -> Result<i64, i32>,
) {
    let result = guest_fd(env, regs.arg_i32(0)).and_then(|fd| operation(env, regs, fd));
    finish(env, regs, result);
}

fn connect(env: &mut Environment, regs: &mut Regs) {
    on_socket(env, regs, |env, regs, fd| {
        let address = SocketAddress::from_guest(regs.x[1], regs.arg_u32(2))?;
        blocking_call(env, || unsafe {
            host::connect(fd, address.as_ptr(), address.len) as i64
        })
    });
}

fn bind(env: &mut Environment, regs: &mut Regs) {
    on_socket(env, regs, |env, regs, fd| {
        let address = SocketAddress::from_guest(regs.x[1], regs.arg_u32(2))?;
        blocking_call(env, || unsafe {
            host::bind(fd, address.as_ptr(), address.len) as i64
        })
    });
}

fn listen(env: &mut Environment, regs: &mut Regs) {
    on_socket(env, regs, |env, regs, fd| {
        blocking_call(env, || unsafe { host::listen(fd, regs.arg_i32(1)) as i64 })
    });
}

fn shutdown(env: &mut Environment, regs: &mut Regs) {
    on_socket(env, regs, |env, regs, fd| {
        blocking_call(env, || unsafe {
            host::shutdown(fd, regs.arg_i32(1)) as i64
        })
    });
}

fn accept(env: &mut Environment, regs: &mut Regs) {
    let mut address = SocketAddress::output();
    let result = guest_fd(env, regs.arg_i32(0)).and_then(|fd| {
        blocking_call(env, || unsafe {
            host::accept(fd, address.as_mut_ptr(), &mut address.len) as i64
        })
    });
    match result {
        Ok(fd) => {
            write_address(&address, regs.x[1], regs.x[2]);
            let id = state(env).libc.alloc_guest_fd(fd as i32);
            regs.set_ret_i32(id);
        }
        Err(error) => fail(env, regs, error),
    }
}

fn socket_name(env: &mut Environment, regs: &mut Regs, peer: bool) {
    on_socket(env, regs, |env, regs, fd| {
        let mut address = SocketAddress::output();
        let result = blocking_call(env, || unsafe {
            let query = if peer {
                host::getpeername
            } else {
                host::getsockname
            };
            query(fd, address.as_mut_ptr(), &mut address.len) as i64
        })?;
        write_address(&address, regs.x[1], regs.x[2]);
        Ok(result)
    });
}

fn message_flags(flags: i32, sending: bool) -> i32 {
    let mut result = 0;
    for (darwin, native) in [
        (0x01, host::MSG_OOB),
        (0x02, host::MSG_PEEK),
        (0x04, host::MSG_DONTROUTE),
        (0x08, host::MSG_EOR),
        (0x10, host::MSG_TRUNC),
        (0x40, host::MSG_WAITALL),
        (0x80, host::MSG_DONTWAIT),
    ] {
        if flags & darwin != 0 {
            result |= native;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if sending {
        result |= host::MSG_NOSIGNAL;
    }
    result
}

fn send_to(env: &mut Environment, regs: &mut Regs, has_address: bool) {
    on_socket(env, regs, |env, regs, fd| {
        let address = if has_address && regs.x[4] != 0 {
            Some(SocketAddress::from_guest(regs.x[4], regs.arg_u32(5))?)
        } else {
            None
        };
        let (address, length) = address
            .as_ref()
            .map_or((ptr::null(), 0), |a| (a.as_ptr(), a.len));
        blocking_call(env, || unsafe {
            host::sendto(
                fd,
                regs.x[1] as *const _,
                regs.x[2] as usize,
                message_flags(regs.arg_i32(3), true),
                address,
                length,
            ) as i64
        })
    });
}

fn receive_from(env: &mut Environment, regs: &mut Regs, has_address: bool) {
    on_socket(env, regs, |env, regs, fd| {
        let mut address = SocketAddress::output();
        let result = blocking_call(env, || unsafe {
            host::recvfrom(
                fd,
                regs.x[1] as *mut _,
                regs.x[2] as usize,
                message_flags(regs.arg_i32(3), false),
                address.as_mut_ptr(),
                &mut address.len,
            ) as i64
        })?;
        if has_address {
            write_address(&address, regs.x[4], regs.x[5]);
        }
        Ok(result)
    });
}

fn socket_message(env: &mut Environment, regs: &mut Regs, sending: bool) {
    on_socket(env, regs, |env, regs, fd| {
        const MAX_IOVECS: u32 = 1024;
        let header = regs.x[1];
        if header == 0 {
            return Err(super::DEFAULT); // EFAULT
        }
        // Darwin's iov count and control length are 32-bit on ARM64.
        let (name, name_len, vectors, count, control_len) = unsafe {
            (
                guest_read_u64(header),
                guest_read_u32(header + 8),
                guest_read_u64(header + 16),
                guest_read_u32(header + 24),
                guest_read_u32(header + 40),
            )
        };
        if count > MAX_IOVECS || (count != 0 && vectors == 0) {
            return Err(DARWIN_EINVAL);
        }
        if sending && control_len != 0 {
            return Err(super::DEOPNOTSUPP);
        }
        let mut iov: Vec<host::iovec> = (0..count)
            .map(|index| {
                let vector = vectors + u64::from(index) * 16;
                unsafe {
                    host::iovec {
                        iov_base: guest_read_u64(vector) as *mut _,
                        iov_len: guest_read_u64(vector + 8) as usize,
                    }
                }
            })
            .collect();
        let mut address = if sending && name != 0 {
            SocketAddress::from_guest(name, name_len)?
        } else {
            SocketAddress::output()
        };
        let mut message: host::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iov.as_mut_ptr();
        message.msg_iovlen = count as _;
        if name != 0 {
            message.msg_name = address.as_mut_ptr().cast();
            message.msg_namelen = address.len;
        }
        let flags = message_flags(regs.arg_i32(2), sending);
        if sending {
            return blocking_call(env, || unsafe { host::sendmsg(fd, &message, flags) as i64 });
        }
        // Leave ancillary messages in the host so descriptor rights cannot cross into the guest.
        let received = blocking_call(env, || unsafe {
            host::recvmsg(fd, &mut message, flags) as i64
        })?;
        address.len = message.msg_namelen;
        write_address(&address, name, header + 8);
        if address.len == 0 {
            unsafe { guest_write_u32(header + 8, 0) };
        }
        let mut result_flags = 0;
        for (native, darwin) in [
            (host::MSG_OOB, 0x1),
            (host::MSG_EOR, 0x8),
            (host::MSG_TRUNC, 0x10),
            (host::MSG_CTRUNC, 0x20),
        ] {
            if message.msg_flags & native != 0 {
                result_flags |= darwin;
            }
        }
        unsafe {
            guest_write_u32(header + 40, 0);
            guest_write_u32(header + 44, result_flags);
        }
        Ok(received)
    });
}

fn socket_option(env: &mut Environment, regs: &mut Regs, reading: bool) {
    on_socket(env, regs, |env, regs, fd| {
        let level = regs.arg_i32(1);
        let name = regs.arg_i32(2);
        let (level, name) = match (level, name) {
            (0xffff, 0x0004) => (host::SOL_SOCKET, host::SO_REUSEADDR),
            (0xffff, 0x0008) => (host::SOL_SOCKET, host::SO_KEEPALIVE),
            (0xffff, 0x0020) => (host::SOL_SOCKET, host::SO_BROADCAST),
            (0xffff, 0x0080) => (host::SOL_SOCKET, host::SO_LINGER),
            (0xffff, 0x0100) => (host::SOL_SOCKET, host::SO_OOBINLINE),
            (0xffff, 0x0200) => (host::SOL_SOCKET, host::SO_REUSEPORT),
            (0xffff, 0x1001) => (host::SOL_SOCKET, host::SO_SNDBUF),
            (0xffff, 0x1002) => (host::SOL_SOCKET, host::SO_RCVBUF),
            (0xffff, 0x1007) => (host::SOL_SOCKET, host::SO_ERROR),
            (0xffff, 0x1008) => (host::SOL_SOCKET, host::SO_TYPE),
            (6, 1) => (host::IPPROTO_TCP, host::TCP_NODELAY),
            (41, 27) => (host::IPPROTO_IPV6, host::IPV6_V6ONLY),
            // Linux/Android send paths already suppress SIGPIPE.
            (0xffff, 0x1022) if !reading => return Ok(0),
            _ => return Err(42), // Darwin ENOPROTOOPT
        };
        if regs.x[3] == 0 || (reading && regs.x[4] == 0) {
            return Err(DARWIN_EINVAL);
        }
        if reading {
            let result = blocking_call(env, || unsafe {
                host::getsockopt(fd, level, name, regs.x[3] as *mut _, regs.x[4] as *mut _) as i64
            })?;
            if level == host::SOL_SOCKET
                && name == host::SO_ERROR
                && unsafe { guest_read_u32(regs.x[4]) } >= 4
            {
                let native = unsafe { guest_read_u32(regs.x[3]) } as i32;
                unsafe {
                    guest_write_u32(
                        regs.x[3],
                        i2d64_core::memory::translate_errno(native) as u32,
                    )
                };
            }
            Ok(result)
        } else {
            blocking_call(env, || unsafe {
                host::setsockopt(fd, level, name, regs.x[3] as *const _, regs.arg_u32(4)) as i64
            })
        }
    });
}

const ADDRINFO_SIZE: usize = 48;

fn address_info(env: &mut Environment, regs: &mut Regs) {
    let output = regs.x[3] as *mut u64;
    if output.is_null() {
        regs.set_ret_i32(12); // EAI_BADHINTS
        return;
    }
    unsafe { output.write_unaligned(0) };
    if !env.settings.network_enabled {
        regs.set_ret_i32(8); // EAI_NONAME
        return;
    }
    let mut hints: host::addrinfo = unsafe { std::mem::zeroed() };
    if let hint @ 1.. = regs.x[2] {
        let flags = unsafe { guest_read_u32(hint) };
        for (darwin, native) in [
            (0x1, host::AI_PASSIVE),
            (0x2, host::AI_CANONNAME),
            (0x4, host::AI_NUMERICHOST),
            (0x100, host::AI_ALL),
            (0x400, host::AI_ADDRCONFIG),
            (0x800, host::AI_V4MAPPED),
            (0x1000, host::AI_NUMERICSERV),
        ] {
            if flags & darwin != 0 {
                hints.ai_flags |= native;
            }
        }
        let Some(family) = host_family(unsafe { guest_read_u32(hint + 4) } as i32) else {
            regs.set_ret_i32(5); // EAI_FAMILY
            return;
        };
        hints.ai_family = family;
        hints.ai_socktype = unsafe { guest_read_u32(hint + 8) } as i32;
        hints.ai_protocol = unsafe { guest_read_u32(hint + 12) } as i32;
    }

    let mut native = ptr::null_mut();
    let lock = env.lock.clone();
    let depth = lock.release_all();
    let result = unsafe {
        host::getaddrinfo(
            regs.x[0] as *const _,
            regs.x[1] as *const _,
            &hints,
            &mut native,
        )
    };
    let system_error = if result == host::EAI_SYSTEM {
        Some(host_errno_darwin())
    } else {
        None
    };
    lock.reacquire(depth);
    if let Some(error) = system_error {
        crate::set_errno(env, error);
    }
    if result != 0 {
        let darwin = match result {
            host::EAI_AGAIN => 2,
            host::EAI_BADFLAGS => 3,
            host::EAI_FAIL => 4,
            host::EAI_FAMILY => 5,
            host::EAI_MEMORY => 6,
            host::EAI_SERVICE => 9,
            host::EAI_SOCKTYPE => 10,
            host::EAI_SYSTEM => 11,
            _ => 8,
        };
        regs.set_ret_i32(darwin);
        return;
    }

    let converted = copy_address_info(native);
    unsafe { host::freeaddrinfo(native) };
    match converted {
        Some(head) if head != 0 => {
            unsafe { output.write_unaligned(head) };
            regs.set_ret_i32(0);
        }
        Some(_) => regs.set_ret_i32(8),
        None => regs.set_ret_i32(6),
    }
}

fn copy_address_info(mut node: *const host::addrinfo) -> Option<u64> {
    let mut head = 0;
    let mut tail = 0;
    while let Some(native) = unsafe { node.as_ref() } {
        node = native.ai_next;
        let Some(address) = darwin_address(native.ai_addr, native.ai_addrlen) else {
            continue;
        };
        let canon = if native.ai_canonname.is_null() {
            &[][..]
        } else {
            unsafe { std::ffi::CStr::from_ptr(native.ai_canonname) }.to_bytes_with_nul()
        };
        let bytes = ADDRINFO_SIZE + address.len() + canon.len();
        let guest = i2d64_core::memory::guest_malloc(bytes as u64).to_bits();
        if guest == 0 {
            free_address_info(head);
            return None;
        }
        let address_ptr = guest + ADDRINFO_SIZE as u64;
        let name_ptr = address_ptr + address.len() as u64;
        unsafe {
            guest_write_u32(guest + 4, address[1].into());
            guest_write_u32(guest + 8, native.ai_socktype as u32);
            guest_write_u32(guest + 12, native.ai_protocol as u32);
            guest_write_u32(guest + 16, address.len() as u32);
            ptr::copy_nonoverlapping(address.as_ptr(), address_ptr as *mut u8, address.len());
            crate::guest_write_u64(guest + 32, address_ptr);
            if !canon.is_empty() {
                ptr::copy_nonoverlapping(canon.as_ptr(), name_ptr as *mut u8, canon.len());
                crate::guest_write_u64(guest + 24, name_ptr);
            }
            if tail != 0 {
                crate::guest_write_u64(tail + 40, guest);
            }
        }
        if head == 0 {
            head = guest;
        }
        tail = guest;
    }
    Some(head)
}

fn free_address_info(mut node: u64) {
    while node != 0 {
        let next = unsafe { crate::guest_read_u64(node + 40) };
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(node));
        node = next;
    }
}

pub(super) fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.extend([
        ("socket", socket as HostFn),
        ("connect", connect),
        ("bind", bind),
        ("listen", listen),
        ("accept", accept),
        ("shutdown", shutdown),
        ("getsockname", |env, regs| socket_name(env, regs, false)),
        ("getpeername", |env, regs| socket_name(env, regs, true)),
        ("setsockopt", |env, regs| socket_option(env, regs, false)),
        ("getsockopt", |env, regs| socket_option(env, regs, true)),
        ("send", |env, regs| send_to(env, regs, false)),
        ("sendto", |env, regs| send_to(env, regs, true)),
        ("recv", |env, regs| receive_from(env, regs, false)),
        ("recvfrom", |env, regs| receive_from(env, regs, true)),
        ("sendmsg", |env, regs| socket_message(env, regs, true)),
        ("recvmsg", |env, regs| socket_message(env, regs, false)),
        ("getaddrinfo", address_info),
        ("freeaddrinfo", |_, regs| free_address_info(regs.x[0])),
    ]);
}

#[cfg(test)]
#[test]
fn guest_network_requires_opt_in_and_can_connect_to_loopback() {
    use std::io::Read;
    use std::net::TcpListener;

    let mut env = Environment::new(i2d64_core::settings::Settings::default());
    let mut regs = Regs::new();
    regs.x[0] = 2;
    regs.x[1] = 1;
    socket(&mut env, &mut regs);
    assert_eq!(regs.arg_i64(0), -1);

    let mut result = 1u64;
    let mut regs = Regs::new();
    regs.x[0] = c"127.0.0.1".as_ptr() as u64;
    regs.x[1] = c"80".as_ptr() as u64;
    regs.x[3] = ptr::from_mut(&mut result) as u64;
    address_info(&mut env, &mut regs);
    assert_eq!(regs.arg_i32(0), 8);
    assert_eq!(result, 0);

    env.settings.network_enabled = true;
    regs.x[0] = c"127.0.0.1".as_ptr() as u64;
    address_info(&mut env, &mut regs);
    assert_eq!(regs.arg_i32(0), 0);
    assert_ne!(result, 0);
    assert_eq!(unsafe { guest_read_u32(result + 4) }, 2);
    free_address_info(result);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_be_bytes();
    let address = [
        16u8, 2, port[0], port[1], 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut regs = Regs::new();
    regs.x[0] = 2;
    regs.x[1] = 1;
    socket(&mut env, &mut regs);
    let fd = regs.arg_i32(0);
    assert!(fd >= 3);
    regs.x[1] = address.as_ptr() as u64;
    regs.x[2] = address.len() as u64;
    connect(&mut env, &mut regs);
    assert_eq!(regs.arg_i32(0), 0);
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();

    let message = b"guest";
    regs.x[0] = fd as u64;
    regs.x[1] = message.as_ptr() as u64;
    regs.x[2] = message.len() as u64;
    send_to(&mut env, &mut regs, false);
    assert_eq!(regs.arg_i64(0), message.len() as i64);
    let mut received = [0u8; 5];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(&received, message);
    crate::libc::s_close(&mut env, &mut {
        let mut args = Regs::new();
        args.x[0] = fd as u64;
        args
    });
}
