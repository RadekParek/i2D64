/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Guest threads and guest TLS.
//!
//! A guest thread is a host thread. Each one gets:
//! * a guest TLS block (errno cell at offset 0, then the concatenated
//!   per-image TLS areas the loader laid out), whose address is what
//!   the patcher's `mrs tpidrro_el0` stubs hand to guest code, and
//! * a guest stack (8MB anonymous mapping).
//!
//! The current guest thread id is kept in a Rust `thread_local`, which
//! the assembly trampolines never touch directly — they go through the
//! dispatcher, which reads it here.

use crate::mem::{align_up, GuestUSize, MutPtr};
use crate::memory::{guest_calloc, MemoryManager, PROT_READ, PROT_WRITE};
use std::cell::Cell;
use std::collections::HashMap;

thread_local! {
    static CURRENT_GUEST_THREAD: Cell<u64> = Cell::new(0);
    static CURRENT_GUEST_TLS_BASE: Cell<GuestUSize> = Cell::new(0);
}

/// The guest thread id running on this host thread (0 = none).
pub fn current_guest_thread_id() -> u64 {
    CURRENT_GUEST_THREAD.with(|c| c.get())
}

/// The guest TLS base of this host thread (0 = none), readable lock-free
/// from signal handlers.
pub fn current_guest_tls_base() -> GuestUSize {
    CURRENT_GUEST_TLS_BASE.with(|c| c.get())
}

fn set_current_guest_thread_id(id: u64, tls_base: GuestUSize) {
    CURRENT_GUEST_THREAD.with(|c| c.set(id));
    CURRENT_GUEST_TLS_BASE.with(|c| c.set(tls_base));
}

/// Default guest stack size. Generous because host (Rust) frames also
/// land on this stack during guest->host transitions.
pub const DEFAULT_GUEST_STACK_SIZE: usize = 8 * 1024 * 1024;
/// TLS blocks start with the errno cell.
pub const TLS_ERRNO_OFFSET: GuestUSize = 0;
/// Size of one image's TLS area alignment.
pub const TLS_AREA_ALIGN: GuestUSize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreadRunState {
    Running,
    Exited(i32),
}

#[derive(Debug)]
pub struct ThreadState {
    pub guest_id: u64,
    pub is_main: bool,
    /// Guest TLS block base address.
    pub tls_base: GuestUSize,
    /// Guest stack range [stack_base, stack_top).
    pub stack_base: GuestUSize,
    pub stack_top: GuestUSize,
    pub stack_size: usize,
    /// Guest `pthread_t` struct address (allocated by the pthread HLE).
    pub pthread_ptr: GuestUSize,
    pub run_state: ThreadRunState,
    /// Start routine + argument for guest threads created by
    /// `pthread_create` (main thread: entry point bookkeeping only).
    pub start_routine: GuestUSize,
    pub start_arg: GuestUSize,
}

/// One image's slice of the TLS template.
#[derive(Debug, Clone)]
pub struct TlsArea {
    /// Offset of this area inside the per-thread TLS block (after the
    /// errno cell and previous areas).
    pub template_offset: GuestUSize,
    pub size: GuestUSize,
    /// (offset within area, initial bytes) copied into every new
    /// thread's block.
    pub init_copies: Vec<(GuestUSize, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct ThreadManager {
    threads: HashMap<u64, ThreadState>,
    by_host_thread: HashMap<std::thread::ThreadId, u64>,
    next_id: u64,
    /// TLS template built by the loader: total block size (including
    /// the errno cell) and per-image areas.
    tls_block_size: GuestUSize,
    tls_areas: Vec<TlsArea>,
    guest_stack_size: usize,
}

impl ThreadManager {
    pub fn new() -> ThreadManager {
        ThreadManager {
            threads: HashMap::new(),
            by_host_thread: HashMap::new(),
            next_id: 1,
            tls_block_size: 16,
            tls_areas: Vec::new(),
            guest_stack_size: DEFAULT_GUEST_STACK_SIZE,
        }
    }

    pub fn tls_block_size(&self) -> GuestUSize {
        self.tls_block_size
    }

    pub fn tls_areas(&self) -> &[TlsArea] {
        &self.tls_areas
    }

    /// Append one image's TLS area to the template. Returns the offset
    /// of the area in the block (what `__thread_vars` descriptors need).
    pub fn add_tls_area(
        &mut self,
        size: GuestUSize,
        init_copies: Vec<(GuestUSize, Vec<u8>)>,
    ) -> GuestUSize {
        let offset = align_up(self.tls_block_size, TLS_AREA_ALIGN);
        self.tls_areas.push(TlsArea {
            template_offset: offset,
            size,
            init_copies,
        });
        self.tls_block_size = offset + align_up(size, TLS_AREA_ALIGN);
        offset
    }

    fn alloc_tls_block(&self) -> GuestUSize {
        let ptr = guest_calloc(1, self.tls_block_size.max(16));
        let base = ptr.to_bits();
        if base != 0 {
            for area in &self.tls_areas {
                for (off, bytes) in &area.init_copies {
                    let dst = base + area.template_offset + off;
                    // SAFETY: dst is inside the fresh calloc block and
                    // the copy length was measured from the image file.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            dst as *mut u8,
                            bytes.len(),
                        );
                    }
                }
            }
        }
        base
    }

    /// Register the calling host thread as a guest thread. Allocates
    /// its TLS block and stack. Returns the guest thread id.
    pub fn register_current(
        &mut self,
        memory: &mut MemoryManager,
        is_main: bool,
        start_routine: GuestUSize,
        start_arg: GuestUSize,
    ) -> Result<u64, crate::memory::MemError> {
        if let Some(&existing) = self.by_host_thread.get(&std::thread::current().id()) {
            let tls_base = self.threads.get(&existing).map(|t| t.tls_base).unwrap_or(0);
            set_current_guest_thread_id(existing, tls_base);
            return Ok(existing);
        }
        let guest_id = self.next_id;
        self.next_id += 1;
        let tls_base = self.alloc_tls_block();
        let stack_size = align_up(self.guest_stack_size as GuestUSize, 0x1000) as usize;
        let stack_base = self.map_guest_stack(memory, stack_size)?;
        let stack_top = stack_base + stack_size as GuestUSize;
        self.threads.insert(
            guest_id,
            ThreadState {
                guest_id,
                is_main,
                tls_base,
                stack_base,
                stack_top,
                stack_size,
                pthread_ptr: 0,
                run_state: ThreadRunState::Running,
                start_routine,
                start_arg,
            },
        );
        self.by_host_thread
            .insert(std::thread::current().id(), guest_id);
        set_current_guest_thread_id(guest_id, tls_base);
        Ok(guest_id)
    }

    /// Register the calling host thread as a guest thread on a
    /// caller-provided stack region (`pthread_attr_setstack` custom
    /// stacks). The region must already be mapped by the guest
    /// (the game mmap'd it); falls back to an allocated stack when
    /// it is not. Returns the guest thread id.
    pub fn register_current_with_stack(
        &mut self,
        memory: &mut MemoryManager,
        is_main: bool,
        start_routine: GuestUSize,
        start_arg: GuestUSize,
        stack_base: GuestUSize,
        stack_size: usize,
    ) -> Result<u64, crate::memory::MemError> {
        if stack_size == 0
            || stack_base == 0
            || stack_base.checked_add(stack_size as GuestUSize).is_none()
            || !memory.is_mapped(stack_base, stack_size as GuestUSize)
        {
            return self.register_current(memory, is_main, start_routine, start_arg);
        }
        if let Some(&existing) = self.by_host_thread.get(&std::thread::current().id()) {
            let tls_base = self.threads.get(&existing).map(|t| t.tls_base).unwrap_or(0);
            set_current_guest_thread_id(existing, tls_base);
            return Ok(existing);
        }
        let guest_id = self.next_id;
        self.next_id += 1;
        let tls_base = self.alloc_tls_block();
        let stack_top = stack_base + stack_size as GuestUSize;
        self.threads.insert(
            guest_id,
            ThreadState {
                guest_id,
                is_main,
                tls_base,
                stack_base,
                stack_top,
                stack_size,
                pthread_ptr: 0,
                run_state: ThreadRunState::Running,
                start_routine,
                start_arg,
            },
        );
        self.by_host_thread
            .insert(std::thread::current().id(), guest_id);
        set_current_guest_thread_id(guest_id, tls_base);
        Ok(guest_id)
    }

    /// Look up a thread by its Darwin `pthread_t` handle.
    pub fn find_by_pthread(&self, handle: u64) -> Option<&ThreadState> {
        self.threads.values().find(|t| t.pthread_ptr == handle)
    }

    fn map_guest_stack(
        &mut self,
        memory: &mut MemoryManager,
        stack_size: usize,
    ) -> Result<GuestUSize, crate::memory::MemError> {
        // Reserve anywhere near the guest image range is unnecessary;
        // the kernel picks a free range for a PROT_NONE reservation at
        // a high hint, then we map the real stack over it.
        let base = memory.reserve(
            stack_size as GuestUSize,
            0x1000,
            0x200_0000_0000,
            "guest stack reservation",
        )?;
        memory.map_fixed(base, stack_size as GuestUSize, PROT_READ | PROT_WRITE, "guest stack")?;
        Ok(base)
    }

    pub fn current(&self) -> Option<&ThreadState> {
        let id = current_guest_thread_id();
        self.threads.get(&id)
    }

    pub fn current_mut(&mut self) -> Option<&mut ThreadState> {
        let id = current_guest_thread_id();
        self.threads.get_mut(&id)
    }

    pub fn get(&self, guest_id: u64) -> Option<&ThreadState> {
        self.threads.get(&guest_id)
    }

    pub fn get_mut(&mut self, guest_id: u64) -> Option<&mut ThreadState> {
        self.threads.get_mut(&guest_id)
    }

    pub fn threads(&self) -> impl Iterator<Item = &ThreadState> {
        self.threads.values()
    }

    /// TLS base of the current guest thread (0 if unregistered).
    pub fn current_tls_base(&self) -> GuestUSize {
        self.current().map(|t| t.tls_base).unwrap_or(0)
    }

    /// Guest stack top of the current guest thread.
    pub fn current_stack_top(&self) -> GuestUSize {
        self.current().map(|t| t.stack_top).unwrap_or(0)
    }

    /// Pointer to the current thread's guest errno cell.
    pub fn current_errno_ptr(&self) -> MutPtr<i32> {
        MutPtr::from_bits(self.current_tls_base() + TLS_ERRNO_OFFSET)
    }

    pub fn get_errno(&self) -> i32 {
        let ptr = self.current_errno_ptr();
        if ptr.is_null() {
            0
        } else {
            // SAFETY: the TLS block is a live calloc allocation owned
            // by this thread; its first 4 bytes are the errno cell.
            unsafe { ptr.read() }
        }
    }

    pub fn set_errno(&self, value: i32) {
        let ptr = self.current_errno_ptr();
        if !ptr.is_null() {
            // SAFETY: same contract as get_errno.
            unsafe { ptr.write(value) };
        }
    }

    /// Mark a guest thread exited (kept in the table for join/wait).
    pub fn mark_exited(&mut self, guest_id: u64, code: i32) {
        if let Some(state) = self.threads.get_mut(&guest_id) {
            state.run_state = ThreadRunState::Exited(code);
        }
    }

    /// Forget a host thread id mapping (thread finished).
    pub fn unregister_host_thread(&mut self, host_id: std::thread::ThreadId) {
        self.by_host_thread.remove(&host_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_template_offsets() {
        let mut tm = ThreadManager::new();
        assert_eq!(tm.tls_block_size(), 16);
        let a = tm.add_tls_area(0x30, vec![]);
        assert_eq!(a, 16);
        assert_eq!(tm.tls_block_size(), 0x40);
        let b = tm.add_tls_area(0x10, vec![]);
        assert_eq!(b, 0x40);
    }

    #[test]
    fn register_current_allocates_tls_and_stack() {
        let mut tm = ThreadManager::new();
        let mut mm = MemoryManager::new();
        tm.add_tls_area(0x20, vec![(0, vec![1, 2, 3, 4])]);
        let id = tm.register_current(&mut mm, true, 0x1000, 0).unwrap();
        assert_eq!(current_guest_thread_id(), id);
        let tls = tm.current_tls_base();
        assert_ne!(tls, 0);
        // init copy landed at area offset (16).
        // SAFETY: tls block is ours.
        unsafe {
            let bytes = std::slice::from_raw_parts((tls + 16) as *const u8, 4);
            assert_eq!(bytes, [1, 2, 3, 4]);
        }
        tm.set_errno(42);
        assert_eq!(tm.get_errno(), 42);
        assert!(tm.current_stack_top() > 0);
    }
}
