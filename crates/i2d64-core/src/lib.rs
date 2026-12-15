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
//! Core runtime of i2D64: loading 64-bit Mach-O images and running their
//! code natively on an aarch64 host.
//!
//! In various places "guest" means the iOS app and "host" means this
//! emulator. Guest pointers are 64-bit host pointers because guest code
//! runs in this process's address space; see [mem] for the pointer types
//! (modelled on touchHLE's, with a 64-bit address type).
//!
//! Layout of this crate:
//! * [macho] — pure Mach-O parsing (no mapping, no unsafe code).
//! * [fixups] — dyld rebase/bind opcode engines, classic and chained.
//! * [memory] — mmap-based guest memory manager and the host allocator
//!   used for guest `malloc`.
//! * [loader] — maps images at their preferred addresses (with a slide
//!   when the preferred range is busy) and applies fixups.
//! * [patcher] — rewrites `svc`, `mrs xN, tpidrro_el0` and system
//!   counter reads (`mrs xN, cnt*_el0`) in guest code into branches to
//!   host trampolines.
//! * [abi] — the Darwin ARM64 register/stack convention: [abi::Regs],
//!   the guest->host dispatcher and host->guest calls.
//! * [dyld] — the HLE symbol registry that binds resolve against.
//! * [env] — [env::Environment], the per-run state every host function
//!   receives (touchHLE calls the equivalent of this `Environment`).
//! * [thread] — guest threads, guest TLS and the per-thread errno cell.
//! * [settings] — device models and run settings shared with the shell.

#![allow(non_snake_case)]

pub mod abi;
pub mod dyld;
pub mod env;
pub mod fixups;
pub mod loader;
pub mod macho;
pub mod mem;
pub mod memory;
pub mod patcher;
pub mod settings;
pub mod thread;

pub use env::{Environment, RunOutcome};
