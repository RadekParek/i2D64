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
//! IPA/.app scanning and the file formats that come with them.
//!
//! Everything here is std-only on purpose: ZIP (stored + deflate),
//! DEFLATE itself ([inflate]), XML and binary plists ([plist]), PNG
//! including Apple's CgBI variant, and a baseline JPEG decoder
//! ([jpeg]). The Android library screen and the launch checks are
//! built on [app::AppInfo].

#![allow(non_snake_case)]

pub mod app;
pub mod inflate;
pub mod jpeg;
pub mod plist;
pub mod png;
pub mod zip;

pub use app::{
    ensure_ipa_extracted, scan_app_dir, scan_directory, scan_directory_with_cache, scan_ipa,
    AppInfo, ScanCache,
};
pub use plist::Value as PlistValue;
