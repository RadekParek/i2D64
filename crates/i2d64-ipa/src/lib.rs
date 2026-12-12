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
