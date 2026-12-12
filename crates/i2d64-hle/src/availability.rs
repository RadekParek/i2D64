/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
//! Darwin availability checks.
//!
//! Swift's `#available`, Clang's `@available` / `__builtin_available` and the
//! compiler-rt builtins they lower to all funnel into
//! `_availability_version_check`, which answers "is the OS already at least
//! this version?" for one `dyld_build_version_t` per platform (a zippered
//! binary passes several).
//!
//! i2D64 reports itself as a phone running `Settings::ios_version` (17.0 by
//! default), so the answer comes from the same place `UIDevice.systemVersion`
//! and `NSProcessInfo.operatingSystemVersion` read: an app must not be told
//! two different OS versions depending on how it asks.
//!
//! The symbol matters because third-party SDKs call it on cold startup paths
//! (AppLovin, GoogleUtilities, Firebase): a missing implementation is a hard
//! crash before the app draws its first frame.

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;

/// `dyld_platform_t` ids from `<mach-o/dyld_platform.h>`.
pub const DYLD_PLATFORM_UNKNOWN: u32 = 0;
pub const DYLD_PLATFORM_MACOS: u32 = 1;
pub const DYLD_PLATFORM_IOS: u32 = 2;
pub const DYLD_PLATFORM_TVOS: u32 = 3;
pub const DYLD_PLATFORM_WATCHOS: u32 = 4;
pub const DYLD_PLATFORM_BRIDGEOS: u32 = 5;
pub const DYLD_PLATFORM_MACCATALYST: u32 = 6;
pub const DYLD_PLATFORM_IOS_SIMULATOR: u32 = 7;
pub const DYLD_PLATFORM_TVOS_SIMULATOR: u32 = 8;
pub const DYLD_PLATFORM_WATCHOS_SIMULATOR: u32 = 9;
pub const DYLD_PLATFORM_DRIVERKIT: u32 = 10;
pub const DYLD_PLATFORM_VISIONOS: u32 = 11;
pub const DYLD_PLATFORM_VISIONOS_SIMULATOR: u32 = 12;

/// The emulated device never reports a version older than this; used when
/// `Settings::ios_version` is empty or unparsable.
const FALLBACK_IOS_VERSION: (u32, u32, u32) = (17, 0, 0);

/// Zippered binaries pass one entry per platform (macOS + iOS/Catalyst at
/// most); the walk stops there so a corrupt count cannot become an
/// unbounded read.
const MAX_VERSIONS: u32 = 8;

/// Parse a dotted version string ("17.0", "16.4.1") into its components.
/// Missing trailing components count as zero, junk fails the whole parse.
fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut parts = text.split('.');
    let major: u32 = parts.next()?.trim().parse().ok()?;
    let minor: u32 = match parts.next() {
        Some(part) => part.trim().parse().ok()?,
        None => 0,
    };
    let patch: u32 = match parts.next() {
        Some(part) => part.trim().parse().ok()?,
        None => 0,
    };
    Some((major, minor, patch))
}

/// The OS version i2D64 pretends to run, from `Settings::ios_version`.
pub fn emulated_ios_version(env: &Environment) -> (u32, u32, u32) {
    parse_version(&env.settings.ios_version).unwrap_or(FALLBACK_IOS_VERSION)
}

/// Text form of [`emulated_ios_version`], for `UIDevice.systemVersion` and
/// friends (`"17.0"`, `"16.4.1"` when a patch version is configured).
pub fn emulated_ios_version_string(env: &Environment) -> String {
    let (major, minor, patch) = emulated_ios_version(env);
    if patch != 0 {
        format!("{major}.{minor}.{patch}")
    } else {
        format!("{major}.{minor}")
    }
}

/// Pack a version the way `dyld_build_version_t::version` does:
/// `(major << 16) | (minor << 8) | patch`.
pub fn encode_version((major, minor, patch): (u32, u32, u32)) -> u32 {
    ((major & 0xffff) << 16) | ((minor & 0xff) << 8) | (patch & 0xff)
}

fn decode_version(version: u32) -> (u32, u32, u32) {
    (
        (version >> 16) & 0xffff,
        (version >> 8) & 0xff,
        version & 0xff,
    )
}

/// Whether a `dyld_platform_t` is an iOS variant that the emulated device
/// answers for. macOS, tvOS, watchOS and visionOS entries report "not
/// available", exactly like an iPhone would.
pub fn serves_ios(platform: u32) -> bool {
    matches!(platform, DYLD_PLATFORM_IOS | DYLD_PLATFORM_IOS_SIMULATOR)
}

/// True when the emulated OS is at least `required` (packed).
pub fn ios_is_at_least(env: &Environment, required: u32) -> bool {
    emulated_ios_version(env) >= decode_version(required)
}

fn encoded_version_from_args(regs: &Regs, first: usize) -> u32 {
    encode_version((
        regs.arg_int(first) as u32,
        regs.arg_int(first + 1) as u32,
        regs.arg_int(first + 2) as u32,
    ))
}

/// `bool _availability_version_check(uint32_t count, dyld_build_version_t versions[])`
///
/// Returns true when any entry names the running platform and its version is
/// already installed, which is what the Darwin implementation does for
/// zippered binaries.
pub fn s_availability_version_check(env: &mut Environment, regs: &mut Regs) {
    let count = regs.arg_int(0) as u32;
    let versions = regs.arg_int(1);
    let mut available = false;
    if versions != 0 {
        for index in 0..count.min(MAX_VERSIONS) {
            let entry = versions + u64::from(index) * 8;
            // The array is compiler-generated: on the stack for a literal
            // `@available` list, on the guest heap for a built one. Heap
            // pointers are plain host allocations, not tracked regions, so
            // read the entries directly like every other guest-pointer
            // handler does instead of probing the memory map.
            // SAFETY: caller passed a readable `dyld_build_version_t[]`.
            let platform = unsafe { crate::guest_read_u32(entry) };
            let version = unsafe { crate::guest_read_u32(entry + 4) };
            if serves_ios(platform) && ios_is_at_least(env, version) {
                available = true;
                break;
            }
        }
    }
    regs.set_ret_int(available as u64);
}

/// `int32_t __isPlatformVersionAtLeast(uint32_t platform, uint32_t major,
/// uint32_t minor, uint32_t subminor)` — compiler-rt's wrapper that Clang
/// emits for `@available` / `__builtin_available`.
pub fn s_is_platform_version_at_least(env: &mut Environment, regs: &mut Regs) {
    let platform = regs.arg_int(0) as u32;
    let required = encoded_version_from_args(regs, 1);
    regs.set_ret_int((serves_ios(platform) && ios_is_at_least(env, required)) as u64);
}

/// `int32_t __isOSVersionAtLeast(int32_t major, int32_t minor, int32_t
/// subminor)` — the pre-platform-id entry point still referenced by older
/// object files and by `NSProcessInfo`-era Swift runtimes.
pub fn s_is_os_version_at_least(env: &mut Environment, regs: &mut Regs) {
    let required = encoded_version_from_args(regs, 0);
    regs.set_ret_int(ios_is_at_least(env, required) as u64);
}

/// `int32_t __isPlatformOrVariantPlatformVersionAtLeast(...)` — the zippered
/// macOS/Catalyst entry point: two (platform, version) pairs, true when
/// either matches the running platform.
pub fn s_is_platform_or_variant_version_at_least(env: &mut Environment, regs: &mut Regs) {
    let platform = regs.arg_int(0) as u32;
    let primary = encoded_version_from_args(regs, 1);
    let variant_platform = regs.arg_int(4) as u32;
    let variant = encoded_version_from_args(regs, 5);
    let available = (serves_ios(platform) && ios_is_at_least(env, primary))
        || (serves_ios(variant_platform) && ios_is_at_least(env, variant));
    regs.set_ret_int(available as u64);
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.push(("_availability_version_check", s_availability_version_check));
    table.push(("__availability_version_check", s_availability_version_check));
    table.push(("__isPlatformVersionAtLeast", s_is_platform_version_at_least));
    table.push((
        "__isPlatformOrVariantPlatformVersionAtLeast",
        s_is_platform_or_variant_version_at_least,
    ));
    table.push(("__isOSVersionAtLeast", s_is_os_version_at_least));
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2d64_core::memory::guest_malloc;

    #[test]
    fn parses_dotted_versions() {
        assert_eq!(parse_version("17.0"), Some((17, 0, 0)));
        assert_eq!(parse_version(" 16.4.1 "), Some((16, 4, 1)));
        assert_eq!(parse_version("9"), Some((9, 0, 0)));
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("17.x"), None);
    }

    #[test]
    fn encoded_versions_compare_componentwise() {
        assert_eq!(encode_version((17, 0, 0)), 0x0011_0000);
        assert_eq!(decode_version(encode_version((16, 4, 1))), (16, 4, 1));
        assert!(ios_is_at_least_with((17, 0, 0), encode_version((13, 0, 0))));
        assert!(ios_is_at_least_with((17, 0, 0), encode_version((17, 0, 0))));
        assert!(!ios_is_at_least_with(
            (17, 0, 0),
            encode_version((18, 2, 0))
        ));
        assert!(!ios_is_at_least_with(
            (16, 3, 9),
            encode_version((16, 4, 0))
        ));
    }

    fn ios_is_at_least_with(current: (u32, u32, u32), required: u32) -> bool {
        current >= decode_version(required)
    }

    #[test]
    fn only_ios_platforms_answer() {
        assert!(serves_ios(DYLD_PLATFORM_IOS));
        assert!(serves_ios(DYLD_PLATFORM_IOS_SIMULATOR));
        assert!(!serves_ios(DYLD_PLATFORM_MACOS));
        assert!(!serves_ios(DYLD_PLATFORM_MACCATALYST));
        assert!(!serves_ios(DYLD_PLATFORM_VISIONOS));
        assert!(!serves_ios(DYLD_PLATFORM_UNKNOWN));
    }

    #[test]
    fn availability_check_reads_the_version_array() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        let list = guest_malloc(32).to_bits();
        // SAFETY: `list` is a fresh 32-byte allocation.
        unsafe {
            std::ptr::write_unaligned(list as *mut u32, DYLD_PLATFORM_IOS);
            std::ptr::write_unaligned((list + 4) as *mut u32, encode_version((13, 0, 0)));
        }
        let mut regs = Regs::new();
        regs.x[0] = 1;
        regs.x[1] = list;
        s_availability_version_check(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);

        // SAFETY: same allocation as above.
        unsafe {
            std::ptr::write_unaligned(list as *mut u32, DYLD_PLATFORM_MACOS);
        }
        let mut regs = Regs::new();
        regs.x[0] = 1;
        regs.x[1] = list;
        s_availability_version_check(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }
}
