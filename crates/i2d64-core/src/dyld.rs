/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! The HLE symbol registry and the list of libraries we implement.
//!
//! Every HLE function in `i2d64-hle` registers here by (unmangled,
//! underscore-less) name at startup. The loader resolves guest binds
//! against this registry and allocates a trampoline stub per symbol.
//! Lookup is a flat namespace, like touchHLE: symbol names in the
//! system libraries are effectively unique, and flat lookup is what
//! `_dyld` interposition does for the common cases. Per-library
//! exactness only matters for error messages, which use
//! [is_hle_library].

use crate::abi::HostFn;
use std::collections::HashMap;

/// Tag bit for dispatch indices of "bare" host functions: pure-memory or
/// no-op handlers that never touch the [crate::Environment]. They are
/// dispatched WITHOUT the environment lock - the hottest symbol classes
/// in C++ games (memcpy family, string copies, the pthread no-op lock
/// family) stop contending for the lock across Minecraft's worker
/// threads. Index bits: [PATCH_INDEX_TAG] for patched instruction sites,
/// [BARE_INDEX_TAG] for bare handlers, plain otherwise.
pub const BARE_INDEX_TAG: u32 = 0x4000_0000;

/// A host function that only needs the guest register file: it touches
/// no environment state (verified per handler), so it is safe to run
/// without the environment lock, on any thread, concurrently.
pub type BareFn = fn(&mut crate::abi::Regs);

/// Process-global bare-function slots: fixed, append-only, tear-free.
/// Registration (boot) stores the fn pointer into a fresh slot; dispatch
/// loads it lock-free and degrades to the locked path on a null/stale
/// slot. Slots are never reused, so per-environment registration runs in
/// tests stay isolated by index.
const MAX_BARE: usize = 256;
static BARE_SLOTS: [std::sync::atomic::AtomicPtr<()>; MAX_BARE] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; MAX_BARE];
static BARE_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Append one bare handler; returns its bare-table index (None = table
/// full; caller falls back to a locked registration).
pub fn publish_bare(f: BareFn) -> Option<u32> {
    let i = BARE_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if i >= MAX_BARE {
        return None;
    }
    BARE_SLOTS[i].store(
        f as *const () as *mut (),
        std::sync::atomic::Ordering::Release,
    );
    Some(i as u32)
}

/// Lock-free bare-handler lookup by bare-table index.
pub fn lookup_bare(bare_index: u32) -> Option<BareFn> {
    let slot = BARE_SLOTS.get(bare_index as usize)?;
    let p = slot.load(std::sync::atomic::Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: the slot was filled by publish_bare with a BareFn pointer
    // and slots are never reused or cleared.
    Some(unsafe { std::mem::transmute::<*mut (), BareFn>(p) })
}

#[derive(Debug, Clone)]
pub struct HostFnEntry {
    pub name: String,
    pub func: HostFn,
    /// Precomputed once at registration: whether this call is worth a
    /// crash-ring entry. The check used to run name matching on EVERY
    /// HLE call in trace mode (Minecraft: 100k+/sec).
    pub ring_eligible: bool,
    /// Some for bare handlers (see [BareFn]): the dispatcher index then
    /// carries [BARE_INDEX_TAG] and dispatch bypasses the env lock.
    pub bare: Option<BareFn>,
}

/// Whether a symbol is worth recording in the crash-call ring (see the
/// noise policy in `i2d64_log::trace_is_noise` and the ARC/msgSend spam
/// exclusions).
fn compute_ring_eligible(name: &str) -> bool {
    let clean = name.strip_prefix('_').unwrap_or(name);
    let is_noisy_arc = matches!(
        clean,
        "objc_retain"
            | "objc_release"
            | "objc_autorelease"
            | "objc_retainAutoreleasedReturnValue"
            | "objc_autoreleaseReturnValue"
            | "objc_retainAutorelease"
            | "objc_retainAutoreleaseReturnValue"
            | "objc_claimAutoreleasedReturnValue"
    );
    !is_noisy_arc && !clean.starts_with("objc_msgSend") && !i2d64_log::trace_is_noise(name.trim())
}

/// Look up `name` in a symbol table, tolerating the Mach-O
/// leading-underscore convention: guest binaries bind C symbols as
/// `_malloc` while our registry (and many export tries) use the
/// plain C name `malloc`. Tries the exact name first, then with
/// one leading underscore stripped, then with one added.
pub fn lookup_symbol<'a, V>(table: &'a HashMap<String, V>, name: &str) -> Option<&'a V> {
    if let Some(v) = table.get(name) {
        return Some(v);
    }
    if let Some(stripped) = name.strip_prefix('_') {
        if let Some(v) = table.get(stripped) {
            return Some(v);
        }
    }
    let added = format!("_{name}");
    table.get(added.as_str())
}

/// Flat symbol -> host-function registry.
#[derive(Debug, Default)]
pub struct DyldRegistry {
    by_name: HashMap<String, u32>,
    by_index: Vec<HostFnEntry>,
    /// Maps process-global bare-table slots to this registry's local
    /// entry positions (bare slots are shared across environments).
    bare_local: HashMap<u32, u32>,
}

impl DyldRegistry {
    pub fn new() -> DyldRegistry {
        DyldRegistry::default()
    }

    /// Register one host function. Returns its dispatcher index.
    /// Re-registering the same name keeps the first implementation.
    pub fn register(&mut self, name: &str, func: HostFn) -> u32 {
        if let Some(&existing) = self.by_name.get(name) {
            return existing;
        }
        let index = self.by_index.len() as u32;
        self.by_name.insert(name.to_string(), index);
        self.by_index.push(HostFnEntry {
            name: name.to_string(),
            func,
            ring_eligible: compute_ring_eligible(name),
            bare: None,
        });
        index
    }

    /// Register a bare handler (see [BareFn]). The returned dispatcher
    /// index carries [BARE_INDEX_TAG]; `locked` is the ordinary
    /// `(&mut Environment, &mut Regs)` twin (same behavior, ignores the
    /// environment) so the locked dispatch path still works - tests and
    /// any stale-index fallback.
    pub fn register_bare(&mut self, name: &str, f: BareFn, locked: HostFn) -> u32 {
        if let Some(&existing) = self.by_name.get(name) {
            return existing;
        }
        let Some(bare_index) = publish_bare(f) else {
            return self.register(name, locked);
        };
        let index = BARE_INDEX_TAG | bare_index;
        self.by_name.insert(name.to_string(), index);
        self.by_index.push(HostFnEntry {
            name: name.to_string(),
            func: locked,
            ring_eligible: compute_ring_eligible(name),
            bare: Some(f),
        });
        self.bare_local
            .insert(bare_index, self.by_index.len() as u32 - 1);
        index
    }

    /// Register a table of `(name, bare function, locked twin)` triples.
    pub fn register_all_bare(&mut self, table: &[(&str, BareFn, HostFn)]) {
        for (name, f, locked) in table {
            self.register_bare(name, *f, *locked);
        }
    }

    /// Register a table of `(name, function)` pairs.
    pub fn register_all(&mut self, table: &[(&str, HostFn)]) {
        for (name, func) in table {
            self.register(name, *func);
        }
    }

    pub fn lookup(&self, name: &str) -> Option<u32> {
        lookup_symbol(&self.by_name, name).copied()
    }

    pub fn entry(&self, index: u32) -> Option<&HostFnEntry> {
        if index & BARE_INDEX_TAG != 0 {
            let bare_index = index & !(BARE_INDEX_TAG | crate::patcher::PATCH_INDEX_TAG);
            let local = *self.bare_local.get(&bare_index)?;
            return self.by_index.get(local as usize);
        }
        self.by_index
            .get((index & !crate::patcher::PATCH_INDEX_TAG) as usize)
    }

    pub fn name_of(&self, index: u32) -> Option<&str> {
        self.entry(index).map(|e| e.name.as_str())
    }

    pub fn len(&self) -> usize {
        self.by_index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_index.is_empty()
    }
}

/// System libraries implemented (or deliberately stubbed with honest
/// "unavailable" behaviour) by the HLE layer. Matched against the
/// install name from `LC_LOAD_DYLIB`; a guest dylib file found in the
/// app bundle always wins over this list.
pub const HLE_LIBRARIES: &[&str] = &[
    // libSystem and friends (all one HLE implementation).
    "libSystem.B.dylib",
    "libSystem.dylib",
    "libsystem_kernel.dylib",
    "libsystem_c.dylib",
    "libsystem_m.dylib",
    "libsystem_pthread.dylib",
    "libdispatch.dylib",
    "libdyld.dylib",
    "libpthread.dylib",
    "libm.dylib",
    "libobjc.A.dylib",
    "libobjc.dylib",
    "libc++.1.dylib",
    "libc++.dylib",
    "libc++abi.dylib",
    "libcompiler_rt.dylib",
    "libgcc_s.1.dylib",
    "libcorecrypto.dylib",
    "libcommonCrypto.dylib",
    "libcompression.dylib",
    "libcharset.dylib",
    "libiconv.dylib",
    "libicucore.dylib",
    "libxml2.2.dylib",
    "libxml2.dylib",
    "libsqlite3.dylib",
    "libbz2.1.0.dylib",
    "libbz2.dylib",
    "libz.1.dylib",
    "libz.dylib",
    "liblzma.dylib",
    "libOpenAL.dylib",
    "libopenal.dylib",
    // Frameworks.
    "Foundation.framework",
    "CoreFoundation.framework",
    "UIKit.framework",
    "CoreGraphics.framework",
    "QuartzCore.framework",
    "CoreAnimation.framework",
    "OpenGLES.framework",
    "libGLESv2.dylib",
    "libGLESv1.dylib",
    "libGL.dylib",
    "AudioToolbox.framework",
    "AudioUnit.framework",
    "AVFoundation.framework",
    "CoreAudio.framework",
    "MediaPlayer.framework",
    "CoreMedia.framework",
    "CoreVideo.framework",
    "CoreImage.framework",
    "CoreText.framework",
    "ImageIO.framework",
    "MobileCoreServices.framework",
    "CoreServices.framework",
    "SystemConfiguration.framework",
    "CFNetwork.framework",
    "Security.framework",
    "StoreKit.framework",
    "AdSupport.framework",
    "iAd.framework",
    "CoreLocation.framework",
    "CoreMotion.framework",
    "CoreTelephony.framework",
    "GameController.framework",
    "GameKit.framework",
    "Accounts.framework",
    "Social.framework",
    "EventKit.framework",
    "EventKitUI.framework",
    "MapKit.framework",
    "MessageUI.framework",
    "AddressBook.framework",
    "AddressBookUI.framework",
    "AssetsLibrary.framework",
    "Photos.framework",
    "JavaScriptCore.framework",
    "WebKit.framework",
    "SafariServices.framework",
    "Accelerate.framework",
    "vecLib.framework",
    "GLKit.framework",
    "Metal.framework",
    "MetalKit.framework",
    "ModelIO.framework",
    "SceneKit.framework",
    "SpriteKit.framework",
    "ReplayKit.framework",
    "PhotosUI.framework",
    "QuickLook.framework",
    "PassKit.framework",
    "Contacts.framework",
    "UserNotifications.framework",
    "WatchConnectivity.framework",
    "HealthKit.framework",
    "HomeKit.framework",
    "LocalAuthentication.framework",
    "Network.framework",
    "os.framework",
    // iOS 13–17+ Frameworks & System Libraries
    "CoreHaptics.framework",
    "MetricKit.framework",
    "AppTrackingTransparency.framework",
    "AdServices.framework",
    "UniformTypeIdentifiers.framework",
    "LinkPresentation.framework",
    "DeviceCheck.framework",
    "CoreML.framework",
    "Vision.framework",
    "ARKit.framework",
    "AuthenticationServices.framework",
    "CryptoKit.framework",
    "Combine.framework",
    "BackgroundTasks.framework",
    "CoreBluetooth.framework",
    "CoreNFC.framework",
    "MultipeerConnectivity.framework",
    "ExternalAccessory.framework",
    "PHASE.framework",
    "PushKit.framework",
    "CallKit.framework",
    "CloudKit.framework",
    "CoreData.framework",
    "CoreSpotlight.framework",
    "FileProvider.framework",
    "NotificationCenter.framework",
    "PDFKit.framework",
    "PencilKit.framework",
    "RealityKit.framework",
    "SensorKit.framework",
    "ShazamKit.framework",
    "Twitter.framework",
    "VideoToolbox.framework",
    "VisionKit.framework",
    "WeatherKit.framework",
    "WidgetKit.framework",
    "ActivityKit.framework",
    "Accessibility.framework",
    "Speech.framework",
    "NaturalLanguage.framework",
    "SoundAnalysis.framework",
    "IOSurface.framework",
    "MetalPerformanceShaders.framework",
    "MetalPerformanceShadersGraph.framework",
    "MetalFX.framework",
    "libos.dylib",
    "libate.dylib",
    "libbsm.dylib",
    "libbsm.0.dylib",
    "libremovefile.dylib",
    "libtrace.dylib",
    "libunwind.dylib",
    "libxpc.dylib",
    "libcoretls.dylib",
    "libboringssl.dylib",
    "libstats.dylib",
    "libpcap.dylib",
    "libnetpgm.dylib",
    "libgpg-error.dylib",
    "libresolv.9.dylib",
    "libresolv.dylib",
    "libMobileGestalt.dylib",
    "libAccessibility.dylib",
    "libCRFSuite.dylib",
    "libEnergyTracing.dylib",
    "libIOReport.dylib",
    "libNetwork.dylib",
    "libnetwork.dylib",
    "libSandbox.1.dylib",
    "libsandbox.1.dylib",
    "libTelephonyUtilDynamic.dylib",
    "libarchive.2.dylib",
    "libarchive.dylib",
    "libaudioStatistics.dylib",
    "libcmph.dylib",
    "libcrypto.dylib",
    "libssl.dylib",
    "libenergytrace.dylib",
    "libexpat.1.dylib",
    "libextension.dylib",
    "liblangid.dylib",
    "liblockdown.dylib",
    "libmecab.dylib",
    "libmecabra.dylib",
    "libmis.dylib",
    "libncurses.5.4.dylib",
    "libutil.dylib",
    "libxslt.1.dylib",
];

/// True when `install_name` is a system library we provide in HLE.
pub fn is_hle_library(install_name: &str) -> bool {
    // Match on path tail so both "/usr/lib/libobjc.A.dylib" and
    // "@rpath/libobjc.A.dylib" work, and framework installs like
    // "/System/Library/Frameworks/UIKit.framework/UIKit".
    let base = install_name.rsplit('/').next().unwrap_or(install_name);
    if HLE_LIBRARIES.contains(&base) {
        return true;
    }
    if HLE_LIBRARIES.iter().any(|lib| install_name.contains(lib)) {
        return true;
    }
    // Swift runtime libraries are handled before this (clear error),
    // but never mistake them for HLE libraries here.
    if base.contains("libswift") {
        return false;
    }
    false
}

/// True when the install name looks like a Swift runtime library.
pub fn is_swift_library(install_name: &str) -> bool {
    install_name.contains("libswift")
}

#[cfg(test)]
mod tests {
    #[test]
    fn bare_table_publishes_and_looks_up() {
        fn f1(_regs: &mut crate::abi::Regs) {}
        fn f2(_regs: &mut crate::abi::Regs) {}
        let a = crate::dyld::publish_bare(f1).expect("slot");
        let b = crate::dyld::publish_bare(f2).expect("slot");
        assert_ne!(a, b, "each registration gets its own slot");
        assert!(crate::dyld::lookup_bare(a).is_some());
        assert!(crate::dyld::lookup_bare(b).is_some());
        assert!(crate::dyld::lookup_bare(a + 10_000).is_none());
    }

    #[test]
    fn register_bare_tags_the_index_and_keeps_first() {
        fn f(_regs: &mut crate::abi::Regs) {}
        let locked: crate::abi::HostFn = |_e, _r| {};
        let mut reg = super::DyldRegistry::new();
        let idx = reg.register_bare("test_bare_fn", f, locked);
        assert_eq!(idx & super::BARE_INDEX_TAG, super::BARE_INDEX_TAG);
        // First registration wins: an ordinary re-register must NOT
        // replace the bare entry (its index is what the stubs carry).
        reg.register_all(&[("test_bare_fn", locked)]);
        assert_eq!(reg.lookup("test_bare_fn"), Some(idx));
        let entry = reg.entry(idx).expect("entry");
        assert!(entry.bare.is_some());
    }


    use super::*;
    use crate::abi::Regs;
    use crate::env::Environment;
    use crate::settings::Settings;

    fn dummy(_env: &mut Environment, regs: &mut Regs) {
        regs.set_ret_int(7);
    }

    #[test]
    fn register_and_lookup() {
        let mut registry = DyldRegistry::new();
        let index = registry.register("malloc", dummy);
        assert_eq!(registry.lookup("malloc"), Some(index));
        assert_eq!(registry.name_of(index), Some("malloc"));
        assert_eq!(registry.lookup("nope"), None);
        // Duplicate keeps the first index.
        assert_eq!(registry.register("malloc", dummy), index);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn hle_library_matching() {
        assert!(is_hle_library("/usr/lib/libobjc.A.dylib"));
        assert!(is_hle_library(
            "/System/Library/Frameworks/UIKit.framework/UIKit"
        ));
        assert!(is_hle_library("@rpath/Foundation.framework/Foundation"));
        assert!(!is_hle_library(
            "@rpath/UnityFramework.framework/UnityFramework"
        ));
        assert!(!is_hle_library("/usr/lib/libswiftCore.dylib"));
        assert!(is_swift_library("@rpath/libswiftCore.dylib"));
    }

    #[test]
    fn registry_drives_dispatch() {
        let mut env = Environment::new(Settings::default());
        let index = env.dyld.register("answer", dummy);
        let mut regs = Regs::new();
        env.dispatch(index, &mut regs);
        assert_eq!(regs.x[0], 7);
    }
}
