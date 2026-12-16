/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Device models and run settings.
//!
//! The Android shell persists these (with per-game overrides merged on
//! top); the core and HLE layers only ever see this struct. Keeping the
//! device list here means `UIDevice`/`UIScreen` and the EAGL drawable
//! size all agree on one model.

use std::fmt;

/// A virtual iOS device: reported model identifier, screen size in
/// points, scale factor and native pixel dimensions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeviceModel {
    /// Stable id used in settings storage.
    pub id: &'static str,
    /// Marketing name shown in the model picker.
    pub marketing_name: &'static str,
    /// `hw.machine` value, e.g. `iPhone16,2`.
    pub model_identifier: &'static str,
    /// Screen size in points.
    pub screen_points: (f64, f64),
    /// Points-to-pixels scale (2 or 3 on all models below).
    pub scale: f64,
    /// Native pixel dimensions.
    pub native_pixels: (u32, u32),
}

/// How many `abort()` calls a run may ignore before it is stopped.
///
/// Each ignored abort returns into a frame that assumed `abort()` would
/// never come back, so the budget is deliberately small: enough to let
/// a third-party SDK's startup check pass, not enough to spin forever.
pub const ABORT_RETURN_LIMIT: u32 = 8;

/// Devices the user can pick. Ordered roughly newest first; the first
/// entry is the default.
pub const DEVICE_MODELS: &[DeviceModel] = &[
    DeviceModel {
        id: "iphone18promax",
        marketing_name: "iPhone 18 Pro Max",
        model_identifier: "iPhone19,3",
        screen_points: (440.0, 956.0),
        scale: 3.0,
        native_pixels: (1320, 2868),
    },
    DeviceModel {
        id: "iphone18pro",
        marketing_name: "iPhone 18 Pro",
        model_identifier: "iPhone19,2",
        screen_points: (402.0, 874.0),
        scale: 3.0,
        native_pixels: (1206, 2622),
    },
    DeviceModel {
        id: "iphone18",
        marketing_name: "iPhone 18",
        model_identifier: "iPhone19,1",
        screen_points: (402.0, 874.0),
        scale: 3.0,
        native_pixels: (1206, 2622),
    },
    DeviceModel {
        id: "iphone17promax",
        marketing_name: "iPhone 17 Pro Max",
        model_identifier: "iPhone18,4",
        screen_points: (440.0, 956.0),
        scale: 3.0,
        native_pixels: (1320, 2868),
    },
    DeviceModel {
        id: "iphone17pro",
        marketing_name: "iPhone 17 Pro",
        model_identifier: "iPhone18,3",
        screen_points: (402.0, 874.0),
        scale: 3.0,
        native_pixels: (1206, 2622),
    },
    DeviceModel {
        id: "iphone17air",
        marketing_name: "iPhone 17 Air",
        model_identifier: "iPhone18,2",
        screen_points: (430.0, 932.0),
        scale: 3.0,
        native_pixels: (1290, 2796),
    },
    DeviceModel {
        id: "iphone17",
        marketing_name: "iPhone 17",
        model_identifier: "iPhone18,1",
        screen_points: (402.0, 874.0),
        scale: 3.0,
        native_pixels: (1206, 2622),
    },
    DeviceModel {
        id: "iphone16promax",
        marketing_name: "iPhone 16 Pro Max",
        model_identifier: "iPhone17,2",
        screen_points: (440.0, 956.0),
        scale: 3.0,
        native_pixels: (1320, 2868),
    },
    DeviceModel {
        id: "iphone16pro",
        marketing_name: "iPhone 16 Pro",
        model_identifier: "iPhone17,1",
        screen_points: (402.0, 874.0),
        scale: 3.0,
        native_pixels: (1206, 2622),
    },
    DeviceModel {
        id: "iphone16",
        marketing_name: "iPhone 16",
        model_identifier: "iPhone17,3",
        screen_points: (393.0, 852.0),
        scale: 3.0,
        native_pixels: (1179, 2556),
    },
    DeviceModel {
        id: "iphone16e",
        marketing_name: "iPhone 16e",
        model_identifier: "iPhone17,5",
        screen_points: (390.0, 844.0),
        scale: 3.0,
        native_pixels: (1170, 2532),
    },
    DeviceModel {
        id: "iphone15promax",
        marketing_name: "iPhone 15 Pro Max",
        model_identifier: "iPhone16,2",
        screen_points: (393.0, 852.0),
        scale: 3.0,
        native_pixels: (1179, 2556),
    },
    DeviceModel {
        id: "iphone15pro",
        marketing_name: "iPhone 15 Pro",
        model_identifier: "iPhone16,1",
        screen_points: (393.0, 852.0),
        scale: 3.0,
        native_pixels: (1179, 2556),
    },
    DeviceModel {
        id: "iphone15",
        marketing_name: "iPhone 15",
        model_identifier: "iPhone15,4",
        screen_points: (393.0, 852.0),
        scale: 3.0,
        native_pixels: (1179, 2556),
    },
    DeviceModel {
        id: "iphone14pro",
        marketing_name: "iPhone 14 Pro",
        model_identifier: "iPhone15,2",
        screen_points: (393.0, 852.0),
        scale: 3.0,
        native_pixels: (1179, 2556),
    },
    DeviceModel {
        id: "iphone14",
        marketing_name: "iPhone 14",
        model_identifier: "iPhone14,7",
        screen_points: (390.0, 844.0),
        scale: 3.0,
        native_pixels: (1170, 2532),
    },
    DeviceModel {
        id: "iphone13",
        marketing_name: "iPhone 13",
        model_identifier: "iPhone14,5",
        screen_points: (390.0, 844.0),
        scale: 3.0,
        native_pixels: (1170, 2532),
    },
    DeviceModel {
        id: "iphone12",
        marketing_name: "iPhone 12",
        model_identifier: "iPhone13,2",
        screen_points: (390.0, 844.0),
        scale: 3.0,
        native_pixels: (1170, 2532),
    },
    DeviceModel {
        id: "iphone11",
        marketing_name: "iPhone 11",
        model_identifier: "iPhone12,1",
        screen_points: (414.0, 896.0),
        scale: 2.0,
        native_pixels: (828, 1792),
    },
    DeviceModel {
        id: "iphonex",
        marketing_name: "iPhone X",
        model_identifier: "iPhone10,6",
        screen_points: (375.0, 812.0),
        scale: 3.0,
        native_pixels: (1125, 2436),
    },
    DeviceModel {
        id: "iphone8",
        marketing_name: "iPhone 8",
        model_identifier: "iPhone10,1",
        screen_points: (375.0, 667.0),
        scale: 2.0,
        native_pixels: (750, 1334),
    },
    DeviceModel {
        id: "iphone7",
        marketing_name: "iPhone 7",
        model_identifier: "iPhone9,1",
        screen_points: (375.0, 667.0),
        scale: 2.0,
        native_pixels: (750, 1334),
    },
    DeviceModel {
        id: "iphone6s",
        marketing_name: "iPhone 6s",
        model_identifier: "iPhone8,1",
        screen_points: (375.0, 667.0),
        scale: 2.0,
        native_pixels: (750, 1334),
    },
    DeviceModel {
        id: "iphone6",
        marketing_name: "iPhone 6",
        model_identifier: "iPhone7,2",
        screen_points: (375.0, 667.0),
        scale: 2.0,
        native_pixels: (750, 1334),
    },
    DeviceModel {
        id: "iphonese1",
        marketing_name: "iPhone SE (1st generation)",
        model_identifier: "iPhone8,4",
        screen_points: (320.0, 568.0),
        scale: 2.0,
        native_pixels: (640, 1136),
    },
    DeviceModel {
        id: "iphone5s",
        marketing_name: "iPhone 5s",
        model_identifier: "iPhone6,1",
        screen_points: (320.0, 568.0),
        scale: 2.0,
        native_pixels: (640, 1136),
    },
    DeviceModel {
        id: "ipadpro129",
        marketing_name: "iPad Pro 12.9\"",
        model_identifier: "iPad14,5",
        screen_points: (1024.0, 1366.0),
        scale: 2.0,
        native_pixels: (2048, 2732),
    },
    DeviceModel {
        id: "ipadpro11",
        marketing_name: "iPad Pro 11\"",
        model_identifier: "iPad14,3",
        screen_points: (834.0, 1194.0),
        scale: 2.0,
        native_pixels: (1668, 2388),
    },
    DeviceModel {
        id: "ipadair",
        marketing_name: "iPad Air",
        model_identifier: "iPad13,1",
        screen_points: (820.0, 1180.0),
        scale: 2.0,
        native_pixels: (1640, 2360),
    },
    DeviceModel {
        id: "ipad10",
        marketing_name: "iPad (10th generation)",
        model_identifier: "iPad13,18",
        screen_points: (820.0, 1180.0),
        scale: 2.0,
        native_pixels: (1640, 2360),
    },
    DeviceModel {
        id: "ipadmini",
        marketing_name: "iPad mini",
        model_identifier: "iPad14,1",
        screen_points: (744.0, 1133.0),
        scale: 2.0,
        native_pixels: (1488, 2266),
    },
];

impl DeviceModel {
    pub fn by_id(id: &str) -> Option<&'static DeviceModel> {
        DEVICE_MODELS.iter().find(|m| m.id == id)
    }

    pub fn is_ipad(&self) -> bool {
        self.id.starts_with("ipad")
    }
}

/// What an unimplemented HLE symbol does when guest code calls it.
///
/// Note: [Settings::auto_stub] overrides both variants when it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnimplementedBehavior {
    /// Log the symbol and stop the run with a crash report.
    StopWithReport,
    /// Log the symbol and return 0 to the guest.
    ReturnZero,
}

impl UnimplementedBehavior {
    pub fn from_name(name: &str) -> UnimplementedBehavior {
        match name {
            "return0" | "return_zero" | "zero" => UnimplementedBehavior::ReturnZero,
            _ => UnimplementedBehavior::StopWithReport,
        }
    }

    pub fn as_name(self) -> &'static str {
        match self {
            UnimplementedBehavior::StopWithReport => "stop",
            UnimplementedBehavior::ReturnZero => "return0",
        }
    }
}

/// How the guest framebuffer is fitted to the Android surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputScaling {
    /// Stretch to fill (may distort).
    Stretch,
    /// Keep aspect ratio, letterbox.
    Fit,
    /// Integer scale where possible, else fit.
    Integer,
}

impl OutputScaling {
    pub fn from_name(name: &str) -> OutputScaling {
        match name {
            "stretch" => OutputScaling::Stretch,
            "integer" => OutputScaling::Integer,
            _ => OutputScaling::Fit,
        }
    }

    pub fn as_name(self) -> &'static str {
        match self {
            OutputScaling::Stretch => "stretch",
            OutputScaling::Fit => "fit",
            OutputScaling::Integer => "integer",
        }
    }
}

/// How aggressively the emulator may spend memory (driver program caches,
/// shader caches, warm pipeline objects) for speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VramMode {
    /// Default: large caches, parallel precompile, everything kept warm.
    Aggressive,
    /// Safer on low-memory devices: smaller caches, eager trims, slower.
    Conservative,
}

impl VramMode {
    pub fn from_name(name: &str) -> VramMode {
        match name {
            "conservative" => VramMode::Conservative,
            _ => VramMode::Aggressive,
        }
    }

    pub fn as_name(self) -> &'static str {
        match self {
            VramMode::Aggressive => "aggressive",
            VramMode::Conservative => "conservative",
        }
    }
}

/// All user-visible run settings, in one place.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// [DeviceModel::id].
    pub device_model_id: String,
    /// Custom render resolution; 0 means "use the device's native size".
    pub render_width: u32,
    pub render_height: u32,
    /// Screen scale the GAME sees (TouchHLE-style scale hack), as an
    /// absolute points-to-pixels ratio: `0.0` = Auto (the device's real
    /// scale), otherwise the picked value (0.5 / 1 / 2 / 3) is reported
    /// through `UIScreen.scale` and sizes the EAGL/Metal framebuffers
    /// (`points * render_scale`), so games that render at
    /// `bounds * scale` follow the setting.
    pub render_scale: f64,
    pub output_scaling: OutputScaling,
    /// VRAM/driver-cache usage mode ([VramMode]).
    pub vram_mode: VramMode,
    /// Performance overlay in the run screen.
    pub perf_overlay: bool,
    /// Host networking. Off by default; some games misbehave or phone
    /// home, so this is also overridable per game.
    pub network_enabled: bool,
    /// Log level name: error/warn/info/debug/trace.
    pub log_level: String,
    /// Module-path prefixes with debug logging forced on.
    pub debug_modules: Vec<String>,
    pub trace_hle_calls: bool,
    pub trace_transitions: bool,
    pub verbose_log: bool,
    pub unimplemented_behavior: UnimplementedBehavior,
    /// Auto-stub unimplemented symbols instead of stopping the run.
    ///
    /// When enabled, a call to a symbol i2D64 has not implemented yet
    /// gets a faked return of 0 (x0/x1/v0 zeroed) and the app keeps
    /// running, whatever [Self::unimplemented_behavior] says. Every
    /// faked call is written to the log in a structured, greppable
    /// block (`[auto-stub] symbol=... action=... caller=...`) with a
    /// short "how to fix" hint, and all faked symbols are listed with
    /// hit counts in crash reports and in an end-of-run summary.
    ///
    /// Off by default: a faked 0 can make an app misbehave far away
    /// from the real cause, so this is a debugging aid for getting
    /// past one missing symbol to discover the next one — not a
    /// substitute for implementing the symbol.
    pub auto_stub: bool,
    pub crash_reports_enabled: bool,
    /// Synchronize guest frame pacing to the display refresh rate (`true` by default).
    pub vsync: bool,
    /// Uncapped frame rate: no vsync pacing, no frame budget. Off by
    /// default; when enabled it overrides [Self::vsync] and
    /// [Self::target_refresh_rate] (the UI disables those controls).
    pub uncapped_fps: bool,
    /// Host display refresh rate in Hz (e.g. 60, 90, 120, 144).
    pub target_refresh_rate: u32,
    /// Reported iOS version (`UIDevice.systemVersion`).
    pub ios_version: String,
    /// Effective app language: forces `NSLocale`,
    /// `+[NSLocale preferredLanguages]` and the bundle's
    /// `CFBundleDevelopmentRegion` to this code (e.g. `en`, `sk`).
    pub language: String,
    /// RAM ceiling the run may use, in MiB. Reported through
    /// `sysconf(_SC_PHYS_PAGES)`, `sysctl(HW_MEMSIZE)` and
    /// `NSProcessInfo.physicalMemory` so guests size their pools to it.
    pub ram_limit_mb: u32,
    /// Host graphics backend: `vulkan` (default), `gles` or `angle`.
    pub graphics_backend: String,
    /// Software rendering: rasterize GL on the CPU through ANGLE's
    /// SwiftShader display. Off by default; when on it routes the GLES
    /// path through the ANGLE driver regardless of `graphics_backend`.
    pub software_rendering: bool,
    /// Force Composition (touchHLE-style): composite UIKit view backgrounds
    /// over the GL frame every frame instead of skipping them while the
    /// guest draws GL. Fixes games whose overlays/dialogs disappear behind
    /// the GL layer; costs fill-rate, so it is off by default.
    pub force_composition: bool,
    /// Keep running when the guest calls `abort()` instead of stopping.
    ///
    /// `abort()` is `noreturn`, so the guest's stack frame after the
    /// call is only "safe" for the callers that treat it as a guard
    /// (`if (!cond) abort();`). Returning is therefore a gamble: many
    /// apps are fine because the abort came from a third-party SDK's
    /// startup check, and some fall over a few instructions later.
    /// To keep the gamble bounded, the run is stopped with a report
    /// after [ABORT_RETURN_LIMIT] ignored aborts.
    pub ignore_guest_abort: bool,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            device_model_id: DEVICE_MODELS[0].id.to_string(),
            render_width: 0,
            render_height: 0,
            // 0.0 = Auto (follow the device's native screen scale).
            render_scale: 0.0,
            output_scaling: OutputScaling::Fit,
            vram_mode: VramMode::Aggressive,
            perf_overlay: false,
            network_enabled: false,
            log_level: "info".to_string(),
            debug_modules: Vec::new(),
            trace_hle_calls: false,
            trace_transitions: false,
            verbose_log: false,
            unimplemented_behavior: UnimplementedBehavior::StopWithReport,
            auto_stub: false,
            crash_reports_enabled: true,
            vsync: true,
            uncapped_fps: false,
            target_refresh_rate: 120,
            ios_version: "17.0".to_string(),
            language: "en".to_string(),
            ram_limit_mb: 12 * 1024,
            graphics_backend: "vulkan".to_string(),
            software_rendering: false,
            force_composition: false,
            ignore_guest_abort: false,
        }
    }
}

impl Settings {
    pub fn device_model(&self) -> &'static DeviceModel {
        DeviceModel::by_id(&self.device_model_id).unwrap_or(&DEVICE_MODELS[0])
    }

    /// Screen scale in pixels-per-point reported to the guest and used to
    /// size the drawables: the picked absolute scale, or the device's
    /// native scale on Auto (`render_scale == 0`).
    pub fn screen_scale_value(&self) -> f64 {
        if self.render_scale > 0.0 {
            self.render_scale.clamp(0.25, 4.0)
        } else {
            self.device_model().scale
        }
    }

    /// Logical points the guest sees. With a custom resolution the typed
    /// pixel size is divided by the screen scale, so
    /// `points * screen_scale == (render_width, render_height)` and the
    /// guest's `bounds * scale` framebuffers land exactly on the typed
    /// size. Otherwise the emulated device's own point grid.
    pub fn screen_points(&self) -> (f64, f64) {
        if self.render_width >= 160 && self.render_height >= 160 {
            let scale = self.screen_scale_value();
            (
                (self.render_width as f64 / scale).max(160.0),
                (self.render_height as f64 / scale).max(160.0),
            )
        } else {
            self.device_model().screen_points
        }
    }

    /// EAGL/Metal drawable size in pixels (`points * screen scale`), or
    /// exactly the typed custom resolution when one is set.
    pub fn effective_resolution(&self) -> (u32, u32) {
        if self.render_width >= 160 && self.render_height >= 160 {
            return (self.render_width, self.render_height);
        }
        let (w, h) = self.device_model().screen_points;
        let scale = self.screen_scale_value();
        let scaled = |v: f64| -> u32 {
            let s = (v * scale).round();
            s.clamp(160.0, 4096.0) as u32
        };
        (scaled(w), scaled(h))
    }

    /// Merge a per-game override (same fields, `None` = keep global).
    pub fn apply_overrides(&mut self, overrides: &SettingsOverrides) {
        if let Some(v) = overrides.device_model_id.clone() {
            self.device_model_id = v;
        }
        if let Some(v) = overrides.render_width {
            self.render_width = v;
        }
        if let Some(v) = overrides.render_height {
            self.render_height = v;
        }
        if let Some(v) = overrides.render_scale {
            self.render_scale = v;
        }
        if let Some(v) = overrides.output_scaling {
            self.output_scaling = v;
        }
        if let Some(v) = overrides.perf_overlay {
            self.perf_overlay = v;
        }
        if let Some(v) = overrides.network_enabled {
            self.network_enabled = v;
        }
        if let Some(v) = overrides.unimplemented_behavior {
            self.unimplemented_behavior = v;
        }
        if let Some(v) = overrides.auto_stub {
            self.auto_stub = v;
        }
        if let Some(v) = overrides.crash_reports_enabled {
            self.crash_reports_enabled = v;
        }
        if let Some(v) = overrides.ignore_guest_abort {
            self.ignore_guest_abort = v;
        }
        if let Some(v) = overrides.vram_mode {
            self.vram_mode = v;
        }
    }
}

/// Per-game subset of [Settings]; every field optional.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SettingsOverrides {
    pub device_model_id: Option<String>,
    pub render_width: Option<u32>,
    pub render_height: Option<u32>,
    pub render_scale: Option<f64>,
    pub output_scaling: Option<OutputScaling>,
    pub perf_overlay: Option<bool>,
    pub network_enabled: Option<bool>,
    pub unimplemented_behavior: Option<UnimplementedBehavior>,
    pub auto_stub: Option<bool>,
    pub crash_reports_enabled: Option<bool>,
    pub ignore_guest_abort: Option<bool>,
    pub vram_mode: Option<VramMode>,
}

impl fmt::Display for OutputScaling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_models_are_consistent() {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        for m in DEVICE_MODELS {
            assert!(ids.insert(m.id), "duplicate device id {}", m.id);
            assert!(!m.marketing_name.is_empty());
            assert!(!m.model_identifier.is_empty());
            // Native pixels are exactly the point size times the scale.
            assert_eq!(
                (
                    (m.screen_points.0 * m.scale).round() as u32,
                    (m.screen_points.1 * m.scale).round() as u32
                ),
                m.native_pixels,
                "{} has inconsistent pixels",
                m.id
            );
        }
    }

    #[test]
    fn default_model_is_first() {
        let settings = Settings::default();
        assert_eq!(settings.device_model().id, "iphone18promax");
        assert!(!settings.network_enabled);
        // Auto-stub is opt-in: by default an unimplemented symbol
        // stops the run with a report instead of faking a result.
        assert!(!settings.auto_stub);
        assert_eq!(
            settings.unimplemented_behavior,
            UnimplementedBehavior::StopWithReport
        );
    }

    #[test]
    fn effective_resolution_scales_and_clamps() {
        // Pinned to a fixed model so this is independent of the default.
        // TouchHLE-style scale hack: render_scale is the ABSOLUTE screen
        // scale, so 0.5 renders at half of the device's points grid.
        let mut settings = Settings {
            device_model_id: "iphone15promax".to_string(),
            render_scale: 0.5,
            ..Settings::default()
        };
        let (pw, ph) = settings.device_model().screen_points;
        assert_eq!(
            settings.effective_resolution(),
            ((pw * 0.5).round() as u32, (ph * 0.5).round() as u32)
        );
        // Extreme values clamp the scale to [0.25, 4].
        settings.render_scale = 99.0;
        assert_eq!(
            settings.effective_resolution(),
            ((pw * 4.0).round() as u32, (ph * 4.0).round() as u32)
        );
        // Custom resolution: the typed pixels ARE the drawable, and the
        // guest's points grid divides them by the scale.
        settings.render_width = 800;
        settings.render_height = 600;
        settings.render_scale = 1.0;
        assert_eq!(settings.effective_resolution(), (800, 600));
        assert_eq!(settings.screen_points(), (800.0, 600.0));
        // Auto (0.0) follows the device's native scale.
        settings.render_width = 0;
        settings.render_height = 0;
        settings.render_scale = 0.0;
        assert_eq!(settings.effective_resolution(), settings.device_model().native_pixels);
        assert_eq!(settings.screen_scale_value(), settings.device_model().scale);
    }

    #[test]
    fn overrides_only_touch_set_fields() {
        let mut settings = Settings::default();
        settings.apply_overrides(&SettingsOverrides {
            network_enabled: Some(true),
            render_scale: Some(2.0),
            auto_stub: Some(true),
            ..SettingsOverrides::default()
        });
        assert!(settings.network_enabled);
        assert_eq!(settings.render_scale, 2.0);
        assert!(settings.auto_stub);
        assert_eq!(settings.device_model().id, "iphone18promax");
    }

    #[test]
    fn model_lookup() {
        assert_eq!(
            DeviceModel::by_id("iphone8").unwrap().model_identifier,
            "iPhone10,1"
        );
        assert!(DeviceModel::by_id("ipadmini").unwrap().is_ipad());
        assert!(DeviceModel::by_id("nope").is_none());
    }
}
