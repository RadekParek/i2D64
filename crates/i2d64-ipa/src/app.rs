/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! App discovery: turn an .ipa file or an extracted .app directory
//! into an [AppInfo] with everything the library UI and the launch
//! checks need (title, icon, architecture badge, cryptid, Swift
//! detection).
//!
//! Rules that matter here:
//! - The executable name comes from `CFBundleExecutable` in
//!   Info.plist; the Mach-O inside it decides the arch badge.
//! - Icon candidates are tried in `CFBundleIcons` order, then the
//!   classic `Icon*.png` / `AppIcon*.png` filename patterns.
//! - An encrypted main binary is reported, never silently accepted.

use crate::jpeg;
use crate::plist::{self, Value as PlistValue};
use crate::png::{self, Image};
use crate::zip::{FileZipArchive, ZipArchive};
use i2d64_core::macho::{parse_fat_slices, ArchReport, MachO};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    Io(String),
    BadZip(String),
    NoAppBundle,
    NoInfoPlist,
    BadInfoPlist(String),
    NoExecutable,
    BadExecutable(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Io(m) => write!(f, "I/O error: {m}"),
            AppError::BadZip(m) => write!(f, "bad IPA: {m}"),
            AppError::NoAppBundle => write!(f, "no .app bundle found"),
            AppError::NoInfoPlist => write!(f, "no Info.plist in app bundle"),
            AppError::BadInfoPlist(m) => write!(f, "bad Info.plist: {m}"),
            AppError::NoExecutable => write!(f, "Info.plist has no CFBundleExecutable"),
            AppError::BadExecutable(m) => write!(f, "bad executable: {m}"),
        }
    }
}

impl std::error::Error for AppError {}

/// Everything the library screen and launch checks need about an app.
#[derive(Debug, Clone, PartialEq)]
pub struct AppInfo {
    pub title: String,
    pub bundle_id: String,
    pub bundle_name: String,
    pub version: String,
    pub executable_name: String,
    /// Architecture badge text: "arm64", "arm32", "arm64 + arm32".
    pub arch_badge: String,
    pub has_arm64: bool,
    pub has_arm32: bool,
    pub encrypted: bool,
    pub is_swift: bool,
    /// Decoded icon (RGBA), scaled down for display when large.
    pub icon: Option<Image>,
    /// Where this app came from (directory or .ipa path).
    pub source_path: PathBuf,
    /// `Payload/<X>.app` inside an IPA, or the .app dir itself.
    pub bundle_rel_path: String,
}

const MAX_IPA_BYTES: u64 = u64::MAX;
const MAX_ENTRY_BYTES: usize = usize::MAX / 2;
const MAX_ICON_BYTES: usize = 256 * 1024 * 1024;

/// Decode an icon image (PNG/CgBI or JPEG) and shrink it for the UI.
fn decode_icon(data: &[u8]) -> Option<Image> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let image = png::decode(data).ok().or_else(|| jpeg::decode(data).ok())?;
        Some(image.scaled(256))
    }))
    .ok()
    .flatten()
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let m = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(m, 0xfeed_facf | 0xfeed_face | 0xbeba_feca | 0xcafe_babe)
}

fn is_non_exec_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for ext in [
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".car",
        ".plist",
        ".nib",
        ".storyboardc",
        ".strings",
        ".stringsdict",
        ".mp3",
        ".wav",
        ".ogg",
        ".m4a",
        ".aac",
        ".mp4",
        ".mov",
        ".caf",
        ".bank",
        ".fsb",
        ".ttf",
        ".otf",
        ".ttc",
        ".json",
        ".xml",
        ".txt",
        ".html",
        ".css",
        ".js",
        ".lua",
        ".dat",
        ".pak",
        ".bundle",
        ".lproj",
        ".metallib",
        ".momd",
        ".omo",
        ". mom",
        ".sqlite",
        ".db",
        ".pem",
        ".cer",
        ".der",
        ".mobileprovision",
    ] {
        if lower.ends_with(ext) {
            return true;
        }
    }
    false
}

/// Extract embedded PNG/CgBI or JPEG icon from a compiled Xcode `Assets.car`
/// (BOM / CoreTheme archive) when an app stores its `AppIcon` inside `Assets.car`.
fn extract_icon_from_assets_car(car: &[u8]) -> Option<Image> {
    let mut best: Option<Image> = None;
    let png_sig = b"\x89PNG\r\n\x1a\n";
    let mut i = 0usize;
    while i + 32 < car.len() {
        if &car[i..i + 8] == png_sig {
            // Walk PNG chunks from `i` to find the end of IEND.
            let mut pos = i + 8;
            let mut end_pos = None;
            while pos + 12 <= car.len() {
                let len = u32::from_be_bytes([car[pos], car[pos + 1], car[pos + 2], car[pos + 3]])
                    as usize;
                let ctype = &car[pos + 4..pos + 8];
                let next = pos.saturating_add(12).saturating_add(len);
                if next > car.len() || len > 16 * 1024 * 1024 {
                    break;
                }
                if ctype == b"IEND" {
                    end_pos = Some(next);
                    break;
                }
                pos = next;
            }
            if let Some(end) = end_pos {
                if let Ok(img) = png::decode(&car[i..end]) {
                    let is_square = img.width.abs_diff(img.height) <= 8;
                    if is_square && img.width >= 28 && img.width <= 1024 {
                        let replace = match &best {
                            None => true,
                            Some(cur) => img.width > cur.width,
                        };
                        if replace {
                            best = Some(img);
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        // Check CoreTheme "CTSI" ("ISTC" in file bytes) header followed by "CELM" ("MLEC" LE).
        if i + 200 <= car.len() && &car[i..i + 4] == b"ISTC" {
            let csi_w = u32::from_le_bytes([car[i + 12], car[i + 13], car[i + 14], car[i + 15]]);
            let csi_h = u32::from_le_bytes([car[i + 16], car[i + 17], car[i + 18], car[i + 19]]);
            let looks_like_icon = csi_w == csi_h && (28..=1024).contains(&csi_w);
            if looks_like_icon {
                let search_end = (i + 384).min(car.len().saturating_sub(16));
                let mut m = i + 176;
                while m <= search_end {
                    if &car[m..m + 4] == b"MLEC" {
                        let comp_type =
                            u32::from_le_bytes([car[m + 8], car[m + 9], car[m + 10], car[m + 11]]);
                        let payload_len = u32::from_le_bytes([
                            car[m + 12],
                            car[m + 13],
                            car[m + 14],
                            car[m + 15],
                        ]) as usize;
                        let payload_start = m + 16;
                        if payload_len > 0
                            && payload_len <= 4 * 1024 * 1024
                            && payload_start + payload_len <= car.len()
                        {
                            let payload = &car[payload_start..payload_start + payload_len];
                            if let Some(img) = decode_icon(payload) {
                                let replace = match &best {
                                    None => true,
                                    Some(cur) => img.width > cur.width,
                                };
                                if replace {
                                    best = Some(img);
                                }
                                break;
                            }
                            let decoded_raw = if comp_type == 0 {
                                Some(payload.to_vec())
                            } else {
                                crate::inflate::zlib_decompress(payload, 1024 * 1024 * 4)
                                    .or_else(|_| crate::inflate::inflate(payload, 1024 * 1024 * 4))
                                    .ok()
                            };
                            if let Some(raw) = decoded_raw {
                                let dim = csi_w;
                                let expected = (dim * dim * 4) as usize;
                                let aligned_row = ((dim * 4 + 63) & !63) as usize;
                                let expected_aligned = aligned_row * dim as usize;
                                let aligned_row32 = ((dim * 4 + 31) & !31) as usize;
                                let expected_aligned32 = aligned_row32 * dim as usize;
                                if raw.len() == expected
                                    || raw.len() == expected_aligned
                                    || raw.len() == expected_aligned32
                                {
                                    let stride = if raw.len() == expected_aligned {
                                        aligned_row
                                    } else if raw.len() == expected_aligned32 {
                                        aligned_row32
                                    } else {
                                        (dim * 4) as usize
                                    };
                                    let mut rgba = vec![0u8; expected];
                                    for y in 0..dim as usize {
                                        for x in 0..dim as usize {
                                            let s = y * stride + x * 4;
                                            let d = (y * dim as usize + x) * 4;
                                            let (b, g, r, a) =
                                                (raw[s], raw[s + 1], raw[s + 2], raw[s + 3]);
                                            rgba[d] = r;
                                            rgba[d + 1] = g;
                                            rgba[d + 2] = b;
                                            rgba[d + 3] = a;
                                        }
                                    }
                                    let img = Image {
                                        width: dim,
                                        height: dim,
                                        rgba,
                                    };
                                    let replace = match &best {
                                        None => true,
                                        Some(cur) => img.width > cur.width,
                                    };
                                    if replace {
                                        best = Some(img);
                                    }
                                }
                            }
                        }
                        break;
                    }
                    m += 4;
                }
            }
        }
        i += 1;
    }
    best.map(|img| img.scaled(256))
}

/// Pick the best icon file name from Info.plist + directory listing.
fn icon_candidates(info: &PlistValue, available: &[String]) -> Vec<String> {
    let mut prefixes: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    let push = |list: &mut Vec<String>, name: &str| {
        if !name.is_empty() && !list.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            list.push(name.to_string());
        }
    };
    for key in [
        "CFBundleIcons",
        "CFBundleIcons~ipad",
        "CFBundleIcons~iphone",
    ] {
        if let Some(icons) = info.get(key) {
            if let Some(primary) = icons.get("CFBundlePrimaryIcon") {
                if let Some(files) = primary.get("CFBundleIconFiles").and_then(|v| v.as_array()) {
                    for f in files.iter().rev() {
                        if let Some(s) = f.as_str() {
                            push(&mut out, s);
                            push(&mut prefixes, s);
                        }
                    }
                }
                if let Some(icon_name) = primary.get("CFBundleIconName").and_then(|v| v.as_str()) {
                    push(&mut out, icon_name);
                    push(&mut prefixes, icon_name);
                }
            } else if let Some(s) = icons.as_str() {
                push(&mut out, s);
                push(&mut prefixes, s);
            }
        }
    }
    for key in [
        "CFBundleIconFiles",
        "CFBundleIconFiles~ipad",
        "CFBundleIconFiles~iphone",
    ] {
        if let Some(files) = info.get(key).and_then(|v| v.as_array()) {
            for f in files.iter().rev() {
                if let Some(s) = f.as_str() {
                    push(&mut out, s);
                    push(&mut prefixes, s);
                }
            }
        }
    }
    for key in ["CFBundleIconFile", "CFBundleIconName"] {
        if let Some(s) = info.get(key).and_then(|v| v.as_str()) {
            push(&mut out, s);
            push(&mut prefixes, s);
        }
    }
    push(&mut prefixes, "AppIcon");
    push(&mut prefixes, "Icon");
    push(&mut prefixes, "iTunesArtwork");

    // Match any available file in the bundle against candidate prefixes
    // or icon/artwork keywords, preferring @3x -> @2x -> 60x60/76x76 -> rest.
    let mut patterned: Vec<&String> = available
        .iter()
        .filter(|n| {
            let base = n.rsplit('/').next().unwrap_or(n);
            let lower = base.to_ascii_lowercase();
            let is_img = lower.ends_with(".png")
                || lower.ends_with(".jpg")
                || lower.ends_with(".jpeg")
                || lower.starts_with("itunesartwork");
            if !is_img {
                return false;
            }
            prefixes
                .iter()
                .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
                || lower.contains("appicon")
                || lower.contains("icon")
                || lower.contains("artwork")
        })
        .collect();
    patterned.sort_by_key(|n| {
        let lower = n.to_ascii_lowercase();
        let scale_rank = if lower.contains("@3x") || lower.contains("180") || lower.contains("120")
        {
            0
        } else if lower.contains("@2x") || lower.contains("152") || lower.contains("114") {
            1
        } else if lower.contains("60x60") || lower.contains("76x76") {
            2
        } else {
            3
        };
        (scale_rank, std::cmp::Reverse(n.len()))
    });
    for n in patterned {
        push(&mut out, n);
    }
    out
}

fn fill_from_info(info: &AppInfo, plist: &PlistValue) -> AppInfo {
    let mut info = info.clone();
    let get_str = |key: &str| {
        plist
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    if let Some(name) = get_str("CFBundleDisplayName").or_else(|| get_str("CFBundleName")) {
        info.title = name;
    }
    if let Some(id) = get_str("CFBundleIdentifier") {
        info.bundle_id = id;
    }
    if let Some(name) = get_str("CFBundleName") {
        info.bundle_name = name;
    }
    if let Some(v) = get_str("CFBundleShortVersionString").or_else(|| get_str("CFBundleVersion")) {
        info.version = v;
    }
    info
}

fn check_32bit_encryption(slice_data: &[u8]) -> bool {
    if slice_data.len() < 28 {
        return false;
    }
    let magic = u32::from_le_bytes([slice_data[0], slice_data[1], slice_data[2], slice_data[3]]);
    if magic != 0xfeed_face {
        return false;
    }
    let ncmds = u32::from_le_bytes([
        slice_data[16],
        slice_data[17],
        slice_data[18],
        slice_data[19],
    ]) as usize;
    let sizeofcmds = u32::from_le_bytes([
        slice_data[20],
        slice_data[21],
        slice_data[22],
        slice_data[23],
    ]) as usize;
    let cmds_end = 28usize.saturating_add(sizeofcmds).min(slice_data.len());
    let mut off = 28usize;
    for _ in 0..ncmds {
        if off + 8 > cmds_end {
            break;
        }
        let cmd = u32::from_le_bytes([
            slice_data[off],
            slice_data[off + 1],
            slice_data[off + 2],
            slice_data[off + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            slice_data[off + 4],
            slice_data[off + 5],
            slice_data[off + 6],
            slice_data[off + 7],
        ]) as usize;
        if cmdsize < 8 || off + cmdsize > cmds_end {
            break;
        }
        // LC_ENCRYPTION_INFO (0x21)
        if cmd == 0x21 && off + 20 <= cmds_end {
            let cryptid = u32::from_le_bytes([
                slice_data[off + 16],
                slice_data[off + 17],
                slice_data[off + 18],
                slice_data[off + 19],
            ]);
            if cryptid != 0 {
                return true;
            }
        }
        off += cmdsize;
    }
    false
}

fn analyze_executable(data: &[u8]) -> Result<(ArchReport, bool, bool), AppError> {
    // Handles fat containers: badge from all slices, details from the
    // preferred (arm64) slice, and supports prefix-inflated buffers.
    let slices = parse_fat_slices(data).map_err(|e| AppError::BadExecutable(e.to_string()))?;
    let report = ArchReport { slices };
    let slice = report
        .preferred_slice()
        .or_else(|| report.slices.first().copied())
        .ok_or_else(|| AppError::BadExecutable("no Mach-O slices".to_string()))?;
    let start = slice.offset as usize;
    if start >= data.len() {
        return Ok((report, false, false));
    }
    let end = start.saturating_add(slice.size as usize).min(data.len());
    let slice_data = &data[start..end];
    if !slice.is_arm64() {
        let encrypted = check_32bit_encryption(slice_data);
        return Ok((report, encrypted, false));
    }
    match MachO::parse(slice_data) {
        Ok(macho) => {
            let encrypted = macho.is_encrypted();
            let swift = macho.looks_like_swift(slice_data);
            Ok((report, encrypted, swift))
        }
        Err(_) => Ok((report, false, false)),
    }
}

/// Locate the primary `Info.plist` entry inside a ZIP archive.
/// Supports `Payload/<Name>.app/Info.plist`, `<Name>.app/Info.plist`,
/// nested `*/Payload/<Name>.app/Info.plist`, or root `Info.plist`.
pub fn find_bundle_info_plist<'a>(
    names: impl Iterator<Item = &'a str>,
) -> Option<(String, String)> {
    let mut best_app: Option<(usize, String, String)> = None;
    let mut root_plist: Option<String> = None;

    for raw in names {
        let lower = raw.to_ascii_lowercase();
        if lower == "info.plist" {
            root_plist = Some(raw.to_string());
            continue;
        }
        if let Some(prefix_idx) = lower.rfind("/info.plist") {
            let dir = &raw[..prefix_idx];
            let dir_lower = &lower[..prefix_idx];
            // Ignore nested Watch / PlugIns / Frameworks Info.plists when picking the main app.
            if dir_lower.contains("/plugins/")
                || dir_lower.contains("/watch/")
                || dir_lower.contains("/frameworks/")
                || dir_lower.contains(".appex")
            {
                continue;
            }
            let slash_count = dir.chars().filter(|&c| c == '/').count();
            let is_app = dir_lower.ends_with(".app");
            let rank = if is_app && dir_lower.starts_with("payload/") && slash_count == 1 {
                0
            } else if is_app && slash_count == 0 {
                1
            } else if is_app {
                2 + slash_count
            } else {
                10 + slash_count
            };
            let replace = match &best_app {
                None => true,
                Some((best_rank, best_dir, _)) => {
                    rank < *best_rank || (rank == *best_rank && dir.len() < best_dir.len())
                }
            };
            if replace {
                best_app = Some((rank, dir.to_string(), raw.to_string()));
            }
        }
    }
    if let Some((_, dir, plist_path)) = best_app {
        Some((dir, plist_path))
    } else {
        root_plist.map(|p| (String::new(), p))
    }
}

fn find_info_plist_in_dir(dir: &Path) -> Option<PathBuf> {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.eq_ignore_ascii_case("Info.plist") {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

/// Scan an extracted `.app` directory (or an unpacked IPA directory).
pub fn scan_app_dir(app_dir: &Path) -> Result<AppInfo, AppError> {
    // If `app_dir` does not directly contain Info.plist, search Payload/* or direct child dirs.
    if find_info_plist_in_dir(app_dir).is_none() {
        let payload_dir = app_dir.join("Payload");
        if payload_dir.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&payload_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        return scan_app_dir(&p);
                    }
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(app_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() && find_info_plist_in_dir(&p).is_some() {
                    return scan_app_dir(&p);
                }
            }
        }
    }

    let default_stem = app_dir
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "App".to_string());

    let plist = match find_info_plist_in_dir(app_dir).and_then(|p| std::fs::read(p).ok()) {
        Some(info_bytes) => {
            plist::parse(&info_bytes).unwrap_or_else(|_| PlistValue::Dict(Vec::new()))
        }
        None => PlistValue::Dict(Vec::new()),
    };

    let mut executable_name = plist
        .get("CFBundleExecutable")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| default_stem.clone());

    let mut exec_path = app_dir.join(&executable_name);
    if !exec_path.is_file() {
        // Scan files in app_dir for a Mach-O binary or case-insensitive match.
        if let Ok(rd) = std::fs::read_dir(app_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let fname = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if fname.eq_ignore_ascii_case(&executable_name) {
                        executable_name = fname;
                        exec_path = p;
                        break;
                    }
                    if !is_non_exec_extension(&fname) {
                        if let Ok(mut f) = std::fs::File::open(&p) {
                            use std::io::Read;
                            let mut hdr = [0u8; 4];
                            if f.read_exact(&mut hdr).is_ok() && is_macho_magic(&hdr) {
                                executable_name = fname;
                                exec_path = p;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let (report, encrypted, swift) = match std::fs::read(&exec_path) {
        Ok(exec_data) => analyze_executable(&exec_data)
            .unwrap_or_else(|_| (ArchReport { slices: Vec::new() }, false, false)),
        Err(_) => (ArchReport { slices: Vec::new() }, false, false),
    };

    let mut available: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(app_dir) {
        for entry in rd.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                available.push(name.to_string());
            }
        }
    }
    let mut icon = None;
    for candidate in icon_candidates(&plist, &available) {
        for name in icon_name_variants(&candidate) {
            if let Ok(bytes) = std::fs::read(app_dir.join(&name)) {
                if bytes.len() <= MAX_ICON_BYTES {
                    if let Some(img) = decode_icon(&bytes) {
                        icon = Some(img);
                        break;
                    }
                }
            }
        }
        if icon.is_some() {
            break;
        }
    }
    if icon.is_none() {
        if let Ok(car_bytes) = std::fs::read(app_dir.join("Assets.car")) {
            icon = extract_icon_from_assets_car(&car_bytes);
        }
    }

    let badge = if report.slices.is_empty() {
        "arm64".to_string()
    } else {
        report.badge()
    };
    let has_arm64 = report.slices.is_empty() || report.has_arm64();
    let has_arm32 = report.has_arm32();

    let mut info = AppInfo {
        title: executable_name.clone(),
        bundle_id: String::new(),
        bundle_name: executable_name.clone(),
        version: String::new(),
        executable_name,
        arch_badge: badge,
        has_arm64,
        has_arm32,
        encrypted,
        is_swift: swift,
        icon,
        source_path: app_dir.to_path_buf(),
        bundle_rel_path: app_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
    };
    info = fill_from_info(&info, &plist);
    Ok(info)
}

fn icon_name_variants(candidate: &str) -> Vec<String> {
    let mut out = vec![candidate.to_string()];
    let has_ext = candidate
        .rsplit('.')
        .next()
        .is_some_and(|ext| !ext.contains('/') && ext.len() <= 5 && !candidate.ends_with('/'));
    if !has_ext {
        for suffix in [
            "@3x.png",
            "@2x.png",
            ".png",
            "@3x~iphone.png",
            "@2x~iphone.png",
            "~iphone.png",
            "@2x~ipad.png",
            "~ipad.png",
            "60x60@3x.png",
            "60x60@2x.png",
            "76x76@2x~ipad.png",
            "76x76@2x.png",
            "40x40@3x.png",
            "40x40@2x.png",
            "-60@3x.png",
            "-60@2x.png",
            "-76@2x.png",
            "@3x.jpg",
            "@2x.jpg",
            ".jpg",
        ] {
            out.push(format!("{candidate}{suffix}"));
        }
    }
    out
}

/// Scan an `.ipa` file on disk using seekable central-directory parsing
/// ([FileZipArchive]) so even multi-gigabyte `.ipa` files scan in milliseconds
/// without loading the entire archive into memory.
pub fn scan_ipa(ipa_path: &Path) -> Result<AppInfo, AppError> {
    let mut archive =
        FileZipArchive::open(ipa_path).map_err(|e| AppError::BadZip(e.to_string()))?;
    let all_names: Vec<String> = archive.entry_names().map(|s| s.to_string()).collect();
    let file_stem = ipa_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "App".to_string());
    let (app_prefix, plist) = match find_bundle_info_plist(all_names.iter().map(|s| s.as_str())) {
        Some((prefix, info_path)) => {
            let plist_val = archive
                .read_entry(&info_path, MAX_ICON_BYTES)
                .ok()
                .and_then(|b| plist::parse(&b).ok())
                .unwrap_or_else(|| PlistValue::Dict(Vec::new()));
            (prefix, plist_val)
        }
        None => (String::new(), PlistValue::Dict(Vec::new())),
    };

    let default_stem = if app_prefix.is_empty() {
        file_stem
    } else {
        let last = app_prefix.rsplit('/').next().unwrap_or(&app_prefix);
        last.strip_suffix(".app")
            .or_else(|| last.strip_suffix(".APP"))
            .unwrap_or(last)
            .to_string()
    };
    let executable_name = plist
        .get("CFBundleExecutable")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or(default_stem);

    let exec_path = if app_prefix.is_empty() {
        executable_name.clone()
    } else {
        format!("{app_prefix}/{executable_name}")
    };

    // If `exec_path` is not in the archive under that exact name, scan the `.app`
    // directory entries for the main Mach-O executable.
    let mut resolved_exec_path = exec_path.clone();
    if archive.find(&resolved_exec_path).is_none() {
        let prefix_filter = if app_prefix.is_empty() {
            String::new()
        } else {
            format!("{app_prefix}/")
        };
        for cand in &all_names {
            let rel = if prefix_filter.is_empty() {
                cand.as_str()
            } else if let Some(r) = cand.strip_prefix(&prefix_filter) {
                r
            } else {
                continue;
            };
            if rel.is_empty() || is_non_exec_extension(rel) {
                continue;
            }
            if !prefix_filter.is_empty() && rel.contains('/') {
                continue;
            }
            if let Ok(hdr) = archive.read_entry_prefix(cand, 16) {
                if is_macho_magic(&hdr) {
                    resolved_exec_path = cand.clone();
                    break;
                }
            }
        }
    }

    // Fast header/load-commands inspection: read the first 256 KB of the executable.
    // If it is a fat binary whose preferred slice starts beyond 256 KB, read up to
    // slice.offset + 256 KB (capped at 64 MB).
    let sample_res = archive
        .read_entry_prefix(&resolved_exec_path, 256 * 1024)
        .or_else(|_| archive.read_entry(&resolved_exec_path, 128 * 1024 * 1024));
    let (report, encrypted, swift) = match sample_res {
        Ok(prefix_bytes) => {
            let need_more = parse_fat_slices(&prefix_bytes)
                .ok()
                .and_then(|slices| {
                    let rep = ArchReport { slices };
                    rep.preferred_slice()
                        .or_else(|| rep.slices.first().copied())
                })
                .and_then(|s| {
                    let target = (s.offset as usize).saturating_add(256 * 1024);
                    if target > prefix_bytes.len() && target <= 64 * 1024 * 1024 {
                        Some(target)
                    } else {
                        None
                    }
                });
            let exec_sample = if let Some(target_len) = need_more {
                archive
                    .read_entry_prefix(&resolved_exec_path, target_len)
                    .or_else(|_| archive.read_entry(&resolved_exec_path, 128 * 1024 * 1024))
                    .unwrap_or(prefix_bytes)
            } else {
                prefix_bytes
            };
            analyze_executable(&exec_sample)
                .unwrap_or_else(|_| (ArchReport { slices: Vec::new() }, false, false))
        }
        Err(_) => (ArchReport { slices: Vec::new() }, false, false),
    };

    let prefix_slash = if app_prefix.is_empty() {
        String::new()
    } else {
        format!("{app_prefix}/")
    };
    let available: Vec<String> = all_names
        .iter()
        .filter_map(|n| {
            let rest = if prefix_slash.is_empty() {
                Some(n.as_str())
            } else {
                n.strip_prefix(&prefix_slash)
            };
            rest.filter(|r| !r.is_empty() && !r.ends_with('/'))
                .map(|s| s.to_string())
        })
        .collect();

    let mut icon = None;
    for candidate in icon_candidates(&plist, &available) {
        for name in icon_name_variants(&candidate) {
            let path = if app_prefix.is_empty() {
                name.clone()
            } else {
                format!("{app_prefix}/{name}")
            };
            if let Ok(bytes) = archive.read_entry(&path, MAX_ICON_BYTES) {
                if let Some(img) = decode_icon(&bytes) {
                    icon = Some(img);
                    break;
                }
            }
        }
        if icon.is_some() {
            break;
        }
    }
    if icon.is_none() {
        for art in [
            "iTunesArtwork@3x",
            "iTunesArtwork@2x",
            "iTunesArtwork",
            "iTunesArtwork.png",
            "iTunesArtwork.jpg",
        ] {
            if let Ok(bytes) = archive.read_entry(art, MAX_ICON_BYTES) {
                if let Some(img) = decode_icon(&bytes) {
                    icon = Some(img);
                    break;
                }
            }
        }
    }
    if icon.is_none() {
        for entry_name in &all_names {
            let base = entry_name.rsplit('/').next().unwrap_or(entry_name);
            if base.to_ascii_lowercase().starts_with("itunesartwork") {
                if let Ok(bytes) = archive.read_entry(entry_name, MAX_ICON_BYTES) {
                    if let Some(img) = decode_icon(&bytes) {
                        icon = Some(img);
                        break;
                    }
                }
            }
        }
    }
    if icon.is_none() {
        let car_path = if app_prefix.is_empty() {
            "Assets.car".to_string()
        } else {
            format!("{app_prefix}/Assets.car")
        };
        if let Ok(car_bytes) = archive.read_entry(&car_path, 32 * 1024 * 1024) {
            icon = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                extract_icon_from_assets_car(&car_bytes)
            }))
            .ok()
            .flatten();
        }
    }
    if icon.is_none() {
        let mut tried = 0usize;
        let mut rect_fallback: Option<Image> = None;
        for rel in &available {
            if tried >= 64 {
                break;
            }
            let lower = rel.to_ascii_lowercase();
            let top_level = !rel.contains('/');
            let looks_like_icon = top_level
                || lower.contains("icon")
                || lower.contains("logo")
                || lower.contains("launch")
                || lower.contains("default")
                || lower.contains("splash");
            if looks_like_icon
                && (lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".jpeg"))
            {
                tried += 1;
                let path = if app_prefix.is_empty() {
                    rel.clone()
                } else {
                    format!("{app_prefix}/{rel}")
                };
                if let Ok(bytes) = archive.read_entry(&path, 4 * 1024 * 1024) {
                    if let Some(img) = decode_icon(&bytes) {
                        if img.width.abs_diff(img.height) <= 12 && img.width >= 28 {
                            icon = Some(img);
                            break;
                        } else if rect_fallback.is_none() && img.width >= 48 && img.height >= 48 {
                            let side = img.width.min(img.height);
                            let x0 = (img.width - side) / 2;
                            let y0 = (img.height - side) / 2;
                            let mut sq = vec![0u8; (side * side * 4) as usize];
                            for y in 0..side {
                                for x in 0..side {
                                    let p = img.pixel(x0 + x, y0 + y);
                                    let dst = ((y * side + x) * 4) as usize;
                                    sq[dst..dst + 4].copy_from_slice(&p);
                                }
                            }
                            rect_fallback = Some(
                                Image {
                                    width: side,
                                    height: side,
                                    rgba: sq,
                                }
                                .scaled(256),
                            );
                        }
                    }
                }
            }
        }
        if icon.is_none() {
            icon = rect_fallback;
        }
    }

    let badge = if report.slices.is_empty() {
        "arm64".to_string()
    } else {
        report.badge()
    };
    let has_arm64 = report.slices.is_empty() || report.has_arm64();
    let has_arm32 = report.has_arm32();

    let mut info = AppInfo {
        title: executable_name.clone(),
        bundle_id: String::new(),
        bundle_name: executable_name.clone(),
        version: String::new(),
        executable_name,
        arch_badge: badge,
        has_arm64,
        has_arm32,
        encrypted,
        is_swift: swift,
        icon,
        source_path: ipa_path.to_path_buf(),
        bundle_rel_path: app_prefix,
    };
    info = fill_from_info(&info, &plist);
    Ok(info)
}

pub fn scan_ipa_bytes(data: &[u8], source_path: PathBuf) -> Result<AppInfo, AppError> {
    let archive = ZipArchive::new(data).map_err(|e| AppError::BadZip(e.to_string()))?;
    let all_names: Vec<String> = archive.entry_names().map(|s| s.to_string()).collect();
    let (app_prefix, info_path) = find_bundle_info_plist(all_names.iter().map(|s| s.as_str()))
        .ok_or(AppError::NoAppBundle)?;
    let info_bytes = archive
        .read_entry(&info_path, MAX_ICON_BYTES)
        .map_err(|e| AppError::BadZip(e.to_string()))?;
    let plist = plist::parse(&info_bytes).map_err(|e| AppError::BadInfoPlist(e.to_string()))?;
    let default_stem = app_prefix
        .rsplit('/')
        .next()
        .unwrap_or("App.app")
        .strip_suffix(".app")
        .unwrap_or("App")
        .to_string();
    let executable_name = plist
        .get("CFBundleExecutable")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or(default_stem);
    let exec_path = if app_prefix.is_empty() {
        executable_name.clone()
    } else {
        format!("{app_prefix}/{executable_name}")
    };
    let (report, encrypted, swift) = match archive.read_entry_prefix(&exec_path, 512 * 1024) {
        Ok(exec_data) => analyze_executable(&exec_data)
            .unwrap_or_else(|_| (ArchReport { slices: Vec::new() }, false, false)),
        Err(_) => (ArchReport { slices: Vec::new() }, false, false),
    };

    let prefix_slash = if app_prefix.is_empty() {
        String::new()
    } else {
        format!("{app_prefix}/")
    };
    let available: Vec<String> = archive
        .entry_names()
        .filter_map(|n| {
            let rest = if prefix_slash.is_empty() {
                Some(n)
            } else {
                n.strip_prefix(&prefix_slash)
            };
            rest.filter(|r| !r.is_empty() && !r.ends_with('/'))
                .map(|s| s.to_string())
        })
        .collect();
    let mut icon = None;
    for candidate in icon_candidates(&plist, &available) {
        for name in icon_name_variants(&candidate) {
            let path = if app_prefix.is_empty() {
                name.clone()
            } else {
                format!("{app_prefix}/{name}")
            };
            if let Ok(bytes) = archive.read_entry(&path, MAX_ICON_BYTES) {
                if let Some(img) = decode_icon(&bytes) {
                    icon = Some(img);
                    break;
                }
            }
        }
        if icon.is_some() {
            break;
        }
    }
    if icon.is_none() {
        for art in [
            "iTunesArtwork@2x",
            "iTunesArtwork",
            "iTunesArtwork.png",
            "iTunesArtwork.jpg",
        ] {
            if let Ok(bytes) = archive.read_entry(art, MAX_ICON_BYTES) {
                if let Some(img) = decode_icon(&bytes) {
                    icon = Some(img);
                    break;
                }
            }
        }
    }
    if icon.is_none() {
        let car_path = if app_prefix.is_empty() {
            "Assets.car".to_string()
        } else {
            format!("{app_prefix}/Assets.car")
        };
        if let Ok(car_bytes) = archive.read_entry(&car_path, MAX_ICON_BYTES) {
            icon = extract_icon_from_assets_car(&car_bytes);
        }
    }

    let badge = if report.slices.is_empty() {
        "arm64".to_string()
    } else {
        report.badge()
    };
    let has_arm64 = report.slices.is_empty() || report.has_arm64();
    let has_arm32 = report.has_arm32();

    let mut info = AppInfo {
        title: executable_name.clone(),
        bundle_id: String::new(),
        bundle_name: executable_name.clone(),
        version: String::new(),
        executable_name,
        arch_badge: badge,
        has_arm64,
        has_arm32,
        encrypted,
        is_swift: swift,
        icon,
        source_path,
        bundle_rel_path: app_prefix,
    };
    info = fill_from_info(&info, &plist);
    Ok(info)
}

fn fallback_app_info(path: &Path) -> AppInfo {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Imported App".to_string());
    AppInfo {
        title: stem.clone(),
        bundle_id: String::new(),
        bundle_name: stem.clone(),
        version: String::new(),
        executable_name: stem,
        arch_badge: "arm64".to_string(),
        has_arm64: true,
        has_arm32: false,
        encrypted: false,
        is_swift: false,
        icon: None,
        source_path: path.to_path_buf(),
        bundle_rel_path: String::new(),
    }
}


/// Scan a directory for apps: `.app` bundles, unpacked folders containing
/// `Info.plist`, `.ipa` / `.tipa` / `.zip` files, and nested subfolders up to depth 3.
pub fn scan_directory(dir: &Path) -> (Vec<AppInfo>, Vec<(PathBuf, AppError)>) {
    let mut cache = ScanCache::default();
    scan_directory_with_cache(dir, &mut cache)
}

/// Parsed-app cache keyed by source path and validated by the file's
/// modification time and size: rescanning a library where nothing
/// changed (e.g. right after importing one new IPA) only parses the
/// new or modified files.
#[derive(Default)]
pub struct ScanCache {
    map: std::collections::HashMap<String, (std::time::SystemTime, u64, AppInfo)>,
}

pub fn scan_directory_with_cache(
    dir: &Path,
    cache: &mut ScanCache,
) -> (Vec<AppInfo>, Vec<(PathBuf, AppError)>) {
    // Phase 1: serial tree walk collecting scan targets (cheap stat work).
    let mut targets: Vec<ScanTarget> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            collect_scan_targets(&entry.path(), 1, &mut targets);
        }
    }
    // Phase 2: parse the archives/directories in parallel - opening each
    // IPA's central directory + Info.plist + icon dominates the scan and
    // every candidate is independent.
    let cache_mutex = std::sync::Mutex::new(std::mem::take(cache));
    let shared_cache = &cache_mutex;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(8)
        .max(1);
    let chunk = (targets.len() + threads - 1) / threads.max(1);
    let mut apps = Vec::new();
    let mut errors = Vec::new();
    if chunk > 0 {
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for group in targets.chunks(chunk) {
                let cache = shared_cache;
                handles.push(s.spawn(move || {
                    let mut out_apps = Vec::new();
                    let mut out_errors = Vec::new();
                    for t in group {
                        scan_target(t, cache, &mut out_apps, &mut out_errors);
                    }
                    (out_apps, out_errors)
                }));
            }
            for h in handles {
                if let Ok((a, e)) = h.join() {
                    apps.extend(a);
                    errors.extend(e);
                }
            }
        });
    }
    // Keep the warmed cache for the next scan (and write it back below).
    *cache = cache_mutex.into_inner().unwrap_or_default();
    apps.sort_by(|a, b| {
        a.title
            .to_ascii_lowercase()
            .cmp(&b.title.to_ascii_lowercase())
    });
    (apps, errors)
}

/// A single unit of scan work collected by the tree walk.
enum ScanTarget {
    /// `.ipa`/`.tipa`/`.zip` (or an extension-less top-level file tried as
    /// one), with a raw-Mach-O fallback when `try_raw` is set.
    Ipa(PathBuf, bool),
    /// A `.app` directory (or a folder scanned as one; `fallback` skips
    /// error reporting like the imported-folder case).
    AppDir(PathBuf, bool),
}

fn collect_scan_targets(path: &Path, depth: usize, out: &mut Vec<ScanTarget>) {
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if fname.starts_with('.') || fname.ends_with(".tmp") || fname == "extracted" {
        return;
    }
    let is_dir = path.is_dir();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if !is_dir {
        if ext == "ipa" || ext == "tipa" || ext == "zip" {
            out.push(ScanTarget::Ipa(path.to_path_buf(), false));
        } else if depth == 1 {
            out.push(ScanTarget::Ipa(path.to_path_buf(), true));
        }
        return;
    }

    if ext == "app" || find_info_plist_in_dir(path).is_some() {
        out.push(ScanTarget::AppDir(path.to_path_buf(), false));
        return;
    }

    let before = out.len();
    if depth <= 3 {
        if let Ok(rd) = std::fs::read_dir(path) {
            for entry in rd.flatten() {
                collect_scan_targets(&entry.path(), depth + 1, out);
            }
        }
    }
    // Imported-folder rule: a top-level folder with no nested .app/.ipa is
    // scanned as an app directory itself.
    if depth == 1 && out.len() == before {
        out.push(ScanTarget::AppDir(path.to_path_buf(), true));
    }
}

fn scan_target(
    target: &ScanTarget,
    cache: &std::sync::Mutex<ScanCache>,
    apps: &mut Vec<AppInfo>,
    errors: &mut Vec<(PathBuf, AppError)>,
) {
    match target {
        ScanTarget::Ipa(path, try_raw) => {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scan_ipa_cached(path, cache)
            }));
            match res {
                Ok(Ok(info)) => apps.push(info),
                Ok(Err(e)) => {
                    if *try_raw {
                        // Top-level file without a standard extension: try
                        // as a raw Mach-O executable.
                        let mut info = fallback_app_info(path);
                        if let Ok(bytes) = std::fs::read(path) {
                            if let Ok((report, encrypted, swift)) = analyze_executable(&bytes) {
                                if !report.slices.is_empty() {
                                    info.arch_badge = report.badge();
                                    info.has_arm64 = report.has_arm64();
                                    info.has_arm32 = report.has_arm32();
                                    info.encrypted = encrypted;
                                    info.is_swift = swift;
                                }
                            }
                        }
                        apps.push(info);
                    } else {
                        apps.push(fallback_app_info(path));
                        errors.push((path.to_path_buf(), e));
                    }
                }
                Err(_) => {
                    if *try_raw {
                        apps.push(fallback_app_info(path));
                    } else {
                        apps.push(fallback_app_info(path));
                        errors.push((
                            path.to_path_buf(),
                            AppError::BadZip("scanner panic".to_string()),
                        ));
                    }
                }
            }
        }
        ScanTarget::AppDir(path, fallback) => {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan_app_dir(path)));
            match res {
                Ok(Ok(info)) => apps.push(info),
                Ok(Err(e)) => {
                    apps.push(fallback_app_info(path));
                    if !*fallback {
                        errors.push((path.to_path_buf(), e));
                    }
                }
                Err(_) => apps.push(fallback_app_info(path)),
            }
        }
    }
}

/// `scan_ipa` with the mtime/size-validated cache in front of it. The
/// cache lock is only held for the lookup/insert - the archive parse (the
/// expensive part) runs unlocked so scans stay parallel.
fn scan_ipa_cached(path: &Path, cache: &std::sync::Mutex<ScanCache>) -> Result<AppInfo, AppError> {
    let meta = std::fs::metadata(path).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let key = path.to_string_lossy().to_string();
    if let Some(mtime) = mtime {
        let hit = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .get(&key)
            .filter(|entry| entry.0 == mtime && entry.1 == len)
            .map(|entry| entry.2.clone());
        if let Some(info) = hit {
            return Ok(info);
        }
    }
    let info = scan_ipa(path)?;
    if let Some(mtime) = mtime {
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .insert(key, (mtime, len, info.clone()));
    }
    Ok(info)
}

/// Extract `Payload/<Name>.app` from an `.ipa` archive into `dest_root`
/// using seekable [FileZipArchive] so the loader and guest filesystem APIs
/// (`open`, `fopen`, `NSBundle`) can access the executable, bundled
/// `Frameworks/`, and game assets directly on disk.
pub fn ensure_ipa_extracted(ipa_path: &Path, dest_root: &Path) -> Result<PathBuf, AppError> {
    if ipa_path.is_dir() {
        let payload = ipa_path.join("Payload");
        if !ipa_path.join("Info.plist").is_file() && payload.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&payload) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && p.join("Info.plist").is_file() {
                        return Ok(p);
                    }
                }
            }
        }
        return Ok(ipa_path.to_path_buf());
    }
    let stem = ipa_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "game".to_string());
    let container_dir = dest_root.join(format!("{stem}_container"));
    let stamp_file = container_dir.join(".extracted_ok");

    if stamp_file.is_file() {
        if let Ok(rd) = std::fs::read_dir(&container_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("Info.plist").is_file() {
                    return Ok(p);
                }
            }
        }
    }

    let mut archive =
        FileZipArchive::open(ipa_path).map_err(|e| AppError::BadZip(e.to_string()))?;
    let all_names: Vec<String> = archive.entry_names().map(|s| s.to_string()).collect();
    let prefix = find_bundle_info_plist(all_names.iter().map(|s| s.as_str()))
        .map(|(p, _)| p)
        .unwrap_or_default();
    let app_folder_name = if prefix.is_empty() {
        "App.app"
    } else {
        prefix.rsplit('/').next().unwrap_or("App.app")
    };
    let target_app_dir = container_dir.join(app_folder_name);

    for sub in [
        "Documents",
        "Library",
        "Library/Caches",
        "Library/Preferences",
        "tmp",
    ] {
        let _ = std::fs::create_dir_all(container_dir.join(sub));
    }

    if stamp_file.is_file() && target_app_dir.is_dir() {
        return Ok(target_app_dir);
    }

    let _ = std::fs::create_dir_all(&target_app_dir);
    let prefix_slash = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    let entries: Vec<_> = archive.entries().to_vec();
    let mut created_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    created_dirs.insert(target_app_dir.clone());
    for entry in entries {
        let rel = if prefix_slash.is_empty() {
            Some(entry.name.as_str())
        } else {
            entry.name.strip_prefix(&prefix_slash)
        };
        let Some(rel) = rel else {
            continue;
        };
        if rel.is_empty() || rel.contains("..") {
            continue;
        }
        let out_path = target_app_dir.join(rel);
        if entry.name.ends_with('/') {
            if created_dirs.insert(out_path.clone()) {
                let _ = std::fs::create_dir_all(&out_path);
            }
            continue;
        }
        if let Some(parent) = out_path.parent() {
            if !created_dirs.contains(parent) {
                let _ = std::fs::create_dir_all(parent);
                created_dirs.insert(parent.to_path_buf());
            }
        }
        let _ = archive.extract_entry_to_file(&entry, &out_path, MAX_ENTRY_BYTES);
    }
    let _ = std::fs::write(&stamp_file, b"ok");
    Ok(target_app_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_macho(archs: &[(u32, u32)], cryptid: u32) -> Vec<u8> {
        // Fat header + thin arm64 Mach-O built by hand.
        let mut thin = Vec::new();
        let magic: u32 = 0xfeedfacf;
        thin.extend_from_slice(&magic.to_le_bytes());
        thin.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        thin.extend_from_slice(&0u32.to_le_bytes());
        thin.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        thin.extend_from_slice(&[0u8; 4]); // ncmds
        thin.extend_from_slice(&[0u8; 4]); // sizeofcmds
        thin.extend_from_slice(&[0u8; 4]); // flags
        thin.extend_from_slice(&[0u8; 4]); // reserved
        if cryptid != 0 {
            // Append LC_ENCRYPTION_INFO_64 (cmd 0x2C, size 24).
            thin.extend_from_slice(&0x2cu32.to_le_bytes());
            thin.extend_from_slice(&24u32.to_le_bytes());
            thin.extend_from_slice(&0u32.to_le_bytes()); // cryptoff
            thin.extend_from_slice(&0x1000u32.to_le_bytes()); // cryptsize
            thin.extend_from_slice(&cryptid.to_le_bytes());
            thin.extend_from_slice(&0u32.to_le_bytes()); // pad
                                                         // Patch ncmds/sizeofcmds.
            thin[16..20].copy_from_slice(&1u32.to_le_bytes());
            thin[20..24].copy_from_slice(&24u32.to_le_bytes());
        }
        if archs.len() == 1 {
            thin
        } else {
            let mut fat = Vec::new();
            fat.extend_from_slice(&0xcafebabeu32.to_be_bytes());
            fat.extend_from_slice(&(archs.len() as u32).to_be_bytes());
            let mut offset = 8 + archs.len() * 20;
            for &(cputype, cpusub) in archs {
                fat.extend_from_slice(&cputype.to_be_bytes());
                fat.extend_from_slice(&cpusub.to_be_bytes());
                fat.extend_from_slice(&(offset as u32).to_be_bytes());
                fat.extend_from_slice(&(thin.len() as u32).to_be_bytes());
                fat.extend_from_slice(&12u32.to_be_bytes()); // align 2^12
                offset += thin.len();
            }
            for _ in archs {
                fat.extend_from_slice(&thin);
            }
            fat
        }
    }

    #[test]
    fn arch_badges() {
        let arm64 = synthetic_macho(&[(0x0100_000c, 0)], 0);
        let (report, encrypted, _) = analyze_executable(&arm64).unwrap();
        assert_eq!(report.badge(), "arm64");
        assert!(report.has_arm64() && !encrypted);

        let fat = synthetic_macho(&[(0x0100_000c, 0), (12, 9)], 0);
        let (report, _, _) = analyze_executable(&fat).unwrap();
        assert_eq!(report.badge(), "arm64 + arm32");

        let enc = synthetic_macho(&[(0x0100_000c, 0)], 1);
        let (_, encrypted, _) = analyze_executable(&enc).unwrap();
        assert!(encrypted);
    }

    #[test]
    fn scan_app_dir_end_to_end() {
        let dir = std::env::temp_dir().join(format!("i2d64-test-{}", std::process::id()));
        let app = dir.join("Test.app");
        std::fs::create_dir_all(&app).unwrap();
        let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>TestApp</string>
<key>CFBundleDisplayName</key><string>Test App</string>
<key>CFBundleIdentifier</key><string>com.example.test</string>
<key>CFBundleVersion</key><string>1.0</string>
</dict></plist>"#;
        std::fs::write(app.join("Info.plist"), plist_xml).unwrap();
        std::fs::write(app.join("TestApp"), synthetic_macho(&[(0x0100_000c, 0)], 0)).unwrap();
        let info = scan_app_dir(&app).unwrap();
        assert_eq!(info.title, "Test App");
        assert_eq!(info.bundle_id, "com.example.test");
        assert_eq!(info.arch_badge, "arm64");
        assert!(!info.encrypted);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
