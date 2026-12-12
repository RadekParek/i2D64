/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! `i2d64-inspect` — print what i2D64 sees in an app or binary.
//!
//! Usage: `i2d64-inspect [--symbols] <path>`
//!
//! * `.ipa` file  -> app metadata (bundle id, version, arch,
//!   encryption, Swift) from the IPA scanner.
//! * `.app` dir   -> same, from the bundle on disk.
//! * directory    -> every app found inside it.
//! * Mach-O file  -> slice/arch report plus segment, library and
//!   undefined-symbol detail for the arm64 slice.
//!
//! With `--symbols`, every undefined symbol of the arm64 slice is
//! listed (otherwise at most 50 are shown).

use i2d64_core::loader::select_arm64_slice;
use i2d64_core::macho::{parse_fat_slices, ArchReport, MachO};
use i2d64_ipa::app::{scan_app_dir, scan_directory, scan_ipa_bytes, AppInfo};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn print_app(info: &AppInfo) {
    println!("app:        {}", info.title);
    println!("bundle id:  {}", info.bundle_id);
    println!("bundle:     {}", info.bundle_name);
    println!("version:    {}", info.version);
    println!("executable: {}", info.executable_name);
    println!("arch:       {}", info.arch_badge);
    println!(
        "encrypted:  {}",
        if info.encrypted {
            "yes (FairPlay — i2D64 cannot run this)"
        } else {
            "no"
        }
    );
    println!("swift:      {}", if info.is_swift { "yes" } else { "no" });
    println!("source:     {}", info.source_path.display());
    println!("bundle rel: {}", info.bundle_rel_path);
}

fn print_macho(path: &Path, data: &[u8], show_all_symbols: bool) -> Result<(), String> {
    match parse_fat_slices(data) {
        Ok(slices) if slices.len() > 1 => {
            println!("fat binary with {} slices:", slices.len());
            for s in &slices {
                println!(
                    "  {} (cputype {:#x}, offset {:#x}, size {:#x})",
                    s.arch_name(),
                    s.cputype,
                    s.offset,
                    s.size
                );
            }
            let report = ArchReport { slices };
            println!("arch badge: {}", report.badge());
        }
        Ok(slices) if slices.len() == 1 => {
            println!("arch:       {}", slices[0].arch_name());
        }
        _ => {}
    }

    let (offset, size) = select_arm64_slice(data)
        .map_err(|e| format!("no usable arm64 slice in {}: {e}", path.display()))?;
    let slice = &data[offset..offset + size];
    let macho = MachO::parse(slice).map_err(|e| format!("Mach-O parse failed: {e}"))?;

    println!("filetype:   {:#x}", macho.filetype);
    match macho.minos {
        Some((maj, min, patch)) => println!("minos:      {maj}.{min}.{patch}"),
        None => println!("minos:      (none recorded)"),
    }
    match macho.entry_point {
        Some(ep) => println!("entry:      {ep:#x}"),
        None => println!("entry:      (none — library?)"),
    }
    if let Some(id) = &macho.id_name {
        println!("install id: {id}");
    }
    println!("segments:   {}", macho.segments.len());
    println!("dylibs:     {}", macho.dylibs.len());
    for d in &macho.dylibs {
        println!("  {}", d.name);
    }
    println!(
        "encrypted:  {}",
        if macho.encryption.is_encrypted() {
            "yes (FairPlay)"
        } else {
            "no"
        }
    );
    println!(
        "swift:      {}",
        if macho.looks_like_swift(slice) {
            "yes"
        } else {
            "no"
        }
    );

    let undef = macho.undefined_symbols(slice);
    let shown = if show_all_symbols {
        undef.len()
    } else {
        undef.len().min(50)
    };
    println!("undefined symbols: {} (showing {shown})", undef.len());
    for sym in undef.iter().take(shown) {
        println!("  {} (lib {})", sym.name, sym.lib_ordinal);
    }
    if undef.len() > shown {
        println!(
            "  ... ({} more; pass --symbols to list all)",
            undef.len() - shown
        );
    }
    Ok(())
}

fn run(path: &Path, show_all_symbols: bool) -> Result<(), String> {
    if path.is_dir() {
        let looks_like_app = path.extension().map(|e| e == "app").unwrap_or(false)
            || path.join("Info.plist").exists();
        if looks_like_app {
            let info = scan_app_dir(path).map_err(|e| format!("scan failed: {e}"))?;
            print_app(&info);
            return Ok(());
        }
        let (apps, errors) = scan_directory(path);
        for info in &apps {
            print_app(info);
            println!();
        }
        for (p, e) in &errors {
            eprintln!("warning: {}: {e}", p.display());
        }
        if apps.is_empty() {
            return Err(format!("no .app bundles found under {}", path.display()));
        }
        return Ok(());
    }

    let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
        let info = scan_ipa_bytes(&data, path.to_path_buf())
            .map_err(|e| format!("IPA scan failed: {e}"))?;
        print_app(&info);
        return Ok(());
    }
    print_macho(path, &data, show_all_symbols)
}

fn main() -> ExitCode {
    let mut show_all_symbols = false;
    let mut path: Option<PathBuf> = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--symbols" => show_all_symbols = true,
            "-h" | "--help" => {
                println!("usage: i2d64-inspect [--symbols] <path/to/app-or-binary>");
                return ExitCode::SUCCESS;
            }
            other => path = Some(PathBuf::from(other)),
        }
    }
    let Some(path) = path else {
        eprintln!("usage: i2d64-inspect [--symbols] <path/to/app-or-binary>");
        return ExitCode::from(2);
    };
    match run(&path, show_all_symbols) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
