// Optional native library: src/native/fastmem.c (ARM NEON raster fills).
// Built as a static lib only when we can be sure the object matches the
// target architecture; otherwise the pure-Rust scalar fill in metal_vk.rs
// is used and the app works identically - the native lib is an
// optimization, never a requirement.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn expected_elf_machine(target: &str) -> Option<u16> {
    if target.starts_with("aarch64") {
        Some(183) // EM_AARCH64
    } else if target.starts_with("x86_64") {
        Some(62) // EM_X86_64
    } else if target.starts_with("arm") {
        Some(40) // EM_ARM
    } else {
        None
    }
}

fn obj_elf_machine(path: &std::path::Path) -> Option<u16> {
    let b = std::fs::read(path).ok()?;
    if b.len() < 20 || &b[..4] != b"\x7fELF" {
        return None;
    }
    Some(u16::from_le_bytes([b[18], b[19]]))
}

fn main() {
    println!("cargo:rerun-if-changed=src/native/fastmem.c");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out_dir.join("fastmem.o");
    let lib = out_dir.join("libfastmem.a");
    let src = "src/native/fastmem.c";
    let target = env::var("TARGET").unwrap_or_default();
    let host = env::var("HOST").unwrap_or_default();

    // Find a compiler that targets the build TARGET: the cross conventions
    // first (CC_<target>, TARGET_CC - cargo-ndk sets these), then CC, then
    // plain `cc` only for native builds.
    let cc_key = format!("CC_{}", target.replace('-', "_"));
    let cc = env::var(&cc_key)
        .ok()
        .or_else(|| env::var("TARGET_CC").ok())
        .or_else(|| env::var("CC").ok())
        .or_else(|| if target == host { Some("cc".into()) } else { None });
    let cc = match cc {
        Some(c) => c,
        None => {
            println!("cargo:warning=i2d64: no target C compiler, using scalar fills");
            return;
        }
    };

    let compiled = Command::new(&cc)
        .args(["-c", "-O2", "-fPIC", "-o"])
        .arg(&obj)
        .arg(src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !compiled {
        println!("cargo:warning=i2d64: C compile failed, using scalar fills");
        return;
    }
    // Make sure we did not just compile for the wrong architecture.
    if let Some(want) = expected_elf_machine(&target) {
        match obj_elf_machine(&obj) {
            Some(got) if got == want => {}
            _ => {
                println!(
                    "cargo:warning=i2d64: C object arch mismatch ({cc}), using scalar fills"
                );
                let _ = std::fs::remove_file(&obj);
                return;
            }
        }
    }
    let _ = std::fs::remove_file(&lib);
    let archived = Command::new("ar")
        .arg("crus")
        .arg(&lib)
        .arg(&obj)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !archived {
        println!("cargo:warning=i2d64: ar unavailable, using scalar fills");
        return;
    }
    // Static-lib metadata propagates to downstream linkers (i2d64-android).
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=fastmem");
    println!("cargo:rustc-cfg=i2d64_fastmem_c");
}
