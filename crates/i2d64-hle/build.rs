// Optional native library: src/native/fastmem.c (ARM NEON raster fills).
// Built as a static lib when a C compiler + ar are available (the Android
// NDK toolchain via cargo-ndk provides both; linux CI has gcc + binutils).
// When not, the pure-Rust scalar fill in metal_vk.rs is used and the app
// works identically - the native lib is an optimization, never a requirement.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/native/fastmem.c");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out_dir.join("fastmem.o");
    let lib = out_dir.join("libfastmem.a");
    let src = "src/native/fastmem.c";
    let target = env::var("TARGET").unwrap_or_default();
    // MSVC toolchains are left to the scalar fallback (no ar convention).
    if target.contains("msvc") {
        println!("cargo:warning=i2d64: MSVC target, using scalar fills");
        return;
    }
    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let compiled = Command::new(&cc)
        .args(["-c", "-O2", "-fPIC", "-o"])
        .arg(&obj)
        .arg(src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !compiled {
        println!("cargo:warning=i2d64: C compiler unavailable, using scalar fills");
        return;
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
