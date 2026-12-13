// Optional native library: src/native/fastmem.c (ARM NEON raster fills).
// We invoke whatever C compiler the environment provides (the Android NDK
// toolchain via cargo-ndk sets CC; linux CI has gcc/clang; MSVC setups may
// have cl). When no compiler is found the build falls back to the pure-Rust
// scalar fill in metal_vk.rs - the app works either way.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/native/fastmem.c");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("fastmem.o");
    let src = "src/native/fastmem.c";

    let cc = env::var("CC").ok().unwrap_or_else(|| "cc".to_string());
    let target = env::var("TARGET").unwrap_or_default();
    let is_msvc = target.contains("msvc");

    let mut cmd = if is_msvc {
        let mut c = Command::new("cl");
        c.args(["/nologo", "/c", "/O2", "/Fo"]);
        c.arg(&out);
        c.arg(src);
        c
    } else {
        let mut c = Command::new(&cc);
        c.args(["-c", "-O2", "-fPIC", "-o"]);
        c.arg(&out);
        c.arg(src);
        c
    };
    match cmd.status() {
        Ok(st) if st.success() => {
            println!("cargo:rustc-cfg=i2d64_fastmem_c");
            if is_msvc {
                println!("cargo:rustc-link-arg={}", out.display());
            } else {
                println!("cargo:rustc-link-arg={}", out.display());
            }
        }
        _ => {
            // No (usable) C compiler - the Rust scalar fallback is used.
            println!("cargo:warning=i2d64: C compiler unavailable, using scalar fills");
        }
    }
}
