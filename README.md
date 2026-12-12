<div align="center">
  <img src="docs/assets/logo.png" alt="i2D64 logo" width="128" height="128">
  <h1>i2D64</h1>
  <p><strong>Run iOS apps on Android.</strong></p>
  <p>An iOS emulator written in Rust: native ARM64 execution with<br>
  reimplemented iOS system libraries — no CPU emulation, no hypervisor.</p>
</div>

<div align="center">

[![Build APK](https://github.com/RadekParek/i2D64/actions/workflows/ci.yml/badge.svg)](https://github.com/RadekParek/i2D64/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-orange.svg)](LICENSE)
[![Rust 1.85](https://img.shields.io/badge/rust-1.85%2B-dea584.svg)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/platform-Android%20arm64-green.svg)](#download)

<br>

[![Download APK](https://img.shields.io/badge/Download_APK-i2d64--debug.apk_(Direct_Download)-F74C00?style=for-the-badge&logo=android&logoColor=white)](https://github.com/RadekParek/i2D64/releases/download/dev-latest/i2d64-debug.apk)

</div>

---

## What is i2D64?

i2D64 loads iOS **Mach-O** binaries directly on ARM64 Android and satisfies their
calls to iOS system libraries with host implementations written in Rust. Both sides
are ARM64, so guest code runs at native speed — the emulator's job is loading,
relocation and library behaviour, not instruction translation.

Games run today: imported `.ipa` apps launch, render and take touch input. See
[Status & limitations](#status--limitations) for what works and what does not.

## Features

- **Mach-O loader** — thin & fat binaries, arm64 slice selection, segments/sections,
  dyld info, exports trie, symtab, encryption detection, `LC_MAIN`/`LC_UNIXTHREAD`.
- **dyld fixup engines** — classic rebase/bind opcodes plus chained fixups
  (dyld3 formats incl. threaded binds).
- **Graphics** — Metal bridge over the Android Vulkan/GLES driver, OpenGL ES
  (`EAGLContext`/`CAEAGLLayer`), CoreGraphics and UIKit (`UIApplicationMain`,
  `UIWindow`, `UIView`, `UITouch`, `CADisplayLink`) presented through a GL
  framebuffer with an in-game HUD.
- **Objective-C, Blocks/GCD, Foundation & HLE libc** — `objc_msgSend` with ARC,
  libdispatch, CoreFoundation/Foundation collections and file APIs, and the
  libSystem C surface games call.
- **Auto-stub mode** — optionally fake a return of `0` for unimplemented symbols so a
  run can continue past the first missing API. Every faked call is logged, counted
  and surfaced in crash reports; off by default.
- **IPA / .app tooling** — std-only scanner (own ZIP/DEFLATE, plist, PNG/CgBI and
  baseline JPEG decoders): bundle metadata, app icons, architecture badges,
  encryption and Swift detection.
- **Android shell app** — library browser, app details with engine detection,
  launch-readiness checks, device/language/RAM/graphics settings and a live log viewer.
- **CLI inspector** — `i2d64-inspect` prints the same Mach-O/`.ipa` analysis in a terminal.

## Download

Grab the current dev build — a single APK, no zip:

**[`i2d64-debug.apk`](https://github.com/RadekParek/i2D64/releases/download/dev-latest/i2d64-debug.apk)**
(from the [`dev-latest`](https://github.com/RadekParek/i2D64/releases/tag/dev-latest) release)

1. Install the APK on an **ARM64** Android device (allow installs from your browser/files app).
2. Open i2D64 → **Library** → **Open .ipa…** and pick an `.ipa`, or copy `.ipa` files into
   the app's `apps` folder shown on that screen, then tap **Scan**.
3. Tap an app for details, **Launch check** readiness, and the full Mach-O inspection.

### Updating to a newer dev build

Every CI build is signed with the same committed dev key (`android/keystore/i2d64-dev.jks`)
and carries a rising `versionCode`, so the latest APK installs **over** the previous build —
your imported games and sandbox data survive. Just download and install; no uninstall step.
Builds published before the stable key was introduced were signed with throwaway CI keys,
so uninstall once if you are coming from one of those.

> Decrypted (dumped) IPAs work best. FairPlay-encrypted binaries are detected and
> listed, but they cannot run until decrypted.

## Building from source

CI produces the APK on every push to `main` (and verifies pull requests). To build locally:

**Prerequisites:** Rust 1.85.0 with the `aarch64-linux-android` target, JDK 17,
Android SDK 35 + build-tools 35.0.0, NDK r26, Gradle 8.10.2.

```bash
# 1. Native core (Rust → .so for the APK)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
cargo build --release --target aarch64-linux-android -p i2d64-android
mkdir -p android/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/libi2d64_android.so android/app/src/main/jniLibs/arm64-v8a/

# 2. APK shell (Java UI + native lib)
cd android
gradle wrapper --gradle-version 8.10.2 --distribution-type bin
./gradlew assembleDebug
# → android/app/build/outputs/apk/debug/app-debug.apk
```

CI additionally bundles the ANGLE driver (`libEGL_angle.so` + `libGLESv2_angle.so`)
into the APK so the ANGLE graphics backend works on every device. For a local
build you can do the same: drop those two arm64 libraries into
`android/app/src/main/jniLibs/arm64-v8a/` before `./gradlew assembleDebug`
(pinned source: the `angle-arm64-v8a-*` releases of chromium/angle builds).
Without them the ANGLE backend falls back to the native GLES driver.

The settings screen's **Software rendering** toggle (off by default) asks ANGLE
for its SwiftShader CPU rasterizer so 3D renders on the CPU — useful on devices
with broken GPU drivers. If the bundled ANGLE build has no SwiftShader display
the emulator logs it and uses the normal path.

The Mach-O parser, IPA scanner and inspector also build and test on any host:

```bash
cargo test            # host tests for i2d64-core / i2d64-ipa
cargo run -p i2d64-inspect -- path/to/app.ipa
```

## Architecture

![i2D64 architecture](docs/architecture.svg)

| Crate | Role |
|---|---|
| `i2d64-core` | Mach-O parser, dyld fixups, loader, guest memory, ABI/register file, device models & settings |
| `i2d64-hle` | High-level emulation of iOS system libraries (libc, xnu syscalls) |
| `i2d64-ipa` | Std-only IPA/.app scanner: ZIP, plist, PNG/JPEG icons, bundle metadata |
| `i2d64-log` | Structured logging, call tracing, crash reports (ring-buffered for the UI) |
| `i2d64-android` | JNI bridge between the Java shell and the Rust core |
| `tools/i2d64-inspect` | Terminal inspector for `.ipa`/`.app`/Mach-O files |
| `android/` | Java shell app: Library, Settings, Logs |

## Status & limitations

Working: Mach-O loading, classic + chained fixups, the HLE libc and Foundation
surface, UIKit/OpenGLES rendering with touch input, IPA scanning and inspection,
and the Android shell. Games run — performance tuning is active work.

Not yet: some Metal features, async signal delivery and a few libc corners. The
full, honest list lives in **[LIMITATIONS.md](LIMITATIONS.md)**.

## Contributing

Issues and pull requests are welcome. Please keep source files under the MPL-2.0 header,
and run `cargo fmt` / `cargo clippy` before submitting. If you're unsure where to start,
the auto-stub log (`[auto-stub] symbol=…`) is a good map of what the HLE layer needs next.

## License

Mozilla Public License 2.0 — see [LICENSE](LICENSE).
