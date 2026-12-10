# Round 13: "Please really fix them already" - crash fixes, working audio, uncapped FPS, de-slopped UI, libswiftCore

## Crash fixes (both target games)

**Angry Birds Star Wars 2 - the AES-container extraction** is the ParseError's real cause ("Unexpected EOF while reading input" at line 3 = the game's own `__cxa_throw` of a parse error while reading the decrypted container; the input at obj+40 is NULL because the container object was never built). Root cause: the game's std::string `find`/`rfind`/`find_first_of`/`find_last_of`/`find_first_not_of`/`find_last_not_of` overloads with `(const char*, pos, n)` and `string&, pos[, n]` arguments were unregistered and silently returned 0 - so container boundaries were located wrong.

- **Complete libc++ string search family**: 24 new registered overloads (`_ZNKSt3__112basic_string...findE PKcmm` / `cm` / `RKS2_m` / `RKS2_mm` etc. for all six search functions) plus `substr(pos)` (the one-argument form). All share one `str_search` core (npos semantics, clamped ranges, `substr(pos)` = tail).
- **Better C++ exception diagnostics**: `__cxa_throw` now dumps the throw site + exception object **at error level** (so it survives the crash-report 13-line trim): the `input` field (obj+40, 256 bytes escaped) and the short-string/line region (obj+8) are printed first, then non-zero pointer words with inner-string follows.

**Minecraft 1.17.0 - the device-identity fingerprint** was inconsistent: `sysctl` reported "22.1.0" while `UIDevice`/`NSProcessInfo` reported "17.0", `hw.model`/`uname machine` returned the *board* id instead of the *model* id, and the Darwin kernel strings came from host `uname`. Mojang's stack does `getpagesize -> sysconf -> sysctlbyname(kern.osrelease|osversion) -> getrlimit -> mach host -> mmap -> getpid -> getspecific -> abort`, i.e. it aborts when the identity doesn't check out. Now:

- `kern.osrelease` = `ios_major + 6` (`17.0 -> 23.0.0`), `kern.osversion` = build ids (`21A329` for 17.0, `21B83`/`20B82` for later/earlier), `kern.version` = the matching XNU string (arm64e T8130 for the default iPhone15,2 profile).
- `hw.machine` = model identifier (`iPhone15,2`), `hw.model` = board id (`D83AP`), `uname machine` = model identifier - exactly what iOS reports.
- Everything derives from the **same** `emulated_ios_version` source NSProcessInfo uses, so the fingerprint can never disagree again.

**Multithreading**: `__cxa_guard_acquire/release/abort` are now properly serialized across threads (a guard whose initializer is in flight blocks other threads until it completes, re-entrancy allowed, deadlock-avoiding fallback) - C++ static initializers run exactly once.

## Audio - you will finally hear the game

- The guest-audio callback pump was **frame-budgeted**: one callback pass per vsync frame could never produce enough PCM for real-time playback (and at 120Hz the budget made it worse). `tick_audio_callbacks` is now **self-clocking**: it keeps scheduling callback passes until ~100 ms of PCM is queued (max 6 passes/frame).
- The Android MediaPlayer command poll only ran on the 150 ms HUD tick - audio commands arrived far too late. `pollGuestAudio` is now drained from the **audio thread** every mix cycle (32 commands per pass).
- **`playAudioFile` stopped all playback before every sound effect** - each SFX killed the background music. Music (looping) and one-shot SFX now use separate players: one looping music player + a pool of up to 8 one-shot players that release themselves on completion (SFX can overlap and never stop the music).
- AudioTrack is created with `PERFORMANCE_MODE_LOW_LATENCY`.

## Uncapped FPS setting (off by default)

New "Uncapped FPS" toggle in Settings. When on, the frame loop runs with **no vsync pacing and no frame budget** (live, mid-session via a JNI override), and the "VSync & ProMotion" option is disabled in the UI until you turn it off - exactly as requested.

## APK UI de-slop

- Removed all the "•" AI-dot separators from texts.
- Killed the letter-spaced ALL-CAPS section headers and the outlined boxes around every badge/chip/button; cards are now flat and borderless.
- Trimmed the wall-of-text descriptions to one crisp line each.

## Async signals & exception handling (delays/lag)

Guest signal handlers were **never executed** ("asynchronous delivery is not supported yet; signal dropped") - any game using signals stalls. Now: signals raised (`kill`/`raise`/`pthread_kill`) are queued and delivered at the next **safe point** (between guest calls, hooked into the host dispatch), with the handler running while delivery is blocked - real POSIX-ish semantics. Default dispositions still act immediately.

## libswiftCore (Swift runtime)

Implemented and linked the Swift runtime core that newer 64-bit iOS games link against: object model/ARC (`swift_allocObject`, `swift_retain/release` + `_n` variants, unknown-object and bridge-object families, unowned refs), errors (`swift_allocError`, `swift_willThrow` - Swift throws are error-returns, no unwinding needed, `swift_errorRetain/Release`), allocation (`swift_slowAlloc/Dealloc`, `swift_task_alloc/dealloc`), `swift_once`, type metadata lookup (`swift_getTypeByMangledName*` with per-name cached stable metadata), witness tables, and boxes (`swift_allocBox/projectBox/deallocBox`). The existing Swift `Hasher` is kept; `__cxa_begin_catch` keeps its retain/deep-count bookkeeping so libc++ shared-weak pointers (Minecraft!) stay pinned.

## Verified

`cargo test --workspace --offline --all-targets` - **191 tests green** (50 core / 118 hle / 19 ipa / 4 log).
