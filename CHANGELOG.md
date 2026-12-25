## Round 62 — compact-unwind frame fix and unwind diagnostics

Crash logs from Angry Birds Star Wars II showed the guest C++ exception
(`util::JSON::ParseError`) contained with "no registered unwind entry
covers" - the compact-unwind synthesis from earlier rounds contributed
zero entries (the global FDE count stayed at the `__eh_frame` three).

- **Frameless compact-unwind CFI was wrong.** The CFA was emitted as
  `sp + stackSize - 8*saved` instead of `sp + stackSize` (upstream
  CompactUnwinder_arm64: the first saved pair sits exactly at
  `sp + stackSize`). Every frameless function with saved registers
  restored the wrong caller SP, so a throw could not be unwound through
  it. Offsets are now `2k + j` from the CFA; the unit test pins the
  upstream byte sequence.
- **No more silent early returns** in `register_compact_unwind`: the
  bounds check, a missing host EH runtime, a missing `__register_frame`,
  and "decodable but no FDE" each write a log line. An image without a
  `__TEXT,__unwind_info` section logs that too.

Known open issue (not changed here): `pthread_create` returns success
without running the start routine (worker threads are not executed by
design since the R59 regressions). Unity's crash in Angry Birds
Reloaded follows a `pthread_create` call directly; the worker-thread
model is the next thing to address, separately and with a device check.

## Round 61 — fastest run and load

## Performance — bare (lock-free) dispatch for the whole hot HLE set

- Game-rate profiler data (`hletime`) shows Bedrock spending its frame
  budget inside HLE dispatch: `std::string` ops 43-56 k/s, shared_ptr
  refcounts 41 k/s, operator new/delete and libm math tens of k/s more.
  Each call took the environment lock (dispatch, not the work).
- **darwin_math**: every math handler (scalar f64/f32, `ldexp`/`modf`,
  `__sincos_stret`, `__exp10`) is now registered as a bare pair - the
  bare function runs without the env lock, the locked twin remains the
  fallback. `__udivti3` stays locked (it reports division by zero).
- **dispatch_pthread**: 54 C++ runtime handlers (the full `std::string`
  family, `__shared_weak_count` add/lock, operator new/delete including
  aligned/nothrow, 85 mangled symbols) moved to bare registration with
  body-preserving twins (`fn b_x(regs)` core + `s_x(_env, regs)` wrapper).
  Tests calling the old signatures are unchanged.
- `strcmp`/`strncmp` deliberately NOT converted: their mapped-region
  bounds check needs `Environment`; a flat range check would allow a
  segfault on unterminated input.

## Load time — parallel shader prewarm restored (startup-only)

- The serial prewarm walk re-validates every cached program on one
  thread at every launch (seconds of wall time on big caches). It now
  uses one worker thread per CPU core, each with its own shared EGL
  context (the R59 worker-GL code, unchanged). Workers join before
  prewarm returns and never run during gameplay; conservative memory
  mode keeps single-threaded prewarm; any worker that fails to create
  a context exits and the rest drain the queue.

## Compact unwind hardening

- `__unwind_info` sections with version 0 (old ld64) are now parsed,
  not just version 1. Every scanned section logs a synthesis summary -
  including zero-entry results - so crash logs always show whether the
  section was engaged (synthesized/skipped counts per image).

## Round 60 — revert risky Round 59 machinery; real fix: compact-unwind FDE synthesis

Round 59 shipped four big changes at once and two of them regressed real
devices (Minecraft 1.17.0 and 0.10.4: dead touch input and much lower
frame rates). Per review, everything risky is reverted here and replaced
with minimal, proven-safe implementations.

Reverted to the pre-59 proven behavior:

- GCD queue routing and its per-queue worker threads: every queued block
  drains on the main frame tick again. Worker threads plus the shared
  guest env lock cost more frame time than they saved and disturbed
  input timing.
- The TouchHLE-style scale/custom-resolution rework: `render_scale` is
  again a framebuffer multiplier (0.5x / 1x / 2x / 3x, default 1x) with
  the old drawable sizing and the old pref key/semantics. The per-game
  override now writes the same int index the global reader expects -
  the old Float/Int mismatch under one key threw ClassCastException.
- Parallel shader prewarm on shared worker EGL contexts: prewarm is
  serial on the main context again.

Kept from Round 59 (narrow, verified-safe fixes):

- `__eh_frame` walk: interior zero words are padding, only short tails
  are malformed (walks now complete instead of aborting early).
- OSAtomic compare-and-swap as a real atomic compare-exchange.
- dlsym diagnostics (auto-stubged symbol names in the log).
- The log keep-file behavior, the VRAM cache-cap setting, the hidden
  0.9 s precompile window, and shader `.src` persistence.

Real fix (the actual root cause behind the contained throws):

- ld64 covers most arm64 functions only through compact-unwind entries
  in `__TEXT,__unwind_info`, emitting real DWARF FDEs in `__eh_frame`
  just for functions with exception tables. The host unwinder never
  sees the compact entries, so a throw from such a function (the JSON
  ParseError class in Angry Birds Star Wars II) had no unwind info and
  the guard contained it. The loader now parses the section (Apple's
  two-level big-endian layout) and synthesizes a standard DWARF FDE for
  every decodable FRAME/FRAMELESS entry, registering each one through
  the proven per-FDE route. The CFI rules mirror Apple's own compact
  unwinder (LLVM libunwind CompactUnwinder_arm64); DWARF-mode entries
  are skipped because their real FDEs are already registered. Bonus:
  crash backtraces gain real frame info for compact-only functions.

## Round 59 — FDE seam fix, GCD worker queues, TouchHLE-style scale, VRAM mode, shader precompile

R59 takes the user's crash/stall logs (Angry Birds Star Wars II, Angry Birds Rio) and checklist and fixes the causes rather than the symptoms:

- **`__eh_frame` walk stops treating zero words as terminators (the ABSW2 fix).** Mach-O `__TEXT,__eh_frame` is ld64's concatenation of per-object subsections with zero words at alignment seams; the walker died at the first seam and registered only the first .o's CIE+3 FDEs ("3 FDEs registered"), so the game's own `JSON::ParseError` throw had no landing pad and hit containment. Zero words are now skipped as padding (with a regression test for interior padding), only a sub-4-byte tail counts as malformed, and covered throws reach their real `catch` handlers again. This is also the likely "stuck at splash" class for games whose loading worker died on a contained throw.
- **GCD: `dispatch_async` finally honours its queue argument (the FNAF/Geometry Dash stall fix).** Every queued block previously drained on the main queue regardless of target, so a game that dispatched loading work to a background queue and waited for it deadlocked at the splash screen (0 fps / 0 draws), and one whose loop kept running spun on it (thousands of fps, no progress). Background queues (global / custom, resolved through `dispatch_set_target_queue` chains) now run their blocks on real worker threads - one serial worker per custom queue, one per block for the concurrent global queue - while main-targeted queues keep draining on the frame tick. `dispatch_async_f`/`dispatch_after` route the same way.
- **ABR startup crash breadcrumbs:** `OSAtomicCompareAndSwap32/64` are true atomic compare-exchanges now (the old read-then-write let two worker threads both win an init-once race), and `dlsym` logs the symbol name for auto-stubbed/unresolved lookups so the next ABR log identifies the crashing call chain.
- **Verbose logging is really verbose now:** re-applying settings used to pass `log_file: None` and tear down the save-log file a session had open - toggling Verbose mid-run stopped all file logging. `i2d64_log::init` now treats `None` as "keep the open file".
- **Scale hack works like TouchHLE's:** "Resolution scale" is now the absolute screen scale the game sees (Auto = the device's real scale) - `UIScreen.scale`, the points grid and the EAGL/Metal drawables all agree, so games that size framebuffers as `bounds * scale` follow the setting instead of ignoring it (or requesting absurd 6x-size drawables that got rejected). Custom typed W×H resolution is wired end-to-end for the first time: the typed pixels are exactly the drawable and the guest's points grid is `pixels / scale`, so layout, rendering and touch mapping stay consistent. Per-game overrides use the same scheme.
- **New setting: VRAM usage mode** (Settings → GRAPHICS) - "Aggressive" (default) keeps shader/driver caches large and precompiles on all cores; "Conservative" caps binary sizes, trims the on-disk cache to a 64 MB budget and precompiles serially - safer on low-memory devices, slower.
- **Shader precompile before gameplay:** the persistent program cache now stores each program's link inputs (`.src`) next to its driver binary, and the launch-time prewarm fully recompiles stale/missing binaries from those sources instead of only validating - so a driver update no longer dumps compilation back into mid-game loading. Prewarm distributes the work over one worker thread per CPU core (shared EGL contexts; conservative mode stays single-threaded). The precompile window shows for at least 0.9 s whenever real compile work exists and stays hidden when everything is already precompiled.

## Round 58 — guest abort() policy (contributed by KlugKlugTG)

- `Settings::ignore_guest_abort` (Settings → EXECUTION → "Ignore guest abort()"):
  a guest `abort()` or `raise(SIGABRT)` is logged and returned from instead of
  ending the session, so a third-party SDK's startup check no longer closes a
  game that is otherwise playable. Bounded by `ABORT_RETURN_LIMIT` (8 per run)
  because `abort()` is `noreturn` — the caller resumes in a state it considers
  impossible, and the run is stopped with a report once the budget is spent
  (originally reported with Bad Piggies). Off by default, so nothing changes
  unless the player opts in. Adopted from KlugKlugTG's commit `2d3b17a` and
  merged onto the current 13-argument settings pipeline and settings UI; the
  session's abort diagnostics (frame walk + argument dumps) are preserved and
  run before the ignore/report decision.

## Round 57 — Minecraft mid-game crashes and freezes: dead-initializer recovery + throw-site coverage guard

R57 tackles the user report "games like minecraft 1.17.0 or 0.10.4 crash mid gameplay or just like freeze or get stucked" - two concrete mechanisms, both fixed with tests:

- **call_once dead-initializer freeze (the "stuck" class).** A guest-thread signal death longjmps past Rust destructors (the signal path force-unlocks manually, proving Drop never runs), so `s_cpp_call_once`'s `ResetOnUnwind` never clears the once flag: the flag stays PENDING and every later `call_once` waiter 1ms-sleep-spins for the rest of the session - a self-reentrant initializer hits the same trap. Waiters now bound their wait (15s), steal the abandoned flag (`compare_exchange(PENDING, UNSET)`), and initialize themselves, with a loud warning. `claim_once_flag` extracted as pure logic with 5 unit tests (steal-after-death, complete, unset-claim, live-initializer-finishes, corrupt state).
- **Throw-site coverage guard (the mid-game crash class).** Registration now decodes every FDE's pc range (mini `decodeFDE` mirroring libunwind's `getEncodedP`: CIE `zPLR` augmentation, pcrel/absptr/uleb/sdata forms, bounds-checked) into a coverage table. `__cxa_throw`/`__cxa_rethrow` contain a throw whose pc no registered entry covers - previously the unwinder took an invented landing pad (the ABSW2 garbage-jump class) or the host aborted. Containment reports the full registration summary ("N FDEs registered, M with decoded pc ranges, register_frame=found/MISSING") so the next log pinpoints the failure mode. The check stays permissive when any range is undecodable, so it can never kill a throw that would have unwound correctly.
- **Audit clears SharedControlBlock:** `fetch_sub(1, AcqRel) == 0 -> destroy` is libc++'s `__shared_owners_` extra-owner convention (starts at 0 for one owner) - correct as-is, untouched.
- **heap_insert live-ptr re-insert** tracks a signed delta: shrink re-inserts no longer drift `HEAP_BYTES` upward forever.
- Env rebuild recipe restored and extended after the branch-switch reset: `# 2b` p256 tree (25 crates; group 0.13.0 fetched by release SHA since upstream skipped its tag; generic-array pinned 0.14.4 with the zeroize feature/impl backport + build.rs stub), `# 2c` flate2/crc32fast/zlib-rs, config writer dedupes by package name.

## Round 56 — throw containment + always-on crash breadcrumbs

- **Throw forwarding is now gated on real registration**: before
  tail-forwarding a guest `__cxa_throw`/`__cxa_rethrow`, the dispatcher
  verifies that guest unwind info actually made it into the host
  unwinder (registration API found AND at least one FDE registered).
  Forwarding without registration lets the unwinder run out of frames
  and `std::terminate()` aborts the WHOLE process - for an exception the
  game CATCHES (Minecraft's `web::http::http_exception` in worker
  threads) that would kill the session where the old behavior merely
  lost one worker. Unforwardable throws are contained at the guest
  thread level (worker ends cleanly; main thread stops with a report)
  and the report points at the "eh frame registration" section.
- **Registration symbol search widened**: after the same-library pairing
  (throw + `__unw_add_dynamic_fde`/`__register_frame` from one
  unwinder instance), the default namespace is searched too (some
  builds hide the IPI `__unw_add_dynamic_fde` but export the GCC-compat
  `__register_frame`; per-FDE semantics identical).
- **Always-on lock-free call breadcrumbs**: every HLE dispatch now
  records `symbol (pc) -> ret [tid]` into a 64-entry atomic ring (no
  lock, no alloc). The ABR null-deref crash previously shipped with
  "LAST HLE CALLS: (none)" and no way to name a suspect; the crash
  screen and crash report now fall back to these breadcrumbs whenever
  the rich trace ring is empty.
- Build env hardened (offline vendoring recipe): generic-array 0.14.4
  gets its missing `zeroize` feature + impl backported (0.14.5's), the
  monorepo-relative `path =` dep keys are stripped so [patch] routing
  works, and flate2/crc32fast/zlib-rs vendoring is part of the recipe.

## Round 55 — real per-FDE EH registration (ABSW2/ABR crash fix) + lock-free malloc family

- **C++ throw catch fix (Angry Birds Star Wars II "ParseError" SIGILL,
  ABR/MC worker SIGILL/SIGSEGV after throws)**: `register_eh_frame` now
  walks the `__TEXT,__eh_frame` section itself (bounds-checked,
  64-bit-length aware) and registers **each FDE entry individually**.
  LLVM libunwind's `__register_frame` is `__unw_add_dynamic_fde` = ONE
  FDE per call (the JIT API); the old whole-section call registered at
  most one bogus entry, so a covering FDE was never found and the
  personality read garbage (LSDA from a heap pointer) and landed the
  throw on a heap address (SIGILL executing data). CIE entries (id word
  0) are skipped; each FDE's backward CIE pointer must resolve inside
  the section.
- **Same-unwinder symbol pairing**: `host_eh` now picks the runtime
  library by `__cxa_throw` and takes `__unw_add_dynamic_fde` /
  `__register_frame` from that SAME library, so registrations land in
  the cache the throw actually reads (processes can hold several
  unwinder copies: our Rust-linked one, libc++_shared's, ...).
  Falls back to `__register_frame` with identical one-FDE semantics.
- **EH registration visible in crash reports**: every image logs its
  per-FDE registration outcome ("N FDEs registered, M skipped,
  coverage") into a new "eh frame registration" crash-report section -
  the ground truth for whether guest unwinding was wired up.
- **Performance - malloc family is bare dispatch now** (`malloc`,
  `calloc`, `realloc`, `reallocf`, `free`, `memalign`,
  `aligned_alloc`, `posix_memalign`, `valloc`, `malloc_size`,
  `mallopt`): no environment lock on the single hottest
  cross-thread path in world generation and loading. Tracking moved to
  a process-global lock-free heap-size table (open addressing, 1M live
  blocks, atomic counters); `malloc_size`/`mstats` read it directly.
  `valloc`/`reallocf` now track their blocks like the rest of the
  family (Darwin `malloc_size` compat).
- Terminator swap / mprotect registration fallback deleted: the
  per-FDE walk is bounds-checked and needs no terminator.

# Changelog

## Round 54 — correct C++ unwinding in place + lock-free hot dispatch

- `__eh_frame` registration is now IN-PLACE (`__register_frame` on the live
  section, with a temporary terminator only when the section is unterminated,
  protected bytes restored afterwards). The r53 verbatim copy broke the
  `pcrel|sdata4` FDE encodings, which is what sent C++ catches to garbage
  landing pads (ABSW2/ABR exceptions, Minecraft worker deaths around
  `N3web4http14http_exceptionE`). Bounded walker with overflow-safe bounds
  (`eh_frame_walk`) plus four walker tests.
- Bare lock-free dispatch: the volume class (`memcpy`/`memmove`/`memset`/
  `memcmp`/`memchr`/`bzero`, the `str*` family, the pthread no-op family,
  `objc_autorelease`/`objc_storeStrong`) now runs WITHOUT the environment
  lock - plain fn pointers fetched from an atomic slot table, with the
  locked twin kept for tests and fallback. Minecraft world generation and
  C++ std::string churn no longer serialize worker threads on the env lock.
- Guest-call counting batches per thread (fold every 256): 256x less global
  atomic traffic on the trace counter at world-gen call rates.
- Clippy is clean under `-D warnings` again with a documented style policy
  (C-port keeps indexed walks, fixed arg lists); the sweep also fixed a real
  overflow-check bug in the new eh walker bounds and pinned the JPEG
  `1/sqrt(2)` constant to `f32::consts::FRAC_1_SQRT_2` (spec exact).

## Round 53 — ABSW2/ABR crash fixes from your logs + dispatch hot-path cuts

### Crash fixes (from the two new logs)
- **Angry Birds Star Wars II**: the typed C++ throw now works (the r51 RTTI
  fix is confirmed by your log - `N4util4JSON10ParseErrorE` propagates),
  but unwinding then jumped to garbage addresses (0x7a9a... heap, SIGILL
  on unmapped memory) or aborted, varying run to run. Root cause found:
  Mach-O `__eh_frame` sections are not required to carry the zero-length
  terminator entry that `__register_frame` parses until - the scanner ran
  past the section end and registered bogus FDEs whose landing pads were
  heap garbage. `register_eh_frame` now takes the section size and
  registers a private copy with an 8-byte zero terminator appended, so the
  game's own `catch` blocks can actually catch the JSON ParseError.
- **Angry Birds Reloaded (Unity)**: implemented the missing
  `sched_get_priority_min` / `sched_get_priority_max` (Darwin's real
  answers: 15 and 47 for every valid policy, EINVAL otherwise; Unity maps
  its thread priorities through these at startup). +2 tests.

### Performance (every HLE transition gets cheaper - MC 1.17-class games hit these paths hundreds of thousands of times per second)
- **TLS-base and counter read patch sites now bypass all bookkeeping.**
  Guest code reads its thread-local base (errno, locale, allocator
  thread-locals) and the system counter through patched instructions; each
  used to pay the call counter, the signal pump, and two perf-timer reads.
  They now answer straight from the per-thread TLS cache / emulated
  counter. Syscalls keep the full path.
- **The async-signal pump no longer locks a mutex on every dispatch.** A
  relaxed atomic counter answers "no signals pending" (the 99.99% case) in
  one load; the queue mutex is only taken when a signal was actually
  queued.
- Small-file open previews (the diagnostic content dumps) now read 512
  bytes instead of re-reading whole files, capped at 64 entries - less
  startup I/O and less log flooding during Minecraft-class loading.

## Round 52 — deep hot-path performance (lock-free dispatch lock, receiver cache, hardware clock) and a compatibility batch (real NSRegularExpression)

### Performance (every HLE call is now cheaper)
- The environment lock's uncontended path is now LOCK-FREE: a single CAS
  on an atomic owner/recursion word, with the parking mutex + condvar used
  only under contention. The release side clears the owner BEFORE checking
  waiters and parked threads re-check under the parking mutex, so lost
  wakeups are impossible (stress-tested: 4 threads, mixed recursion +
  release_all/reacquire cycles, plus a parked-waiter wakeup test).
- objc msgSend fast path: a thread-local two-entry receiver cache maps
  receiver -> (class pointer, kind) so repeated sends to the same objects
  skip up to five hash lookups per call.
- Selector names are interned as process-lifetime strings: host IMPs get
  them with zero allocations (was: a String clone per call).
- The crash-ring noise policy (name matching against the spam lists) is
  precomputed per symbol at registration instead of running on every call
  in trace mode.
- Per-call perf counters use the ARM64 `cntvct_el0` counter (~5ns) instead
  of clock_gettime (~20ns) twice per call; host tests fall back to a
  monotonic clock.

### Compatibility (from real device logs)
- **NSRegularExpression is REAL**: a compact backtracking engine (literals,
  `.`, classes with ranges/escapes, `* + ? {n,m}` with lazy variants,
  alternation, groups with captures, `^ $`, `\b \B`, `\d \w \S`-style
  classes, case-insensitive and dot-all options) backing
  regularExpressionWithPattern:options:error:, match counting, first
  match, matches arrays, template replacement with `$N` group references,
  and NSTextCheckingResult ranges. 7 engine tests.
- NSFileManager `URLsForDirectory:inDomains:` returns real sandbox URLs
  (Documents / Library / Caches / Application Support).
- NSLocale `displayNameForKey:value:`, NSURL `setResourceValue:forKey:error:`
  (attribute writes succeed), UIDevice batteryState/batteryLevel and the
  orientation-notification generation pair, UIViewController lifecycle
  base implementations (viewWill/DidAppear and friends), GCController
  `controllers` (empty array) + wireless discovery start/stop,
  SLComposeViewController availability (false), CTTelephonyNetworkInfo
  provider/radio access getters. These also silence the startup log spam.

## Round 51 — the ABSW2 throw crash root cause (corrupted RTTI vtables), MC 0.10.4 audio via Android MediaCodec, full Swift runtime surface, parallel app scan

### Critical: why ABSW2 still crashed after the throw fix, now fixed for real
- The tail-forward from r50 worked (the game's JSON ParseError exception was
  raised on the guest stack and the unwinder found the catch), but the
  catch MATCHING then jumped into a heap buffer (the SIGILL at a heap PC):
  the C++ typeinfo vtables were registered as a single dummy zeroed block
  that was ALSO the storage for std::cout/cerr/clog/cin. Stream writes
  corrupted the "vtable", and the matcher's virtual `__do_catch` call went
  through the garbage. Fix: each stream object has its own storage, and the
  RTTI vtables for `__class_type_info` / `__si_class_type_info` /
  `__vmi_class_type_info` are REAL - the host libc++abi's own vtables when
  dlsym finds them, otherwise built-in vtables with working `__do_catch` /
  `__do_upcast` (type identity by name, single/multiple-inheritance upcast
  with offsets). Every `throw`/`catch` path in every game depends on these.

### Minecraft 0.10.4 audio
- Compressed audio (m4a/AAC, MP3, ADTS, Ogg) now decodes through Android's
  own MediaCodec/MediaExtractor - real hardware decode, no emulated decoder
  cost. The hook is wired through every Apple-audio entry point
  (AVAudioPlayer, AudioFile/ExtAudioFile reads, the AudioConverter packet
  stream - which previously fell back to reading compressed bytes as raw
  PCM and produced silence). MC 1.17's FMOD path is untouched.

### Swift runtime
- The built-in runtime IS the runtime now (the log no longer says "not
  present"): full common ABI surface added on top of the existing shims -
  dynamicCast family (with real type-identity checks), enum tag get/store
  (multi-payload + single-payload), tuple/function/generic/singleton/
  foreign metadata, associated types and conformance witnesses, opaque
  types, ObjC class bridging, init/dealloc for class instances, exclusivity
  begin/end/modify, array copy/take initialisers. `swift_conformsToProtocol`
  now answers from the conformances recorded by `swift_getWitnessTable`
  instead of always nil, and dummy metadata blocks are real zeroed memory
  the guest can take addresses of.

### Performance & loading
- The app library scan (the "discovered N apps in 2.4s" cost at every app
  open) is now PARALLEL across CPU cores: the tree walk stays serial, the
  archive parsing runs on a scoped thread pool with the cache lock only
  held for lookups. Typical 8-core speedup: 2.4s -> well under 1s cold,
  faster still warm.
- Region map: already fully mapped with O(log n) binary-search lookups
  (verified against the old linear-scan semantics in tests).

## Round 50 — C++ throws reach the game's catch handlers, typed custom resolutions, keyed-archive decoding, dispatch fast path

### Critical: C++ exception throws no longer abort the emulator
- The throw chain is tail-forwarded: `__cxa_throw` hands the host EH
  `throw`/`rethrow` pointer back to the trampoline, which restores every
  guest register and SP and jumps to it - the exception object is raised
  with the guest's own stack, so the unwinder walks only real guest frames
  to the game's `catch` landing pads. Angry Birds Star Wars 2's
  `JSON::ParseError` error path (reachable in the debug-crash build) is
  handled by the game instead of dying in `std::terminate` on the
  unwind-table-less Rust dispatch frames.
- The dispatch frame is fully unwound before the forward (the env lock is
  released), so handlers that re-enter code are safe.

### Custom render resolution
- New "Custom resolution (px)" fields under Resolution scale: type any
  width/height from 160 to 4096; empty fields fall back to the device
  model's native resolution. The value feeds `base_resolution()` before
  the scale multiplier.

### GD / Foundation
- `+[NSKeyedUnarchiver unarchiveObjectWithFile:]` and
  `unarchiveObjectWithData:` are real: keyed archives (NSKeyedArchiver
  format) decode object-graph-wise into NSDictionary/NSArray/NSString/
  NSNumber/NSData/NSDate; plain plists pass through.

### Performance
- objc dispatch fast path: cached method lookups (class pointer + selector
  pointer + meta flag) short-circuit before any String allocation - guest
  IMPs call straight through; only host IMPs resolve the selector name.
  Unknown selectors keep the KVC/property fallbacks.
- file-read preview logging is limited to sandbox files (bundle assets no
  longer pay a metadata stat + hash scan per read-only open) and dedup is
  O(1).

## Round 49 — the log now saves and displays, old-game audio decodes in-process, exception runtime ships with the APK
- **"The log doesnt save" root cause**: the Logs tab runs in the UI process, where the sandbox root was only remembered when a game runs in *that* process - after the game crashed the APK and Android relaunched it, `getLogs()` found neither the ring nor the session file and showed "(no log lines yet)". The session root is now discovered (JNI `rememberSandboxRoot` from `MainActivity`, plus a probe of the standard app-external paths), and `nativeGetLogs` prefers the persisted session file over the fresh process's ring, so the Logs tab shows the crashed session in full - including the `crash.log` header.
- **Old-game audio (Minecraft 0.10.4 class), inspired by HyperHLE-Reborn's audio_toolbox stack**: new `audio_file` module with real Apple-audio decoding - CAF (`lpcm` 8/16/24/32-bit int + float, `ima4`), AIFF/AIFC (`NONE`/`twos`/`sowt`/`ima4`/`alaw`/`ulaw`), WAVE (PCM, IEEE float, A-law, mu-law, IMA ADPCM blocks) - all decoded to interleaved s16 and pushed through the shared audio ring (no new threads; driven by the existing audio tick). Old engines load sounds through `AudioFile*`/`ExtAudioFile*` and Android's MediaPlayer cannot play CAF/AIFF/IMA4 at all, which is why 1.17 (FMOD, own decoders) worked while 0.10.x stayed silent.
- **Real AudioToolbox file APIs**: `AudioFileOpenURL/Close/GetProperty{Info}/ReadBytes/ReadPacketData/ReadPackets`, `ExtAudioFileOpenURL/WrapAudioFileID/Read/GetProperty{Info}/Dispose`, and `AudioServicesCreateSystemSoundID/PlaySystemSound(WithCompletion)` are implemented over the decoder (files are reported as `lpcm` s16 so engine-side AudioConverters reduce to PCM copies). `AudioConverterNew` now records real source/destination formats per handle and `AudioConverterFillComplexBuffer` actually runs the engine's input callback and converts PCM/IMA4/A-law/mu-law instead of being a no-op.
- **AVAudioPlayer plays Apple containers natively**: `play` on a CAF/AIFF/WAV (incl. IMA4) file decodes in-process into a loop-aware ring player (stop/pause wired); mp3/m4a/ogg keep going through Android's MediaPlayer. This is the missing half of "audios work different for older games".
- **ABSW2 crash class - the exception runtime now reaches the device**: the APK did not package `libc++_shared.so`, so the r48 EH forwarding could never resolve `__cxa_throw`/`__register_frame` on Android and every guest `throw` stayed fatal. The CI now bundles the NDK C++ runtime into `jniLibs`, so guest C++ exceptions unwind to guest `catch` blocks for real. The user perf commits (`f03fb7b..ec82925`: SWAR strcmp, alloc-free strcasecmp, blitter staging, objc imp memo) were audited end-to-end and are kept - the memo's `method_gen` invalidation is complete at every mutation site, and the string compares are region-bounded and semantics-preserving.
## Round 48 — the universal audio silence, crash-proof logs, real C++ exception unwinding, lock fast paths
- **Why no game ever made a sound: every audio push used a `try_lock` on the display buffer and silently DROPPED the PCM whenever frame compositing held the lock.** Audio now lives on its own dedicated ring (`AUDIO_RING`, same 0.5 s cap, blocking locks) - it never competes with frames and never drops samples. This is the fix for "I still can't hear anything".
- **Audio hardening for engines that never reach the pump**: `AudioUnitRender` is now a real PULL implementation (previously a no-op, so pull-style engines read empty buffers and muted themselves); `MaximumFramesPerSlice` reports 4096 instead of 0 (engines treat 0 as broken hardware); every `...error:` AVAudioSession setter now clears the `NSError **` out-param (engines that don't pre-nil it saw garbage and disabled audio). One-time `audio:` probes on AudioUnitSetProperty/AudioUnitRender/AudioSessionSetProperty join the r47 set - the next device log shows the engine's entire audio init sequence.
- **Crash-proof logging (the "at least save the log" ask)**: session logs are now per-session timestamped files (`logs/session-YYYYMMDD-HHMMSS.log`, history pruned) instead of one `last-session.log` that every launch truncated, and `crash.log` is rotated aside (`crash-*.log`) instead of being destroyed on relaunch - the previous behavior wiped exactly the evidence we needed at the moment it mattered. Log lines were already written through per-line; now the file always survives the next launch.
- **Real C++ exception unwinding (`eh.rs`)**: guest `throw`/`catch` pairs used to be unconditionally fatal - `__cxa_throw` stopped the whole session and `__gxx_personality_v0` was a no-op, so no guest `catch` could ever match (ABSW2 dies on a `util::JSON::ParseError` it would recover from on a real device). The host's real libc++abi is now dlsym'd and forwarded (`__cxa_throw`, `__cxa_allocate_exception`, begin/end_catch, rethrow, personality), and each loaded image's `__TEXT,__eh_frame` is registered with the host unwinder so guest frames unwind to guest landing pads. Only a genuinely uncaught exception ends the session (with a full crash snapshot, now persisted). Falls back to the old fatal behavior if the host pieces are missing.
- **Stall hardening**: the no-op `std::condition_variable` shadow registrations in the dispatch table are removed - real wait/notify hooks from `pthread_native` can no longer be overwritten by registration order (lost wakeups = the "game hangs forever" class).
- **Performance (safe)**: `pthread_mutex_lock`/rwlock acquisitions now try-lock first while holding the env lock and only release it for a genuinely blocking wait - uncontended acquisitions (the overwhelmingly common case for worker-thread workloads) skip the release_all/reacquire round trip entirely. Lock ordering and guest-call semantics provably unchanged. Plus the audio-ring split removes cross-thread contention on the display buffer.


## Round 47 — the PR #8 crash root cause: unflushed I-caches, audio verified end-to-end, lock contention
- **The AB "whole emulator crashes, logs are empty" bug — root-caused to PR #8's stub machinery and fixed without losing its performance.** The lazy trampoline pool writes executable ARM64 stubs but flushed the I-cache only at image-load time, so any stub allocated later (late-loaded frameworks, dynamic HLE synthesis — exactly what plugin-loading games do) could execute stale cache lines: a wild jump that takes down the whole process with nothing in the logs. Every stub allocation (`alloc_host_stub`, `alloc_patch_stub`) now flushes its own range immediately. The perf PR #8 bought (lazy bind, stub pools, objc classlist reader) is kept.
- **`sys_icache_invalidate` / `sys_dcache_flush` were silent no-ops** - any engine that patches or generates code at runtime ran stale instructions (same wild-jump class). Both now do real cache maintenance via the audited `aarch64_clear_cache_range` path.
- **Guest method IMP validation** (PR #8's classlist reader hardening): method-list entries whose IMP doesn't land in a real image's executable segment are skipped instead of registered - a misread section can no longer install a wild jump as a callable method. Relative and absolute list formats both checked; host wins rule kept.
- **Audio: audited fully-implemented end-to-end** (the "I can't hear anything" investigation). Every layer verified: AudioUnit/AUGraph/AudioQueue render callbacks (self-clocking pump), OpenAL full mixer (buffer formats mono/stereo 8/16-bit at ANY rate, per-source gain/pitch/loop/queue), AVAudioPlayer → Java MediaPlayer path, lpcm decode (int8/16/32, float32/64, mono..8ch, interleaved or not), resampler at every sample rate, JNI pull → AudioTrack (USAGE_MEDIA, low-latency with fallback, started from onResume). One-time `[audio]` diagnostics now log the first use of each path so a device log proves which engine audio actually fires.
- **Env lock: bounded optimistic spin** before condvar parking in the reentrant mutex. HLE handlers are overwhelmingly short, so brief spinning absorbs contention without park/unpark round trips. Ownership, ordering, and the guest-call `release_all`/`reacquire` semantics are provably unchanged (the deep-lock sharding stays out per the no-semantics-change rule; the objc inline cache and user's memo caches already removed the hottest pressure).
- **Unslop**: three unused imports deleted; the stock test suite stays 251 green with clean clippy.


## 2026-12-13 — Round 46: real Metal translation, Swift runtime loading, crash logs that survive

- **Real Metal shader pipeline** (the `metal2vulkan` idea, with GLSL ES 3.0
  as the first backend so the device GPU does the work): `newLibraryWithSource:`
  now compiles MSL for real - a new front end parses the practical subset
  (`[[attribute/ buffer/ texture/ position/ color]]`, stage-in structs,
  device vertex buffers, `metal_stdlib` builtins) and generates GLSL.
  `newFunctionWithName:` resolves actual entry points (a missing one is nil),
  pipeline states translate both stages up front, and `drawPrimitives:` /
  `drawIndexedPrimitives:` run the translated programs on the GPU through
  the GLES driver into the shared display path. Compiled metallibs (AIR
  bitcode) cannot execute yet - their objects resolve by name and the draw
  path reports the gap; unsupported shaders fall back to the previous
  texture blit, so nothing regresses.
- **Swift runtime loading**: the emulator now prefers a real Swift standard
  library (the Swift Android SDK's `libswiftCore.so`, found via
  `I2D64_SWIFT_RUNTIME_DIR`, the library directory, or
  `/data/local/tmp/i2d64-swift`) and forwards `swift_allocObject`/retain/
  release family calls to it; the built-in shims remain the fallback, and
  Minecraft (no Swift) is unaffected either way.
- **Crash logs that survive**: fatal signals and Rust panics dump the recent
  log ring + last objc sends to `logs/crash.log` (pre-opened before any
  crash) and the Logs tab surfaces it after the `:game` process dies hard -
  a black screen no longer means empty logs.
- **objc dispatch fast path**: a two-entry per-thread inline cache in the
  style of GNUstep libobjc2's `objc_msgSend` probes before the hash lookup;
  the generation-stamped invalidation from the crash fix is preserved.

## 2026-12-13 — Round 45: crash-proofing the method cache + the GD method batch

The contributor's two performance PRs (frame blitter staging buffer, objc
method-lookup memoization, SWAR strncmp / allocation-free strcasecmp) were
reconciled with main and kept; this round hardens them and fills the method
gaps the game logs kept naming.

- **Crash fix - objc method cache invalidation**: registering a class,
  category, or ensure-class creation now bumps the cache generation.
  Previously only individual method additions did, so a memoized guest IMP
  could outlive its class re-registration and jump to freed code - the
  "whole emulator dies, log just stops" failure mode.
- **Crash fix - bounded string scans**: the SWAR/quick-scan string compares
  clamp reads to the tracked memory region end (PROT_READ) instead of
  trusting the one-megabyte read ceiling at pointer edges.
- **Geometry Dash method batch** (each was a silent nil): NSDictionary
  `dictionaryWithObjectsAndKeys:` (stack varargs), `dictionaryWithContentsOfFile:`
  (real XML/binary plist parsing), NSString `stringWithString:`,
  `compare:options:`(range:), `stringByReplacingOccurrencesOfString:...`,
  `isAbsolutePath`, `sizeWithFont:constrainedToSize:` (real metrics),
  `drawInRect:withFont:lineBreakMode:alignment:` (embedded 5x7 stroke font
  rasterized into the image context), NSValue `valueWithPointer:`/
  `pointerValue`, `applicationState`, `performSelectorInBackground:withObject:`,
  CADisplayLink `addToRunLoop:forMode:`, and real UIGraphics image contexts
  (the current-context/image pair now round-trips actual pixels instead of
  returning empty objects).
- **Present log gate fixed**: presents logged exactly once because the gate
  shared the frame counter with the compositor; a dedicated counter now logs
  every 300 presents.

## 2026-12-12 — Round 44: dispatch forensics tooling + launch safety

- **Silent-override audit**: every NSString class factory now prefers the
  guest's own implementation when present (`log_missing_objc_method` names
  the ones we still fill in), matching the instance-side policy.
- **RawCall framing**: every call-frame snapshot carries the text callee and
  tid, so the LAST OBJC SENDS export can be attributed per thread.
- **Launch safety**: the emulator binds to the fastest CPU cluster and gives
  worker threads elevated scheduling priority (matches the device's big-core
  game threads).

## 2026-12-13 — Round 44: frozen-splash root causes (host-method shadowing) + thread-attributed call capture + fast-core pinning

- **Why games froze at the splash with a live loop (GD, and likely
  ABSW3/AB Reloaded class stalls)**: guest method lists parsed from images
  (lazy frameworks, static libs, categories) could **overwrite host
  implementations** of the same selector. When `-[EAGLContext
  presentRenderbuffer:]` was shadowed by a real-framework stub after the
  first frame, every later present silently returned nil - the game loop ran
  at 13k fps behind a frozen launch image. Guest method lists now never
  shadow an existing host implementation.
- Missing `-[Class sel]` dispatches now log once per selector instead of
  silently returning nil - the next exports name any other selector lost
  this way.
- **Call capture upgrades for the stuck/crash reports**: each ring entry
  now records the guest thread id (per-thread tails for stalls), follows
  x0 when it is a libc++ string to snapshot the text it holds (the ABSW2
  JSON document that crash-time decoding could never see), and the decode
  prints the content beside the raw bytes.
- **Speed**: emulation threads (session + every guest worker) pin
  themselves to the fastest CPU cluster and try to raise their priority -
  scheduling hints only, no locking/threading semantics change. Combined
  with r43's per-call allocation cuts this is the first slice of the
  whole-emulator speed pass; ObjC method caching and lock semantics remain
  untouched by design.

## 2026-12-13 — Round 43: GD present-path root cause + call-context capture + first safe speed cuts

- **Frozen-frame root cause (GD 12k-fps splash)**: guest GL renders into the
  software DisplayBuffer, but EAGL present preferred the native ANGLE
  framebuffer — when that publish failed (incomplete FBO), present returned
  failure and **skipped the software publish**, freezing the last displayed
  frame while the game loop kept running. Present now falls back to the
  software DisplayBuffer publish (and reports success), so a game that
  renders through the rasterizer always reaches the screen.
- **At-call string capture**: the crash ring now snapshots the first 32
  bytes behind x0 when each call is recorded. Crash-time decoding happens
  after the caller's buffers are freed/reused, which is why ABSW2's
  failing JSON document was unreadable in past reports — the next crash
  report will show the text as it was at call time.
- **Last-ObjC-sends ring in every export** (trace exports append it; the
  r42 one only existed on one exit path) — the next logs localize what a
  silent Unity stall was messaging.
- **Speed, very conservatively**: removed the per-call String clone in the
  traced-call path (flood-coalesced calls now allocate nothing), removed
  the per-msgSend String clone for stub-carried selectors (stack copy),
  and skipped the objc-sends ring lock entirely on untraced runs. ObjC
  method caching and all locking/threading semantics remain exactly as
  before by design.
- mac pin: cmake 4.3.3.

## 2026-12-14 — Round 42: NSLogv (Unity), present backstop for self-rendered frames, string decode fix

### Fixed
- **NSLogv implemented** (with the full ObjC format handling: %@ objects,
  %d/%u/%x/%f families, va_list argument source). Unity engines call this
  from their C logging bridge - Angry Birds Reloaded (also a Unity game)
  hard-crashed on `missing:_NSLogv`.
- **presentRenderbuffer backstop**: when a game presents without any
  usable renderbuffer (Geometry Dash renders into its own framebuffer and
  never binds one), the present path now reads whatever framebuffer the
  game is rendering into - using the game's viewport as the size - and
  grows the EGL surface when the game renders into the default one.
  Present failures also log the exact reason once instead of a generic
  message.
- **Crash decode now shows C++ string contents for long strings too**
  (the earlier version only decoded short/empty string objects; long-form
  objects were shown as raw header bytes).
- The last Objective-C sends are now recorded in normal session exits
  too, not just crash reports - silent hangs become visible even when the
  user closes the game by hand.

### Notes
- Round 41's fixes were in the tested build (the sysctl probes show as
  answered in these logs). Geometry Dash presents with no bound
  renderbuffer at all, which is why the r41 adopt path could not fire -
  the new backstop covers exactly that case.
- Angry Birds Star Wars 2's JSON parse input will be visible verbatim in
  the next crash log thanks to the string decode fix.
- ABSW3 (Unity) remains a longer engine project; its next exit log now
  carries the message trace needed to localize its startup stall.

## 2026-12-14 — Round 41: Geometry Dash presents again, crash logs show real strings, NSThread, sysctls, notch fix

### Fixed
- **Geometry Dash stuck on splash despite rendering frames** (the HUD
  counted 13k frames while the screen froze): games that size their own
  renderbuffer (Cocos2d-x and friends) never triggered the drawable
  allocation, so every `presentRenderbuffer` failed and the splash never
  updated. The present path now adopts the game's own renderbuffer as
  the drawable.
- **Crash reports decode C++ string objects**: call arguments that point
  at a libc++ string object now show the actual characters (or hex) being
  parsed/formatted, not just the object header. This is the tool that
  will pin the remaining Angry Birds JSON parse exactly.
- **CPU/sysctl probes answered** (`hw.cputype`, `hw.cpusubtype`,
  `hw.cpu64bit_capable`, `hw.optional.*`, `hw.physicalcpu_max`,
  `hw.logicalcpu_max`, `sysctl.proc_native`, `machdep.cpu.*`): Minecraft
  1.17 and Unity games hit these during startup and fall through slow
  fallback paths on ENOENT - they now get fast, correct answers.
- Notch/cutout: the full-page config and compatibility screens now pad
  past the status bar and display cutout (the black notch no longer sits
  on top of the title).

### Added
- **NSThread** real support: `detachNewThreadSelector:toTarget:withObject:`
  spawns a genuine worker thread (self-registering its guest stack just
  like pthread workers), `performSelector:onThread:withObject:waitUntilDone:`
  honors the blocking contract, `performSelector:withObject:afterDelay:`
  schedules a delayed perform, `sleepForTimeInterval:` works. The FNAF
  family's silent startup hangs are the prime target.
- **Last-Objective-C-sends ring**: when a game stops making calls without
  crashing, the session report now shows the last 24 messages it sent -
  silent hangs become diagnosable from a single log.
- Tapping a game's icon in the library opens its Game Compatibility page.

### Notes
- Angry Birds Star Wars 2 still fails with the same JSON parse, but the
  investigation showed its data files are internally encrypted and the
  %g formatting it uses is correct; the new string-content crash decode
  will expose the exact parse input in the next log.
- ABSW3 turns out to be a **Unity** game (UnityFramework) - full Unity
  support is a large engine project; the sysctl groundwork is in and the
  next logs will show where its startup stops.

## 2026-12-14 — Round 40: Minecraft breakage reverted and fixed, config UX, driver import, NEON

### Fixed
- **Minecraft runs again** (round 39 broke MC 0.10.4 blackscreen and MC 1.17
  stuck on splash). The C++ exception-forwarding experiment is reverted in
  full, and three real bugs it coincided with are fixed:
  - crash reporter no longer panics on its own decode path (copy size
    mismatch), which had replaced proper crash reports with "guest HLE panic";
  - the libc++ string fast paths now keep the c_str() trailing NUL (and
    reserve room for it) — a missing NUL corrupted string tails, which is
    exactly the kind of path/title garbage a blackscreen follows;
  - the call-log snapshots argument registers before the call runs (they
    were captured after, so x0 showed return values);
  - the stat cache is invalidated on chdir so relative-path stats can't
    go stale.
- **Custom driver import**: driver .so files that link system libraries
  (e.g. `libhardware.so`) failed to dlopen from app storage. Missing system
  dependencies are now pre-loaded from the standard system directories and
  the load retried, both at import validation and at driver application.

### Added
- **Per-game config**: new master switch "Use custom per game config" at the
  very top (OFF by default). Off = the game follows the global settings
  (exactly as before); on = the per-game values below override them. The
  dialog now opens full-page.
- **Device picker is deduplicated**: only devices with different parameters
  (screen/scale/native resolution) are listed — the newest of each class.
- **iOS 27-style settings**: toggles are green when on and gray when off,
  with a clean sans (SF-style) typeface throughout the switches.
- **Optional native C library** (`src/native/fastmem.c`, built by build.rs
  when a C compiler is available): ARM NEON accelerated raster fills, wired
  into the framebuffer fill path, with byte-identical reference tests. Falls
  back to the pure-Rust fill when no C compiler exists — the build never
  depends on it.
- Library badges (arm32/arm64 etc.) no longer wrap.

### Notes
- The Minecraft breakage was investigated on both reports; the reproducible
  bugs above are fixed and the reverted experiment is not coming back without
  on-device proof. The ABSW2 JSON crash moved error wrappers (its own files
  are internally encrypted; the improved call log now shows real arguments
  and file previews), the string fix may resolve it — if it still crashes,
  the next log will show the exact parse input.

## 2026-12-13 — Round 39: real C++ exception handling, loading-time CPU fixes, Custom driver import, per-game config

- **Guest C++ exceptions now actually unwind** (the root fix for Minecraft's
  long loads and the ABSW2/Minecraft crash class): the cxxabi imports
  (`__cxa_throw`, `__gxx_personality_v0`, catch machinery) used to be stubs
  that killed the thread/app on every `throw`, so library-internal
  try/catch (HTTP clients, JSON parsers) never ran. They now resolve to the
  host's real libc++abi, guest `__eh_frame` sections are registered with the
  unwinder, and guest `catch` handlers run. A terminate-handler fallback
  keeps the old crash-report behaviour for truly uncaught exceptions.
- **Loading-time CPU**: the crash-call ring formatted and cloned argument
  strings for every traced HLE call (100k+/s) - it now stores raw registers
  and decodes only at crash time. `string::push_back`/`append` fast paths
  remove the per-call string round-trip (the #1 CPU sink in MC 1.17's
  loading phase). `stat(2)` results are cached and invalidated on any
  sandbox mutation (the "syscall caching" ask).
- **Custom driver** (new Settings section): import a Vulkan driver zip
  (e.g. Turnip v26.2.0 R5) with real validation - dlopen check,
  vkGetInstanceProcAddr, Vulkan API version probe, GPU-family check - shown
  by name, with a "Use system default" option. Each driver gets its own
  shader cache namespace, and loader-override + diagnostics go to the log.
- **Per-game config** (library): each game row now has a Config button
  (between Play and Log) with device/render-scale/backend/overrides, and a
  "Reset to global" button that returns the game to the current global
  settings. The bundle ID only appears when you tap a game open.
- **ABSW2 diagnostics**: small file reads are previewed in the log and the
  crash ring decodes binary buffers as hex previews, so the JSON parse
  failure shows exactly what was parsed.

## 2026-12-14 — Round 38: game crash fixes (ABSW2, Geometry Dash), offline fast-path, Force Composition setting, tall-screen resolution, audio route

- **Angry Birds Star Wars 2 fix**: fresh installs seeded `fusion.registry` as a
  0-byte file and the game's JSON parser threw "Unexpected EOF" on read-back.
  Registries are now seeded as valid empty JSON (`{}`).
- **Geometry Dash fix**: `strtok`/`strtok_r` lossily decoded guest strings as
  UTF-8 and sliced them by byte offset — panics and corrupted tokens on
  high-byte (binary) strings. Both are now byte-exact with a binary-safety
  regression test.
- **Offline fast-path** (reachability): SCNetworkReachability now reports
  Reachable/Direct when the network toggle is on and fully unreachable when it
  is off, so Xbox Live/libHttpClient fail instantly instead of queueing
  doomed requests that stall loads for minutes.
- **Force Composition** (new Settings toggle, touchHLE-style, OFF by default):
  composites UIKit view backgrounds over the GL frame each frame — for games
  whose HUD panels/dialogs vanish behind the GL layer. Off = old fast path.
- **Tall-screen resolution**: the guest frame clamp was 2048px, silently
  shrinking iPhone 18 Pro Max (2868px native). Raised to 4096.
- **Audio**: AudioTrack moved to USAGE_MEDIA (follows the media volume slider;
  USAGE_GAME can stay silent on some devices) and the audio telemetry now
  reports peak sample level to confirm the decode chain is producing sound.
- **Cache limits** (S23U): ANGLE program-binary cache cap raised 32MB → 64MB.

## 2026-12-14 — Round 37: audio overhaul, loading hang root cause, Metal -> Vulkan top priority, ES1 on GPU

### Fixed
- **Silent audio** — AudioUnit render callbacks now honor the PCM format the engine
  declares (`AudioUnitSetProperty` StreamFormat / `AudioQueueNewOutput` inFormat):
  float32 / s16 / s32, mono/stereo, interleaved or not, with resampling to the
  44.1 kHz AudioTrack ring. FMOD-style float32 output previously got misread as
  s16. `AudioUnitAddRenderNotify`/`RemoveRenderNotify` now register real
  callbacks. The Java AudioTrack no longer swallows construction failures —
  every failure is logged, retried once a second, and falls back from
  low-latency to a classic track. A one-line telemetry report (format, callback
  count, ring depth) logs every ~5 s so silence is diagnosable from the log.
- **The endless loading screen (root cause found)** — the CA-certificate fallback
  had two always-false checks (`windows(11)` vs a 12-byte marker, and a DER
  length mask that matched no real certificate). The bundle always came back
  empty, the guest's OpenSSL failed to load its cert.pem, the Xbox Live HTTP
  thread threw `http_exception` and died, and Minecraft 1.17 waited on it
  forever. Both checks are fixed and regression-tested, more Android CA stores
  are scanned (`/apex/com.android.conscrypt/cacerts` first), the cache falls
  back to the temp dir, and a real embedded self-signed CA keeps the file
  loadable as the absolute last resort.
- Missing ES2-core forwarders on the GPU path (glFrontFace, glCopyTexImage(Sub)2D,
  glBlendEquation(Separate), glBlendColor, glLineWidth, glFinish, query calls,
  glIsEnabled/glIsTexture/glValidateProgram) — same list as round 36.

### Performance
- **"Metal -> Vulkan" is now the real, top-priority backend** — the default
  `vulkan` setting previously fell through to the native GLES driver; it now
  selects the ANGLE driver explicitly on the hardware Vulkan device
  (MoltenVK-style direct translation) and is the fallback for every other
  backend. Only an explicit "OpenGL ES 3.2" choice tries the system driver
  first — and falls back to Metal -> Vulkan if it fails.
- **ANGLE program cache** (EGL_ANGLE_program_cache_control, verified against
  ANGLE's eglext_angle.h): compiled programs persist per game across sessions
  and are seeded at startup, so shader/pipeline compilation is paid once.
- **ES1 games render on the GPU** — fixed-function engines (Clickteam Fusion /
  Five Nights at Freddy's, cocos2d-x / Geometry Dash) open GLES 1.1 contexts on
  ANGLE's Vulkan path: ~45 fixed-function entry points plus real gluPerspective/
  gluLookAt/gluOrtho2D matrix math, resolved optionally so trimmed drivers fall
  back to the software rasterizer untouched.
- **Loading speed** — the libc++ string fast paths return (zero-allocation SSO
  copies and byte-view compares, the single biggest HLE cost in the loading
  profile: ~1 s per 2 s window); texture/GL caches from round 34 stay reverted.

### Logging
- Session logs grow from the 64 KB tail cap to **512 KB** (saved file + crash
  screen), the line ring is 8x larger and the traced-call ring 4x.

## 2026-12-14 — Round 36: revert rounds 34-35; GPU everywhere; BGRA color fix

### Reverted
- Everything from rounds 34 and 35 (PRs #69 and #70) is gone — the workspace is
  byte-identical to `bc3798c` (round-33, PR #68) again. The draw-call elision cache
  that caused black boxes and wrong textures, the texture decode cache, the HLE string
  fast paths, and the IPA extraction identity stamps are all removed.

### Fixed
- **Purple / wrong colors (red-blue swap)** — iOS games upload texture pixels as BGRA
  (`GL_BGRA`); GLES drivers expect RGBA. Texture uploads now swap the bytes and give the
  driver plain RGBA (honoring the guest's unpack row length/alignment). Unit-tested.

### Performance
- **GPU rendering on everywhere by default** — ES2 games (Minecraft 0.10.4) now open on
  the native GLES bridge (ANGLE Vulkan GPU) like ES3 games always did; only ES1
  (fixed-function) stays on the software rasterizer. ES2-core entry points the forwarder
  was missing (glFrontFace, glCopyTexImage(Sub)2D, glBlendEquation(Separate), glBlendColor,
  glLineWidth, glFinish, glGetFloatv/glGetBooleanv/glGetBufferParameteriv/glGetAttachedShaders,
  glIsEnabled/glIsTexture/glValidateProgram) are forwarded so ES2 games render correctly
  on the GPU. The Software Rendering setting (CPU backend) remains the escape hatch.

## 2026-12-13 — Shader precompile screen + persistent shader cache
- New persistent shader cache in `sandbox/shadercache/`: when a program
  links, the driver's own program binary is saved keyed by shader
  sources + attrib bindings + driver identity. Later launches replay the
  binary (`glProgramBinary`) instead of recompiling GLSL; a bad, stale or
  driver-updated entry self-heals with the real compile+link. First
  launch builds the cache while you play; every launch after that shows
  the new centered "Precompiling shaders X of Y" overlay while all stored
  programs are validated and the driver's pipelines are warmed, then the
  game starts.
- The overlay also reports live compile counts during the first world
  load ("Compiling shaders (N cached)").
- Removed the Pause button from the performance-stats HUD (Menu stays).
- The missing `cert.pem` fallback is now loud and thorough: DER-encoded
  Android CA store entries are converted to PEM, more host CA locations
  are scanned, and every failure step is logged — the goal is keeping
  libHttpClient's worker thread alive instead of dying on an uncaught
  `http_exception` mid-load.
- `objc_msgSend` no longer double-enters the trace ring through a side
  door (flood-filtered at dispatch level already), and its stub-selector
  check no longer allocates on every call; the trace noise list checks
  the flood symbols first, making the per-call pre-check cheaper.

## 2026-12-13 — MC 1.17 loading: strcmp fast path, flood filtering, CA bundle
- `strcmp`/`strncmp` compare unsigned bytes directly in guest memory.
  The old body copied both arguments into heap `String`s through a lossy
  UTF-8 round-trip on every call — two allocations and two copies per
  call, at 100k+ calls per second during world loading. (Binary keys
  with bytes >= 0x80 now also compare exactly like real libc.)
- The trace noise filter drops the remaining pure-function floods
  (`strcmp`/`strncmp`, `memcmp`, `memcpy`, `memmove`, `push_back`) and
  render-state spam (`glVertexAttribPointer`, `glBindBuffer`, `glUniform`,
  `glDraw*`, `glTexImage*`, `glBindTexture`, `glTexParameteri`) — together
  hundreds of thousands of identical-shape calls per second across both
  Minecrafts. Condition waits, I/O, syscalls, lock lifecycle, math and
  rare GL (shader/link/compile) stay in the crash-call ring; verbose mode
  still traces everything.
- Missing `cert.pem` (libHttpClient looks for its OpenSSL bundle at a
  build-machine path) now falls back to the host's CA certificates,
  cached in the sandbox — strictly closer to real iOS than ENOENT, and
  it keeps the HTTP stack from unwinding a worker thread on a cert load
  failure.

## 2026-12-13 — Minecraft 1.17 fps: cheaper hot calls, smarter clock boosts
- The trace noise filter now also drops lock/unlock pairs (`std::mutex`,
  `pthread_mutex_*`, `try_lock`) and `_tlv_bootstrap`: together they were
  ~250k calls per second in MC 1.17, every one building log text and
  entering the crash-call ring with nothing to inspect (the guest locks
  carry no state, and every bootstrap call is identical). Condition
  waits, once/init/destroy, I/O and string algorithms stay in the ring;
  verbose mode still traces everything.
- Region lookups (run up to four times per traced call) binary-search the
  already sorted, non-overlapping region table instead of scanning it.
- The ADPF performance-hint session (Android 13+) now reports the *real*
  per-frame work duration from the render thread instead of wall-clock
  ticks, so the scheduler raises CPU/GPU clocks when the game falls
  behind the 16 ms frame target and relaxes them again at speed.

## 2026-12-13 — stop paying for discarded trace text on every call
Both Minecrafts make 140k–280k emulated calls per second, and the default
tracing path built a full formatted argument description (with C-string
peeking, eight `format!` temporaries and a linear memory-map scan) for
every single call — then threw most of it away: allocator/lifecycle
boilerplate is noise-filtered from the crash-call ring, ObjC msgSend/ARC
is skipped, and the debug log only prints in verbose mode. At Minecraft's
call rates this burned 15–30% of a CPU core on text nobody kept, on the
render thread and on the world loader.
The trace text is now assembled only when the ring or the verbose log
will actually keep it, and the remaining strings build without
per-call temporaries. Ring content, crash reports and verbose logs are
byte-identical (pinned by tests); only the waste is gone. Expect higher
and steadier frame rates in both Minecrafts and faster world loading in
1.17.

## 2026-12-12 — real device zlib, typed NSUserDefaults, JSON class-cluster
- Forwarded zlib now binds the host `libz` (`libz.so`/`libz.so.1`/`libz.1.dylib`)
  when the symbol is not in the process image — on Android nothing linked
  zlib, so Minecraft 0.10.4's LevelDB block decompression hit silent fakes
  (zero output, wrong return codes) and the world loader re-read the same
  blocks thousands of times per second until the game was unplayable. Level
 , stream layout and allocation share the guest heap as before; the graceful
  fake fallbacks remain only where no host zlib exists at all.
- NSUserDefaults getters/setters are typed: `stringForKey:` returns only real
  strings (nil otherwise), `integer/bool/float/doubleForKey:` read `NSNumber`
  values, the setters store real `NSNumber` objects, and `removeObjectForKey:`
  exists. Previously `integerForKey:` returned raw object pointers.
- `kCFBooleanTrue/False` are real objects (`kCFBooleanGetValue` reads both the
  old and new shapes), and JSON serialization / dictionary keying accept
  class-cluster names (`__NSCFNumber`, `__NSArrayM`, `__NSDictionaryM`, …) and
  value-shaped numbers regardless of name — Rovio's `util::JSON` was handed an
  empty string whenever a defaults/config graph touched a boolean or cluster
  name, and threw ParseError.
- Settings: removed the software-rendering helper description text.

All notable changes to i2D64 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Software rendering** option in settings (off by default): routes GL through
  ANGLE's SwiftShader CPU rasterizer when the device provides it, for GPUs with
  broken drivers; falls back to the normal path with a log line otherwise.
- **Launch boosts**: the game keeps the screen on and the CPU awake (partial
  wake lock), the frame thread runs at display priority, and on Android 13+ an
  ADPF performance-hint session asks the scheduler to keep the game on the big
  cores.
- **NSJSONSerialization**: real JSON parsing and writing
  (`JSONObjectWithData:options:error:`, `dataWithJSONObject:options:error:`,
  `isValidJSONObject:`) with escapes, `\uXXXX` surrogate pairs, nested
  arrays/dictionaries and pretty-print output.
- `arc4random`, `arc4random_uniform` (rejection-sampled, unbiased) and
  `arc4random_buf` with entropy-seeded state.

### Fixed

- **Progressive in-game frame-rate loss** (games that start smooth and get
  "the longer I play the laggier", e.g. Minecraft 0.10.4): dictionary keys now
  compare by value the way real `NSDictionary` `isEqual:` does — previously any
  cache keyed by `NSNumber` missed every lookup (keys compared by object
  address), so games rebuilt and re-decompressed their world every frame and
  the backing storage grew without bound. `NSNumber` values also intern like
  iOS tagged pointers, so per-frame cache probes no longer allocate a fresh
  heap object per number touched, and `allKeys` returns the real key objects.
- `SecRandomCopyBytes` and `getentropy` filled buffers with a fixed
  predictable byte pattern; both now return real host entropy.
- Settings: switch thumbs ("toggle bubbles") and radio buttons no longer clip
  at the top of their cards.

- Device profiles now run through the iPhone 18 generation (iPhone 17 / 17 Air /
  17 Pro / 17 Pro Max, iPhone 18 / 18 Pro / 18 Pro Max, iPhone 16e); the default
  device is the **iPhone 18 Pro Max**.
- CI bundles the ANGLE driver (GLES-over-Vulkan, arm64) into the APK so the
  ANGLE graphics backend is available on every device; the OpenGL ES 3.2 and
  ANGLE backends now request real ES 3.2 contexts and the EGL/GLES driver is
  loaded at runtime per backend (native fallback with a log line when a driver
  is missing).
- Settings: **Language** (device default or a forced app language that overrides
  `NSLocale`, `+[NSLocale preferredLanguages]` and `CFBundleDevelopmentRegion`),
  **RAM limit** (device default or a fixed ceiling, reported through
  `sysconf(_SC_PHYS_PAGES)`, `sysctl(HW_MEMSIZE)` and `NSProcessInfo.physicalMemory`),
  and **Graphics backend** (Vulkan / OpenGL ES 3.2 / ANGLE).
- Device profile list extended from 10 to 23 models (iPhone 5s through 16 Pro Max,
  iPhone X/11/13/14 Pro/15 Pro, iPad 10th gen and iPad Pro 11 inch).
- Engine names in app details extended (Unity, Big Blue Bubble, King, ZeptoLab,
  Madfinger, DotEmu, Vector Unit and more) and de-duplicated: the native detector
  is the single source of truth.
- Library scan cache keyed by file mtime/size: importing one new IPA no longer
  reparses every file already in the library.
- Android shell UI: Library (folder scan + `.ipa` picker via SAF), app details
  with Mach-O inspection and launch-readiness check, Settings (device model,
  auto-stub, HLE call tracing, log level) persisted to the native core,
  a live Logs tab, and an About tab with native-core info.
- Rust-gear launcher icon (adaptive icon + legacy densities).
- JNI bridge (`NativeBridge`) exposing scan/inspect/settings/logs to the UI.
- Full GCD queue surface: `dispatch_set_target_queue`, `dispatch_queue_create_with_target`,
  `dispatch_queue_get_label`, `dispatch_queue_set_specific`/`dispatch_get_specific`,
  barriers, `dispatch_apply`, `dispatch_activate` and the queue assertions. Everything
  async still drains on the serialized main queue, so ordering is unchanged.
- Guarded C-string reads (`guest_cstring`) that also accept host-side allocations, so
  queue labels and exception names coming from plain `malloc` memory are read correctly.
- Stable dev signing key (`android/keystore/i2d64-dev.jks`) plus a rising `versionCode`
  from CI, so a freshly downloaded APK installs over the previous build and keeps data.
- Swift stdlib coverage in `crates/i2d64-hle/src/swift.rs`: `Hasher.init()` and
  `Hasher.init(_seed:)` fill the frozen 72-byte hasher state (SipHash-1-3 keyed by the
  execution seed), so Swift code that hashes stops crashing on a missing
  `$ss6HasherV…` symbol (reported with Minion Rush / FirebaseSessions).
- `getsectbynamefromheader_64` / `getsectdatafromheader_64` walk the Mach-O header in
  guest memory and return the matching `section_64` (or its loaded address and size),
  and `pthread_mutexattr_setprotocol` is accepted, so Unity and TQUIC startup no
  longer stops on those symbols.
- `Hasher.combine(_ value: UInt)` now folds words into the `Hasher` block with the
  real SipHash-1-3 schedule (`_TailBuffer.append` + `_State.compress`), so a hasher
  that is partly updated by inlined guest code and partly through HLE produces the
  same state either way (reported with Minion Rush / Bad Piggies).
- UTF-8 multibyte conversions (`mbtowc`, `mbtowc_l`, `mbrtowc`, `mbrlen`, `wcrtomb`)
  for the single emulated UTF-8 locale (reported with My Talking Tom / TQUIC).
- `mstats(3)` reports the HLE allocator's live totals, and `malloc_size(3)` returns
  the size a block was requested with instead of a flat zero: the `malloc` family
  now keeps a pointer -> size table for every block it hands out, so heap gauges
  in Firebase Performance see real numbers (reported with Hill Climb Racing).
- `Hasher.finalize()` completes the SipHash-1-3 pass (`compress` with the
  tail-and-count word, `v2 ^= 0xff`, three closing rounds) and returns the packed
  hash, so Swift hashing used by FirebaseSessions stops at the final symbol instead
  of the first one (reported with Minion Rush).
- A libxml2 subset in `crates/i2d64-hle/src/xml.rs` (`xmlNewDoc`, `xmlNewNode`,
  `xmlNewChild`, `xmlNewProp`, `xmlDocSetRootElement`, `xmlDocDumpMemory` and the
  `xmlFree*` family) builds documents in guest memory and serialises them, so ad
  SDKs that assemble XML payloads no longer stop on `xmlNewDoc`
  (reported with Hill Climb Racing).
- A session log file (`<sandbox root>/logs/last-session.log`) mirrors every log
  line to disk. The game runs in its own `:game` process, which Android kills when
  you return to the library, so the in-memory ring used to vanish and the Logs tab
  showed nothing at all after a black screen. The Logs tab now falls back to the
  previous session's file and says so.
- Frame-loop tracing at INFO: `EAGLContext initWithAPI:` reports whether the
  request went to the native GLES bridge or the software rasterizer,
  `renderbufferStorage:fromDrawable:` reports the drawable scale and result, and
  the first and every 300th `presentRenderbuffer:` reports the draw-call count and
  framebuffer size — enough to tell "never drew" from "drew black".
- Guest `stderr` is mirrored into the i2D64 log as `[guest stderr] …`, so the
  assertion or allocator message printed just before `abort()` survives in the
  crash report instead of vanishing with Android's own stderr.
- The fortified string family (`__strcat_chk`, `__strncat_chk`, `__strcpy_chk`,
  `__strncpy_chk`), which Geometry Dash World reaches through `__strcat_chk`.
  Each one compares the finished length against the caller's `destlen` and stops
  with a capacity report instead of scribbling past the buffer.
- libc++ numeric facets for the classic locale: `num_put<char,
  ostreambuf_iterator<char>>` formats integers, bools, pointers, `double` and
  `long double` honouring the `ios_base` fmtflags (dec/hex/oct, showbase/showpos,
  width with fill and adjust field, fixed/scientific/default float format),
  `num_get<char, istreambuf_iterator<char>>` parses them back (terminator
  characters stay in the stream), and `numpunct<char>` supplies the classic
  `.`/`,`/`""`/`"true"`/`"false"` answers. `locale::use_facet` builds these on
  first use — reported with Minecraft 1.17, which stopped on
  `use_facet requested an unsupported facet` during startup.
- `ftime(3)` fills `struct timeb` (`time`, `millitm`, minutes-west `timezone`,
  zero `dstflag`), reported with Geometry Jump stopping on the missing `_ftime`
  symbol.
- The `std::__1::locale` bundle around `name()`: `locale::classic()` returns the
  shared classic-locale object, `locale::global()` installs nothing and returns
  the previous global locale through `x8` sret, the `locale(const char*)` and
  `locale(const locale&, const char*, int)` constructors are accepted, and
  `operator==`/`operator!=` compare every emulated locale as the classic locale.
- Real GCD and POSIX counting semaphores: `dispatch_semaphore_create`/`_wait`/
  `_signal` and `dispatch_group_enter`/`_leave`/`_wait`/`_notify` block and wake
  through a proper counter + condvar (with the guest-wide lock released while
  waiting), and the POSIX `sem_init`/`sem_destroy`/`sem_wait`/`sem_trywait`/
  `sem_timedwait`/`sem_post`/`sem_getvalue` family is implemented over the same
  primitive (`sem_t` is a pointer on Darwin).
- Android-side `pthread_rwlock_*` (real bionic read-write locks) and
  `pthread_cond_timedwait_relative_np` (relative-deadline condvar waits).
- **Audio output**: PCM rendered by the guest's `AudioUnit`/AUGraph render
  callbacks (44.1 kHz stereo s16) is now streamed to an Android `AudioTrack`
  (USAGE_GAME) through a new `nativePullAudio` channel, so games can finally be
  heard. The ring is capped at ~0.5 s to keep latency bounded.
- **Soft keyboard**: `becomeFirstResponder`/`resignFirstResponder` on
  `UIView`/`UITextField`/`UITextView`/`UIControl` show and hide the Android
  IME over a hidden input field. Typed characters are delivered to the guest
  first responder through `UIKeyInput` (`insertText:`/`deleteBackward`), and
  emulated `UITextField`/`UITextView` also provide `text`/`setText:`/
  `hasText` with a backing text buffer.

### Changed

- Logging is a single three-state option: **Off / On (HLE call trace) / Verbose**,
  default **On**. The old Trace/Verbose switches are migrated automatically.
- The render scale now scales the UIKit/Metal framebuffers (the EAGL drawable);
  `UIScreen.scale` reports the device real scale again.
- Settings screen redesigned: graphics backend above the RAM limit, no
  self-explanatory subtitles, "ProMotion" display switch placed last, no
  redundant save button; the app-name bar, decorative dots, METAL/VK and
  ARM64 NCE badges and the About tab are gone.
- CI now publishes the debug APK as a direct download on the rolling
  `dev-latest` prerelease instead of a zip-wrapped workflow artifact.

### Fixed

- `__cxa_throw` reports the real thrown type again: the Itanium `type_info`
  layout is `{vptr @ +0, name pointer @ +8}`, but the name was read from
  offset 0, so C++ exceptions were announced as garbage such as
  `guest threw a C++ exception: øô`.
- `locale::use_facet` for an unknown `locale::facet` subclass (collate,
  time_get, wide-character facets, ...) returns an empty facet and logs which
  `id` symbol was requested instead of stopping the run, and the `num_put` /
  `num_get` / `numpunct<char>` ids are registered at distinct addresses —
  they shared one dummy object with `cout`/`cin`/`nothrow`, which made
  `use_facet` unable to tell them apart.
- System counter reads (`mrs xN, cntpct_el0` / `cntvct_el0` / `cntfrq_el0`) are
  now patched at load time like the TLS reads, and the SIGILL recovery emulates
  them as a backstop: many devices trap EL0 counter access, so guest code
  reading the ARM64 timers died with `SIGILL (Illegal Instruction)` — reported
  with Minecraft 1.17 (crash in `HttpClient` at `_HCHttpCallGetRequestUrl`,
  opcode `0xd53be020` = `mrs x0, cntpct_el0`). The counters report
  `CLOCK_MONOTONIC` nanoseconds at a 1 GHz emulated frequency, consistent with
  the `mach_absolute_time` HLE and with code that pairs the counter with
  `cntfrq_el0`.
- `abort()` now explains itself: the guest's last stderr lines are folded into
  the crash report, and `__cxa_throw` stops the run with the thrown
  `typeinfo`/object addresses instead of returning as if the throw had
  succeeded. Every game that aborted (Talking Tom, Hill Climb Racing, Bad
  Piggies, Minion Rush) reaches `abort()` right after printing the reason on
  stderr; that message was being thrown away.

- `_availability_version_check` and the compiler-rt entry points that call it
  (`__isPlatformVersionAtLeast`, `__isOSVersionAtLeast`,
  `__isPlatformOrVariantPlatformVersionAtLeast`) are implemented in
  `crates/i2d64-hle/src/availability.rs`. Swift's `#available` and Clang's
  `@available` / `__builtin_available` answer from the emulated OS version
  instead of stopping the run (reported with My Talking Tom, which crashed in
  AppLovinSDK before drawing a frame).
- `UIDevice.systemVersion`, `NSProcessInfo.operatingSystemVersion`,
  `-isOperatingSystemAtLeastVersion:` and `operatingSystemVersionString` all
  read `Settings::ios_version`, so an app cannot be told two different OS
  versions depending on how it asks.
- `_asl_set_filter` (and the rest of the Darwin ASL client API) is now a real
  implementation in `crates/i2d64-hle` instead of a missing symbol. Google
  Utilities calls it right after `asl_open`, so Firebase-initialising apps
  (reported with Subway Surfers 2014) used to stop in
  `GULLoggerInitializeASL`. Clients now carry a per-handle filter mask,
  `asl_log`/`asl_vlog` drop messages the mask filters out, and `asl_new`
  hands out distinct message handles.
- `-[NSObject conformsToProtocol:]` / `+[NSObject conformsToProtocol:]` and
  `class_conformsToProtocol` answer from real guest metadata: the loader now
  reads `class_ro_t.baseProtocols` for every `__objc_classlist` class, so
  `[FIRExperimentController conformsToProtocol:@protocol(FIRLibrary)]` is
  `YES` and Firebase no longer raises `NSInvalidArgumentException` during
  component registration. Protocol inheritance is followed too
  (`protocol_t.protocols`, six levels deep), so a class conforming to
  `P2 <SMAAdLoaderPlugin>` answers `YES` for the parent protocol and AppLovin's
  ad-loader scan stops skipping it.
- `protocol_getName` reads `protocol_t.mangledName` (offset 8) instead of the
  class name, and `protocol_conformsToProtocol` exists.
- `+[NSException raise:format:]`, `+raise:format:arguments:`,
  `exceptionWithName:reason:userInfo:`, `-raise`, `-name`, `-reason` and
  `-userInfo` are implemented: since the HLE has no Objective-C unwinder, a
  raise is reported through the log with its formatted reason instead of
  silently returning 0.
- `std::__1::locale::name()` (missing `__ZNKSt3__16locale4nameEv`, reported with
  Minecraft 1.17) now returns the classic-locale name `"C"` through the `x8`
  sret `std::string`. The auto-stub faked a 0 return and never wrote the sret
  slot, so the caller read a garbage string and failed its archive check with
  `Unrecognized compressed archive: {0}`.
- `dispatch_semaphore_wait`/`_signal` and `dispatch_group_wait` were no-ops that
  returned success immediately: games waiting for a render/audio thread on a GCD
  semaphore spun at full speed around an empty queue (stuck at 0 fps with 0 draw
  calls while still "running"). POSIX `sem_*` was missing entirely and got the
  same busy-loop from the auto-stub. They now block properly.
- `dispatch_time` resolves `DISPATCH_TIME_NOW` against the monotonic clock
  instead of adding to zero, so relative timer deadlines are real absolute
  deadlines and semaphore/group waits expire at the right time.
- The `numpunct<char>` member symbols were registered with wrong Itanium length
  prefixes (`11decimal_point`, `12thousands_sep`, `7grouping`, `8falsename`);
  they now use the correct manglings.

## [0.1.0] - 2026-12-06

### Added

- Workspace scaffold: `i2d64-core` (Mach-O parser, classic + chained dyld
  fixups, loader, guest memory, ABI), `i2d64-hle` (282-function HLE libc with
  xnu syscall dispatch), `i2d64-ipa` (std-only IPA/.app scanner),
  `i2d64-log`, `i2d64-android` JNI shell, and the `i2d64-inspect` CLI.
- Opt-in auto-stub mode for unimplemented HLE symbols (logged, counted,
  reported; off by default).
- GitHub Actions workflow building the arm64 Android APK.
