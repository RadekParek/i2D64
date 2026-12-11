# Round 14: real root-cause fixes for Minecraft + AB SW2, log save, max-verbose logging

## Angry Birds Star Wars 2 - the real ParseError root cause

The round-13 dump decoded perfectly: the ParseError's `input` field pointed at
**uninitialized stack garbage** (`{2, 1, 1, ptr, 10}`), because `substr(pos)` -
the one-argument libc++ string slice - read its **sret return pointer from x2
instead of x8**. On AArch64 Darwin, a `std::string`-returning member passes the
result slot in `x8`; every `s.substr(pos)` call wrote the extracted slice into a
random address and handed the caller back whatever garbage sat in its return
slot. That garbage became the JSON parser's "input" -> "Unexpected EOF on line 3".

Fixed: `substr(pos)` now writes the result to the `x8` sret slot (falling back
to a fresh allocation) exactly like the 2-arg `substr(pos, n)` already did. The
whole search family was re-audited against libc++ semantics (`find(s, pos, n)`
caps the *needle*, npos handling, rfind start-position bound) - all correct.

## Minecraft 1.17.0 - thread identity was fabricated

The abort sits behind MC's worker-thread startup check (`getpid`/`sysctl`
KERN_PROC -> `pthread_getspecific` -> abort, assert id `0x40010004`). Its static
libc pairs `pthread_self()` with `pthread_threadid_np()` everywhere, and we
returned the **same value** for both - on Darwin the kernel tid is never equal
to the `pthread_t`. Fixed properly:

- `pthread_threadid_np` / `__thread_selfid` now mint **stable kernel-style tids**
  per thread (main thread gets Darwin's classic `0x1f03` look-alike), always
  distinct from the `pthread_t` handle and from `mach_thread_np`'s port.
- `pthread_key_create` now **stores the destructor** and runs POSIX TSD
  destructors (up to 4 passes) when a guest worker thread exits.
- **`__cxa_thread_atexit` / `__cxa_thread_atexit_impl` / `__cxa_finalize` are
  implemented** (per-thread C++ `thread_local` destructor registry, run in
  reverse at thread exit). These were completely missing - any game with
  `thread_local` objects had no destructor support at all.
- Both identity-apis tests were updated from the old fabricated behavior to the
  Darwin truth (`tid != pthread_t`, `__thread_selfid == pthread_threadid_np`).

## Verbose logging ON by default - and actually verbose

The "Verbose Logging" toggle is now **on by default** and means maximum detail:

- Maps to log level **trace** (was debug).
- Forces HLE call tracing on with it.
- Every HLE call is logged with **decoded arguments and return value**
  (`memcpy (pc 0x...) x0=0x... x1="SomeString" x2=12 -> 0x...`) - guest C-string
  arguments are shown as text, everything else as hex. Every objc_msgSend, every
  symbol resolution, file I/O, TLS, signals and threads were already logged.
  The crash-report ring stays noise-filtered; the log file gets **everything**.

## Save log to Downloads

New **Save** button on the Logs screen writes the visible log to a timestamped
`.txt` in the shared **Downloads** folder (MediaStore on Android 10+, direct
file below, with the matching legacy storage permission).

## Verified

`cargo test --workspace --offline --all-targets` - **191 tests green**.
