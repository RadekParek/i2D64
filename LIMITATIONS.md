# Known limitations

This file is referenced by the structured logs (e.g. the auto-stub
report) so humans and AI agents can tell an honest "not yet" apart
from a bug. Everything listed here returns a real error or logs
clearly — nothing silently fakes success (unless the opt-in
`auto_stub` setting is enabled, in which case every fake is logged).

## HLE coverage

- Only `libSystem`'s libc surface is implemented so far
  (`crates/i2d64-hle/src/libc.rs`). Frameworks (Foundation, UIKit,
  CoreGraphics, ...) land per-milestone; until then their symbols
  route to the unimplemented/auto-stub path.
- Darwin ASL (`asl.h`) is implemented as a client/filter model: `asl_open`,
  `asl_new`, `asl_set_filter`, `asl_get_filter`,
  `asl_set_output_file_filter`, `asl_log`, `asl_vlog` and the no-op
  setters. Log records are written to the i2D64 log rather than the host
  syslog, and `asl_send`/`asl_set_query` still return success without
  storing message dictionaries.
- Objective-C protocol conformance is read from guest class metadata
  (`class_ro_t.baseProtocols`, plus inherited protocols from
  `protocol_t.protocols`). Classes created by the HLE layer have no
  metadata to inspect and answer `YES` to `conformsToProtocol:`.
- Availability checks (`_availability_version_check` and the compiler-rt
  builtins around it) answer from the emulated version in
  `Settings::ios_version`; the OS build string stays a fixed placeholder.
- `NSException` cannot unwind: `raise` logs the exception name and
  formatted reason and returns to the caller.
- libxml2 is a builder-only subset (`crates/i2d64-hle/src/xml.rs`). Documents
  created by `xmlNewDoc` are opaque to the guest, parsing entry points
  (`xmlReadMemory`, XPath, `xmlTextReader*`) stay unimplemented.
- `pthread` functions are not yet registered (the pthread module
  lands with threading support). Guest code calling them hits the
  unimplemented path.
- `libxml2` is a builder-only subset (`crates/i2d64-hle/src/xml.rs`):
  `xmlNewDoc`, `xmlNewNode`, `xmlNewChild`, `xmlAddChild`, the property
  setters, the content setters, `xmlNodeDump` and `xmlDocDumpMemory*`.
  Documents the guest builds get serialised back to text; parsing
  (`xmlReadMemory`, XPath, schemas) is not implemented, and `xmlDocDumpMemory`
  always emits UTF-8 regardless of the requested encoding.

## Processes & signals

- Single-process model: `fork` returns ENOSYS, `execve` returns
  ENOEXEC, `wait4` returns ECHILD, `popen` is unimplemented.
- Signals are not delivered asynchronously. `kill`/`raise` to self
  with a guest handler installed log a warning and drop the signal;
  default-action fatal signals terminate the guest with
  `128 + signo` (SIGABRT writes a crash report instead).
- `Settings::ignore_guest_abort` turns `abort()` and a default-action
  SIGABRT into a logged, budgeted no-op (`ABORT_RETURN_LIMIT` per run,
  8 by default) instead of ending the session. The guest resumes in a
  frame that assumed `abort()` never returns, so it can fall over a few
  instructions later; the budget bounds that gamble, it does not remove it.
- Byte-range record locking (`F_GETLK`/`F_SETLK`) returns ENOSYS.
- `sigsuspend` returns EINTR immediately (no signal can wake it).

## Swift

- `libswiftCore` and `libswift_Concurrency` are routed to HLE, so only the
  non-inlinable stdlib entry points can be answered. `Hasher.init()` and
  `Hasher.init(_seed:)` are implemented (`crates/i2d64-hle/src/swift.rs`) and
  write the frozen 72-byte `Hasher` layout that the app's inlined `combine` /
  `finalize` code reads. The execution seed is our own random value (zeros when
  `SWIFT_DETERMINISTIC_HASHING=1`), so hash values are stable within a run but do
  not match Apple's.
- `Hasher.combine(_:)` and `Hasher.finalize()` are implemented too, so a hasher
  can be driven entirely through HLE. Hashes are computed exactly like the
  stdlib (SipHash-1-3 over the tail-and-byte-count word), so they still differ
  from Apple's only through the execution seed.
- `Hasher.finalize()` and `Hasher.combine(_:)` follow the stdlib schedule, but
  `String.append` of more than seven bytes hits the multi-byte `_TailBuffer`
  path, which is not modelled; shorter appends are.
- Any other `$s...` symbol still stops the run as unimplemented.

## C++ runtime

- `__cxa_atexit` is not yet hooked up; static destructors do not
  run at exit. Plain C `atexit` works.

## Environment

- The guest `environ` is seeded from the host process environment
  at startup. The Android shell should narrow this down before
  guest code runs.

## aarch64 test-mode unwind

- In test/desktop mode (`panic_on_stop`), a guest `exit()` or
  unimplemented-symbol stop unwinds through the host-side dispatch
  path. Unwinding through the hand-written assembly trampolines is
  not possible (no CFI), so real guest runs terminate the guest
  process instead (correct on Android, where the guest has its own
  process). Tests that call dispatch host-side are unaffected.
