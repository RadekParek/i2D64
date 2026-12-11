# Session Memory — i2D64

## 0. Round-16 vendor tree (CRITICAL — env recycles wipe /home/user/crates)
PR #47 (user's MC fix) added `p256 = { version = "0.13", default-features = false, features = ["ecdsa"] }` to i2d64-hle (foundation.rs `p256::ecdsa::SigningKey`). The offline sandbox cannot reach crates.io, so the full closure was vendored from GitHub tarballs INTO envbuild.sh (shipped with round-16 PR — `bash envbuild.sh` reproduces everything; 42 patch entries). Sources/tags baked into envbuild.sh step 2b + step 5 surgery:
- elliptic-curves@p256/v0.13.2 → p256, primeorder | signatures@ecdsa/v0.16.9 → ecdsa, rfc6979 | traits@elliptic-curve/v0.13.5 → signature (2.1.0) | traits@**commit caac4e1f** → elliptic-curve **0.13.8** (untagged release! 0.13.5 tag too old for ecdsa ^0.13.6) | traits@digest-v0.10.7 → digest 0.10.7, crypto-common 0.1.6 (the elliptic-curve/v0.13.5 tree's digest is 0.11-PRE — wrong line!) | hashes@sha2-v0.10.9 → sha2 | MACs@hmac-v0.12.1 → hmac (rfc6979 needs it) | formats@der/v0.7.9 → der, sec1, base16ct | formats@const-oid/v0.9.6 → const-oid 0.9.6 (der/v0.7.9 tree's const-oid is 0.10-PRE!) | utils@block-buffer-v0.10.4, inout-v0.1.4, zeroize-v1.8.2, cpufeatures-v0.2.9 | typenum@v1.17.0 (paholg) | subtle@2.6.1 (dalek-cryptography, NO v prefix) | rand_core subdir of **rust-random/rand_core** (redirects to rand monorepo!) @v0.6.4 | ff@0.13.0 (**zkcrypto**, no v prefix) | group = **zkcrypto/group commit fe61459** ("Release 0.13.0" — NEVER TAGGED) | generic-array = **fizyk20/generic-array@0.14.4** (novacrazy mirror stale at 0.11) presented as **0.14.7** + hand-added `zeroize` feature/dep + Zeroize impl + build.rs rewrite (relaxed_coherence) | crypto-bigint@v0.5.5.
- Surgery per crate: drop `[target.*]` sections, strip `path = "..."` refs, fix dangling feature refs (weak `dep?/feat` names), sha2 gets cpufeatures as unconditional dep. generic-array manifest hand-written (envbuild step 5).
- Tag-scheme gotchas: hashes/utils = `name-vX.Y.Z`; zkcrypto = bare `0.13.0`; subtle = bare `2.6.1`; p256/der/hmac = `name/vX.Y.Z`. codeload fetch-by-SHA works (`/tar.gz/<sha>`). Parallel `curl -o` to the SAME temp file corrupts — unique names or serial. RustCrypto/zeroize|block-buffer|inout|rand_core|generic-array|crypto-bigint|ff do NOT exist (moved/renamed) — use RustCrypto/utils, rust-random, zkcrypto, fizyk20.
- VERIFIED: `rm -rf /home/user/crates && bash envbuild.sh` → 42 entries, manifests ok → `cargo generate-lockfile --offline` (41 pkgs) → 194 tests green.

## 1. Current State
_What is being worked on right now, what is unfinished, and the immediate next steps._

Round-16 performance overhaul COMPLETE AND GREEN LOCALLY on branch `arena/60ce25c7-i2d64`, work tree dirty (uncommitted). Base `fbb64b0` = origin/main incl. PR #47 (MC fix). 194/194 tests pass (50/121/19/4) from a fully fresh envbuild. NEXT: git add -A -- ':!Cargo.lock' → commit → push → PR (--body-file) → checks → merge → tell user what to expect. Ship contents:
1. **i2d64-log async sink** (lib.rs): `Logger.file` removed; `emit` = format+coalesce+ring+`sink_send` (bounded `sync_channel` 8192, try_send, overflow drops+"N dropped" marker); writer thread `i2d64-log-sink` owns log file + `__android_log_write`/eprintln + SinkMsg::{Line,Reopen,Flush}; `pub fn flush()`; `init` sends Reopen. Rings 1024/256 STAY sync (Save path needs them). NO content elision — maximal verbose logs still required.
2. **env.rs zero-alloc trace**: TRACE_ARGS/TRACE_LINE TLS; dispatch_locked renders args into TLS before call, re-fetches name after via `dyld.entry(index)`, `record_call(line.clone())` only non-noise, `log_dbg!` EVERY call with args+ret; describe_call_args TLS + `[u8;120]` scratch; `i2d64_log::flush()` before `capture_buffers()` in stop_with_report.
3. **objc.rs method cache + zero-alloc stub selector**: `method_cache: HashMap<(GuestUSize,GuestUSize,bool), Option<MethodImp>>` (class_ptr via classes.get(start).map(|c|c.class_ptr), sel via sel_to_addr, is_class_method; cache only both ≠0); `lookup_method` &mut self → cache-first + `lookup_method_uncached` walking `&str` + `cls.superclass.as_deref()` (no per-level String allocs); `method_cache.clear()` at ensure_class/add_instance_method/add_class_method/register_guest_objc_class entry; `stub_selector(env, prefix)` (stack `[u8;128]` copy) replaces `.map(str::to_string)` in s_objc_msgSend + s_objc_msgSendSuper2.
4. **Cargo.toml [profile.release]**: `lto = true` (fat), `codegen-units = 1`, `strip = "debuginfo"` (NOT panic=abort — catch_unwind used).
5. **envbuild.sh**: p256 vendor tree (section 0 above) — SHIPS in the PR (envbuild.sh is tracked).
Fixed during compile: env.rs trace format args order (pc, args, x0) + `&*` derefs for RefCell guards.

## 2. Task
_What the user asked for, in their terms._

Standing: real implementations only, future-proofing, run all games, fast, don't break working things, PR + merge + tell user what to expect.
Round 8/9 acceptance (still active): (a) Minecraft 1.17.0 must run — satisfied by USER's PR #47; do NOT regress. (b) Angry Birds Star Wars 2 must run; (c) broad fixes, no fakes. (b) status unknown after #46.
Round 10 (d) DONE #40; Round 11 (f) DONE #41; Round 13 (g) "Please really fix them already"; (h)-(n) DONE #43; Round 14 (o)-(r) DONE #44; Round 15 (s) DONE #46.
Round 16 (t): "look at my own latest release one, in the latest release i fixed minecraft 1.17.0 but dang the whole emulator is super super very slow, so please upgrade performance, optimize and do everything you can so it will run fastest possible because everything loading etc etc takes too much time, but dont break anything, nothing" — maximize performance (esp. loading times) vs dev-latest (i2d64-debug.apk, run 48846447152); break NOTHING.

## 3. User Constraints & Corrections
- Work fast, optimal; don't break anything working; do not do unnecessary things. When done: make PR, merge, and tell the user what to expect.
- "work faster please" (reiterated); "Continue and work fast".
- "make all the codes optimal and optimized and optimize and upgrade everything but dont break or impact anything".
- Round 16: "upgrade performance, optimize and do everything you can so it will run fastest possible because everything loading etc etc takes too much time, but dont break anything, nothing" — must not regress user's MC 1.17.0 fix (PR #47).
- "implement huge amount of symbols or functions or apis that might be needed in future or in general on your own please" + "implement even things that will be needed in future, and implement all missing things".
- "really implement things that are faked or like that i want to run all games in future" — replace fakes with real ones.
- Round 8: "make changes that could impact it too just make most fixes and really fix those 2 games... implement and fix as most possible" — AB SW2 + MC 1.17.0 are the hard acceptance target.
- Round 10: crash reports must stay debuggable while trimmed.
- Round 11: "If possible check apples official implementatioms, abis, apis, symbols and implement most or all straight to project, and please really work because like both games are still crashing".
- Round 13: "Please really fix them already"; audio must finally be audible; uncapped FPS setting off by default and mutually exclusive with vsync/ProMotion when on; UI must lose AI-slop (dots in texts, useless texts, boxes) and look better; fix delays/lag in games AND APK with async signals + better exception handling; implement AND link libswiftCore; upgrade guest threading with multithreading + more caching.
- Round 14: "Good, but please the games minecraft 1.17.0 and angry birds star wars 2 already please" — fix both target games now, for real.
- Round 14 new: "add option to save log in downloads folder in text file, and make so when verbose logging turned on it will be as verbose and detailed as possible so you can figure every mistake ever from it" — DONE #44. THIS STILL BINDS round 16: optimize logging speed WITHOUT cutting log content.
- Round 14 new: "And make so the verbose logging option will be on by default too" — DONE #44 (keep default ON).
- "fix these errors all of them and for good and even add future proof stuff".
- "many games are stucked in 0fps 0 draw calls with splaschscreen so find some general fixes" (AB Reloaded, FNaF series).
- "add ios apis all the way to ios 26 atleast some minimal ones".
- Graphics (OpenGL ES 2/3, Metal→Vulkan) fully implemented — audit done, satisfied.
- "make so more games advance from the splaschscreen" + "do general upgrades and optimizations etc etc".

## 4. Workspace
- /home/user/i2D64 — repo root; **active branch `arena/60ce25c7-i2d64`** at `fbb64b0` + dirty round-16 edits. Cargo.lock NEVER commit (`git add -A -- ':!Cargo.lock'`). Real history on origin (local was squashed, then reset --hard origin/main).
- envbuild.sh — env rebuild (~25-60s now): toolchain → /home/user/rust-toolchain/prefix/bin (Rust 1.97; `export PATH=...` each bash call) + 41 vendored crates /home/user/crates/*-src + ~/.cargo/config.toml [patch.crates-io] 42 entries. MUST run to completion; reproduces the p256 tree (section 0).
- Cargo.toml (workspace root) — [profile.release] lto=true, codegen-units=1, strip=debuginfo, opt-level=3, panic stays unwind.
- crates/i2d64-log/src/lib.rs — async sink (see Current State item 1).
- crates/i2d64-core/src/env.rs — TLS trace (item 2). `current_dispatch_symbol(&self) -> Option<&str>` :1122; dyld.entry :82 = Vec index.
- crates/i2d64-hle/src/objc.rs — ObjCState :97 + method_cache; lookup_method &mut self + lookup_method_uncached; stub_selector helper before s_objc_msgSend; mutation sites clear cache.
- crates/i2d64-hle/src/foundation.rs — `p256::ecdsa::SigningKey` (the p256 consumer).
- crates/i2d64-hle/src/{libc,dispatch_pthread,pthread_native,swift,metal_vk,crypto}.rs; crates/i2d64-android/src/{lib,settings}.rs (apply_logger :57 verbose→Level::Debug; Save = recent_lines(2048)+recent_calls+read_session_log_file :1632; settings defaults :247 log_level "info", trace_hle_calls TRUE, verbose_log false).
- .github/workflows/ci.yml — `cargo build --release --target aarch64-linux-android -p i2d64-android` → jniLibs → `gradlew assembleRelease` → apksigner → `i2d64-debug.apk`.
- /home/user/i2D64/.arena/SESSION_MEMORY.md — this file (untracked; env recycles wipe it — RE-CREATE from context if missing!).

## 5. Actions Taken
_(PR history: #28→#29→#31 `4f4d4fa8`→#32→#33 `f4fb47cb`→#34→#35→#36→#37→#38→#39 `655e0f8`→#40 `d58bf40`→#41 `1e259ef`→#42 `d230325`→#43 `54158a6`→#44 `e1fe5d1`→#46 `cb6019e` ALL MERGED; #47 = USER's MC fix, merged.)_
207-214) Round-15 ship + #46 merged; round-16 start: gh release view dev-latest (run 48846447152, asset i2d64-debug.apk); git fetch; git reset --hard origin/main → fbb64b0.
215-216) Perf audits: cost chain = per-HLE-call String clones/format!/Vec + __android_log_write + file write + per-level objc lookups.
217-220) Edits: i2d64-log async sink; env.rs TLS trace + flush; objc.rs method_cache field + stub_selector; Cargo.toml profile.
221) `cargo check` clean EXCEPT env.rs RefCell format args → fixed (order pc, args, x0 + `&*` derefs).
222) Env recycled mid-session → envbuild.sh rerun → discovered p256 dep from #47 unvendored → full vendor-tree hunt (section 0): monorepo tarballs, untagged release commits (group fe61459, elliptic-curve caac4e1f), fizyk20 generic-array + zeroize graft, sha2 cpufeatures. 25 crates added.
223) Assembly + surgery (drop target sections, strip path refs, feature cleanup, generic-array manifest rewrite, sha2 dep add) → lockfile 40→41 pkgs → cargo test 194 GREEN.
224) envbuild.sh updated (fetchsub/fetchsubsha/fetchsha helpers + 25 fetches + step-5 surgery) → FULL FRESH REBUILD VERIFIED: `rm -rf /home/user/crates && bash envbuild.sh` → 42 entries, manifests ok → 194 GREEN again.

## 6. External Sources
- **Fetch pattern for big upstream files**: `curl -sL -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/llvm/llvm-project/contents/<path>?ref=main" -o /tmp/<name>`.
- **Darwin ARM64 variadic ABI**: variadic tail = everything on the stack (CC_AArch64_DarwinPCS_VarArg); named args x0-x7/v0-v7; `VariadicArgs` linear model correct.
- **libc++ string layout** (libcxx/include/string :794-880): Darwin alt layout LE: long = {data@0, size@8, cap:63@16 raw + is_long=bit63}; short = data[0..22], size:7 = byte23 bits0-6, is_long=bit7. Byte-exact.
- apple-oss-distributions/libpthread: `pthread_get_stackaddr_np`=stack TOP; TSD keys 0/1/2 reserved, key_create scans 256..768; `pthread_threadid_np` writes kernel tid (≠ pthread_t).
- libc++ `__thread_struct` API: `__thread_local_data()`→`__thread_struct*&`; dtor list runs **reverse**; `__push_back` = `_ZNSt3__115__thread_struct9__push_backEPFvPvES1_`.
- Round-13 iOS 17.0 identity values (Darwin 23.0.0, xnu-10002.1.13~5, osversion 21A329 etc.) in libc.rs.
- RustCrypto crate↔repo map + tag schemes: see section 0 (vendor tree).

## 7. Errors & Dead Ends
- **RefCell guards don't impl Display** — `args.borrow()` / `line` need `&*` deref as format args. FIXED in round-16 env.rs.
- **Arc<str> interning REJECTED** — types cross into metal_vk.rs:5255 + foundation.rs:1586/1612 (Rc not Send). Keep String clones in resolve_receiver_class/sel_name.
- **"push_ring is a no-op" theory DEAD** — function correct. Verify bodies with `grep -A`.
- **No CPU interpreter exists** — guest ARM64 runs NATIVELY (patcher.rs Syscall/TlsRead/CounterRead). No interpreter-dispatch optimizations; perf = HLE dispatch + logging pipeline + load-time fixups.
- `git merge origin/main` on squashed snapshot fails "unrelated histories" → `git reset --hard origin/main`.
- "Variadic FP args in v0-v7" DEAD — Darwin variadic tail all-stack.
- "sprintf %g bug = confirmed root cause" DOWNGRADED — if AB still shows ParseError: raw sp[0..32]+all-regs dump at sprintf/vsnprintf entry FIRST.
- "Our std::string layout is wrong" DEAD — byte-exact.
- "{2,1,1,ptr,10} is pure sret garbage" SUPERSEDED — real binary object.
- apple-oss-distributions/llvm-project 404 — use llvm/llvm-project + Accept: application/vnd.github.raw.
- **crates.io unreachable in sandbox** (static.crates.io not allowlisted) — vendoring via github/codeload ONLY (section 0). CI is online so it fetches normally.
- **RustCrypto/{zeroize,block-buffer,inout,rand_core,generic-array,crypto-bigint,ff} don't exist** — moved: utils monorepo, rust-random/rand_core→rand monorepo redirect, zkcrypto/{ff,group}, fizyk20/generic-array. tags often untagged releases in git history (`git log -S'"0.13.0"' -- Cargo.toml`) — codeload fetch-by-SHA then.
- Env recycles wipe untracked: Cargo.lock, /tmp, ~/.cargo/registry, /home/user/crates, /home/user/rust-toolchain, AND .arena/SESSION_MEMORY.md. Recovery: `bash envbuild.sh` to completion, `cargo generate-lockfile --offline`; RE-CREATE this file from conversation context if missing.
- `__thread_local_data`/handlers take thread handle from `env` (`pthread_handle(env)`), NOT regs. `Region` has base/size/prot/label + end()/contains()/describe() — NO start(). No ENV_TLS — pass `env: &mut Environment`.
- HashMap iter filter: `|(&(thread, key), &val)|`; `*val` on `&&u64` is E0277.
- **Piped cargo commands mask failures** — `cmd > /tmp/x.log 2>&1; echo "EXIT=$?"`. register() is a tuple-array literal :5340-5710.
- "Custom-stack worker TLS collision" DEAD (run_worker sets pthread_ptr env.rs:294). Page-size-4KB theory DEAD (all 16384). CCCrypt/stdio/rand/zlib correct — leave alone.
- `attr_get_u64!` getters out-pointer style (`regs.x[1]`, ret 0). `memory.is_mapped(base, size)` u64 size. `log_once!` dedups per call site. No const HashSet statics → OnceLock<Mutex<..>>.
- `gh pr create --body` mangles backticks — ALWAYS `--body-file`. `log_error!` no module arg. Test helpers: `Environment::new(Settings::default())` + `env.ensure_host_pool(0x6000_0000)`, `Regs::new()`, `guest_malloc(..).to_bits()`, named `mod *_tests`.
- **Do NOT use `panic="abort"` in release profile** — catch_unwind/resume_unwind in env.rs dispatcher.
- Background `&` fetches writing the same temp file corrupt output (all write try.tgz) — unique names or serial.

## 8. Key Results
- **Ship procedure**: `export PATH=/home/user/rust-toolchain/prefix/bin:$PATH`; `cargo test --workspace --offline --all-targets`; `git add -A -- ':!Cargo.lock'`; commit; push; `gh pr create --body-file`; `gh pr checks N --watch`; `gh pr merge N --merge`. 194 tests green (50/121/19/4).
- **msgSend method cache**: key `(class_ptr, sel_addr, is_class_method)` → `Option<MethodImp>` (Copy); `lookup_method(&mut self)` cache-first + `lookup_method_uncached`; `method_cache.clear()` at ensure_class/add_instance_method/add_class_method/register_guest_objc_class.
- **Per-HLE-call cost after round 16**: ~2-3 small allocs per objc_msgSend (sel_name+resolve clones) + Mutex rings + map hashes; NO format!/Vec/String-clone/Android-log/file-write in the dispatch path.
- **Log Save path**: recent_lines(2048)+recent_calls+read_session_log_file(2048) (i2d64-android :1632) — ring stays sync; log file written by sink thread; `i2d64_log::flush()` before crash-buffer capture.
- **#47 (user's MC fix, do not regress)**: kqueue.rs + libcpp_future.rs new; dispatch_pthread/foundation/libc/thread heavy changes.
- **AB follow-up (pending, only if AB still broken)**: raw sp[0..32] + full-register dump at sprintf/vsnprintf entry first. AB ParseError layout: `{vtable@0, string msg@8 (57B "Parsing JSON failed!\nReason: {0}\nInput: \"{2}\" on line {1}"), i64 line@32=3, char* input@40, char[16] reason@48="Unexpected EOF"}`; input@40 256B = binary object `{2,1,1,ptr,10,0,0,1,1,0,0,0,8,` + live heap ptrs. Formatter: `findEcm('}')`×3 + memcpy subs + `sprintf "%g"` for {1}.
- **AB cipher SOLVED**: AES-256-CBC, key ASCII `B0pm3TAlzkN9ghzoe2NizEllPdN0hQni` (hex `4230706d3354416c7a6b4e3967687a6f65324e697a456c6c50644e3068516e69`), IV=0, PKCS7 (288B→281B); plaintext = custom container, UTF-16LE "config.json" @0xe8. Verify: `openssl enc -aes-256-cbc -d -K <keyhex> -iv 00000000000000000000000000000000 -nopad`.
- **MC crash signature (round-14 build)**: SIGABRT at 0x7c85cbe1f0 outside all images, digit-run garbage x4-x6; crash reports include image map for such PCs.
- **pthread facts**: `pthread_handle` fallback = MAIN_PTHREAD 0x7000_0001; NEXT_TID from 0x7000_0002; thread_kernel_tid map (main 0x1f03, workers 0x2a03+n*0x1000); TSD keys 256..768, TLS map `((thread,key)→u64)`, key 0 accepted; worker destructors run at exit.
- **Identity (libc.rs)**: Darwin release = ios_major+6; kern.version "…xnu-10002.1.13~5/RELEASE_ARM64_T8130"; osversion (17,0)→"21A329", (17,_)→"21B83", (16,_)→"20B82"; hw.machine/model = model/board id.
- **libswiftCore**: heap object {metadata@0, strong u32@8, unowned u32@12}; `swift_allocError` → x0=box, x1=box+16; metadata dummies 0x1300_0000_0000+n*0x1000. **Async signals**: ≤4/dispatch safe point via `call_guest_function`. **Uncapped FPS**: `Settings::uncapped_fps` (default false) | `LIVE_UNCAPPED_FPS`. **Java audio**: bgmPlayer loop + sfxPlayers cap 8, AudioTrack LOW_LATENCY.
- **Apple PRNG truth**: rand/srand/rand_r = MINSTD do_rand (s=0→123459876); srand(1)→[16807,282475249,1622650073,984943658,1144108930,470211272]. **kinfo_proc LP64 648B**: p_flag@32=4, p_stat@36=2, p_pid@40=1000, p_comm@243=basename; ruid/rgid/cr_uid=501, e_ppid@560=1, e_pgid@564=1000, e_tdev/e_tpgid=0xFFFFFFFF, e_login@616="mobile".
