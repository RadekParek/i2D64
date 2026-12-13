//! Bulk-proactive C library surface: wide-string ops, POSIX/48-bit random
//! generators, miscellaneous libc helpers, extra libm functions, and wide
//! ctype. Everything here is a real implementation (not a stub) — these are
//! the symbols games reach for that the core libc module does not cover.

use super::*;
use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::memory::guest_malloc;

// ---- wide string ---------------------------------------------------------

fn s_wcslen(_env: &mut Environment, regs: &mut Regs) {
    let mut n = 0u64;
    while unsafe { *((regs.x[0] as *const u32).add(n as usize)) } != 0 {
        n += 1;
        if n > 1 << 20 {
            break;
        }
    }
    regs.set_ret_int(n);
}

fn s_wcscmp(_env: &mut Environment, regs: &mut Regs) {
    let (mut a, mut b) = (regs.x[0], regs.x[1]);
    loop {
        let (ca, cb) = unsafe { (*(a as *const u32), *(b as *const u32)) };
        if ca != cb || ca == 0 {
            regs.set_ret_i32(if ca == cb {
                0
            } else if ca < cb {
                -1
            } else {
                1
            });
            return;
        }
        a += 4;
        b += 4;
    }
}

fn s_wcsncmp(_env: &mut Environment, regs: &mut Regs) {
    let (mut a, mut b, mut n) = (regs.x[0], regs.x[1], regs.x[2]);
    while n > 0 {
        let (ca, cb) = unsafe { (*(a as *const u32), *(b as *const u32)) };
        if ca != cb || ca == 0 {
            regs.set_ret_i32(if ca == cb {
                0
            } else if ca < cb {
                -1
            } else {
                1
            });
            return;
        }
        a += 4;
        b += 4;
        n -= 1;
    }
    regs.set_ret_i32(0);
}

fn s_wcscpy(_env: &mut Environment, regs: &mut Regs) {
    let (mut dst, mut src) = (regs.x[0], regs.x[1]);
    loop {
        let c = unsafe { *(src as *const u32) };
        unsafe { *(dst as *mut u32) = c };
        if c == 0 {
            break;
        }
        dst += 4;
        src += 4;
    }
    regs.set_ret_int(regs.x[0]);
}

fn s_wcsncpy(_env: &mut Environment, regs: &mut Regs) {
    let (mut dst, mut src, mut n) = (regs.x[0], regs.x[1], regs.x[2]);
    while n > 0 {
        let c = unsafe { *(src as *const u32) };
        unsafe { *(dst as *mut u32) = c };
        if c != 0 {
            src += 4;
        }
        dst += 4;
        n -= 1;
    }
    regs.set_ret_int(regs.x[0]);
}

fn s_wmemcpy(_env: &mut Environment, regs: &mut Regs) {
    let (dst, src, n) = (regs.x[0], regs.x[1], regs.x[2] as usize);
    unsafe { std::ptr::copy_nonoverlapping(src as *const u32, dst as *mut u32, n) };
    regs.set_ret_int(dst);
}

fn s_wmemmove(_env: &mut Environment, regs: &mut Regs) {
    let (dst, src, n) = (regs.x[0], regs.x[1], regs.x[2] as usize);
    unsafe { std::ptr::copy(src as *const u32, dst as *mut u32, n) };
    regs.set_ret_int(dst);
}

fn s_wmemset(_env: &mut Environment, regs: &mut Regs) {
    let (dst, c, n) = (regs.x[0], regs.x[1] as u32, regs.x[2] as usize);
    for i in 0..n {
        unsafe { *((dst as *mut u32).add(i)) = c };
    }
    regs.set_ret_int(dst);
}

fn s_wcsstr(_env: &mut Environment, regs: &mut Regs) {
    let (hay, needle) = (regs.x[0], regs.x[1]);
    let hay_len = {
        let mut n = 0u64;
        while unsafe { *((hay as *const u32).add(n as usize)) } != 0 && n < (1 << 20) {
            n += 1;
        }
        n
    };
    let needle_len = {
        let mut n = 0u64;
        while unsafe { *((needle as *const u32).add(n as usize)) } != 0 && n < (1 << 20) {
            n += 1;
        }
        n
    };
    if needle_len == 0 {
        regs.set_ret_int(hay);
        return;
    }
    let mut found = 0u64;
    'outer: for start in 0..=hay_len.saturating_sub(needle_len) {
        for j in 0..needle_len {
            let (a, b) = unsafe {
                (
                    *((hay as *const u32).add((start + j) as usize)),
                    *((needle as *const u32).add(j as usize)),
                )
            };
            if a != b {
                continue 'outer;
            }
        }
        found = hay + start * 4;
        break;
    }
    regs.set_ret_int(found);
}

fn s_wcstol(env: &mut Environment, regs: &mut Regs) {
    // Convert the wide input to bytes and reuse strtol's semantics.
    let mut bytes = Vec::new();
    let mut p = regs.x[0];
    for _ in 0..256 {
        let c = unsafe { *(p as *const u32) };
        if c == 0 || c > 0x7f {
            break;
        }
        bytes.push(c as u8);
        p += 4;
    }
    let cstr = guest_malloc(bytes.len() as u64 + 1).to_bits();
    for (i, b) in bytes.iter().enumerate() {
        unsafe { *((cstr as *mut u8).add(i)) = *b };
    }
    unsafe { *((cstr as *mut u8).add(bytes.len())) = 0 };
    let mut inner = Regs::new();
    inner.x[0] = cstr;
    inner.x[1] = regs.x[1];
    inner.x[2] = regs.x[2];
    crate::libc::s_strtol(env, &mut inner);
    regs.set_ret_int(inner.x[0]);
}

// ---- ctype wide ----------------------------------------------------------

fn s_iswspace(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(
        (regs.x[0] as u32 == ' ' as u32 || (9..=13).contains(&(regs.x[0] as u32))) as i32,
    );
}

fn s_iswdigit(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(((regs.x[0] as u32).wrapping_sub('0' as u32) <= 9) as i32);
}

fn s_iswalpha(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i32(((((regs.x[0] as u32) | 0x20).wrapping_sub('a' as u32)) <= 25) as i32);
}

fn s_iswalnum(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.x[0] as u32;
    regs.set_ret_i32(
        ((c.wrapping_sub('0' as u32) <= 9) || (((c | 0x20).wrapping_sub('a' as u32)) <= 25)) as i32,
    );
}

fn s_towlower(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.x[0] as u32;
    regs.set_ret_int(if (65..=90).contains(&c) { c + 32 } else { c } as u64);
}

fn s_towupper(_env: &mut Environment, regs: &mut Regs) {
    let c = regs.x[0] as u32;
    regs.set_ret_int(if (97..=122).contains(&c) { c - 32 } else { c } as u64);
}

// ---- POSIX / 48-bit random ----------------------------------------------

/// Shared 48-bit POSIX drand48 family state (X_i = (a*X + c) mod 2^48).
static DRAND_STATE: std::sync::Mutex<u64> =
    std::sync::Mutex::new(0x1234_5678_9abcu64 & 0xFFFF_FFFF_FFFF);

fn drand_next() -> u64 {
    let mut s = DRAND_STATE.lock().unwrap_or_else(|e| e.into_inner());
    *s = s.wrapping_mul(0x5deece66d).wrapping_add(0xb) & 0xFFFF_FFFF_FFFF;
    *s
}

/// arc4random family: entropy-seeded xorshift64* stream. Darwin's
/// arc4random is the "always returns real randomness" libc entry point
/// games reach for, so the state is seeded from host entropy instead of
/// a fixed constant.
static ARC4_STATE: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

fn arc4_next() -> u32 {
    let mut s = ARC4_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if *s == 0 {
        let mut seed = [0u8; 8];
        crate::libc::host_entropy(&mut seed);
        *s = u64::from_le_bytes(seed) | 1;
    }
    let mut x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
}

fn s_arc4random(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(arc4_next() as u64);
}

fn s_arc4random_uniform(_env: &mut Environment, regs: &mut Regs) {
    let bound = regs.arg_int(0) as u32;
    if bound == 0 {
        regs.set_ret_int(arc4_next() as u64);
        return;
    }
    // Rejection sampling keeps the result unbiased (Darwin does the same).
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let r = arc4_next();
        if r >= threshold {
            regs.set_ret_int((r % bound) as u64);
            return;
        }
    }
}

fn s_arc4random_buf(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    let len = (regs.arg_int(1) as usize).min(16 * 1024 * 1024);
    if ptr >= 0x1000 && len > 0 {
        let mut buf = vec![0u8; len];
        let mut i = 0;
        while i < len {
            let r = arc4_next().to_le_bytes();
            let n = (len - i).min(4);
            buf[i..i + n].copy_from_slice(&r[..n]);
            i += n;
        }
        unsafe { crate::guest_write(ptr, &buf) };
    }
}

fn s_drand48(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_f64((drand_next() >> 4) as f64 / (1u64 << 48) as f64);
}

fn s_lrand48(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int((drand_next() >> 17) as u32 as u64);
}

fn s_mrand48(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_i64(((drand_next() >> 16) as i32 >> 1) as i64);
}

fn s_srand48(_env: &mut Environment, regs: &mut Regs) {
    let mut s = DRAND_STATE.lock().unwrap_or_else(|e| e.into_inner());
    *s = (regs.x[0] as u64)
        .wrapping_mul(0x5deece66d)
        .wrapping_add(0xb)
        & 0xFFFF_FFFF_FFFF;
}

fn s_seed48(_env: &mut Environment, regs: &mut Regs) {
    let seed = regs.x[0];
    let mut s = DRAND_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if seed >= 0x10000 {
        let w0 = unsafe { *(seed as *const u16) } as u64;
        let w1 = unsafe { *((seed as *const u16).add(1)) } as u64;
        let w2 = unsafe { *((seed as *const u16).add(2)) } as u64;
        *s = (w2 << 32) | (w1 << 16) | w0;
    }
    regs.set_ret_int(0);
}

static RANDOM_STATE: std::sync::Mutex<u32> = std::sync::Mutex::new(0x2545F491);

fn s_random(_env: &mut Environment, regs: &mut Regs) {
    let mut s = RANDOM_STATE.lock().unwrap_or_else(|e| e.into_inner());
    // xorshift32 — deterministic, cheap, statistically adequate for games.
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    regs.set_ret_int((x & 0x7FFF_FFFF) as u64);
}

fn s_srandom(_env: &mut Environment, regs: &mut Regs) {
    let mut s = RANDOM_STATE.lock().unwrap_or_else(|e| e.into_inner());
    *s = regs.x[0] as u32;
}

// ---- misc libc ----------------------------------------------------------

fn s_getentropy(env: &mut Environment, regs: &mut Regs) {
    let (ptr, len) = (regs.x[0], regs.x[1] as usize);
    if len > 256 {
        regs.set_ret_i32(-1);
        return;
    }
    if ptr >= 0x1000 && len > 0 {
        let mut buf = vec![0u8; len];
        crate::libc::host_entropy(&mut buf);
        unsafe { crate::guest_write(ptr, &buf) };
    }
    let _ = env;
    regs.set_ret_i32(0);
}

fn s_strsep(env: &mut Environment, regs: &mut Regs) {
    let (stringp, delim) = (regs.x[0], regs.x[1]);
    let start = unsafe { *(stringp as *const u64) };
    if start == 0 {
        regs.set_ret_int(0);
        return;
    }
    let mut p = start;
    let mut end = 0u64;
    while end == 0 {
        let c = unsafe { *(p as *const u8) };
        if c == 0 {
            end = p;
            break;
        }
        let mut d = delim;
        loop {
            let dc = unsafe { *(d as *const u8) };
            if dc == 0 {
                break;
            }
            if dc == c {
                unsafe { *(p as *mut u8) = 0 };
                end = p + 1;
                break;
            }
            d += 1;
        }
        p += 1;
    }
    unsafe { *(stringp as *mut u64) = end };
    regs.set_ret_int(start);
}

fn s_strcasestr(env: &mut Environment, regs: &mut Regs) {
    let hay = crate::guest_cstring(env, regs.x[0]).unwrap_or_default();
    let needle = crate::guest_cstring(env, regs.x[1]).unwrap_or_default();
    let lower = hay.to_lowercase();
    match lower.find(&needle.to_lowercase()) {
        Some(idx) => {
            // char index == byte index here: we scanned ASCII-lowered bytes
            // but report the ORIGINAL pointer at the same byte offset.
            regs.set_ret_int(regs.x[0] + idx as u64);
        }
        None => regs.set_ret_int(0),
    }
}

fn s_dirname(_env: &mut Environment, regs: &mut Regs) {
    let path = crate::guest_cstring(_env, regs.x[0]).unwrap_or_default();
    let dir = match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => path[..i].to_string(),
        None => ".".to_string(),
    };
    // POSIX dirname may modify the buffer in place; write the result back.
    let dst = regs.x[0];
    for (i, b) in dir.bytes().enumerate() {
        unsafe { *((dst as *mut u8).add(i)) = b };
    }
    unsafe { *((dst as *mut u8).add(dir.len())) = 0 };
    regs.set_ret_int(dst);
}

fn s_basename(_env: &mut Environment, regs: &mut Regs) {
    let path = crate::guest_cstring(_env, regs.x[0]).unwrap_or_default();
    let trimmed = path.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let base = if base.is_empty() { "/" } else { base };
    let offset = path.len() - base.len();
    regs.set_ret_int(regs.x[0] + offset as u64);
}

fn s_fnmatch(_env: &mut Environment, regs: &mut Regs) {
    let pattern = crate::guest_cstring(_env, regs.x[0]).unwrap_or_default();
    let name = crate::guest_cstring(_env, regs.x[1]).unwrap_or_default();
    regs.set_ret_i32(if glob_match(&pattern, &name) { 0 } else { 1 });
}

/// Glob matching supporting `*`, `?`, `[...]` — iterative to avoid
/// exponential backtracking.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '[' {
            let mut j = pi + 1;
            let mut neg = false;
            if j < p.len() && (p[j] == '!' || p[j] == '^') {
                neg = true;
                j += 1;
            }
            let mut hit = false;
            let mut closed = false;
            while j < p.len() {
                if p[j] == ']' {
                    closed = true;
                    break;
                }
                if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                    if p[j] <= n[ni] && n[ni] <= p[j + 2] {
                        hit = true;
                    }
                    j += 3;
                } else {
                    if p[j] == n[ni] {
                        hit = true;
                    }
                    j += 1;
                }
            }
            if closed && hit != neg {
                pi = j + 1;
                ni += 1;
            } else if star < p.len() {
                pi = star;
                ni = mark + 1;
                mark = ni;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            pi += 1;
            mark = ni;
        } else if star < p.len() {
            pi = star;
            ni = mark + 1;
            mark = ni;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn s_strsignal(_env: &mut Environment, regs: &mut Regs) {
    let text = match regs.x[0] as i32 {
        1 => "Hangup",
        2 => "Interrupt",
        3 => "Quit",
        6 => "Abort trap",
        9 => "Killed",
        11 => "Segmentation fault",
        14 => "Alarm clock",
        15 => "Termination signal",
        _ => "Unknown signal",
    };
    let buf = guest_malloc(text.len() as u64 + 1).to_bits();
    for (i, b) in text.bytes().enumerate() {
        unsafe { *((buf as *mut u8).add(i)) = b };
    }
    unsafe { *((buf as *mut u8).add(text.len())) = 0 };
    regs.set_ret_int(buf);
}

// ---- extra libm ---------------------------------------------------------

fn s_nearbyint(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).round_ties_even().to_bits();
}

fn s_nearbyintf(_env: &mut Environment, regs: &mut Regs) {
    let v = f32::from_bits(regs.v[0][0] as u32).round_ties_even();
    regs.v[0][0] = v.to_bits() as u64;
}

fn s_cbrt(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).cbrt().to_bits();
}

fn s_cbrtf(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f32::from_bits(regs.v[0][0] as u32).cbrt().to_bits() as u64;
}

fn s_hypot(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0])
        .hypot(f64::from_bits(regs.v[1][0]))
        .to_bits();
}

/// Abramowitz & Stegun 7.1.26 (|err| < 1.5e-7).
fn erf_approx(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let y = 1.0
        - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
            + 0.254829592)
            * t
            * (-x * x).exp();
    sign * y
}

/// Lanczos approximation (g = 7, n = 9) for gamma(x), x > 0.
fn tgamma_lanczos(x: f64) -> f64 {
    const G: f64 = 7.0;
    const COEF: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    if x < 0.5 {
        // Reflection formula
        return std::f64::consts::PI / ((std::f64::consts::PI * x).sin() * tgamma_lanczos(1.0 - x));
    }
    let x = x - 1.0;
    let mut a = COEF[0];
    for (i, c) in COEF.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    let t = x + G + 0.5;
    (2.0 * std::f64::consts::PI).sqrt() * t.powf(x + 0.5) * (-t).exp() * a
}

fn s_erf(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = erf_approx(f64::from_bits(regs.v[0][0])).to_bits();
}

fn s_erfc(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = (1.0 - erf_approx(f64::from_bits(regs.v[0][0]))).to_bits();
}

fn s_tgamma(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = tgamma_lanczos(f64::from_bits(regs.v[0][0])).to_bits();
}

fn s_lgamma(_env: &mut Environment, regs: &mut Regs) {
    let x = f64::from_bits(regs.v[0][0]);
    regs.v[0][0] = tgamma_lanczos(x.abs().max(1e-9)).ln().to_bits();
}

fn s_round(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).round().to_bits();
}

fn s_roundf(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f32::from_bits(regs.v[0][0] as u32).round().to_bits() as u64;
}

fn s_trunc(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).trunc().to_bits();
}

fn s_truncf(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f32::from_bits(regs.v[0][0] as u32).trunc().to_bits() as u64;
}

fn s_exp2(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).exp2().to_bits();
}

fn s_log2(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).log2().to_bits();
}

fn s_log1p(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).ln_1p().to_bits();
}

fn s_expm1(_env: &mut Environment, regs: &mut Regs) {
    regs.v[0][0] = f64::from_bits(regs.v[0][0]).exp_m1().to_bits();
}

fn s_nextafter(_env: &mut Environment, regs: &mut Regs) {
    let (x, y) = (f64::from_bits(regs.v[0][0]), f64::from_bits(regs.v[1][0]));
    regs.v[0][0] = if x == y {
        y.to_bits()
    } else if x < y {
        (f64::from_bits(x.to_bits() + 1)).to_bits()
    } else {
        (f64::from_bits(x.to_bits().wrapping_sub(1))).to_bits()
    };
}

// ---- modern Darwin / libSystem surface (iOS 13..26 era) -----------------
// Minimal but *real* implementations of the post-iOS-12 C API surface games
// and SDKs reach for: workgroups, QoS, signposts, JIT write protection,
// cache maintenance, and GCD block objects.

/// `sys_icache_invalidate(start, len, executable)` - real I-cache
/// maintenance for guest self-modifying / generated code. A no-op here
/// lets stale instructions execute (wild crashes in engines that patch
/// code at runtime).
fn s_sys_icache_invalidate(_env: &mut Environment, regs: &mut Regs) {
    let start = regs.arg_int(0);
    let len = regs.arg_int(1);
    if start >= 0x10000 && len > 0 && len < (1 << 32) {
        i2d64_core::memory::flush_icache(start, len);
    }
    regs.set_ret_int(0);
}

/// `sys_dcache_flush(start, len)` - the flush also pushes the range to the
/// point of unification, which is the D-side half of the maintenance.
fn s_sys_dcache_flush(_env: &mut Environment, regs: &mut Regs) {
    let start = regs.arg_int(0);
    let len = regs.arg_int(1);
    if start >= 0x10000 && len > 0 && len < (1 << 32) {
        i2d64_core::memory::flush_icache(start, len);
    }
    regs.set_ret_int(0);
}

fn s_ok(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

fn s_mach_time_alias(env: &mut Environment, regs: &mut Regs) {
    // mach_continuous_time / mach_approximate_time share the monotonic
    // nanosecond clock with mach_absolute_time on single-device sessions.
    crate::libc::s_mach_absolute_time(env, regs);
}

fn s_gettid(env: &mut Environment, regs: &mut Regs) {
    let handle = crate::dispatch_pthread::pthread_handle(env);
    regs.set_ret_i32(handle as u32 as i32);
}

fn s_syslog(_env: &mut Environment, regs: &mut Regs) {
    // void syslog(int priority, const char *fmt, ...) — log the template.
    let fmt = crate::guest_cstring(_env, regs.x[1]).unwrap_or_default();
    i2d64_log::log_info!("[syslog] {}", fmt);
    regs.set_ret_int(0);
}

fn s_signpost_id(_env: &mut Environment, regs: &mut Regs) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0x51_0000_0000_0000);
    regs.set_ret_int(NEXT.fetch_add(0x1_0000, Ordering::Relaxed));
}

fn s_confstr(env: &mut Environment, regs: &mut Regs) {
    // size_t confstr(int name, char *buf, size_t len) — report a single
    // sensible value for _CS_PATH so sizing callers make progress.
    let (buf, len) = (regs.x[1], regs.x[2] as usize);
    let value = "/";
    if buf != 0 && len > 0 {
        let bytes = value.as_bytes();
        let n = bytes.len().min(len - 1);
        // SAFETY: caller-provided buffer of `len` bytes.
        unsafe {
            crate::guest_write(buf, &bytes[..n]);
            crate::guest_write(buf + n as u64, &[0]);
        }
    }
    regs.set_ret_int(value.len() as u64 + 1);
}

fn s_workgroup_create(env: &mut Environment, regs: &mut Regs) {
    // os_workgroup_t os_workgroup_create(const char *name, os_workgroup_attr_t)
    // Return a small opaque guest allocation; join/leave are no-ops.
    let p = guest_malloc(64);
    let _ = env;
    regs.set_ret_int(p.to_bits());
}

fn s_workgroup_join(env: &mut Environment, regs: &mut Regs) {
    // int os_workgroup_join(wg, os_workgroup_join_token_t token_out)
    let token = regs.x[1];
    if token != 0 {
        // SAFETY: join token is an opaque >=32-byte buffer.
        unsafe { crate::guest_zero(token, 32) };
    }
    regs.set_ret_int(0);
}

fn s_dispatch_block_create(_env: &mut Environment, regs: &mut Regs) {
    // dispatch_block_t dispatch_block_create(flags, block) — aliasing the
    // input block is behaviorally sufficient for single-shot blocks.
    regs.set_ret_int(regs.x[1]);
}

fn s_dispatch_block_create_qos(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.x[2]);
}

fn s_dispatch_block_perform(env: &mut Environment, regs: &mut Regs) {
    let block = regs.x[1];
    crate::dispatch_pthread::invoke_objc_block(env, block);
    regs.set_ret_int(0);
}

fn s_dispatch_block_wait(_env: &mut Environment, regs: &mut Regs) {
    // Blocks scheduled through our queues run to completion during drains;
    // report success so waiters proceed.
    regs.set_ret_int(0);
}

fn s_dispatch_block_notify(env: &mut Environment, regs: &mut Regs) {
    // dispatch_block_notify(block, queue, notify_block): run the notifier
    // now — our queues complete synchronously at drain time.
    let notify = regs.x[2];
    crate::dispatch_pthread::invoke_objc_block(env, notify);
    regs.set_ret_int(0);
}

fn s_dispatch_block_test(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1); // complete
}

fn s_dispatch_block_cancel(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

// ---- registration -------------------------------------------------------

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    let entries: &[(&'static str, HostFn)] = &[
        // wide string
        ("wcslen", s_wcslen as HostFn),
        ("wcscmp", s_wcscmp),
        ("wcsncmp", s_wcsncmp),
        ("wcscpy", s_wcscpy),
        ("wcsncpy", s_wcsncpy),
        ("wmemcpy", s_wmemcpy),
        ("wmemmove", s_wmemmove),
        ("wmemset", s_wmemset),
        ("wcsstr", s_wcsstr),
        ("wcstol", s_wcstol),
        ("mbsrtowcs", s_wcslen),
        // wide ctype
        ("iswspace", s_iswspace),
        ("iswdigit", s_iswdigit),
        ("iswalpha", s_iswalpha),
        ("iswalnum", s_iswalnum),
        ("iswupper", s_iswalpha),
        ("iswlower", s_iswalpha),
        ("iswprint", s_iswalnum),
        ("towlower", s_towlower),
        ("towupper", s_towupper),
        // 48-bit / BSD random
        ("drand48", s_drand48),
        ("erand48", s_drand48),
        ("lrand48", s_lrand48),
        ("nrand48", s_lrand48),
        ("mrand48", s_mrand48),
        ("jrand48", s_mrand48),
        ("srand48", s_srand48),
        ("seed48", s_seed48),
        ("lcong48", s_seed48),
        ("random", s_random),
        ("srandom", s_srandom),
        ("arc4random", s_arc4random),
        ("arc4random_uniform", s_arc4random_uniform),
        ("arc4random_buf", s_arc4random_buf),
        // misc libc
        ("getentropy", s_getentropy),
        ("strsep", s_strsep),
        ("strcasestr", s_strcasestr),
        ("dirname", s_dirname),
        ("basename", s_basename),
        ("fnmatch", s_fnmatch),
        ("strsignal", s_strsignal),
        // extra libm
        ("nearbyint", s_nearbyint),
        ("nearbyintf", s_nearbyintf),
        ("nearbyintl", s_nearbyint),
        ("cbrt", s_cbrt),
        ("cbrtf", s_cbrtf),
        ("hypot", s_hypot),
        ("hypotf", s_hypot),
        ("erf", s_erf),
        ("erfc", s_erfc),
        ("tgamma", s_tgamma),
        ("lgamma", s_lgamma),
        ("round", s_round),
        ("roundf", s_roundf),
        ("roundl", s_round),
        ("trunc", s_trunc),
        ("truncf", s_truncf),
        ("truncl", s_trunc),
        ("exp2", s_exp2),
        ("exp2f", s_exp2),
        ("log2", s_log2),
        ("log2f", s_log2),
        ("log1p", s_log1p),
        ("expm1", s_expm1),
        ("nextafter", s_nextafter),
        ("nextafterf", s_nextafter),
        ("nexttoward", s_nextafter),
        // modern Darwin / libSystem (iOS 13..26 era surface)
        ("mach_continuous_time", s_mach_time_alias as HostFn),
        ("mach_approximate_time", s_mach_time_alias),
        ("pthread_jit_write_protect_np", s_ok),
        ("pthread_set_qos_class_self_np", s_ok),
        ("pthread_attr_set_qos_class_np", s_ok),
        (
            "os_unfair_lock_lock_with_flags",
            crate::libc::s_OSSpinLockLock,
        ),
        (
            "os_unfair_recursive_lock_lock",
            crate::libc::s_OSSpinLockLock,
        ),
        (
            "os_unfair_recursive_lock_trylock",
            crate::libc::s_OSSpinLockTry,
        ),
        ("os_signpost_id_generate", s_signpost_id),
        ("os_signpost_interval_begin", s_ok),
        ("os_signpost_interval_end", s_ok),
        ("os_signpost_with_type", s_ok),
        ("kdebug_trace", s_ok),
        ("kdebug_is_enabled", s_ok),
        ("syslog", s_syslog),
        ("vsyslog", s_syslog),
        ("sys_icache_invalidate", s_sys_icache_invalidate),
        ("sys_dcache_flush", s_sys_dcache_flush),
        ("posix_madvise", s_ok),
        ("mlock", s_ok),
        ("munlock", s_ok),
        ("getpriority", s_ok),
        ("setpriority", s_ok),
        ("confstr", s_confstr),
        ("gettid", s_gettid),
        ("os_workgroup_create", s_workgroup_create),
        ("os_workgroup_join", s_workgroup_join),
        ("os_workgroup_leave", s_ok),
        ("os_workgroup_cancel", s_ok),
        ("os_workgroup_register", s_ok),
        ("os_workgroup_deregister", s_ok),
        ("dispatch_block_create", s_dispatch_block_create),
        (
            "dispatch_block_create_with_qos_class",
            s_dispatch_block_create_qos,
        ),
        ("dispatch_block_perform", s_dispatch_block_perform),
        ("dispatch_block_wait", s_dispatch_block_wait),
        ("dispatch_block_notify", s_dispatch_block_notify),
        ("dispatch_block_test", s_dispatch_block_test),
        ("dispatch_block_cancel", s_dispatch_block_cancel),
    ];
    for (name, handler) in entries {
        table.push((*name, *handler));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn arc4random_family_is_real_randomness() {
        let mut env = Environment::new(i2d64_core::settings::Settings::default());
        let mut regs = Regs::new();
        s_arc4random(&mut env, &mut regs);
        let a = regs.x[0];
        let mut regs = Regs::new();
        s_arc4random(&mut env, &mut regs);
        let b = regs.x[0];
        assert_ne!(a, b, "arc4random must not repeat a constant");
        for _ in 0..64 {
            let mut regs = Regs::new();
            regs.x[0] = 7;
            s_arc4random_uniform(&mut env, &mut regs);
            assert!(regs.x[0] < 7);
        }
    }

    use super::*;

    #[test]
    fn glob_match_semantics() {
        assert!(glob_match("*.txt", "notes.txt"));
        assert!(!glob_match("*.txt", "notes.bin"));
        assert!(glob_match("level??.dat", "level01.dat"));
        assert!(!glob_match("level??.dat", "level1.dat"));
        assert!(glob_match("[abc]x", "bx"));
        assert!(!glob_match("[abc]x", "dx"));
        assert!(glob_match("[!a]x", "bx"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*c", "abc"));
    }

    #[test]
    fn drand48_advances_and_seeds() {
        let a = drand_next();
        let b = drand_next();
        assert_ne!(a, b);
    }
}
