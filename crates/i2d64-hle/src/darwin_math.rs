/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Darwin libm and compiler-runtime entry points used by ARM64 guests.

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;

/// Forward scalar functions through their C signatures to the host libm.
/// Darwin and the host both use IEEE single and double precision. Each
/// entry is registered as a bare (lock-free) handler with a locked twin:
/// libm calls are pure register math, and games run them at hundreds of
/// thousands of calls per second where the environment lock would
/// serialize every guest thread.
macro_rules! scalar_math {
    ($table:ident, $ty:ty, $arg:ident, $ret:ident, $($name:ident($($index:expr),+)),+ $(,)?) => {{
        $(
            {
                #[link(name = "m")]
                extern "C" {
                    fn $name($(_: scalar_math!(@ty $ty, $index)),+) -> $ty;
                }
                $table.push((
                    stringify!($name),
                    (|regs: &mut Regs| {
                        let result = unsafe { $name($(regs.$arg($index)),+) };
                        regs.$ret(result);
                    }) as i2d64_core::dyld::BareFn,
                    (|_env: &mut Environment, regs: &mut Regs| {
                        let result = unsafe { $name($(regs.$arg($index)),+) };
                        regs.$ret(result);
                    }) as HostFn,
                ));
            }
        )+
    }};
    (@ty $ty:ty, $index:expr) => { $ty };
}

#[link(name = "m")]
extern "C" {
    fn ldexp(x: f64, exp: i32) -> f64;
    fn ldexpf(x: f32, exp: i32) -> f32;
    fn modf(x: f64, integer: *mut f64) -> f64;
    fn modff(x: f32, integer: *mut f32) -> f32;
}

fn b_ldexp(regs: &mut Regs) {
    regs.set_ret_f64(unsafe { ldexp(regs.arg_f64(0), regs.arg_i32(0)) });
}

fn s_ldexp(_env: &mut Environment, regs: &mut Regs) {
    b_ldexp(regs);
}

fn b_ldexpf(regs: &mut Regs) {
    regs.set_ret_f32(unsafe { ldexpf(regs.arg_f32(0), regs.arg_i32(0)) });
}

fn s_ldexpf(_env: &mut Environment, regs: &mut Regs) {
    b_ldexpf(regs);
}

fn b_modf(regs: &mut Regs) {
    let integer = regs.arg_int(0) as *mut f64;
    regs.set_ret_f64(unsafe { modf(regs.arg_f64(0), integer) });
}

fn s_modf(_env: &mut Environment, regs: &mut Regs) {
    b_modf(regs);
}

fn b_modff(regs: &mut Regs) {
    let integer = regs.arg_int(0) as *mut f32;
    regs.set_ret_f32(unsafe { modff(regs.arg_f32(0), integer) });
}

fn s_modff(_env: &mut Environment, regs: &mut Regs) {
    b_modff(regs);
}

fn b_sincos_stret(regs: &mut Regs) {
    // The two same-typed fields are a homogeneous FP aggregate on ARM64.
    let (sin, cos) = regs.arg_f64(0).sin_cos();
    regs.set_ret_f64(sin);
    regs.v[1] = [cos.to_bits(), 0];
}

fn s_sincos_stret(_env: &mut Environment, regs: &mut Regs) {
    b_sincos_stret(regs);
}

fn b_sincosf_stret(regs: &mut Regs) {
    let (sin, cos) = regs.arg_f32(0).sin_cos();
    regs.set_ret_f32(sin);
    regs.v[1] = [cos.to_bits() as u64, 0];
}

fn s_sincosf_stret(_env: &mut Environment, regs: &mut Regs) {
    b_sincosf_stret(regs);
}

fn s_udivti3(env: &mut Environment, regs: &mut Regs) {
    let dividend = (regs.arg_int(0) as u128) | ((regs.arg_int(1) as u128) << 64);
    let divisor = (regs.arg_int(2) as u128) | ((regs.arg_int(3) as u128) << 64);
    let Some(value) = dividend.checked_div(divisor) else {
        env.stop_with_report("__udivti3: division by zero", regs);
    };
    regs.set_ret_int(value as u64);
    regs.set_ret_int2((value >> 64) as u64);
}

/// Bare (lock-free) math handlers with their locked twins. Registered
/// ahead of the ordinary table so these names get bare dispatcher
/// indices (first registration wins).
pub fn bare_table() -> Vec<(&'static str, i2d64_core::dyld::BareFn, HostFn)> {
    let mut table: Vec<(&'static str, i2d64_core::dyld::BareFn, HostFn)> = Vec::new();
    scalar_math!(
        table,
        f64,
        arg_f64,
        set_ret_f64,
        acos(0),
        asin(0),
        atan(0),
        atan2(0, 1),
        cbrt(0),
        cos(0),
        cosh(0),
        exp(0),
        exp2(0),
        expm1(0),
        fmod(0, 1),
        hypot(0, 1),
        log(0),
        log10(0),
        log1p(0),
        log2(0),
        nearbyint(0),
        pow(0, 1),
        remainder(0, 1),
        sin(0),
        sinh(0),
        tan(0),
        tanh(0),
    );
    scalar_math!(
        table,
        f32,
        arg_f32,
        set_ret_f32,
        acosf(0),
        asinf(0),
        atanf(0),
        atan2f(0, 1),
        cbrtf(0),
        cosf(0),
        coshf(0),
        expf(0),
        exp2f(0),
        expm1f(0),
        fmodf(0, 1),
        hypotf(0, 1),
        logf(0),
        log10f(0),
        log1pf(0),
        log2f(0),
        nearbyintf(0),
        powf(0, 1),
        remainderf(0, 1),
        sinf(0),
        sinhf(0),
        tanf(0),
        tanhf(0),
    );
    table.extend_from_slice(&[
        ("ldexp", b_ldexp as i2d64_core::dyld::BareFn, s_ldexp as HostFn),
        ("ldexpf", b_ldexpf as i2d64_core::dyld::BareFn, s_ldexpf as HostFn),
        ("modf", b_modf as i2d64_core::dyld::BareFn, s_modf as HostFn),
        ("modff", b_modff as i2d64_core::dyld::BareFn, s_modff as HostFn),
        (
            "__sincos_stret",
            b_sincos_stret as i2d64_core::dyld::BareFn,
            s_sincos_stret as HostFn,
        ),
        (
            "__sincosf_stret",
            b_sincosf_stret as i2d64_core::dyld::BareFn,
            s_sincosf_stret as HostFn,
        ),
        (
            "__exp10",
            (|regs: &mut Regs| regs.set_ret_f64(10.0f64.powf(regs.arg_f64(0))))
                as i2d64_core::dyld::BareFn,
            (|_env: &mut Environment, regs: &mut Regs| {
                regs.set_ret_f64(10.0f64.powf(regs.arg_f64(0)))
            }) as HostFn,
        ),
        (
            "__exp10f",
            (|regs: &mut Regs| regs.set_ret_f32(10.0f32.powf(regs.arg_f32(0))))
                as i2d64_core::dyld::BareFn,
            (|_env: &mut Environment, regs: &mut Regs| {
                regs.set_ret_f32(10.0f32.powf(regs.arg_f32(0)))
            }) as HostFn,
        ),
    ]);
    table
}

/// Locked-only leftovers: functions that stop the guest on bad input and
/// therefore need the environment.
pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    table.extend_from_slice(&[("__udivti3", s_udivti3)]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_math_uses_darwin_scalar_and_aggregate_registers() {
        let mut env = Environment::new(Default::default());
        let mut table = Vec::new();
        register(&mut table);
        for (name, f, locked) in bare_table() {
            env.dyld.register_bare(name, f, locked);
        }
        env.dyld.register_all(&table);
        let mut regs = Regs::new();

        regs.v[0][0] = 3.0f32.to_bits() as u64;
        regs.v[1][0] = 4.0f32.to_bits() as u64;
        env.dispatch(env.dyld.lookup("_hypotf").unwrap(), &mut regs);
        assert_eq!(regs.arg_f32(0), 5.0);

        regs.v[0][0] = 0.0f64.to_bits();
        env.dispatch(env.dyld.lookup("___sincos_stret").unwrap(), &mut regs);
        assert_eq!((regs.arg_f64(0), regs.arg_f64(1)), (0.0, 1.0));

        regs.x[0..4].copy_from_slice(&[0, 4, 2, 0]);
        env.dispatch(env.dyld.lookup("___udivti3").unwrap(), &mut regs);
        assert_eq!(&regs.x[..2], &[0, 2]);
    }
}
