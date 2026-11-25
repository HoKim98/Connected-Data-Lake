//! The function extension instruction set of PolyASM: the elementary
//! functions a floating-point function unit evaluates over binary32 values,
//! the natural logarithm, the hyperbolic tangent, the logistic sigmoid and
//! the error function of one value, and the runs of those four and of the
//! exponential, the sine and the cosine of the math set over slices.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body is its fallback: the runs call the
//! function of one value of this set or of the math set, the sigmoid, the
//! hyperbolic tangent and the error function take the binary64 exponential
//! of the math set, and the logarithm and the series of the hyperbolic
//! tangent and the error function stand in the core instructions, since no
//! other set carries them; a machine spells each function it accelerates with
//! an engine of its own and every other one through that body. A function of
//! one value evaluates in binary64 and rounds once into binary32, and a run
//! writes each element of `to` from the element of `from` at its place, up to
//! the shorter of the two. A machine that accelerates this set spells an
//! engine for every [`Name`].
//!
//! The vector unit of an RNGD card spells this set: the exponential on its
//! Exp unit and the logarithm, the hyperbolic tangent, the sigmoid, the error
//! function, the sine and the cosine on the functions of its FPU.

#![expect(
    clippy::as_conversions,
    reason = "the exponent fields convert between the integer and the float \
              widths as `as` does, and each binary64 value rounds once into \
              binary32 through `as`"
)]
#![feature(core_float_math)]
#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::{
    f64::consts::{FRAC_2_SQRT_PI, LN_2, PI, SQRT_2},
    str::FromStr,
};
use ::polyasm_plugin_math as math;

use self::consts::{
    ERF_ONE, ERF_SERIES, ERF_STOP, ERF_TERMS, F32_BIAS, F32_FRACTION,
    LOG_SUBNORMAL, LOG_TERMS, TANH_ONE, TANH_SMALL,
};

/// Declares the functions of this set, each with the rule of its body and the
/// function of one value a run takes: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each run.
macro_rules! function {
    ($($variant:ident = $name:ident: $rule:ident $($op:path)?;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }

        $(function!(@$rule $name $($op)?);)+
    };
    (@value $name:ident) => {};
    (@run $name:ident $op:path) => {
        /// Writes into each element of `to` the function of the element of
        /// `from` at its place.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(function, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[f32],
            to: &mut [f32],
        ) {
            for (to, &from) in to.iter_mut().zip(from) {
                *to = $op(from);
            }
        }
    };
}

// The mechanism on an RNGD card of every function below: the TUC Start
// command (opcode 16) of the Vector form (unit mask 43) runs one Main image
// of the vector unit whose route word sends each F32 flit through the Exp
// unit (12) or the FPU (unit 11, register-file module 0x0b) with the code of
// its function in the mode word of the unit, between DMA_W commands (opcode
// 22) whose direct descriptors carry the run from card memory into slice
// SRAM and the result back, and the Wait command (opcode 17) on that Start
// closes it; fetch conversion 0 and commit cast 0 (F32). A function of one
// value is the run of one element, which the machine keeps on this body: one
// value costs less on the host than one card call. The FPU codes Div (1) and
// Sqrt (2) spell the binary32 zip and map of the vector set. Each comment
// names the unit and its code, then the expected result.
function! {
    // RNGD: FPU code Log (8) over one element.
    // Expected: the natural logarithm within the FPU tolerance.
    LogF32 = log_f32: value;
    // RNGD: FPU code Tanh (5) over one element.
    // Expected: the hyperbolic tangent within the FPU tolerance.
    TanhF32 = tanh_f32: value;
    // RNGD: FPU code Sigmoid (6) over one element.
    // Expected: the logistic sigmoid within the FPU tolerance.
    SigmoidF32 = sigmoid_f32: value;
    // RNGD: FPU code Erf (7) over one element.
    // Expected: the error function within the FPU tolerance.
    ErfF32 = erf_f32: value;
    // RNGD: the Exp unit (12) over the run.
    // Expected: each exponential within the tolerance of the official EDF
    // task of the exponential, bits equal on the exact powers of two.
    ExpF32Run = exp_f32_run: run math::__exp_f32;
    // RNGD: FPU code Log (8) over the run.
    // Expected: each logarithm within the tolerance of the official EDF task
    // of the logarithm.
    LogF32Run = log_f32_run: run __log_f32;
    // RNGD: FPU code Tanh (5) over the run.
    // Expected: each hyperbolic tangent within the tolerance of the official
    // EDF task of tanh.
    TanhF32Run = tanh_f32_run: run __tanh_f32;
    // RNGD: FPU code Sigmoid (6) over the run.
    // Expected: each sigmoid within the tolerance of the official EDF task of
    // the sigmoid.
    SigmoidF32Run = sigmoid_f32_run: run __sigmoid_f32;
    // RNGD: FPU code Erf (7) over the run.
    // Expected: each error function within the tolerance of the official EDF
    // task of erf.
    ErfF32Run = erf_f32_run: run __erf_f32;
    // RNGD: FPU code Sin (9) over the run, |x| <= 2π.
    // Expected: each sine within the tolerance of the official EDF task of
    // the sine.
    SinF32Run = sin_f32_run: run math::__sin_f32;
    // RNGD: FPU code Cos (10) over the run, |x| <= 2π.
    // Expected: each cosine within the tolerance of the official EDF task of
    // the cosine.
    CosF32Run = cos_f32_run: run math::__cos_f32;
}

/// Answers the natural logarithm of `value`: NaN for a negative value or NaN,
/// negative infinity for zero and infinity for infinity.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(function, log_f32)]
pub extern "polyasm" fn __log_f32(value: f32) -> f32 {
    if value.is_nan() || value == f32::INFINITY {
        return value;
    }
    if value < 0.0 {
        return f32::NAN;
    }
    if value == 0.0 {
        return f32::NEG_INFINITY;
    }
    self::logarithm(value) as f32
}

/// Answers the hyperbolic tangent of `value`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(function, tanh_f32)]
pub extern "polyasm" fn __tanh_f32(value: f32) -> f32 {
    self::tanh(f64::from(value)) as f32
}

/// Answers the logistic sigmoid `1 / (1 + exp(-value))` of `value`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(function, sigmoid_f32)]
pub extern "polyasm" fn __sigmoid_f32(value: f32) -> f32 {
    (1.0 / (1.0 + math::__exp_f64(-f64::from(value)))) as f32
}

/// Answers the error function of `value`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(function, erf_f32)]
pub extern "polyasm" fn __erf_f32(value: f32) -> f32 {
    self::erf(f64::from(value)) as f32
}

/// Answers the natural logarithm of a positive finite `value` in binary64:
/// its binary32 exponent field gives the whole multiple of `ln 2` and the
/// `atanh` series of its significand the remainder.
fn logarithm(mut value: f32) -> f64 {
    let (scale, shift) = LOG_SUBNORMAL;
    let mut adjustment = 0;
    if value < f32::MIN_POSITIVE {
        value *= scale;
        adjustment = -shift;
    }
    let bits = value.to_bits();
    let mut exponent = (bits >> F32_FRACTION) as i32 - F32_BIAS + adjustment;
    let mut mantissa = f64::from(f32::from_bits(
        (bits & ((1 << F32_FRACTION) - 1))
            | ((F32_BIAS as u32) << F32_FRACTION),
    ));
    if mantissa > SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let ratio = (mantissa - 1.0) / (mantissa + 1.0);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in 1..LOG_TERMS {
        power *= square;
        sum += power / f64::from(2 * index + 1);
    }
    2.0 * sum + f64::from(exponent) * LN_2
}

/// Answers the hyperbolic tangent of `value` in binary64.
#[cfg(not(bootstrap))]
fn tanh(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    if magnitude > TANH_ONE {
        return value.signum();
    }
    if magnitude < TANH_SMALL {
        return value;
    }
    let twice = math::__exp_f64(-2.0 * magnitude);
    let answer = (1.0 - twice) / (1.0 + twice);
    if value < 0.0 { -answer } else { answer }
}

/// Answers the error function of `value` in binary64: its Maclaurin series
/// below [`ERF_SERIES`] and the continued fraction of its complement above.
#[cfg(not(bootstrap))]
fn erf(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    let answer = if magnitude < ERF_SERIES {
        let square = magnitude * magnitude;
        let mut term = magnitude;
        let mut sum = magnitude;
        let mut index = 0.0;
        while term.abs() > ERF_STOP * sum.abs() {
            index += 1.0;
            term *= -square / index;
            sum += term / (2.0 * index + 1.0);
        }
        sum * FRAC_2_SQRT_PI
    } else if magnitude > ERF_ONE {
        1.0
    } else {
        let mut fraction = 0.0;
        for index in (1..=ERF_TERMS).rev() {
            fraction = f64::from(index) / 2.0 / (magnitude + fraction);
        }
        1.0 - math::__exp_f64(-magnitude * magnitude)
            / (magnitude + fraction)
            / ::core::f64::math::sqrt(PI)
    };
    if value < 0.0 { -answer } else { answer }
}
