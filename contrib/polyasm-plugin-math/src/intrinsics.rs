//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::{
    array, f32::math as binary32, f64::consts::FRAC_1_SQRT_2, str::FromStr,
};

use ::polyasm_plugin_vector as vector;

/// The exponentials of a softmax: each element less the largest one raised
/// as the exact exponential of this set raises it.
#[cfg(not(bootstrap))]
trait Raised: Sized {
    /// Writes into `to` the exponential of each element of `from` less
    /// `peak`, both of one count, and answers their sum in order from zero.
    fn raised(to: &mut [Self], from: &[Self], peak: Self) -> Self;
}

#[cfg(not(bootstrap))]
impl Raised for f32 {
    /// Fewer than [`RAISED`](crate::consts::RAISED) elements one by one, each
    /// added into the sum as it rises, else sixteen lanes at a time through the
    /// exponential of the vector set, the bits of the binary32 exponential of
    /// this set at each lane, the last run read and written in part, then the
    /// sum in order in a pass of its own.
    #[inline(always)]
    fn raised(to: &mut [f32], from: &[f32], peak: f32) -> f32 {
        let mut sum = 0.0;
        if from.len() < crate::consts::RAISED {
            for (to, &x) in to.iter_mut().zip(from) {
                *to = __exp_f32_exact(x - peak);
                sum += *to;
            }
            return sum;
        }
        for (to, from) in to.chunks_mut(16).zip(from.chunks(16)) {
            let lanes =
                vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(from);
            let lanes = vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
                lanes, [peak; 16],
            );
            let raised = vector::Map::<{ vector::Name::F32x16Exp }>::map(lanes);
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                to, raised,
            );
        }
        for &raised in &*to {
            sum += raised;
        }
        sum
    }
}

#[cfg(not(bootstrap))]
impl Raised for f64 {
    /// One by one, each added into the sum as it rises.
    #[inline(always)]
    fn raised(to: &mut [f64], from: &[f64], peak: f64) -> f64 {
        let mut sum = 0.0;
        for (to, &x) in to.iter_mut().zip(from) {
            *to = __exp_f64_exact(x - peak);
            sum += *to;
        }
        sum
    }
}

/// Defines, for one floating-point type, the instructions of the elementary
/// functions within each relative bound class of their exact answers (one
/// part in a million for `within_micro`, one in a thousand for
/// `within_milli`): a machine answers each by any means that keeps that
/// bound, and the fallback answers exactly through the exact instruction.
macro_rules! within {
    ($ty:ident: $($class:ident),+) => {$(
        #[doc = concat!("[`sin`](crate::Elementary::sin) within the bound class `", stringify!($class), "`.")]
        #[::core::polyasm::extension(math, ${concat(sin_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__sin_, $ty, _, $class)}(value: $ty) -> $ty {
            ${concat(__sin_, $ty, _exact)}(value)
        }

        #[doc = concat!("[`cos`](crate::Elementary::cos) within the bound class `", stringify!($class), "`.")]
        #[::core::polyasm::extension(math, ${concat(cos_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__cos_, $ty, _, $class)}(value: $ty) -> $ty {
            ${concat(__cos_, $ty, _exact)}(value)
        }

        #[doc = concat!("[`pow`](crate::Elementary::pow) within the bound class `", stringify!($class), "`.")]
        #[::core::polyasm::extension(math, ${concat(pow_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__pow_, $ty, _, $class)}(
            base: $ty,
            exponent: $ty,
        ) -> $ty {
            ${concat(__pow_, $ty, _exact)}(base, exponent)
        }

        #[doc = concat!("[`powers`](crate::Elementary::powers) within the bound class `", stringify!($class), "`.")]
        #[::core::polyasm::extension(math, ${concat(powers_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__powers_, $ty, _, $class)}(
            to: &mut [$ty],
            base: &[$ty],
            exponent: &[$ty],
        ) {
            ${concat(__powers_, $ty, _exact)}(to, base, exponent)
        }

        #[doc = concat!("[`softmax`](crate::Elementary::softmax) within the bound class `", stringify!($class), "`.")]
        #[::core::polyasm::extension(math, ${concat(softmax_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__softmax_, $ty, _, $class)}(
            to: &mut [$ty],
            from: &[$ty],
        ) {
            ${concat(__softmax_, $ty, _exact)}(to, from)
        }
    )+};
}

/// Declares the functions of this set over each element type, with the fused
/// product and sum and the scale by a power of two of `libm` at its width, its
/// sine, cosine and power and its sine, cosine and power over every argument:
/// the variants of [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! math {
    ($(
        $ty:ident $Ty:ident
            $fma:ident $ldexp:ident $sin:path, $cos:path, $pow:path,
            $sin_special:path, $cos_special:path, $pow_special:path;
    )+) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Exp, $Ty, Exact)},
                ${concat(Softmax, $Ty, Exact)},
                ${concat(Sin, $Ty, Exact)},
                ${concat(Cos, $Ty, Exact)},
                ${concat(Pow, $Ty, Exact)},
                ${concat(Powers, $Ty, Exact)},
                ${concat(PowSpecial, $Ty)},
                ${concat(SinSpecial, $Ty)},
                ${concat(CosSpecial, $Ty)},
                ${concat(Fma, $Ty)},
                ${concat(Ldexp, $Ty)},
                ${concat(Exp, $Ty, WithinMicro)},
                ${concat(Exp, $Ty, WithinMilli)},
                ${concat(Sin, $Ty, WithinMicro)},
                ${concat(Sin, $Ty, WithinMilli)},
                ${concat(Cos, $Ty, WithinMicro)},
                ${concat(Cos, $Ty, WithinMilli)},
                ${concat(Pow, $Ty, WithinMicro)},
                ${concat(Pow, $Ty, WithinMilli)},
                ${concat(Powers, $Ty, WithinMicro)},
                ${concat(Powers, $Ty, WithinMilli)},
                ${concat(Softmax, $Ty, WithinMicro)},
                ${concat(Softmax, $Ty, WithinMilli)},
                ${concat(Ln, $Ty, Exact)},
                ${concat(Ln, $Ty, WithinMicro)},
                ${concat(Ln, $Ty, WithinMilli)},
                ${concat(Tanh, $Ty, Exact)},
                ${concat(Tanh, $Ty, WithinMicro)},
                ${concat(Tanh, $Ty, WithinMilli)},
                ${concat(Sigmoid, $Ty, Exact)},
                ${concat(Sigmoid, $Ty, WithinMicro)},
                ${concat(Sigmoid, $Ty, WithinMilli)},
                ${concat(Erf, $Ty, Exact)},
                ${concat(Erf, $Ty, WithinMicro)},
                ${concat(Erf, $Ty, WithinMilli)},
                ${concat(Exp, $Ty, Run, Exact)},
                ${concat(Exp, $Ty, Run, WithinMicro)},
                ${concat(Exp, $Ty, Run, WithinMilli)},
                ${concat(Ln, $Ty, Run, Exact)},
                ${concat(Ln, $Ty, Run, WithinMicro)},
                ${concat(Ln, $Ty, Run, WithinMilli)},
                ${concat(Tanh, $Ty, Run, Exact)},
                ${concat(Tanh, $Ty, Run, WithinMicro)},
                ${concat(Tanh, $Ty, Run, WithinMilli)},
                ${concat(Sigmoid, $Ty, Run, Exact)},
                ${concat(Sigmoid, $Ty, Run, WithinMicro)},
                ${concat(Sigmoid, $Ty, Run, WithinMilli)},
                ${concat(Erf, $Ty, Run, Exact)},
                ${concat(Erf, $Ty, Run, WithinMicro)},
                ${concat(Erf, $Ty, Run, WithinMilli)},
                ${concat(Sin, $Ty, Run, Exact)},
                ${concat(Sin, $Ty, Run, WithinMicro)},
                ${concat(Sin, $Ty, Run, WithinMilli)},
                ${concat(Cos, $Ty, Run, Exact)},
                ${concat(Cos, $Ty, Run, WithinMicro)},
                ${concat(Cos, $Ty, Run, WithinMilli)},
                ${concat(Exp2, $Ty, Exact)},
                ${concat(Exp2, $Ty, WithinMicro)},
                ${concat(Exp2, $Ty, WithinMilli)},
                ${concat(Exp2, $Ty, Run, Exact)},
                ${concat(Exp2, $Ty, Run, WithinMicro)},
                ${concat(Exp2, $Ty, Run, WithinMilli)},
                ${concat(Log2, $Ty, Exact)},
                ${concat(Log2, $Ty, WithinMicro)},
                ${concat(Log2, $Ty, WithinMilli)},
                ${concat(Log2, $Ty, Run, Exact)},
                ${concat(Log2, $Ty, Run, WithinMicro)},
                ${concat(Log2, $Ty, Run, WithinMilli)},
                ${concat(Rsqrt, $Ty, Exact)},
                ${concat(Rsqrt, $Ty, WithinMicro)},
                ${concat(Rsqrt, $Ty, WithinMilli)},
                ${concat(Rsqrt, $Ty, Run, Exact)},
                ${concat(Rsqrt, $Ty, Run, WithinMicro)},
                ${concat(Rsqrt, $Ty, Run, WithinMilli)},
                ${concat(Silu, $Ty, Exact)},
                ${concat(Silu, $Ty, WithinMicro)},
                ${concat(Silu, $Ty, WithinMilli)},
                ${concat(Silu, $Ty, Run, Exact)},
                ${concat(Silu, $Ty, Run, WithinMicro)},
                ${concat(Silu, $Ty, Run, WithinMilli)},
                ${concat(Gelu, $Ty, Exact)},
                ${concat(Gelu, $Ty, WithinMicro)},
                ${concat(Gelu, $Ty, WithinMilli)},
                ${concat(Gelu, $Ty, Run, Exact)},
                ${concat(Gelu, $Ty, Run, WithinMicro)},
                ${concat(Gelu, $Ty, Run, WithinMilli)},
            )+
            /// The sine of a binary32 argument its reduction leaves,
            /// [`Reduced`](crate::Reduced).
            SineReducedF32,
            /// The bits of `1/π` the reduction of a binary32 argument reads,
            /// [`Reduced`](crate::Reduced).
            WindowF32,
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("exp_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Exp, $Ty, Exact)})
                        }
                        concat!("softmax_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Softmax, $Ty, Exact)})
                        }
                        concat!("sin_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Sin, $Ty, Exact)})
                        }
                        concat!("cos_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Cos, $Ty, Exact)})
                        }
                        concat!("pow_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Pow, $Ty, Exact)})
                        }
                        concat!("powers_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Powers, $Ty, Exact)})
                        }
                        concat!("pow_special_", stringify!($ty)) => {
                            Ok(Self::${concat(PowSpecial, $Ty)})
                        }
                        concat!("sin_special_", stringify!($ty)) => {
                            Ok(Self::${concat(SinSpecial, $Ty)})
                        }
                        concat!("cos_special_", stringify!($ty)) => {
                            Ok(Self::${concat(CosSpecial, $Ty)})
                        }
                        concat!("fma_", stringify!($ty)) => {
                            Ok(Self::${concat(Fma, $Ty)})
                        }
                        concat!("ldexp_", stringify!($ty)) => {
                            Ok(Self::${concat(Ldexp, $Ty)})
                        }
                        concat!("exp_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Exp, $Ty, WithinMicro)})
                        }
                        concat!("exp_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Exp, $Ty, WithinMilli)})
                        }
                        concat!("sin_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Sin, $Ty, WithinMicro)})
                        }
                        concat!("sin_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Sin, $Ty, WithinMilli)})
                        }
                        concat!("cos_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Cos, $Ty, WithinMicro)})
                        }
                        concat!("cos_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Cos, $Ty, WithinMilli)})
                        }
                        concat!("pow_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Pow, $Ty, WithinMicro)})
                        }
                        concat!("pow_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Pow, $Ty, WithinMilli)})
                        }
                        concat!("powers_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Powers, $Ty, WithinMicro)})
                        }
                        concat!("powers_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Powers, $Ty, WithinMilli)})
                        }
                        concat!("softmax_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Softmax, $Ty, WithinMicro)})
                        }
                        concat!("softmax_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Softmax, $Ty, WithinMilli)})
                        }
                        concat!("ln_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Ln, $Ty, Exact)})
                        }
                        concat!("ln_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Ln, $Ty, WithinMicro)})
                        }
                        concat!("ln_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Ln, $Ty, WithinMilli)})
                        }
                        concat!("tanh_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Tanh, $Ty, Exact)})
                        }
                        concat!("tanh_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Tanh, $Ty, WithinMicro)})
                        }
                        concat!("tanh_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Tanh, $Ty, WithinMilli)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Sigmoid, $Ty, Exact)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Sigmoid, $Ty, WithinMicro)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Sigmoid, $Ty, WithinMilli)})
                        }
                        concat!("erf_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Erf, $Ty, Exact)})
                        }
                        concat!("erf_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Erf, $Ty, WithinMicro)})
                        }
                        concat!("erf_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Erf, $Ty, WithinMilli)})
                        }
                        concat!("exp_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Exp, $Ty, Run, Exact)})
                        }
                        concat!("exp_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Exp, $Ty, Run, WithinMicro)})
                        }
                        concat!("exp_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Exp, $Ty, Run, WithinMilli)})
                        }
                        concat!("ln_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Ln, $Ty, Run, Exact)})
                        }
                        concat!("ln_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Ln, $Ty, Run, WithinMicro)})
                        }
                        concat!("ln_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Ln, $Ty, Run, WithinMilli)})
                        }
                        concat!("tanh_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Tanh, $Ty, Run, Exact)})
                        }
                        concat!("tanh_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Tanh, $Ty, Run, WithinMicro)})
                        }
                        concat!("tanh_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Tanh, $Ty, Run, WithinMilli)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Sigmoid, $Ty, Run, Exact)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Sigmoid, $Ty, Run, WithinMicro)})
                        }
                        concat!("sigmoid_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Sigmoid, $Ty, Run, WithinMilli)})
                        }
                        concat!("erf_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Erf, $Ty, Run, Exact)})
                        }
                        concat!("erf_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Erf, $Ty, Run, WithinMicro)})
                        }
                        concat!("erf_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Erf, $Ty, Run, WithinMilli)})
                        }
                        concat!("sin_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Sin, $Ty, Run, Exact)})
                        }
                        concat!("sin_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Sin, $Ty, Run, WithinMicro)})
                        }
                        concat!("sin_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Sin, $Ty, Run, WithinMilli)})
                        }
                        concat!("cos_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Cos, $Ty, Run, Exact)})
                        }
                        concat!("cos_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Cos, $Ty, Run, WithinMicro)})
                        }
                        concat!("cos_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Cos, $Ty, Run, WithinMilli)})
                        }
                        concat!("exp2_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Exp2, $Ty, Exact)})
                        }
                        concat!("exp2_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Exp2, $Ty, WithinMicro)})
                        }
                        concat!("exp2_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Exp2, $Ty, WithinMilli)})
                        }
                        concat!("exp2_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Exp2, $Ty, Run, Exact)})
                        }
                        concat!("exp2_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Exp2, $Ty, Run, WithinMicro)})
                        }
                        concat!("exp2_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Exp2, $Ty, Run, WithinMilli)})
                        }
                        concat!("log2_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Log2, $Ty, Exact)})
                        }
                        concat!("log2_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Log2, $Ty, WithinMicro)})
                        }
                        concat!("log2_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Log2, $Ty, WithinMilli)})
                        }
                        concat!("log2_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Log2, $Ty, Run, Exact)})
                        }
                        concat!("log2_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Log2, $Ty, Run, WithinMicro)})
                        }
                        concat!("log2_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Log2, $Ty, Run, WithinMilli)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Rsqrt, $Ty, Exact)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Rsqrt, $Ty, WithinMicro)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Rsqrt, $Ty, WithinMilli)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Rsqrt, $Ty, Run, Exact)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Rsqrt, $Ty, Run, WithinMicro)})
                        }
                        concat!("rsqrt_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Rsqrt, $Ty, Run, WithinMilli)})
                        }
                        concat!("silu_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Silu, $Ty, Exact)})
                        }
                        concat!("silu_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Silu, $Ty, WithinMicro)})
                        }
                        concat!("silu_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Silu, $Ty, WithinMilli)})
                        }
                        concat!("silu_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Silu, $Ty, Run, Exact)})
                        }
                        concat!("silu_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Silu, $Ty, Run, WithinMicro)})
                        }
                        concat!("silu_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Silu, $Ty, Run, WithinMilli)})
                        }
                        concat!("gelu_", stringify!($ty), "_exact") => {
                            Ok(Self::${concat(Gelu, $Ty, Exact)})
                        }
                        concat!("gelu_", stringify!($ty), "_within_micro") => {
                            Ok(Self::${concat(Gelu, $Ty, WithinMicro)})
                        }
                        concat!("gelu_", stringify!($ty), "_within_milli") => {
                            Ok(Self::${concat(Gelu, $Ty, WithinMilli)})
                        }
                        concat!("gelu_", stringify!($ty), "_run_exact") => {
                            Ok(Self::${concat(Gelu, $Ty, Run, Exact)})
                        }
                        concat!("gelu_", stringify!($ty), "_run_within_micro") => {
                            Ok(Self::${concat(Gelu, $Ty, Run, WithinMicro)})
                        }
                        concat!("gelu_", stringify!($ty), "_run_within_milli") => {
                            Ok(Self::${concat(Gelu, $Ty, Run, WithinMilli)})
                        }
                    )+
                    "sine_reduced_f32" => Ok(Self::SineReducedF32),
                    "window_f32" => Ok(Self::WindowF32),
                    _ => Err(()),
                }
            }
        }

        $(
            /// Answers `e` raised to `value`: the size of the argument clamps
            /// to the bound of the set, NaN staying NaN, `x · log2(e)` rounds
            /// to its nearest whole number `k` in the low bits of its fused
            /// sum with `1.5 · 2^digits`, two fused steps take `k · ln(2)`
            /// from `x` into `r`, the series of `(e^r - 1 - r) / r^2` sums in
            /// the order of Horner, `1 + r · (1 + r · series)` scales by
            /// `2^k` in one step so the answer rounds once, and the answer
            /// passes through its absolute value.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the Exp unit (12) of the vector unit, one TUC Start
            // of the Vector form over the value; f64 on this body.
            // Expected: f32 within the tolerance of the official EDF task of
            // the exponential.
            #[::core::polyasm::extension(math, ${concat(exp_, $ty, _exact)})]
            #[expect(
                clippy::as_conversions,
                reason = "`k` lies in the low 32 bits, which the cast keeps"
            )]
            pub extern "polyasm" fn ${concat(__exp_, $ty, _exact)}(value: $ty) -> $ty {
                let fused = ${concat(__fma_, $ty)};
                let [bound, log2, round, high, low] =
                    crate::consts::${concat(EXP_, $Ty)};
                let size = value.abs();
                let size = if size > bound { bound } else { size };
                let x = size.copysign(value);
                let t = fused(x, log2, round);
                let k = t - round;
                let r = fused(k, low, fused(k, high, x));
                let series = crate::consts::${concat(EXP_SERIES_, $Ty)};
                let sum = series[1..]
                    .iter()
                    .fold(series[0], |sum, &c| fused(sum, r, c));
                let y = fused(fused(sum, r, 1.0), r, 1.0);
                let whole = t.to_bits().wrapping_sub(round.to_bits()) as i32;
                ${concat(__ldexp_, $ty)}(y, whole).abs()
            }

            /// Writes into `to` the softmax of `from`, each of the same count
            /// of elements: the exponential of each element less the largest
            /// one, over the sum of those exponentials, the exponentials in
            /// one pass and their sum in order in the next.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit in the composition of the official
            // softmax Mains: the largest element into register row 0 by the
            // reduce unit, the total of `exp(x − max)` through the Exp unit
            // into register row 1, each `exp(x − max)` over the total on the
            // divider; f64 on this body.
            // Expected: f32 within the tolerance of the official EDF task of
            // the softmax.
            #[::core::polyasm::extension(math, ${concat(softmax_, $ty, _exact)})]
            pub extern "polyasm" fn ${concat(__softmax_, $ty, _exact)}(
                to: &mut [$ty],
                from: &[$ty],
            ) {
                // The largest element through sixteen lanes of maxima, the
                // loop over them unrolled whole, then the lanes and the
                // elements past the last run: the maximum of IEEE 754
                // answers one value in any order, and the sign of a zero
                // peak leaves each `exp(x − peak)` as it is.
                let (runs, rest) = from.as_chunks::<16>();
                let mut lanes = [$ty::NEG_INFINITY; 16];
                for run in runs {
                    for (lane, &x) in lanes.iter_mut().zip(run) {
                        *lane = lane.max(x);
                    }
                }
                let peak = lanes
                    .iter()
                    .chain(rest)
                    .fold($ty::NEG_INFINITY, |peak, &x| peak.max(x));
                let count = to.len().min(from.len());
                let sum = <$ty as self::Raised>::raised(
                    &mut to[..count],
                    &from[..count],
                    peak,
                );
                to.iter_mut().for_each(|to| *to /= sum);
            }

            /// Answers the sine of `value` radians.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the FPU of the vector unit, code Sin (9),
            // x
            // <= 2π, one TUC Start of the Vector form; f64 and the larger
            // arguments on this body.
            // Expected: f32 within the tolerance of the official EDF task of
            // the sine.
            #[::core::polyasm::extension(math, ${concat(sin_, $ty, _exact)})]
            pub extern "polyasm" fn ${concat(__sin_, $ty, _exact)}(value: $ty) -> $ty {
                $sin(value)
            }

            /// Answers the cosine of `value` radians.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the FPU of the vector unit, code Cos (10),
            // x
            // <= 2π, one TUC Start of the Vector form; f64 and the larger
            // arguments on this body.
            // Expected: f32 within the tolerance of the official EDF task of
            // the cosine.
            #[::core::polyasm::extension(math, ${concat(cos_, $ty, _exact)})]
            pub extern "polyasm" fn ${concat(__cos_, $ty, _exact)}(value: $ty) -> $ty {
                $cos(value)
            }

            /// Answers `base` raised to `exponent`.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, one TUC Start of the Vector form
            // over the base and the exponent: the FPU logarithm (code Log 8) of
            // the base, Mul0 by the exponent and the Exp unit (12); f64 on this
            // body.
            // Expected: f32 within the tolerance of the official EDF tasks of
            // the logarithm and the exponential.
            #[::core::polyasm::extension(math, ${concat(pow_, $ty, _exact)})]
            pub extern "polyasm" fn ${concat(__pow_, $ty, _exact)}(
                base: $ty,
                exponent: $ty,
            ) -> $ty {
                $pow(base, exponent)
            }

            /// Writes into each element of `to` the element of `base` at its
            /// place raised to the element of `exponent` at its place: one
            /// element at once, every longer walk element by element.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, the composition of pow over the
            // runs of the base and the exponent between their DMA_W loads; f64
            // on this body.
            // Expected: each power as pow answers it.
            #[::core::polyasm::extension(math, ${concat(powers_, $ty, _exact)})]
            pub extern "polyasm" fn ${concat(__powers_, $ty, _exact)}(
                to: &mut [$ty],
                base: &[$ty],
                exponent: &[$ty],
            ) {
                if let ([to], [x], [y]) = (&mut *to, base, exponent) {
                    *to = ${concat(__pow_, $ty, _exact)}(*x, *y);
                    return;
                }
                for ((to, &x), &y) in to.iter_mut().zip(base).zip(exponent) {
                    *to = ${concat(__pow_, $ty, _exact)}(x, y);
                }
            }

            /// Answers `base` raised to `exponent` over every argument, the
            /// special ones the power leaves to it among them, in
            /// straight-line code over its lanes.
            #[cfg(not(bootstrap))]
            // RNGD: this body on the host: the special arguments the unit
            // composition leaves to it.
            // Expected: bits equal to this body.
            #[::core::polyasm::extension(math, ${concat(pow_special_, $ty)})]
            pub extern "polyasm" fn ${concat(__pow_special_, $ty)}(
                base: $ty,
                exponent: $ty,
            ) -> $ty {
                $pow_special(base, exponent)
            }

            /// Answers the sine of `value` radians over every argument, the
            /// large ones the sine leaves to it among them, in straight-line
            /// code over its lanes.
            #[cfg(not(bootstrap))]
            // RNGD: this body on the host: the arguments past 2π the FPU leaves
            // to it.
            // Expected: bits equal to this body.
            #[::core::polyasm::extension(math, ${concat(sin_special_, $ty)})]
            pub extern "polyasm" fn ${concat(__sin_special_, $ty)}(
                value: $ty,
            ) -> $ty {
                $sin_special(value)
            }

            /// Answers the cosine of `value` radians over every argument, the
            /// large ones the cosine leaves to it among them, in straight-line
            /// code over its lanes.
            #[cfg(not(bootstrap))]
            // RNGD: this body on the host: the arguments past 2π the FPU leaves
            // to it.
            // Expected: bits equal to this body.
            #[::core::polyasm::extension(math, ${concat(cos_special_, $ty)})]
            pub extern "polyasm" fn ${concat(__cos_special_, $ty)}(
                value: $ty,
            ) -> $ty {
                $cos_special(value)
            }

            /// Answers `a·b + c`, rounded once.
            #[cfg(not(bootstrap))]
            // RNGD: the FMA unit of the vector unit rounds `a·b + c` once over
            // runs; one value costs less on the host, so the machine keeps this
            // body.
            // Expected: bits equal (one rounding).
            #[::core::polyasm::extension(math, ${concat(fma_, $ty)})]
            pub extern "polyasm" fn ${concat(__fma_, $ty)}(
                a: $ty,
                b: $ty,
                c: $ty,
            ) -> $ty {
                ::libm::$fma(a, b, c)
            }

            /// Answers `value · 2^exponent`, rounded once.
            #[cfg(not(bootstrap))]
            // RNGD: Mul0 of the vector unit by `2^exponent` over runs; one
            // value costs less on the host, so the machine keeps this body.
            // Expected: bits equal (one rounding).
            #[::core::polyasm::extension(math, ${concat(ldexp_, $ty)})]
            pub extern "polyasm" fn ${concat(__ldexp_, $ty)}(
                value: $ty,
                exponent: i32,
            ) -> $ty {
                ::libm::$ldexp(value, exponent)
            }

            within!($ty: within_micro, within_milli);
        )+
    };
}

math! {
    f32 F32 fmaf ldexpf self::wave::<false, false>, self::wave::<true, false>,
        self::power, self::wave::<false, true>, self::wave::<true, true>,
        self::special;
    f64 F64 fma ldexp ::libm::sin, ::libm::cos, ::libm::pow, ::libm::sin,
        ::libm::cos, ::libm::pow;
}

/// Answers `x` raised to `y` at 32 bits: a `y` of zero or an `x` of one
/// answers one, [`self::exponent`] answers `2^E`, `E = y · log2(x)`, and a
/// base below zero, infinite or NaN, an infinite or NaN exponent and `|E|` of
/// `POW_BOUNDS[1]` or more answer through `__pow_special_f32`.
#[cfg(not(bootstrap))]
fn power(x: f32, y: f32) -> f32 {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    let (z, e) = self::exponent::<false>(x, y);
    let normal = e.abs().to_bits() < crate::consts::POW_BOUNDS[1].to_bits();
    let infinity = f32::INFINITY.to_bits();
    let finite = x.to_bits() < infinity && y.abs().to_bits() < infinity;
    if normal && finite {
        z
    } else {
        __pow_special_f32(x, y)
    }
}

/// Answers `x` raised to `y` at 32 bits over every argument:
/// [`self::exponent`] with infinity and the bounds of `E`, the sign of the
/// answer flipped for a base whose sign bit stands and a whole odd exponent,
/// and NaN for a finite base below zero and an exponent with a fraction, and
/// for a NaN argument but an exponent of zero and a base of one.
#[cfg(not(bootstrap))]
fn special(x: f32, y: f32) -> f32 {
    let (z, _) = self::exponent::<true>(x, y);
    let integral = binary32::trunc(y) == y;
    let odd = integral && binary32::trunc(y * 0.5) != y * 0.5;
    let z = if x.is_sign_negative() && odd { -z } else { z };
    let fraction = x < 0.0 && x > f32::NEG_INFINITY && !integral;
    let unordered = x.is_nan() || y.is_nan();
    let nan = fraction || (unordered && y != 0.0 && x != 1.0);
    if nan { f32::NAN } else { z }
}

/// Answers `2^E`, `E = y · log2(|x|)`, of the binary32 values `x` and `y`
/// through binary64 values, and `E`: the significand `m` of `|x|` from
/// `sqrt(1/2)` below `sqrt(2)` and its exponent `e`, negative infinity for
/// zero and, where `SPECIAL` holds, infinity for infinity,
/// `log2(|x|) = e + t · POW_LOGARITHM(t)`, `t = m - 1`, `E` of NaN as zero,
/// where `SPECIAL` holds clamped to the bounds of `POW_BOUNDS`, `E = k + f`
/// with `k` whole, and `2^E = 2^k + f · 2^k · POW_SERIES(f)` in one fused
/// step rounded once to binary32, each series summed as [`self::pairs`] sums
/// it.
#[cfg(not(bootstrap))]
#[expect(
    clippy::as_conversions,
    reason = "`e` and the answer convert as `F64ConvertI64S` and \
              `F32DemoteF64` do"
)]
#[inline(always)]
fn exponent<const SPECIAL: bool>(x: f32, y: f32) -> (f32, f64) {
    let [shift, _, low, high] = crate::consts::POW_BOUNDS;
    let size = x.abs();
    let bits = f64::from(size).to_bits().cast_signed();
    let k = (bits - FRAC_1_SQRT_2.to_bits().cast_signed()) >> 52;
    let t = f64::from_bits((bits - (k << 52)).cast_unsigned()) - 1.0;
    let (t2, q) =
        (t * t, self::pairs::<11, 6>(crate::consts::POW_LOGARITHM, t));
    let t4 = t2 * t2;
    let q = self::pairs::<3, 2>(self::pairs::<6, 3>(q, t2), t4);
    let [q] = self::pairs::<2, 1>(q, t4 * t4);
    let e = if size == 0.0 {
        f64::NEG_INFINITY
    } else {
        k as f64
    };
    let e = if SPECIAL && size == f32::INFINITY {
        f64::INFINITY
    } else {
        e
    };
    let product = f64::from(y) * __fma_f64(t, q, e);
    let product = if product.is_nan() { 0.0 } else { product };
    let e = if SPECIAL {
        product.max(low).min(high)
    } else {
        product
    };
    let whole = e + shift;
    let f = e - (whole - shift);
    let scale = (whole.to_bits() << 52).wrapping_add(1.0_f64.to_bits());
    let scale = f64::from_bits(scale);
    let (f2, p) = (f * f, self::pairs::<6, 3>(crate::consts::POW_SERIES, f));
    let [p] = self::pairs::<2, 1>(self::pairs::<3, 2>(p, f2), f2 * f2);
    (__fma_f64(p, f * scale, scale) as f32, product)
}

/// Answers one level of the scheme of Estrin over `terms` at the power `x`:
/// each pair of terms, from the lowest on, as one fused step of the higher
/// one times `x` and the lower one, and a last term without a pair as it
/// stands.
#[cfg(not(bootstrap))]
#[inline(always)]
fn pairs<const N: usize, const M: usize>(terms: [f64; N], x: f64) -> [f64; M] {
    array::from_fn(|i| match terms.get(2 * i + 1) {
        Some(&high) => __fma_f64(high, x, terms[2 * i]),
        None => terms[2 * i],
    })
}

/// Answers the sine of `x` radians at 32 bits, or where `COSINE` holds its
/// cosine: below `WAVE[6]` the sine answers its argument and the cosine one,
/// `|x| / π`, for the cosine `|x| / π + 1/2`, rounds to its nearest whole
/// number `n` in the low bits of its fused sum with `WAVE[1]`, three fused
/// steps take `n · π`, for the cosine `(n - 1/2) · π`, from `|x|` into `r`,
/// and [`self::series`] answers from `r`; an argument of `WAVE[5]` or more,
/// infinity and NaN answer through [`self::reduction`] where `SPECIAL`
/// holds and through `__sin_special_f32` and `__cos_special_f32` otherwise.
#[cfg(not(bootstrap))]
#[inline(always)]
fn wave<const COSINE: bool, const SPECIAL: bool>(x: f32) -> f32 {
    let [inverse, shift, high, middle, low, range, tiny] = crate::consts::WAVE;
    let size = x.abs();
    if size < tiny {
        return if COSINE { 1.0 } else { x };
    }
    let (half, offset) = if COSINE {
        (high / 2.0, 0.5)
    } else {
        (0.0, 0.0)
    };
    let n = __fma_f32(size + half, inverse, shift);
    let turn = n.to_bits() << 31;
    let n = n - shift - offset;
    let r = [high, middle, low]
        .into_iter()
        .fold(size, |r, part| __fma_f32(-n, part, r));
    if size < range {
        self::series::<COSINE>(x, r, turn)
    } else if SPECIAL {
        self::reduction::<COSINE>(x)
    } else if COSINE {
        __cos_special_f32(x)
    } else {
        __sin_special_f32(x)
    }
}

/// Answers [`__sine_reduced_f32`] of `r`, its sign flipped where the high
/// bit of `turn` stands and, for the sine, where `x` is negative.
#[cfg(not(bootstrap))]
#[inline(always)]
fn series<const COSINE: bool>(x: f32, r: f32, turn: u32) -> f32 {
    let sign = if COSINE { 0 } else { x.to_bits() & (1 << 31) };
    __sine_reduced_f32(r, sign ^ turn)
}

/// Answers the series `SINE` of `sin(r)` in the order of Horner, `|r|` at
/// most `π/2`, its bits flipped by `sign`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host, inside the bodies of the sine and the cosine the
// host runs (the FPU codes Sin and Cos take `|x| <= 2π` on the card); the card
// takes no command for it.
// Expected: bits equal to this body.
#[::core::polyasm::extension(math, sine_reduced_f32)]
pub extern "polyasm" fn __sine_reduced_f32(r: f32, sign: u32) -> f32 {
    let (q, [s0, s1, s2, s3]) = (r * r, crate::consts::SINE);
    let sum = [s2, s1, s0]
        .into_iter()
        .fold(s3, |sum, s| __fma_f32(sum, q, s));
    let y = __fma_f32(sum * q, r, r);
    f32::from_bits(y.to_bits() ^ sign)
}

/// Answers the sine of `x` radians at 32 bits from `2^20` on, infinity and
/// NaN, or where `COSINE` holds its cosine: the 96 bits of `INVERSE_PI` from
/// the bit the exponent of `|x|` reaches on, times the significand of `|x|`,
/// hold `|x| / π` modulo 2, for the cosine plus `1/2`, with 95 bits below
/// its point, in words of 32 bits; its nearest whole number `n` and the rest
/// `f` take `r = f · π`, and [`self::series`] answers from `r`, infinity
/// and NaN answering NaN.
#[cfg(not(bootstrap))]
#[expect(
    clippy::as_conversions,
    clippy::eq_op,
    reason = "`f`, `r` and `n` convert as `F64ConvertI64S`, `F32DemoteF64` \
              and `I32WrapI64` do, and `x - x` answers NaN"
)]
#[inline(always)]
fn reduction<const COSINE: bool>(x: f32) -> f32 {
    let (size, words) = (x.abs(), u64::from(u32::MAX));
    let bits = size.to_bits();
    let at = 311 - (bits >> 23);
    let [low, high] = __window_f32(at);
    let m = u64::from((bits & 0x007f_ffff) | 0x0080_0000);
    let [t0, t1, t2] = [low & words, low >> 32, high & words].map(|a| a * m);
    let (p0, carry) = t0.overflowing_add(t1 << 32);
    let p1 = (t1 >> 32) + t2 + u64::from(carry) + (u64::from(COSINE) << 30);
    let p1 = p1 & words;
    let n = ((p1 + (1 << 30)) >> 31) & 1;
    let p1 = p1.wrapping_sub(n << 31) & words;
    let f = ((p1 << 32) | (p0 >> 32)).cast_signed();
    let r = (f as f64 * crate::consts::WAVE_SCALE) as f32;
    let z = self::series::<COSINE>(x, r, (n as u32) << 31);
    if size < f32::INFINITY { z } else { x - x }
}

/// Answers the 128 bits of `INVERSE_PI` from bit `at` on, counted from its
/// lowest bit, below `512`, in two words from the low one on, its bits past
/// the highest one zero: its words move by 256, 128 and 64 bits where `at`
/// holds each, then each word takes the rest of the shift from the next one.
#[cfg(not(bootstrap))]
// RNGD: this body on the host, inside the reduction of the binary32 arguments
// past 2π the FPU leaves to the host; the card takes no command for it.
// Expected: bits equal to this body.
#[::core::polyasm::extension(math, window_f32)]
pub extern "polyasm" fn __window_f32(at: u32) -> [u64; 2] {
    let words = crate::consts::INVERSE_PI;
    let [a, b, c, d] = if at & 256 == 0 { words } else { [0; 4] };
    let [a, b, c, d] = if at & 128 == 0 {
        [a, b, c, d]
    } else {
        [0, 0, a, b]
    };
    let [_, b, c, d] = if at & 64 == 0 {
        [a, b, c, d]
    } else {
        [0, a, b, c]
    };
    let s = at % 64;
    let shift = |low: u64, high: u64| (low >> s) | ((high << 1) << (63 - s));
    [shift(d, c), shift(c, b)]
}

/// [`exp`](crate::Elementary::exp) of binary32 within one part in a million.
#[cfg(not(bootstrap))]
// RNGD: f32 on the Exp unit (12) of the vector unit, one TUC Start of the
// Vector form over the value.
// Expected: within one part in a million of exp_f32_exact.
#[::core::polyasm::extension(math, exp_f32_within_micro)]
pub extern "polyasm" fn __exp_f32_within_micro(value: f32) -> f32 {
    __exp_f32_exact(value)
}

/// [`exp`](crate::Elementary::exp) of binary32 within one part in a
/// thousand.
#[cfg(not(bootstrap))]
// RNGD: as exp_f32_within_micro.
// Expected: within one part in a thousand of exp_f32_exact.
#[::core::polyasm::extension(math, exp_f32_within_milli)]
pub extern "polyasm" fn __exp_f32_within_milli(value: f32) -> f32 {
    __exp_f32_exact(value)
}

/// [`exp`](crate::Elementary::exp) of binary64 within one part in a
/// million: `2^k · e^r` of the nearest `k` to `x · log2(e)`, `r` reduced by
/// `ln 2` in two parts and `e^r` of twenty terms of its series.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: the card holds no binary64 lane.
// Expected: within one part in a million of exp_f64_exact.
#[::core::polyasm::extension(math, exp_f64_within_micro)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
pub extern "polyasm" fn __exp_f64_within_micro(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    if value > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if value < -745.133_219_101_941_1 {
        return 0.0;
    }
    let scaled = value * core::f64::consts::LOG2_E;
    let exponent = (scaled + if scaled < 0.0 { -0.5 } else { 0.5 }) as i32;
    let high = 6.931_471_803_691_238e-1;
    let low = 1.908_214_929_270_587_7e-10;
    let reduced =
        (value - f64::from(exponent) * high) - f64::from(exponent) * low;
    let mut term = 1.0;
    let mut sum = 1.0;
    for index in 1..=20 {
        term *= reduced / f64::from(index);
        sum += term;
    }
    let half = exponent / 2;
    let rest = exponent - half;
    sum * f64::from_bits(((half + 1023) as u64) << 52)
        * f64::from_bits(((rest + 1023) as u64) << 52)
}

/// [`exp`](crate::Elementary::exp) of binary64 within one part in a
/// thousand.
#[cfg(not(bootstrap))]
// RNGD: this body on the host.
// Expected: within one part in a thousand of exp_f64_exact.
#[::core::polyasm::extension(math, exp_f64_within_milli)]
pub extern "polyasm" fn __exp_f64_within_milli(value: f64) -> f64 {
    __exp_f64_within_micro(value)
}

/// [`ln`](crate::Elementary::ln) of binary32: NaN and `+∞` as they stand,
/// NaN below zero, `−∞` at zero, else the logarithm of [`self::logarithm`]
/// rounded once.
#[cfg(not(bootstrap))]
// RNGD: this body; polytime-machine-npu spells the FPU logarithm through
// the function set.
// Expected: bits equal to this body.
#[::core::polyasm::extension(math, ln_f32_exact)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
pub extern "polyasm" fn __ln_f32_exact(value: f32) -> f32 {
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

/// [`ln`](crate::Elementary::ln) of binary64: the natural logarithm of
/// `libm`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: the card holds no binary64 lane.
// Expected: bits equal to this body.
#[::core::polyasm::extension(math, ln_f64_exact)]
pub extern "polyasm" fn __ln_f64_exact(value: f64) -> f64 {
    ::libm::log(value)
}

/// [`ln`](crate::Elementary::ln) of binary32 within one part in a million:
/// the exact logarithm.
#[cfg(not(bootstrap))]
// RNGD: this body on the host.
// Expected: within one part in a million of ln_f32_exact.
#[::core::polyasm::extension(math, ln_f32_within_micro)]
pub extern "polyasm" fn __ln_f32_within_micro(value: f32) -> f32 {
    __ln_f32_exact(value)
}

/// [`ln`](crate::Elementary::ln) of binary32 within one part in a
/// thousand.
#[cfg(not(bootstrap))]
// RNGD: this body on the host.
// Expected: within one part in a thousand of ln_f32_exact.
#[::core::polyasm::extension(math, ln_f32_within_milli)]
pub extern "polyasm" fn __ln_f32_within_milli(value: f32) -> f32 {
    __ln_f32_within_micro(value)
}

/// [`ln`](crate::Elementary::ln) of binary64 within one part in a million:
/// NaN below zero, `−∞` at zero, `+∞` as it stands, else `e · ln 2` plus
/// twice the series of `atanh` of the mantissa scaled into `[√½, √2]`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: the card holds no binary64 lane.
// Expected: within one part in a million of ln_f64_exact.
#[::core::polyasm::extension(math, ln_f64_within_micro)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
pub extern "polyasm" fn __ln_f64_within_micro(value: f64) -> f64 {
    if value.is_nan() || value < 0.0 {
        return f64::NAN;
    }
    if value == 0.0 {
        return f64::NEG_INFINITY;
    }
    if value.is_infinite() {
        return value;
    }
    let bits = value.to_bits();
    let mut exponent = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mut mantissa =
        f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    if exponent == -1023 {
        let normal = value * f64::from_bits((1023 + 64) << 52);
        let bits = normal.to_bits();
        exponent = ((bits >> 52) & 0x7ff) as i64 - 1023 - 64;
        mantissa =
            f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    }
    if mantissa > core::f64::consts::SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let ratio = (mantissa - 1.0) / (mantissa + 1.0);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in 1..30 {
        power *= square;
        sum += power / f64::from(2 * index + 1);
    }
    2.0 * sum + exponent as f64 * core::f64::consts::LN_2
}

/// [`ln`](crate::Elementary::ln) of binary64 within one part in a
/// thousand.
#[cfg(not(bootstrap))]
// RNGD: this body on the host.
// Expected: within one part in a thousand of ln_f64_exact.
#[::core::polyasm::extension(math, ln_f64_within_milli)]
pub extern "polyasm" fn __ln_f64_within_milli(value: f64) -> f64 {
    __ln_f64_within_micro(value)
}

/// Answers the natural logarithm of a positive binary32 value in binary64:
/// a subnormal value scaled up first, the mantissa held in `[√½, √2]` and
/// twice the series of `atanh` of its ratio to one.
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn logarithm(mut value: f32) -> f64 {
    let mut adjustment = 0;
    if value < f32::MIN_POSITIVE {
        value *= crate::consts::SUBNORMAL_SCALE;
        adjustment = -crate::consts::SUBNORMAL_SHIFT;
    }
    let bits = value.to_bits();
    let mut exponent = (bits >> 23) as i32 - 127 + adjustment;
    let mut mantissa =
        f64::from(f32::from_bits((bits & 0x007f_ffff) | (127 << 23)));
    if mantissa > core::f64::consts::SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let ratio = (mantissa - 1.0) / (mantissa + 1.0);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in 1..crate::consts::LOG_TERMS {
        power *= square;
        sum += power / (index + index + 1) as f64;
    }
    2.0 * sum + f64::from(exponent) * core::f64::consts::LN_2
}

/// Defines, for one floating-point type, the hyperbolic tangent, the logistic
/// sigmoid and the error function, and the runs of the elementary functions
/// of one value, each in its three bound classes: the exact instruction its
/// body, each class of one part in a million (`within_micro`) or a thousand
/// (`within_milli`) answering through the exact one, as a machine answers it
/// by any means that keeps that bound.
///
/// RNGD (the mechanism of every binary32 run below): the TUC Start command
/// (opcode 16) of the Vector form (unit mask 43) runs one Main image of the
/// vector unit whose route word sends each F32 flit through the Exp unit (12)
/// or the FPU (unit 11, register-file module 0x0b) with the code of its
/// function in the mode word of the unit (Log 8, Tanh 5, Sigmoid 6, Erf 7,
/// Sin 9, Cos 10), between DMA_W commands (opcode 22) whose direct
/// descriptors carry the run from card memory into slice SRAM and the result
/// back, and the Wait command (opcode 17) on that Start closes it; fetch
/// conversion 0 and commit cast 0 (F32). The composed runs take more units
/// of the same Main in route order: `exp2` Mul0 by `ln 2` then the Exp unit,
/// `log2` the FPU Log then Mul0 by `log2(e)`, `rsqrt` the FPU Sqrt then the
/// divider of 1, `silu` the FPU Sigmoid then the Mul0 product with the run
/// read again from its ring, `gelu` Mul0 by `√½`, the FPU Erf, the FMA sum
/// of 1, the Mul1 product with the run read again and the divider by 2. A
/// function of one value and every binary64 function keep their bodies on
/// the host. Expected: each value within the tolerance of the official EDF
/// task of its function.
macro_rules! functions {
    (
        $ty:ident: $tanh:expr, $sigmoid:expr, $erf:expr, $exp2:expr,
        $log2:expr, $rsqrt:expr, $silu:expr, $gelu:expr
    ) => {
        /// Answers the hyperbolic tangent of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(tanh_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__tanh_, $ty, _exact)}(value: $ty) -> $ty {
            ($tanh)(value)
        }

        /// Answers the logistic sigmoid `1 / (1 + exp(-value))` of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(sigmoid_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__sigmoid_, $ty, _exact)}(value: $ty) -> $ty {
            ($sigmoid)(value)
        }

        /// Answers the error function of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(erf_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__erf_, $ty, _exact)}(value: $ty) -> $ty {
            ($erf)(value)
        }

        /// Answers two raised to `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(exp2_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__exp2_, $ty, _exact)}(value: $ty) -> $ty {
            ($exp2)(value)
        }

        /// Answers the base-two logarithm of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(log2_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__log2_, $ty, _exact)}(value: $ty) -> $ty {
            ($log2)(value)
        }

        /// Answers the reciprocal of the square root of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(rsqrt_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__rsqrt_, $ty, _exact)}(value: $ty) -> $ty {
            ($rsqrt)(value)
        }

        /// Answers `value` times its logistic sigmoid, the SiLU of `value`.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(silu_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__silu_, $ty, _exact)}(value: $ty) -> $ty {
            ($silu)(value)
        }

        /// Answers `value · (1 + erf(value / √2)) / 2`, the GELU of `value`
        /// in its error-function form.
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat(gelu_, $ty, _exact)})]
        pub extern "polyasm" fn ${concat(__gelu_, $ty, _exact)}(value: $ty) -> $ty {
            ($gelu)(value)
        }

        functions!(@run $ty: exp ln tanh sigmoid erf sin cos exp2 log2 rsqrt silu gelu);
        functions!(@within $ty: tanh sigmoid erf exp2 log2 rsqrt silu gelu);
    };
    (@run $ty:ident: $($function:ident)+) => {$(
        #[doc = concat!("Writes into each element of `to` the `", stringify!($function), "` of the element of `from` at its place.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat($function, _, $ty, _run_exact)})]
        pub extern "polyasm" fn ${concat(__, $function, _, $ty, _run_exact)}(
            from: &[$ty],
            to: &mut [$ty],
        ) {
            for (to, &from) in to.iter_mut().zip(from) {
                *to = ${concat(__, $function, _, $ty, _exact)}(from);
            }
        }

        #[doc = concat!("The run of `", stringify!($function), "` within one part in a million.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat($function, _, $ty, _run_within_micro)})]
        pub extern "polyasm" fn ${concat(__, $function, _, $ty, _run_within_micro)}(
            from: &[$ty],
            to: &mut [$ty],
        ) {
            ${concat(__, $function, _, $ty, _run_exact)}(from, to)
        }

        #[doc = concat!("The run of `", stringify!($function), "` within one part in a thousand.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat($function, _, $ty, _run_within_milli)})]
        pub extern "polyasm" fn ${concat(__, $function, _, $ty, _run_within_milli)}(
            from: &[$ty],
            to: &mut [$ty],
        ) {
            ${concat(__, $function, _, $ty, _run_exact)}(from, to)
        }
    )+};
    (@within $ty:ident: $($function:ident)+) => {$(
        #[doc = concat!("`", stringify!($function), "` within one part in a million.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat($function, _, $ty, _within_micro)})]
        pub extern "polyasm" fn ${concat(__, $function, _, $ty, _within_micro)}(value: $ty) -> $ty {
            ${concat(__, $function, _, $ty, _exact)}(value)
        }

        #[doc = concat!("`", stringify!($function), "` within one part in a thousand.")]
        #[cfg(not(bootstrap))]
        #[::core::polyasm::extension(math, ${concat($function, _, $ty, _within_milli)})]
        pub extern "polyasm" fn ${concat(__, $function, _, $ty, _within_milli)}(value: $ty) -> $ty {
            ${concat(__, $function, _, $ty, _exact)}(value)
        }
    )+};
}

functions!(
    f32: self::tanh_single, self::sigmoid_single, self::erf_single,
    ::libm::exp2f, ::libm::log2f, self::rsqrt_single, self::silu_single,
    self::gelu_single
);
functions!(
    f64: self::hyperbolic, self::sigmoid_double, self::error, ::libm::exp2,
    ::libm::log2, self::rsqrt_double, self::silu_double, self::gelu_double
);

/// Answers the reciprocal of the square root of a binary32 value through
/// the binary64 square root of `libm`, rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn rsqrt_single(value: f32) -> f32 {
    self::rsqrt_double(f64::from(value)) as f32
}

/// Answers the reciprocal of the square root of a binary64 value through the
/// square root of `libm`.
#[cfg(not(bootstrap))]
#[inline(always)]
fn rsqrt_double(value: f64) -> f64 {
    1.0 / ::libm::sqrt(value)
}

/// Answers the SiLU of a binary32 value through its binary64 sigmoid,
/// rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn silu_single(value: f32) -> f32 {
    self::silu_double(f64::from(value)) as f32
}

/// Answers `value` times its binary64 logistic sigmoid.
#[cfg(not(bootstrap))]
#[inline(always)]
fn silu_double(value: f64) -> f64 {
    value * self::sigmoid_double(value)
}

/// Answers the GELU of a binary32 value through its binary64 error
/// function, rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn gelu_single(value: f32) -> f32 {
    self::gelu_double(f64::from(value)) as f32
}

/// Answers `value · (1 + erf(value / √2)) / 2` in binary64.
#[cfg(not(bootstrap))]
#[inline(always)]
fn gelu_double(value: f64) -> f64 {
    0.5 * value * (1.0 + self::error(value * FRAC_1_SQRT_2))
}

/// Answers the hyperbolic tangent of a binary32 value through its binary64
/// one, rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn tanh_single(value: f32) -> f32 {
    self::hyperbolic(f64::from(value)) as f32
}

/// Answers the logistic sigmoid of a binary32 value through the binary64
/// exponential, rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn sigmoid_single(value: f32) -> f32 {
    (1.0 / (1.0 + __exp_f64_exact(-f64::from(value)))) as f32
}

/// Answers the logistic sigmoid of a binary64 value.
#[cfg(not(bootstrap))]
#[inline(always)]
fn sigmoid_double(value: f64) -> f64 {
    1.0 / (1.0 + __exp_f64_exact(-value))
}

/// Answers the error function of a binary32 value through its binary64 one,
/// rounded once.
#[cfg(not(bootstrap))]
#[inline(always)]
#[expect(
    clippy::as_conversions,
    reason = "each cast rounds to the width of the answer or takes an exponent field the bits hold"
)]
fn erf_single(value: f32) -> f32 {
    self::error(f64::from(value)) as f32
}

/// Answers the hyperbolic tangent of `value` in binary64.
#[cfg(not(bootstrap))]
fn hyperbolic(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    if magnitude > crate::consts::TANH_ONE {
        return value.signum();
    }
    if magnitude < crate::consts::TANH_SMALL {
        return value;
    }
    let twice = __exp_f64_exact(-2.0 * magnitude);
    let answer = (1.0 - twice) / (1.0 + twice);
    if value < 0.0 { -answer } else { answer }
}

/// Answers the error function of `value` in binary64: its Maclaurin series
/// below [`ERF_SERIES`](crate::consts::ERF_SERIES) and the continued fraction
/// of its complement above.
#[cfg(not(bootstrap))]
fn error(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    let answer = if magnitude < crate::consts::ERF_SERIES {
        let square = magnitude * magnitude;
        let mut term = magnitude;
        let mut sum = magnitude;
        let mut index = 0.0;
        while term.abs() > crate::consts::ERF_STOP * sum.abs() {
            index += 1.0;
            term *= -square / index;
            sum += term / (2.0 * index + 1.0);
        }
        sum * ::core::f64::consts::FRAC_2_SQRT_PI
    } else if magnitude > crate::consts::ERF_ONE {
        1.0
    } else {
        let mut fraction = 0.0;
        for index in (1..=crate::consts::ERF_TERMS).rev() {
            fraction = f64::from(index) / 2.0 / (magnitude + fraction);
        }
        1.0 - __exp_f64_exact(-magnitude * magnitude)
            / (magnitude + fraction)
            / ::core::f64::math::sqrt(::core::f64::consts::PI)
    };
    if value < 0.0 { -answer } else { answer }
}
