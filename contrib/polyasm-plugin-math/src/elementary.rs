//! The elementary functions of one floating-point type.

use crate::{Tolerance, intrinsics};

/// The elementary functions of one floating-point type, the exponential,
/// the sine, the cosine, the powers and the softmax within `TOLERANCE` of
/// their exact answers and the others exact.
pub trait Elementary<const TOLERANCE: Tolerance>: Sized {
    /// Answers `e` raised to `value`.
    fn exp(value: Self) -> Self;

    /// Answers the natural logarithm of `value`.
    fn ln(value: Self) -> Self;

    /// Answers the hyperbolic tangent of `value`.
    fn tanh(value: Self) -> Self;

    /// Answers the logistic sigmoid `1 / (1 + exp(-value))` of `value`.
    fn sigmoid(value: Self) -> Self;

    /// Answers the error function of `value`.
    fn erf(value: Self) -> Self;

    /// Writes into each element of `to` the `exp` of the element of `from`
    /// at its place.
    fn exp_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `ln` of the element of `from`
    /// at its place.
    fn ln_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `tanh` of the element of `from`
    /// at its place.
    fn tanh_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `sigmoid` of the element of `from`
    /// at its place.
    fn sigmoid_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `erf` of the element of `from`
    /// at its place.
    fn erf_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `sin` of the element of `from`
    /// at its place.
    fn sin_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `cos` of the element of `from`
    /// at its place.
    fn cos_run(from: &[Self], to: &mut [Self]);

    /// Answers the sine of `value`.
    fn sin(value: Self) -> Self;

    /// Answers the cosine of `value`.
    fn cos(value: Self) -> Self;

    /// Answers the sine of a `value` the polynomial of [`Self::sin`] leaves.
    fn sin_special(value: Self) -> Self;

    /// Answers the cosine of a `value` the polynomial of [`Self::cos`]
    /// leaves.
    fn cos_special(value: Self) -> Self;

    /// Answers `base` raised to `exponent`.
    fn pow(base: Self, exponent: Self) -> Self;

    /// Answers `base` raised to an `exponent` the road of [`Self::pow`]
    /// leaves.
    fn pow_special(base: Self, exponent: Self) -> Self;

    /// Writes into each element of `to` the element of `base` raised to the
    /// element of `exponent` at its place.
    fn powers(to: &mut [Self], base: &[Self], exponent: &[Self]);

    /// Answers `a · b + c`, rounded once.
    fn fma(a: Self, b: Self, c: Self) -> Self;

    /// Answers `value · 2^exponent`.
    fn ldexp(value: Self, exponent: i32) -> Self;

    /// Writes into `to` the softmax of `from`.
    fn softmax(to: &mut [Self], from: &[Self]);

    /// Answers two raised to `value`.
    fn exp2(value: Self) -> Self;

    /// Answers the base-two logarithm of `value`.
    fn log2(value: Self) -> Self;

    /// Answers the reciprocal of the square root of `value`.
    fn rsqrt(value: Self) -> Self;

    /// Answers `value` times its logistic sigmoid, the SiLU of `value`.
    fn silu(value: Self) -> Self;

    /// Answers `value · (1 + erf(value / √2)) / 2`, the GELU of `value`.
    fn gelu(value: Self) -> Self;

    /// Writes into each element of `to` the `exp2` of the element of `from`
    /// at its place.
    fn exp2_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `log2` of the element of `from`
    /// at its place.
    fn log2_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `rsqrt` of the element of `from`
    /// at its place.
    fn rsqrt_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `silu` of the element of `from`
    /// at its place.
    fn silu_run(from: &[Self], to: &mut [Self]);

    /// Writes into each element of `to` the `gelu` of the element of `from`
    /// at its place.
    fn gelu_run(from: &[Self], to: &mut [Self]);
}

/// Writes the impl of [`Elementary`] for one floating-point type, each
/// function of a tolerance naming one instruction per tolerance at compile
/// time.
macro_rules! impl_elementary {
    ($($ty:ident),+) => {$(
        #[cfg(not(bootstrap))]
        impl<const TOLERANCE: Tolerance> Elementary<TOLERANCE> for $ty {
            #[inline(always)]
            fn exp(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__exp_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__exp_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__exp_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn ln(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__ln_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__ln_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__ln_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn tanh(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__tanh_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__tanh_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__tanh_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn sigmoid(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__sigmoid_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__sigmoid_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__sigmoid_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn erf(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__erf_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__erf_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__erf_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn exp_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__exp_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__exp_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__exp_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn ln_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__ln_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__ln_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__ln_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn tanh_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__tanh_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__tanh_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__tanh_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn sigmoid_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__sigmoid_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__sigmoid_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__sigmoid_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn erf_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__erf_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__erf_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__erf_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn sin_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__sin_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__sin_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__sin_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn cos_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__cos_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__cos_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__cos_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn sin(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__sin_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__sin_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__sin_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn cos(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__cos_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__cos_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__cos_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn sin_special(value: $ty) -> $ty {
                intrinsics::${concat(__sin_special_, $ty)}(value)
            }

            #[inline(always)]
            fn cos_special(value: $ty) -> $ty {
                intrinsics::${concat(__cos_special_, $ty)}(value)
            }

            #[inline(always)]
            fn pow(base: $ty, exponent: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__pow_, $ty, _exact)}(base, exponent)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__pow_, $ty, _within_micro)}(base, exponent)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__pow_, $ty, _within_milli)}(base, exponent)
                    }
                }
            }

            #[inline(always)]
            fn pow_special(base: $ty, exponent: $ty) -> $ty {
                intrinsics::${concat(__pow_special_, $ty)}(base, exponent)
            }

            #[inline(always)]
            fn powers(to: &mut [$ty], base: &[$ty], exponent: &[$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__powers_, $ty, _exact)}(to, base, exponent)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__powers_, $ty, _within_micro)}(to, base, exponent)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__powers_, $ty, _within_milli)}(to, base, exponent)
                    }
                }
            }

            #[inline(always)]
            fn fma(a: $ty, b: $ty, c: $ty) -> $ty {
                intrinsics::${concat(__fma_, $ty)}(a, b, c)
            }

            #[inline(always)]
            fn ldexp(value: $ty, exponent: i32) -> $ty {
                intrinsics::${concat(__ldexp_, $ty)}(value, exponent)
            }

            #[inline(always)]
            fn softmax(to: &mut [$ty], from: &[$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__softmax_, $ty, _exact)}(to, from)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__softmax_, $ty, _within_micro)}(to, from)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__softmax_, $ty, _within_milli)}(to, from)
                    }
                }
            }

            #[inline(always)]
            fn exp2(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__exp2_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__exp2_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__exp2_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn log2(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__log2_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__log2_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__log2_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn rsqrt(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__rsqrt_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__rsqrt_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__rsqrt_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn silu(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__silu_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__silu_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__silu_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn gelu(value: $ty) -> $ty {
                match TOLERANCE {
                    Tolerance::Exact => intrinsics::${concat(__gelu_, $ty, _exact)}(value),
                    Tolerance::Micro => {
                        intrinsics::${concat(__gelu_, $ty, _within_micro)}(value)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__gelu_, $ty, _within_milli)}(value)
                    }
                }
            }

            #[inline(always)]
            fn exp2_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__exp2_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__exp2_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__exp2_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn log2_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__log2_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__log2_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__log2_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn rsqrt_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__rsqrt_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__rsqrt_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__rsqrt_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn silu_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__silu_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__silu_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__silu_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }

            #[inline(always)]
            fn gelu_run(from: &[$ty], to: &mut [$ty]) {
                match TOLERANCE {
                    Tolerance::Exact => {
                        intrinsics::${concat(__gelu_, $ty, _run_exact)}(from, to)
                    }
                    Tolerance::Micro => {
                        intrinsics::${concat(__gelu_, $ty, _run_within_micro)}(from, to)
                    }
                    Tolerance::Milli => {
                        intrinsics::${concat(__gelu_, $ty, _run_within_milli)}(from, to)
                    }
                }
            }
        }
    )+};
}

impl_elementary!(f32, f64);
