//! The math extension instruction set of PolyASM: the exponential, the
//! softmax, the sine, the cosine and the power over binary32 and binary64
//! values, and the power over the elements of slices.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A machine that accelerates this set
//! spells an engine for every [`Name`].

#![feature(core_float_math)]
#![feature(float_minimum_maximum)]
#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::{f32::math as binary32, f64::math as binary64, str::FromStr};

/// Declares the functions of this set over each element type, with its math,
/// the integer type of its width, the bits of its significand, the bias of
/// its exponent and the sine, the cosine and the power of `libm` at its
/// width: the variants of [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! math {
    ($(
        $ty:ident $Ty:ident $math:ident $int:ident
            $digits:literal $bias:literal $sin:ident $cos:ident $pow:ident;
    )+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Exp, $Ty)},
                ${concat(Softmax, $Ty)},
                ${concat(Sin, $Ty)},
                ${concat(Cos, $Ty)},
                ${concat(Pow, $Ty)},
                ${concat(Powers, $Ty)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("exp_", stringify!($ty)) => {
                            Ok(Self::${concat(Exp, $Ty)})
                        }
                        concat!("softmax_", stringify!($ty)) => {
                            Ok(Self::${concat(Softmax, $Ty)})
                        }
                        concat!("sin_", stringify!($ty)) => {
                            Ok(Self::${concat(Sin, $Ty)})
                        }
                        concat!("cos_", stringify!($ty)) => {
                            Ok(Self::${concat(Cos, $Ty)})
                        }
                        concat!("pow_", stringify!($ty)) => {
                            Ok(Self::${concat(Pow, $Ty)})
                        }
                        concat!("powers_", stringify!($ty)) => {
                            Ok(Self::${concat(Powers, $Ty)})
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        $(
            /// Answers `e` raised to `value`: the argument clamps to the range
            /// whose answers round to finite values or to their limits, splits
            /// into `n · ln(2) + r` with `n` a whole number, the series of
            /// `e^r` sums, and the sum scales by `2^n` in two halves so each
            /// power stays normal.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(exp_, $ty)})]
            #[expect(
                clippy::as_conversions,
                reason = "`n` converts as `TruncSatS` does"
            )]
            pub extern "polyasm" fn ${concat(__exp_, $ty)}(value: $ty) -> $ty {
                let [low, high] = consts::${concat(EXP_BOUNDS_, $Ty)};
                let x = value.maximum(low).minimum(high);
                let n = $math::round_ties_even(x * ::core::$ty::consts::LOG2_E);
                let parts = consts::${concat(EXP_LN2_, $Ty)};
                let r = parts.iter().fold(x, |r, &part| r - n * part);
                let series = consts::${concat(EXP_SERIES_, $Ty)};
                let sum = series.iter().rev().fold(0.0, |sum, &c| sum * r + c);
                let whole = n as $int;
                let half = whole >> 1;
                [half, whole - half].into_iter().fold(sum, |sum, k| {
                    let bits = ((k + $bias) << $digits).cast_unsigned();
                    sum * <$ty>::from_bits(bits)
                })
            }

            /// Writes into `to` the softmax of `from`, each of the same count
            /// of elements: the exponential of each element less the largest
            /// one, over the sum of those exponentials.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(softmax_, $ty)})]
            pub extern "polyasm" fn ${concat(__softmax_, $ty)}(
                to: &mut [$ty],
                from: &[$ty],
            ) {
                let peak = from
                    .iter()
                    .fold($ty::NEG_INFINITY, |peak, &x| peak.max(x));
                let mut sum = 0.0;
                for (to, &x) in to.iter_mut().zip(from) {
                    *to = ${concat(__exp_, $ty)}(x - peak);
                    sum += *to;
                }
                to.iter_mut().for_each(|to| *to /= sum);
            }

            /// Answers the sine of `value` radians.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(sin_, $ty)})]
            pub extern "polyasm" fn ${concat(__sin_, $ty)}(value: $ty) -> $ty {
                ::libm::$sin(value)
            }

            /// Answers the cosine of `value` radians.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(cos_, $ty)})]
            pub extern "polyasm" fn ${concat(__cos_, $ty)}(value: $ty) -> $ty {
                ::libm::$cos(value)
            }

            /// Answers `base` raised to `exponent`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(pow_, $ty)})]
            pub extern "polyasm" fn ${concat(__pow_, $ty)}(
                base: $ty,
                exponent: $ty,
            ) -> $ty {
                ::libm::$pow(base, exponent)
            }

            /// Writes into each element of `to` the element of `base` at its
            /// place raised to the element of `exponent` at its place.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(powers_, $ty)})]
            pub extern "polyasm" fn ${concat(__powers_, $ty)}(
                to: &mut [$ty],
                base: &[$ty],
                exponent: &[$ty],
            ) {
                for ((to, &x), &y) in to.iter_mut().zip(base).zip(exponent) {
                    *to = ${concat(__pow_, $ty)}(x, y);
                }
            }
        )+
    };
}

math! {
    f32 F32 binary32 i32 23 127 sinf cosf powf;
    f64 F64 binary64 i64 52 1023 sin cos pow;
}
