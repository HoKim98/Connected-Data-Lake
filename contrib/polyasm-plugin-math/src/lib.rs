//! The math extension instruction set of PolyASM: the exponential, the
//! softmax, the sine, the cosine, the power, the fused product and sum and
//! the scale by a power of two over binary32 and binary64 values, and the
//! power over the elements of slices.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A machine that accelerates this set
//! spells an engine for every [`Name`].
//!
//! The vector unit of an RNGD card spells the binary32 functions of this
//! set, each one TUC Start command (opcode 16) of the Vector form (unit mask
//! 43) over one Main image between DMA_W commands (opcode 22) and the Wait
//! command (opcode 17) on the Start: `exp_f32` the Exp unit (12), `sin_f32`
//! and `cos_f32` the FPU (11) with the codes Sin (9) and Cos (10) over
//! `|x| <= 2π`, `pow_f32` the FPU logarithm (code 8) of the base, the Mul0
//! unit (13) by the exponent and the Exp unit in turn, and `softmax_f32`
//! the reduce unit FloatMax (4), the FMA SubF (2), the Exp unit, the reduce
//! unit FloatAdd (3) and the FPU Div (1) in turn. Expected: each value
//! within the tolerance of the official EDF task of the same function. The
//! other binary32 functions and the binary64 functions keep this body on the
//! host.

#![feature(core_float_math)]
#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::{
    array, f32::math as binary32, f64::consts::FRAC_1_SQRT_2, str::FromStr,
};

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
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Exp, $Ty)},
                ${concat(Softmax, $Ty)},
                ${concat(Sin, $Ty)},
                ${concat(Cos, $Ty)},
                ${concat(Pow, $Ty)},
                ${concat(Powers, $Ty)},
                ${concat(PowSpecial, $Ty)},
                ${concat(SinSpecial, $Ty)},
                ${concat(CosSpecial, $Ty)},
                ${concat(Fma, $Ty)},
                ${concat(Ldexp, $Ty)},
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
                    )+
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
            #[::core::polyasm::extension(math, ${concat(exp_, $ty)})]
            #[expect(
                clippy::as_conversions,
                reason = "`k` lies in the low 32 bits, which the cast keeps"
            )]
            pub extern "polyasm" fn ${concat(__exp_, $ty)}(value: $ty) -> $ty {
                let fused = ${concat(__fma_, $ty)};
                let [bound, log2, round, high, low] =
                    consts::${concat(EXP_, $Ty)};
                let size = value.abs();
                let size = if size > bound { bound } else { size };
                let x = size.copysign(value);
                let t = fused(x, log2, round);
                let k = t - round;
                let r = fused(k, low, fused(k, high, x));
                let series = consts::${concat(EXP_SERIES_, $Ty)};
                let sum = series[1..]
                    .iter()
                    .fold(series[0], |sum, &c| fused(sum, r, c));
                let y = fused(fused(sum, r, 1.0), r, 1.0);
                let whole = t.to_bits().wrapping_sub(round.to_bits()) as i32;
                ${concat(__ldexp_, $ty)}(y, whole).abs()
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
                $sin(value)
            }

            /// Answers the cosine of `value` radians.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(cos_, $ty)})]
            pub extern "polyasm" fn ${concat(__cos_, $ty)}(value: $ty) -> $ty {
                $cos(value)
            }

            /// Answers `base` raised to `exponent`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(pow_, $ty)})]
            pub extern "polyasm" fn ${concat(__pow_, $ty)}(
                base: $ty,
                exponent: $ty,
            ) -> $ty {
                $pow(base, exponent)
            }

            /// Writes into each element of `to` the element of `base` at its
            /// place raised to the element of `exponent` at its place: one
            /// element at once, every longer walk element by element.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(math, ${concat(powers_, $ty)})]
            pub extern "polyasm" fn ${concat(__powers_, $ty)}(
                to: &mut [$ty],
                base: &[$ty],
                exponent: &[$ty],
            ) {
                if let ([to], [x], [y]) = (&mut *to, base, exponent) {
                    *to = ${concat(__pow_, $ty)}(*x, *y);
                    return;
                }
                for ((to, &x), &y) in to.iter_mut().zip(base).zip(exponent) {
                    *to = ${concat(__pow_, $ty)}(x, y);
                }
            }

            /// Answers `base` raised to `exponent` over every argument, the
            /// special ones the power leaves to it among them, in
            /// straight-line code over its lanes.
            #[cfg(not(bootstrap))]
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
            #[::core::polyasm::extension(math, ${concat(cos_special_, $ty)})]
            pub extern "polyasm" fn ${concat(__cos_special_, $ty)}(
                value: $ty,
            ) -> $ty {
                $cos_special(value)
            }

            /// Answers `a·b + c`, rounded once.
            #[cfg(not(bootstrap))]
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
            #[::core::polyasm::extension(math, ${concat(ldexp_, $ty)})]
            pub extern "polyasm" fn ${concat(__ldexp_, $ty)}(
                value: $ty,
                exponent: i32,
            ) -> $ty {
                ::libm::$ldexp(value, exponent)
            }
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
    let normal = e.abs().to_bits() < consts::POW_BOUNDS[1].to_bits();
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
fn exponent<const SPECIAL: bool>(x: f32, y: f32) -> (f32, f64) {
    let [shift, _, low, high] = consts::POW_BOUNDS;
    let size = x.abs();
    let bits = f64::from(size).to_bits().cast_signed();
    let k = (bits - FRAC_1_SQRT_2.to_bits().cast_signed()) >> 52;
    let t = f64::from_bits((bits - (k << 52)).cast_unsigned()) - 1.0;
    let (t2, q) = (t * t, self::pairs::<11, 6>(consts::POW_LOGARITHM, t));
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
    let (f2, p) = (f * f, self::pairs::<6, 3>(consts::POW_SERIES, f));
    let [p] = self::pairs::<2, 1>(self::pairs::<3, 2>(p, f2), f2 * f2);
    (__fma_f64(p, f * scale, scale) as f32, product)
}

/// Answers one level of the scheme of Estrin over `terms` at the power `x`:
/// each pair of terms, from the lowest on, as one fused step of the higher
/// one times `x` and the lower one, and a last term without a pair as it
/// stands.
#[cfg(not(bootstrap))]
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
fn wave<const COSINE: bool, const SPECIAL: bool>(x: f32) -> f32 {
    let [inverse, shift, high, middle, low, range, tiny] = consts::WAVE;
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

/// Answers the series `SINE` of `sin(r)` in the order of Horner, its sign
/// flipped where the high bit of `turn` stands and, for the sine, where `x`
/// is negative.
#[cfg(not(bootstrap))]
fn series<const COSINE: bool>(x: f32, r: f32, turn: u32) -> f32 {
    let (q, [s0, s1, s2, s3]) = (r * r, consts::SINE);
    let sum = [s2, s1, s0]
        .into_iter()
        .fold(s3, |sum, s| __fma_f32(sum, q, s));
    let y = __fma_f32(sum * q, r, r);
    let sign = if COSINE { 0 } else { x.to_bits() & (1 << 31) };
    f32::from_bits(y.to_bits() ^ (sign ^ turn))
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
fn reduction<const COSINE: bool>(x: f32) -> f32 {
    let (size, words) = (x.abs(), u64::from(u32::MAX));
    let bits = size.to_bits();
    let at = 311 - (bits >> 23);
    let [low, high] = self::window(at);
    let m = u64::from((bits & 0x007f_ffff) | 0x0080_0000);
    let [t0, t1, t2] = [low & words, low >> 32, high & words].map(|a| a * m);
    let (p0, carry) = t0.overflowing_add(t1 << 32);
    let p1 = (t1 >> 32) + t2 + u64::from(carry) + (u64::from(COSINE) << 30);
    let p1 = p1 & words;
    let n = ((p1 + (1 << 30)) >> 31) & 1;
    let p1 = p1.wrapping_sub(n << 31) & words;
    let f = ((p1 << 32) | (p0 >> 32)).cast_signed();
    let r = (f as f64 * consts::WAVE_SCALE) as f32;
    let z = self::series::<COSINE>(x, r, (n as u32) << 31);
    if size < f32::INFINITY { z } else { x - x }
}

/// Answers the 128 bits of `INVERSE_PI` from bit `at` on, counted from its
/// lowest bit, below `512`, in two words from the low one on, its bits past
/// the highest one zero: its words move by 256, 128 and 64 bits where `at`
/// holds each, then each word takes the rest of the shift from the next one.
#[cfg(not(bootstrap))]
fn window(at: u32) -> [u64; 2] {
    let words = consts::INVERSE_PI;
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
