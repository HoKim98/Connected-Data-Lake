//! The operator extension instruction set of PolyASM: the fused product and
//! sum, `addcmul`, `addcdiv`, `lerp` and `clamp` over `f32` and `f64`
//! elements.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. Each function writes `count` elements
//! of `y`: element `i` of `a`, `b`, `c` and `y` lies at `i` times its stride
//! in `strides`, and a stride of zero repeats the first element. Every
//! operation rounds once into the element type. A machine that accelerates
//! this set spells an engine for every [`Name`].

#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code))]
#![no_std]

pub mod consts;

use ::core::str::FromStr;

/// Declares the functions of this set over each element type, with the fused
/// product and sum of the type: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! operator {
    ($($ty:ident $Ty:ident: $fused:path;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Fma, $Ty)},
                ${concat(Addcmul, $Ty)},
                ${concat(Addcdiv, $Ty)},
                ${concat(Lerp, $Ty)},
                ${concat(Clamp, $Ty)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("fma_", stringify!($ty)) => {
                            Ok(Self::${concat(Fma, $Ty)})
                        }
                        concat!("addcmul_", stringify!($ty)) => {
                            Ok(Self::${concat(Addcmul, $Ty)})
                        }
                        concat!("addcdiv_", stringify!($ty)) => {
                            Ok(Self::${concat(Addcdiv, $Ty)})
                        }
                        concat!("lerp_", stringify!($ty)) => {
                            Ok(Self::${concat(Lerp, $Ty)})
                        }
                        concat!("clamp_", stringify!($ty)) => {
                            Ok(Self::${concat(Clamp, $Ty)})
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        $(
            /// Writes `a·b + c`, rounded once, into `y`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(operator, ${concat(fma_, $ty)})]
            pub extern "polyasm" fn ${concat(__fma_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, $fused);
            }

            /// Writes `c + (value·a)·b` into `y`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(operator, ${concat(addcmul_, $ty)})]
            pub extern "polyasm" fn ${concat(__addcmul_, $ty)}(
                value: $ty,
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, |a, b, c| {
                    c + value * a * b
                });
            }

            /// Writes `c + (value·a)/b` into `y`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(operator, ${concat(addcdiv_, $ty)})]
            pub extern "polyasm" fn ${concat(__addcdiv_, $ty)}(
                value: $ty,
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, |a, b, c| {
                    c + value * a / b
                });
            }

            /// Writes the value from `a` toward `b` by the weight `c` into
            /// `y`, from the nearer end.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(operator, ${concat(lerp_, $ty)})]
            pub extern "polyasm" fn ${concat(__lerp_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, |a, b, c| {
                    let span = b - a;
                    if c.abs() < 0.5 {
                        a + c * span
                    } else {
                        b - span * (1.0 - c)
                    }
                });
            }

            /// Writes `a` clamped between `b` and `c` into `y`, `max` before
            /// `min`, and NaN where any of them is NaN.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(operator, ${concat(clamp_, $ty)})]
            pub extern "polyasm" fn ${concat(__clamp_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, |a, b, c| {
                    if a.is_nan() || b.is_nan() || c.is_nan() {
                        <$ty>::NAN
                    } else {
                        let low = if a < b { b } else { a };
                        if c < low { c } else { low }
                    }
                });
            }
        )+
    };
}

operator! {
    f32 F32: self::fused32;
    f64 F64: self::fused64;
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y`, for `count` elements at `strides`: one element at any strides and up
/// to [`consts::SHORT`] dense or repeated elements in place, in the caller its
/// fallback joins, and every other walk in [`self::apart`].
fn each<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    match (strides, count) {
        (_, 0 | 1) | ([1, 1, 1, 1] | [1, 0, 0, 1], ..=consts::SHORT) => {
            self::walk(count, strides, operands, y, each);
        }
        _ => self::apart(count, strides, operands, y, each),
    }
}

/// Writes the walk of [`self::each`] in a function of its own.
#[inline(never)]
fn apart<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    self::walk(count, strides, operands, y, each);
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y`, for `count` elements at `strides`.
#[inline(always)]
fn walk<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    let ([a, b, c], [at, bt, ct, yt]) = (operands, strides);
    match (at, bt, ct, yt, b.first(), c.first()) {
        (1, 1, 1, 1, ..) => {
            let (y, a, b, c) =
                (&mut y[..count], &a[..count], &b[..count], &c[..count]);
            for (((y, &a), &b), &c) in y.iter_mut().zip(a).zip(b).zip(c) {
                *y = each(a, b, c);
            }
        }
        (1, 0, 0, 1, Some(&b), Some(&c)) => {
            for (y, &a) in y[..count].iter_mut().zip(&a[..count]) {
                *y = each(a, b, c);
            }
        }
        (1.., 1, 1, 1, ..) => {
            let (y, b, c) = (&mut y[..count], &b[..count], &c[..count]);
            let a = a.chunks(at).map(|chunk| chunk[0]);
            for (((y, a), &b), &c) in y.iter_mut().zip(a).zip(b).zip(c) {
                *y = each(a, b, c);
            }
        }
        (1.., 1.., 1.., 1.., ..) => {
            let y = y.iter_mut().step_by(yt).take(count);
            let a = a.iter().step_by(at).zip(b.iter().step_by(bt));
            for (y, ((&a, &b), &c)) in y.zip(a.zip(c.iter().step_by(ct))) {
                *y = each(a, b, c);
            }
        }
        _ => {
            for i in 0..count {
                y[i * yt] = each(a[i * at], b[i * bt], c[i * ct]);
            }
        }
    }
}

/// `a·b + c` rounded once into binary32: the product is exact in binary64,
/// the sum rounds to odd in binary64 and then to nearest binary32.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to the nearest binary32 with ties to even"
)]
fn fused32(a: f32, b: f32, c: f32) -> f32 {
    let product = f64::from(a) * f64::from(b);
    let sum = product + f64::from(c);
    let back = sum - product;
    let lost = (product - (sum - back)) + (f64::from(c) - back);
    if lost == 0.0 || !sum.is_finite() {
        return sum as f32;
    }
    let bits = sum.to_bits();
    let odd = if bits & 1 == 1 {
        sum
    } else if (lost > 0.0) == (sum > 0.0) {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    };
    odd as f32
}

/// `a·b + c` rounded once into binary64: the exact product split into a
/// rounded product and its error (Veltkamp's split, Dekker's product), the
/// sum's own error added back once.
fn fused64(a: f64, b: f64, c: f64) -> f64 {
    let split = |x: f64| {
        let held = 134_217_729.0 * x;
        let high = held - (held - x);
        (high, x - high)
    };
    let product = a * b;
    let (a_high, a_low) = split(a);
    let (b_high, b_low) = split(b);
    let error = ((a_high * b_high - product) + a_high * b_low + a_low * b_high)
        + a_low * b_low;
    let sum = product + c;
    if !sum.is_finite() {
        return sum;
    }
    let back = sum - product;
    let lost = (product - (sum - back)) + (c - back);
    sum + (lost + error)
}
