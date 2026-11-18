//! PolyASM's operator and gather instructions, as the traits the math module
//! specialises.
//!
//! [`Ternary`] answers the ternary operators of [`super::op`] over one
//! floating-point element type: each body computes where the code runs, and
//! on `target_abi = "polyasm"` the impl of `f32` and of `f64` issues the
//! instruction of `polyasm_plugin_operator` of each operator, whose fallback
//! carries the same body. Every operator writes `count` elements of `y`:
//! element `i` of `a`, `b`, `c` and `y` lies at `i` times its stride in
//! `strides`, and a stride of zero repeats the first element. Every
//! operation rounds once into the element type.
//!
//! [`Gathers`] answers the summed gather over a slice of integers: its body
//! computes where the code runs, and on `target_abi = "polyasm"` the impl of
//! `u32` issues the summed gather of `polyasm_plugin_vector`, whose fallback
//! carries the same body.

use core::{num::Wrapping, ops::Add};

/// The ternary operators over one floating-point element type.
pub trait Ternary: Sized {
    /// Writes `a·b + c`, rounded once, into `y`.
    fn fma(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `c + (value·a)·b` into `y`.
    fn addcmul(
        value: Self,
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `c + (value·a)/b` into `y`.
    fn addcdiv(
        value: Self,
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes the value from `a` toward `b` by the weight `c` into `y`, from
    /// the nearer end.
    fn lerp(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `a` clamped between `b` and `c` into `y`, `max` before `min`,
    /// and NaN where any of them is NaN.
    fn clamp(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );
}

/// Implements [`Ternary`] for each element type with the fused product and
/// sum of the type, computed where the code runs.
macro_rules! ternary {
    ($($ty:ident: $fused:path;)+) => {$(
        #[cfg(not(target_abi = "polyasm"))]
        impl Ternary for $ty {
            fn fma(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                self::each(count, strides, [a, b, c], y, $fused);
            }

            fn addcmul(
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

            fn addcdiv(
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

            fn lerp(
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

            fn clamp(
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
        }
    )+};
}

ternary! {
    f32: self::fused32;
    f64: self::fused64;
}

#[cfg(target_abi = "polyasm")]
impl Ternary for f32 {
    #[inline(always)]
    fn fma(
        count: usize,
        strides: [usize; 4],
        a: &[f32],
        b: &[f32],
        c: &[f32],
        y: &mut [f32],
    ) {
        polyasm_plugin_operator::__fma_f32(count, strides, a, b, c, y);
    }

    #[inline(always)]
    fn addcmul(
        value: f32,
        count: usize,
        strides: [usize; 4],
        a: &[f32],
        b: &[f32],
        c: &[f32],
        y: &mut [f32],
    ) {
        polyasm_plugin_operator::__addcmul_f32(
            value, count, strides, a, b, c, y,
        );
    }

    #[inline(always)]
    fn addcdiv(
        value: f32,
        count: usize,
        strides: [usize; 4],
        a: &[f32],
        b: &[f32],
        c: &[f32],
        y: &mut [f32],
    ) {
        polyasm_plugin_operator::__addcdiv_f32(
            value, count, strides, a, b, c, y,
        );
    }

    #[inline(always)]
    fn lerp(
        count: usize,
        strides: [usize; 4],
        a: &[f32],
        b: &[f32],
        c: &[f32],
        y: &mut [f32],
    ) {
        polyasm_plugin_operator::__lerp_f32(count, strides, a, b, c, y);
    }

    #[inline(always)]
    fn clamp(
        count: usize,
        strides: [usize; 4],
        a: &[f32],
        b: &[f32],
        c: &[f32],
        y: &mut [f32],
    ) {
        polyasm_plugin_operator::__clamp_f32(count, strides, a, b, c, y);
    }
}

#[cfg(target_abi = "polyasm")]
impl Ternary for f64 {
    #[inline(always)]
    fn fma(
        count: usize,
        strides: [usize; 4],
        a: &[f64],
        b: &[f64],
        c: &[f64],
        y: &mut [f64],
    ) {
        polyasm_plugin_operator::__fma_f64(count, strides, a, b, c, y);
    }

    #[inline(always)]
    fn addcmul(
        value: f64,
        count: usize,
        strides: [usize; 4],
        a: &[f64],
        b: &[f64],
        c: &[f64],
        y: &mut [f64],
    ) {
        polyasm_plugin_operator::__addcmul_f64(
            value, count, strides, a, b, c, y,
        );
    }

    #[inline(always)]
    fn addcdiv(
        value: f64,
        count: usize,
        strides: [usize; 4],
        a: &[f64],
        b: &[f64],
        c: &[f64],
        y: &mut [f64],
    ) {
        polyasm_plugin_operator::__addcdiv_f64(
            value, count, strides, a, b, c, y,
        );
    }

    #[inline(always)]
    fn lerp(
        count: usize,
        strides: [usize; 4],
        a: &[f64],
        b: &[f64],
        c: &[f64],
        y: &mut [f64],
    ) {
        polyasm_plugin_operator::__lerp_f64(count, strides, a, b, c, y);
    }

    #[inline(always)]
    fn clamp(
        count: usize,
        strides: [usize; 4],
        a: &[f64],
        b: &[f64],
        c: &[f64],
        y: &mut [f64],
    ) {
        polyasm_plugin_operator::__clamp_f64(count, strides, a, b, c, y);
    }
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y`, for `count` elements at `strides`.
#[cfg(not(target_abi = "polyasm"))]
fn each<T: Copy>(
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
#[cfg(not(target_abi = "polyasm"))]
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
#[cfg(not(target_abi = "polyasm"))]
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

/// The summed gather over one slice of an integer element type.
pub trait Gathers: Sized {
    /// Answers `start` plus, wrapping, the element of `from` each index of
    /// `indices` names, in order.
    fn gather_sum(start: Self, from: &[Self], indices: &[u32]) -> Self;
}

impl<T: Copy> Gathers for T
where
    Wrapping<T>: Add<Output = Wrapping<T>>,
{
    default fn gather_sum(start: T, from: &[T], indices: &[u32]) -> T {
        indices.iter().fold(start, |sum, &index| {
            let at = usize::try_from(index).unwrap_or(usize::MAX);
            (Wrapping(sum) + Wrapping(from[at])).0
        })
    }
}

#[cfg(target_abi = "polyasm")]
impl Gathers for u32 {
    #[inline(always)]
    fn gather_sum(start: u32, from: &[u32], indices: &[u32]) -> u32 {
        polyasm_plugin_vector::__gather_sum_u32(start, from, indices)
    }
}
