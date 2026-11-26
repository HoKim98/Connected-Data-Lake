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
//!
//! [`Copies`], [`Softmaxes`], [`Zips`] and [`Products`] answer the copy, the
//! softmax, the binary element-wise functions and the product of strided
//! tensors of [`super::op`] over every encoding: wherever the code runs, the
//! impl of [`View`] issues the copy, the softmax, the zip and the product
//! instruction of `polyasm_plugin_dense`, whose bodies carry them.

use core::{num::Wrapping, ops::Add};

use polyasm_plugin_dense::Operand;

use super::op::View;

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

/// The copy of a strided tensor into another encoding.
pub trait Copies: Sized {
    /// Writes every element of `x`, broadcast to `out`, into `out` in its
    /// encoding, and answers its status word.
    fn copy(out: Self, x: Self) -> u64;
}

impl Copies for View {
    #[inline(always)]
    fn copy(out: View, x: View) -> u64 {
        polyasm_plugin_dense::__copy(out.into(), x.into())
    }
}

/// The folds of a strided tensor over some of its axes in every encoding.
pub trait Folds: Sized {
    /// Writes into `out` one fold `op` over the axes of `x` the bitmask
    /// `axes` names, `out` at the rank of `x` with each folded axis of
    /// extent one, and answers its status word.
    fn fold(out: Self, x: Self, op: u64, axes: u64) -> u64;
}

impl Folds for View {
    #[inline(always)]
    fn fold(out: View, x: View, op: u64, axes: u64) -> u64 {
        polyasm_plugin_dense::__fold(out.into(), x.into(), op, axes)
    }
}

/// The unary element-wise functions of a strided tensor over every encoding.
pub trait Maps: Sized {
    /// Writes `out = op(x)` for one unary op code and its two scalar
    /// attributes, and answers its status word.
    fn map(out: Self, x: Self, op: u64, first: f64, second: f64) -> u64;
}

impl Maps for View {
    #[inline(always)]
    fn map(out: View, x: View, op: u64, first: f64, second: f64) -> u64 {
        polyasm_plugin_dense::__map(out.into(), x.into(), op, first, second)
    }
}

/// The softmax of a strided tensor over one axis in every encoding.
pub trait Softmaxes: Sized {
    /// Writes the softmax of `x` over its axis `axis` into `out`,
    /// `log_softmax` where `log`, and answers its status word.
    fn softmax(out: Self, x: Self, axis: usize, log: bool) -> u64;
}

impl Softmaxes for View {
    #[inline(always)]
    fn softmax(out: View, x: View, axis: usize, log: bool) -> u64 {
        polyasm_plugin_dense::__softmax(out.into(), x.into(), axis, log)
    }
}

/// The binary element-wise functions of strided tensors over every encoding.
pub trait Zips: Sized {
    /// Writes `out = a op alpha · b` for one binary op code, `b` absent
    /// taking `constant`, and answers its status word.
    fn zip(
        out: Self,
        a: Self,
        b: Option<Self>,
        op: u64,
        constant: f64,
        alpha: f64,
    ) -> u64;
}

impl Zips for View {
    #[inline(always)]
    fn zip(
        out: View,
        a: View,
        b: Option<View>,
        op: u64,
        constant: f64,
        alpha: f64,
    ) -> u64 {
        let b = b.map(Operand::from);
        polyasm_plugin_dense::__zip(
            out.into(),
            a.into(),
            b,
            op,
            constant,
            alpha,
        )
    }
}

/// The product of two strided tensors over every encoding.
pub trait Products: Sized {
    /// Writes `out = alpha · (a @ b) + bias` over the innermost two axes,
    /// every outer axis a batch, and answers its status word.
    fn gemm(out: Self, a: Self, b: Self, bias: Option<Self>, alpha: f64)
    -> u64;
}

impl Products for View {
    #[inline(always)]
    fn gemm(
        out: View,
        a: View,
        b: View,
        bias: Option<View>,
        alpha: f64,
    ) -> u64 {
        let bias = bias.map(Operand::from);
        polyasm_plugin_dense::__gemm(
            out.into(),
            a.into(),
            b.into(),
            bias,
            alpha,
        )
    }
}

impl From<View> for Operand {
    #[inline(always)]
    fn from(view: View) -> Self {
        let View {
            address,
            encoding,
            rank,
            extents,
            strides,
        } = view;
        Self {
            address,
            encoding,
            rank,
            extents,
            strides,
        }
    }
}
