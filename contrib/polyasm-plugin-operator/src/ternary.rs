//! The ternary operators of one floating-point type.

use crate::intrinsics;

/// The ternary operators of one floating-point type.
pub trait Ternary: Sized {
    /// Writes `a · b + c`, rounded once, into `count` elements of `y`.
    fn fma(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `c + (value · a) · b` into `count` elements of `y`.
    fn addcmul(
        value: Self,
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `c + (value · a) / b` into `count` elements of `y`.
    fn addcdiv(
        value: Self,
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes the step from `a` toward `b` by the weight `c` into `count`
    /// elements of `y`.
    fn lerp(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );

    /// Writes `a` clamped between `b` and `c` into `count` elements of `y`.
    fn clamp(
        count: usize,
        strides: [usize; 4],
        a: &[Self],
        b: &[Self],
        c: &[Self],
        y: &mut [Self],
    );
}

macro_rules! impl_ternary {
    [ $( { $ty:ty => $fma:ident, $addcmul:ident, $addcdiv:ident, $lerp:ident, $clamp:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Ternary for $ty {
                #[inline(always)]
                fn fma(
                    count: usize,
                    strides: [usize; 4],
                    a: &[$ty],
                    b: &[$ty],
                    c: &[$ty],
                    y: &mut [$ty],
                ) {
                    intrinsics::$fma(count, strides, a, b, c, y)
                }

                #[inline(always)]
                fn addcmul(
                    value: $ty,
                    count: usize,
                    strides: [usize; 4],
                    a: &[$ty],
                    b: &[$ty],
                    c: &[$ty],
                    y: &mut [$ty],
                ) {
                    intrinsics::$addcmul(value, count, strides, a, b, c, y)
                }

                #[inline(always)]
                fn addcdiv(
                    value: $ty,
                    count: usize,
                    strides: [usize; 4],
                    a: &[$ty],
                    b: &[$ty],
                    c: &[$ty],
                    y: &mut [$ty],
                ) {
                    intrinsics::$addcdiv(value, count, strides, a, b, c, y)
                }

                #[inline(always)]
                fn lerp(
                    count: usize,
                    strides: [usize; 4],
                    a: &[$ty],
                    b: &[$ty],
                    c: &[$ty],
                    y: &mut [$ty],
                ) {
                    intrinsics::$lerp(count, strides, a, b, c, y)
                }

                #[inline(always)]
                fn clamp(
                    count: usize,
                    strides: [usize; 4],
                    a: &[$ty],
                    b: &[$ty],
                    c: &[$ty],
                    y: &mut [$ty],
                ) {
                    intrinsics::$clamp(count, strides, a, b, c, y)
                }
            }
        )*
    };
}

impl_ternary![
    { f32 => __fma_f32, __addcmul_f32, __addcdiv_f32, __lerp_f32, __clamp_f32 },
    { f64 => __fma_f64, __addcmul_f64, __addcdiv_f64, __lerp_f64, __clamp_f64 },
];
