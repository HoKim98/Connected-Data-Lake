//! The sum of the products of each pair of elements of two slices within the
//! tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::intrinsics;

/// The sum of the products of each pair of elements of two slices within the
/// tolerance `TOLERANCE`.
pub trait Dot<const TOLERANCE: Tolerance>: Sized {
    /// Answers the sum of the products of the elements of `a` and `b`, within
    /// `TOLERANCE` of the exact answer.
    fn dot(a: &[Self], b: &[Self]) -> Self;
}

macro_rules! impl_dot {
    [ $( { $ty:ty => $f:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Dot<{ Tolerance::Exact }> for $ty {
                #[inline(always)]
                fn dot(a: &[$ty], b: &[$ty]) -> $ty {
                    intrinsics::$f(a, b)
                }
            }
        )*
    };
    [ $( { $ty:ty => $exact:ident, $micro:ident, $milli:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl<const TOLERANCE: Tolerance> Dot<TOLERANCE> for $ty {
                #[inline(always)]
                fn dot(a: &[$ty], b: &[$ty]) -> $ty {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$exact(a, b),
                        Tolerance::Micro => intrinsics::$micro(a, b),
                        Tolerance::Milli => intrinsics::$milli(a, b),
                    }
                }
            }
        )*
    };
}

impl_dot![
    { f32 => __dot_f32_exact, __dot_f32_within_micro, __dot_f32_within_milli },
    { f64 => __dot_f64_exact, __dot_f64_within_micro, __dot_f64_within_milli },
];

impl_dot![
    { i32 => __dot_i32 },
    { i64 => __dot_i64 },
];
