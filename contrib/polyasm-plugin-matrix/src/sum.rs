//! The sum of the elements of a slice within the tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::intrinsics;

/// The sum of the elements of a slice within the tolerance `TOLERANCE`.
pub trait Sum<const TOLERANCE: Tolerance>: Sized {
    /// Answers the sum of the elements of `a`, within `TOLERANCE` of the
    /// exact answer.
    fn sum(a: &[Self]) -> Self;
}

macro_rules! impl_sum {
    [ $( { $ty:ty => $f:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Sum<{ Tolerance::Exact }> for $ty {
                #[inline(always)]
                fn sum(a: &[$ty]) -> $ty {
                    intrinsics::$f(a)
                }
            }
        )*
    };
    [ $( { $ty:ty => $exact:ident, $micro:ident, $milli:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl<const TOLERANCE: Tolerance> Sum<TOLERANCE> for $ty {
                #[inline(always)]
                fn sum(a: &[$ty]) -> $ty {
                    match TOLERANCE {
                        Tolerance::Exact => intrinsics::$exact(a),
                        Tolerance::Micro => intrinsics::$micro(a),
                        Tolerance::Milli => intrinsics::$milli(a),
                    }
                }
            }
        )*
    };
}

impl_sum![
    { f32 => __sum_f32_exact, __sum_f32_within_micro, __sum_f32_within_milli },
    { f64 => __sum_f64_exact, __sum_f64_within_micro, __sum_f64_within_milli },
];

impl_sum![
    { i32 => __sum_i32 },
    { i64 => __sum_i64 },
];
