//! `y += alpha · x` over two slices.

use crate::intrinsics;

/// `y += alpha · x` over two slices.
pub trait Axpy: Sized {
    /// Adds `alpha` times each element of `x` into the element of `y`.
    fn axpy(alpha: Self, x: &[Self], y: &mut [Self]);
}

macro_rules! impl_axpy {
    [ $( { $ty:ty => $f:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Axpy for $ty {
                #[inline(always)]
                fn axpy(alpha: $ty, x: &[$ty], y: &mut [$ty]) {
                    intrinsics::$f(alpha, x, y)
                }
            }
        )*
    };
}

impl_axpy![
    { f32 => __axpy_f32 },
    { f64 => __axpy_f64 },
    { i32 => __axpy_i32 },
    { i64 => __axpy_i64 },
];
