//! `y += alpha · x` over two slices.

use crate::intrinsics;

/// `y += alpha · x` over two slices.
pub trait Axpy: Sized {
    /// Adds `alpha` times each element of `x` into the element of `y`.
    fn axpy(alpha: Self, x: &[Self], y: &mut [Self]);

    /// Adds into `y` each element of `alpha` times its row of `x`, row `t`
    /// starting `t · stride` elements into `x`, in the order of the rows,
    /// over the rows whose `y.len()` elements lie in `x`: the bits of
    /// [`Axpy::axpy`] of each row in turn.
    fn axpys(alpha: &[Self], x: &[Self], stride: usize, y: &mut [Self]);

    /// Writes into each element of `z` the element of `y` plus `alpha` times
    /// the element of `x` at its place: the bits of [`Axpy::axpy`] over a
    /// copy of `y`.
    fn axpy_to(alpha: Self, x: &[Self], y: &[Self], z: &mut [Self]);
}

macro_rules! impl_axpy {
    [ $( { $ty:ty => $f:ident, $g:ident, $h:ident } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Axpy for $ty {
                #[inline(always)]
                fn axpy(alpha: $ty, x: &[$ty], y: &mut [$ty]) {
                    intrinsics::$f(alpha, x, y)
                }

                #[inline(always)]
                fn axpys(alpha: &[$ty], x: &[$ty], stride: usize, y: &mut [$ty]) {
                    intrinsics::$g(alpha, x, stride, y)
                }

                #[inline(always)]
                fn axpy_to(alpha: $ty, x: &[$ty], y: &[$ty], z: &mut [$ty]) {
                    intrinsics::$h(alpha, x, y, z)
                }
            }
        )*
    };
}

impl_axpy![
    { f32 => __axpy_f32, __axpys_f32, __axpy_to_f32 },
    { f64 => __axpy_f64, __axpys_f64, __axpy_to_f64 },
    { i32 => __axpy_i32, __axpys_i32, __axpy_to_i32 },
    { i64 => __axpy_i64, __axpys_i64, __axpy_to_i64 },
];
