//! The running fold `FOLD` along rows within the tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::{consts::Running, intrinsics};

/// The running fold `FOLD` along rows within the tolerance `TOLERANCE`.
pub trait Scan<const FOLD: Running, const TOLERANCE: Tolerance>: Sized {
    /// Writes into each element of `y` the running fold `FOLD` of the row of
    /// `columns` elements of `x` at its place, from the start of the row up
    /// to that element, within `TOLERANCE` of the exact answer.
    fn scan(columns: usize, x: &[Self], y: &mut [Self]);

    /// Writes into each element of `y` the running fold `FOLD` of the row of
    /// `columns` elements of `x` at its place, from the end of the row back
    /// to that element, within `TOLERANCE` of the exact answer.
    fn scan_reverse(columns: usize, x: &[Self], y: &mut [Self]);
}

/// Writes the impl of [`Scan`] for `f32`, one arm per fold and tolerance.
macro_rules! impl_scan {
    ($(($fold:ident, $tolerance:ident) => $forward:ident, $reverse:ident;)+) => {
        #[cfg(not(bootstrap))]
        impl<const FOLD: Running, const TOLERANCE: Tolerance>
            Scan<FOLD, TOLERANCE> for f32
        {
            #[inline(always)]
            fn scan(columns: usize, x: &[f32], y: &mut [f32]) {
                match (FOLD, TOLERANCE) {
                    $(
                        (Running::$fold, Tolerance::$tolerance) => {
                            intrinsics::$forward(columns, x, y)
                        }
                    )+
                }
            }

            #[inline(always)]
            fn scan_reverse(columns: usize, x: &[f32], y: &mut [f32]) {
                match (FOLD, TOLERANCE) {
                    $(
                        (Running::$fold, Tolerance::$tolerance) => {
                            intrinsics::$reverse(columns, x, y)
                        }
                    )+
                }
            }
        }
    };
}

impl_scan! {
    (Sum, Exact) => __scan_sum_f32_exact, __scan_sum_reverse_f32_exact;
    (Sum, Micro) => __scan_sum_f32_within_micro, __scan_sum_reverse_f32_within_micro;
    (Sum, Milli) => __scan_sum_f32_within_milli, __scan_sum_reverse_f32_within_milli;
    (Product, Exact) => __scan_product_f32_exact, __scan_product_reverse_f32_exact;
    (Product, Micro) => __scan_product_f32_within_micro, __scan_product_reverse_f32_within_micro;
    (Product, Milli) => __scan_product_f32_within_milli, __scan_product_reverse_f32_within_milli;
    (Largest, Exact) => __scan_largest_f32_exact, __scan_largest_reverse_f32_exact;
    (Largest, Micro) => __scan_largest_f32_within_micro, __scan_largest_reverse_f32_within_micro;
    (Largest, Milli) => __scan_largest_f32_within_milli, __scan_largest_reverse_f32_within_milli;
    (Smallest, Exact) => __scan_smallest_f32_exact, __scan_smallest_reverse_f32_exact;
    (Smallest, Micro) => __scan_smallest_f32_within_micro, __scan_smallest_reverse_f32_within_micro;
    (Smallest, Milli) => __scan_smallest_f32_within_milli, __scan_smallest_reverse_f32_within_milli;
}
