//! The folds of each row of a matrix within the tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::intrinsics;

/// The folds of each row of a matrix within the tolerance `TOLERANCE`.
pub trait Rows<const TOLERANCE: Tolerance>: Sized {
    /// Writes into each element of `y` the sum of one row of `columns`
    /// elements of `a`, within `TOLERANCE` of the exact answer.
    fn rows_sum(columns: usize, a: &[Self], y: &mut [Self]);

    /// Writes into each element of `y` the largest of one row of `columns`
    /// elements of `a`.
    fn rows_max(columns: usize, a: &[Self], y: &mut [Self]);

    /// Writes into each element of `y` the smallest of one row of `columns`
    /// elements of `a`.
    fn rows_min(columns: usize, a: &[Self], y: &mut [Self]);

    /// Writes into each element of `y` the mean of one row of `columns`
    /// elements of `a`, within `TOLERANCE` of the exact answer.
    fn rows_mean(columns: usize, a: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Rows<TOLERANCE> for f32 {
    #[inline(always)]
    fn rows_sum(columns: usize, a: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__rows_sum_f32_exact(columns, a, y),
            Tolerance::Micro => {
                intrinsics::__rows_sum_f32_within_micro(columns, a, y)
            }
            Tolerance::Milli => {
                intrinsics::__rows_sum_f32_within_milli(columns, a, y)
            }
        }
    }

    #[inline(always)]
    fn rows_max(columns: usize, a: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__rows_max_f32_exact(columns, a, y),
            Tolerance::Micro => {
                intrinsics::__rows_max_f32_within_micro(columns, a, y)
            }
            Tolerance::Milli => {
                intrinsics::__rows_max_f32_within_milli(columns, a, y)
            }
        }
    }

    #[inline(always)]
    fn rows_min(columns: usize, a: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__rows_min_f32_exact(columns, a, y),
            Tolerance::Micro => {
                intrinsics::__rows_min_f32_within_micro(columns, a, y)
            }
            Tolerance::Milli => {
                intrinsics::__rows_min_f32_within_milli(columns, a, y)
            }
        }
    }

    #[inline(always)]
    fn rows_mean(columns: usize, a: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => {
                intrinsics::__rows_mean_f32_exact(columns, a, y)
            }
            Tolerance::Micro => {
                intrinsics::__rows_mean_f32_within_micro(columns, a, y)
            }
            Tolerance::Milli => {
                intrinsics::__rows_mean_f32_within_milli(columns, a, y)
            }
        }
    }
}

#[cfg(not(bootstrap))]
impl Rows<{ Tolerance::Exact }> for i32 {
    #[inline(always)]
    fn rows_sum(columns: usize, a: &[i32], y: &mut [i32]) {
        intrinsics::__rows_sum_i32(columns, a, y)
    }

    #[inline(always)]
    fn rows_max(columns: usize, a: &[i32], y: &mut [i32]) {
        intrinsics::__rows_max_i32(columns, a, y)
    }

    #[inline(always)]
    fn rows_min(columns: usize, a: &[i32], y: &mut [i32]) {
        intrinsics::__rows_min_i32(columns, a, y)
    }

    #[inline(always)]
    fn rows_mean(columns: usize, a: &[i32], y: &mut [i32]) {
        intrinsics::__rows_mean_i32(columns, a, y)
    }
}
