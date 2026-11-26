//! The normalization of rows by the root of their mean square within the
//! tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::intrinsics;

/// The normalization of rows by the root of their mean square within the
/// tolerance `TOLERANCE`.
pub trait Normalize<const TOLERANCE: Tolerance>: Sized {
    /// Writes into each row of `columns` elements of `y` the row of `x` at
    /// its place times the reciprocal root of the mean of its squares plus
    /// `epsilon`, times the element of `gain` at its column, within
    /// `TOLERANCE` of the exact answer.
    fn rms_norm(
        epsilon: Self,
        columns: usize,
        x: &[Self],
        gain: &[Self],
        y: &mut [Self],
    );

    /// Writes into each row of `columns` elements of `y` the row of `x` at
    /// its place less its mean, times the reciprocal root of the mean square
    /// of that centred row plus `epsilon`, times the element of `gain` at its
    /// column, plus the element of `shift` at its column, within `TOLERANCE`
    /// of the exact answer.
    fn layer_norm(
        epsilon: Self,
        columns: usize,
        x: &[Self],
        gain: &[Self],
        shift: &[Self],
        y: &mut [Self],
    );

    /// Adds into each element of `x` the element of `residual` at its
    /// place, then writes into `y` the [`Normalize::rms_norm`] of that sum,
    /// within `TOLERANCE` of the exact answer.
    fn residual_rms_norm(
        epsilon: Self,
        columns: usize,
        x: &mut [Self],
        residual: &[Self],
        gain: &[Self],
        y: &mut [Self],
    );

    /// Writes into each row of `columns` elements of `y` the softmax of the
    /// row of `x` at its place, within `TOLERANCE` of the exact answer.
    fn softmax(columns: usize, x: &[Self], y: &mut [Self]);

    /// Writes into each row of `columns` elements of `y` the row of `x` at
    /// its place times the reciprocal root of the mean of its squares plus
    /// `epsilon`, times one plus the element of `gain` at its column, within
    /// `TOLERANCE` of the exact answer.
    fn rms_norm_offset(
        epsilon: Self,
        columns: usize,
        x: &[Self],
        gain: &[Self],
        y: &mut [Self],
    );
}

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Normalize<TOLERANCE> for f32 {
    #[inline(always)]
    fn rms_norm_offset(
        epsilon: f32,
        columns: usize,
        x: &[f32],
        gain: &[f32],
        y: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__rms_norm_offset_f32_exact(
                epsilon, columns, x, gain, y,
            ),
            Tolerance::Micro => intrinsics::__rms_norm_offset_f32_within_micro(
                epsilon, columns, x, gain, y,
            ),
            Tolerance::Milli => intrinsics::__rms_norm_offset_f32_within_milli(
                epsilon, columns, x, gain, y,
            ),
        }
    }

    #[inline(always)]
    fn softmax(columns: usize, x: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => {
                intrinsics::__rows_softmax_f32_exact(columns, x, y)
            }
            Tolerance::Micro => {
                intrinsics::__rows_softmax_f32_within_micro(columns, x, y)
            }
            Tolerance::Milli => {
                intrinsics::__rows_softmax_f32_within_milli(columns, x, y)
            }
        }
    }

    #[inline(always)]
    fn rms_norm(
        epsilon: f32,
        columns: usize,
        x: &[f32],
        gain: &[f32],
        y: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => {
                intrinsics::__rms_norm_f32_exact(epsilon, columns, x, gain, y)
            }
            Tolerance::Micro => intrinsics::__rms_norm_f32_within_micro(
                epsilon, columns, x, gain, y,
            ),
            Tolerance::Milli => intrinsics::__rms_norm_f32_within_milli(
                epsilon, columns, x, gain, y,
            ),
        }
    }

    #[inline(always)]
    fn layer_norm(
        epsilon: f32,
        columns: usize,
        x: &[f32],
        gain: &[f32],
        shift: &[f32],
        y: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__layer_norm_f32_exact(
                epsilon, columns, x, gain, shift, y,
            ),
            Tolerance::Micro => intrinsics::__layer_norm_f32_within_micro(
                epsilon, columns, x, gain, shift, y,
            ),
            Tolerance::Milli => intrinsics::__layer_norm_f32_within_milli(
                epsilon, columns, x, gain, shift, y,
            ),
        }
    }

    #[inline(always)]
    fn residual_rms_norm(
        epsilon: f32,
        columns: usize,
        x: &mut [f32],
        residual: &[f32],
        gain: &[f32],
        y: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__residual_rms_norm_f32_exact(
                epsilon, columns, x, residual, gain, y,
            ),
            Tolerance::Micro => {
                intrinsics::__residual_rms_norm_f32_within_micro(
                    epsilon, columns, x, residual, gain, y,
                )
            }
            Tolerance::Milli => {
                intrinsics::__residual_rms_norm_f32_within_milli(
                    epsilon, columns, x, residual, gain, y,
                )
            }
        }
    }
}
