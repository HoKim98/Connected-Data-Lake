//! The narrow integer codes of rows under their scales.

use crate::intrinsics;

/// The narrow integer codes of rows under their scales.
pub trait Quantize: Sized {
    /// One code.
    type Code;

    /// Writes into each element of `codes` the element of `x` at its place
    /// over the scale of its row of `columns` elements, the scales `stride`
    /// elements apart (0 for one scale every row shares), held within the
    /// codes and rounded to the nearest code, half away from zero.
    fn quantize(
        columns: usize,
        stride: usize,
        x: &[Self],
        scales: &[Self],
        codes: &mut [Self::Code],
    );
}

#[cfg(not(bootstrap))]
impl Quantize for f32 {
    type Code = i8;

    #[inline(always)]
    fn quantize(
        columns: usize,
        stride: usize,
        x: &[f32],
        scales: &[f32],
        codes: &mut [i8],
    ) {
        intrinsics::__quantize_i8_f32(columns, stride, x, scales, codes)
    }
}
