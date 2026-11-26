//! The rotation of the split-half pairs of rows.

use crate::intrinsics;

/// The rotation of the split-half pairs of rows.
pub trait Rotate: Sized {
    /// Writes into each row of `columns` elements of `y` the rotation of the
    /// split-half pairs of the first `rotary` elements of the row of `x` at
    /// its place by the angles of the rows of `cos` and `sin`, `stride`
    /// elements apart (0 for one row every row shares), and the elements past
    /// `rotary` as they stand.
    fn rotate(
        columns: usize,
        rotary: usize,
        stride: usize,
        x: &[Self],
        cos: &[Self],
        sin: &[Self],
        y: &mut [Self],
    );
}

#[cfg(not(bootstrap))]
impl Rotate for f32 {
    #[inline(always)]
    fn rotate(
        columns: usize,
        rotary: usize,
        stride: usize,
        x: &[f32],
        cos: &[f32],
        sin: &[f32],
        y: &mut [f32],
    ) {
        intrinsics::__rotate_f32(columns, rotary, stride, x, cos, sin, y)
    }
}
