//! The transpose of a matrix.

use crate::intrinsics;

/// The transpose of a matrix.
pub trait Transpose: Sized {
    /// Writes the transpose of `a`, `rows` by `columns`, into `y`.
    fn transpose(rows: usize, columns: usize, a: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl Transpose for u16 {
    #[inline(always)]
    fn transpose(rows: usize, columns: usize, a: &[u16], y: &mut [u16]) {
        intrinsics::__transpose_u16(rows, columns, a, y)
    }
}

#[cfg(not(bootstrap))]
impl Transpose for u32 {
    #[inline(always)]
    fn transpose(rows: usize, columns: usize, a: &[u32], y: &mut [u32]) {
        intrinsics::__transpose_u32(rows, columns, a, y)
    }
}
