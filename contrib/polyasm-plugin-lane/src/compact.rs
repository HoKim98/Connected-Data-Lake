//! The packing of the elements a mask selects.

use crate::intrinsics;

/// The packing of the elements a mask selects.
pub trait Compact: Sized {
    /// Writes into the elements of `y`, in order, each element of `x` whose
    /// element of `mask` at its place differs from zero, as many as `y`
    /// holds, and answers the count of every such element.
    fn compact(mask: &[Self], x: &[Self], y: &mut [Self]) -> usize;

    /// Writes into the elements of `y`, in order, the position of each
    /// element of `mask` that differs from zero, as many as `y` holds, and
    /// answers the count of every such element.
    fn positions(mask: &[Self], y: &mut [u32]) -> usize;
}

#[cfg(not(bootstrap))]
impl Compact for f32 {
    #[inline(always)]
    fn compact(mask: &[f32], x: &[f32], y: &mut [f32]) -> usize {
        intrinsics::__compact_f32(mask, x, y)
    }

    #[inline(always)]
    fn positions(mask: &[f32], y: &mut [u32]) -> usize {
        intrinsics::__compact_positions_f32(mask, y)
    }
}
