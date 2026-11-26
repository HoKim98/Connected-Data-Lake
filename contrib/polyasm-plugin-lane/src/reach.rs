//! The input position a window reaches.

use crate::{Window, intrinsics};

/// The input position a window reaches.
pub trait Reach: Sized {
    /// Answers the offset within an input plane of the position kernel
    /// position `tap` of the window of `self` at output position `place`
    /// reaches, both counted in row order, or
    /// [`OUTSIDE`](crate::consts::OUTSIDE) for a position past the input.
    fn reach(self, place: usize, tap: usize) -> usize;
}

#[cfg(not(bootstrap))]
impl Reach for Window {
    #[inline(always)]
    fn reach(self, place: usize, tap: usize) -> usize {
        intrinsics::__window_reach(self, place, tap)
    }
}
