//! The choice of each element between two runs by a condition run.

use crate::intrinsics;

/// The choice of each element between two runs by a condition run.
pub trait Select: Sized {
    /// Writes into each element of `y` the element of `a` at its place where
    /// the element of `c` there differs from zero and the element of `b`
    /// elsewhere.
    fn select(c: &[Self], a: &[Self], b: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl Select for f32 {
    #[inline(always)]
    fn select(c: &[f32], a: &[f32], b: &[f32], y: &mut [f32]) {
        intrinsics::__select_f32(c, a, b, y)
    }
}
