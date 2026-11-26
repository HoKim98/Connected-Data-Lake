//! `y = alpha · a` over binary32 runs.

use crate::intrinsics;

/// `y = alpha · a` over binary32 runs.
pub trait Scale: Sized {
    /// Writes `alpha` times each element of `a` into the element of `y`.
    fn scale(alpha: Self, a: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl Scale for f32 {
    #[inline(always)]
    fn scale(alpha: f32, a: &[f32], y: &mut [f32]) {
        intrinsics::__scale_f32(alpha, a, y)
    }
}
