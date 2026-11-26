//! The pieces of the sine and the cosine of one floating-point type over a
//! reduced argument.

use crate::intrinsics;

/// The pieces of the sine and the cosine of one floating-point type over a
/// reduced argument.
pub trait Reduced: Sized {
    /// Answers the sine of `r`, `|r|` at most `π/2`, its bits flipped by
    /// `sign`.
    fn sine(r: Self, sign: u32) -> Self;

    /// Answers the 128 bits of `1/π` from bit `at` on, counted from its
    /// lowest bit, in two words from the low one on: the bits the reduction
    /// of a large argument multiplies by.
    fn window(at: u32) -> [u64; 2];
}

#[cfg(not(bootstrap))]
impl Reduced for f32 {
    #[inline(always)]
    fn sine(r: f32, sign: u32) -> f32 {
        intrinsics::__sine_reduced_f32(r, sign)
    }

    #[inline(always)]
    fn window(at: u32) -> [u64; 2] {
        intrinsics::__window_f32(at)
    }
}
