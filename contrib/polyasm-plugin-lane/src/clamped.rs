//! The gated product of bounded operands within the tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::intrinsics;

/// The gated product of bounded operands within the tolerance `TOLERANCE`.
pub trait Clamped<const TOLERANCE: Tolerance>: Sized {
    /// Writes into each element of `y` the gate of `g` at its place held at
    /// or below `limit`, times the sigmoid of `alpha` times that gate, times
    /// the element of `u` there held within `−limit..=limit` plus one,
    /// within `TOLERANCE` of the exact answer.
    fn clamped(
        alpha: Self,
        limit: Self,
        g: &[Self],
        u: &[Self],
        y: &mut [Self],
    );
}

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Clamped<TOLERANCE> for f32 {
    #[inline(always)]
    fn clamped(alpha: f32, limit: f32, g: &[f32], u: &[f32], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__gated_clamped_silu_f32_exact(
                alpha, limit, g, u, y,
            ),
            Tolerance::Micro => {
                intrinsics::__gated_clamped_silu_f32_within_micro(
                    alpha, limit, g, u, y,
                )
            }
            Tolerance::Milli => {
                intrinsics::__gated_clamped_silu_f32_within_milli(
                    alpha, limit, g, u, y,
                )
            }
        }
    }
}
