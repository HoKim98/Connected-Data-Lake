//! The convolutions of planes of one element encoding within the tolerance
//! `TOLERANCE`.

use ::polyasm_plugin_lane::Bf16;
use ::polyasm_plugin_math::Tolerance;

use crate::{Convolution, intrinsics};

/// The convolutions of planes of one element encoding within the tolerance
/// `TOLERANCE`.
pub trait Convolve<const TOLERANCE: Tolerance> {
    /// The bits of one element.
    type Bits;

    /// One element of the sum.
    type Sum;

    /// Writes into each output plane of `y` the convolution of the input
    /// planes of `x` of its group with the kernels of `w` of its output
    /// channel under `convolution`, within `TOLERANCE` of the exact answer.
    fn convolve(
        convolution: Convolution,
        x: &[Self::Bits],
        w: &[Self::Bits],
        y: &mut [Self::Sum],
    );

    /// Writes into each output plane of `y` the convolution of
    /// [`Convolve::convolve`] plus the element of `bias` of its output
    /// channel, within `TOLERANCE` of the exact answer.
    fn convolve_bias(
        convolution: Convolution,
        x: &[Self::Bits],
        w: &[Self::Bits],
        bias: &[Self::Sum],
        y: &mut [Self::Sum],
    );
}

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Convolve<TOLERANCE> for Bf16 {
    type Bits = u16;
    type Sum = f32;

    #[inline(always)]
    fn convolve(convolution: Convolution, x: &[u16], w: &[u16], y: &mut [f32]) {
        match TOLERANCE {
            Tolerance::Exact => {
                intrinsics::__convolve_bf16_exact(convolution, x, w, y)
            }
            Tolerance::Micro => {
                intrinsics::__convolve_bf16_within_micro(convolution, x, w, y)
            }
            Tolerance::Milli => {
                intrinsics::__convolve_bf16_within_milli(convolution, x, w, y)
            }
        }
    }

    #[inline(always)]
    fn convolve_bias(
        convolution: Convolution,
        x: &[u16],
        w: &[u16],
        bias: &[f32],
        y: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__convolve_bias_bf16_exact(
                convolution,
                x,
                w,
                bias,
                y,
            ),
            Tolerance::Micro => intrinsics::__convolve_bias_bf16_within_micro(
                convolution,
                x,
                w,
                bias,
                y,
            ),
            Tolerance::Milli => intrinsics::__convolve_bias_bf16_within_milli(
                convolution,
                x,
                w,
                bias,
                y,
            ),
        }
    }
}
