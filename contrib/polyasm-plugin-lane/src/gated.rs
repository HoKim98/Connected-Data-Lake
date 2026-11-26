//! The gated product `ACTIVATION` within the tolerance `TOLERANCE`.

use ::polyasm_plugin_math::Tolerance;

use crate::{consts::Activation, intrinsics};

/// The gated product `ACTIVATION` within the tolerance `TOLERANCE`.
pub trait Gated<const ACTIVATION: Activation, const TOLERANCE: Tolerance>:
    Sized
{
    /// Writes into each element of `y` the activation `ACTIVATION` of the
    /// element of `g` at its place times the element of `u` there, within
    /// `TOLERANCE` of the exact answer.
    fn gated(g: &[Self], u: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl<const ACTIVATION: Activation, const TOLERANCE: Tolerance>
    Gated<ACTIVATION, TOLERANCE> for f32
{
    #[inline(always)]
    fn gated(g: &[f32], u: &[f32], y: &mut [f32]) {
        match (ACTIVATION, TOLERANCE) {
            (Activation::Silu, Tolerance::Exact) => {
                intrinsics::__gated_silu_f32_exact(g, u, y)
            }
            (Activation::Silu, Tolerance::Micro) => {
                intrinsics::__gated_silu_f32_within_micro(g, u, y)
            }
            (Activation::Silu, Tolerance::Milli) => {
                intrinsics::__gated_silu_f32_within_milli(g, u, y)
            }
            (Activation::Gelu, Tolerance::Exact) => {
                intrinsics::__gated_gelu_f32_exact(g, u, y)
            }
            (Activation::Gelu, Tolerance::Micro) => {
                intrinsics::__gated_gelu_f32_within_micro(g, u, y)
            }
            (Activation::Gelu, Tolerance::Milli) => {
                intrinsics::__gated_gelu_f32_within_milli(g, u, y)
            }
            (Activation::Sigmoid, Tolerance::Exact) => {
                intrinsics::__gated_sigmoid_f32_exact(g, u, y)
            }
            (Activation::Sigmoid, Tolerance::Micro) => {
                intrinsics::__gated_sigmoid_f32_within_micro(g, u, y)
            }
            (Activation::Sigmoid, Tolerance::Milli) => {
                intrinsics::__gated_sigmoid_f32_within_milli(g, u, y)
            }
            (Activation::Relu, Tolerance::Exact) => {
                intrinsics::__gated_relu_f32_exact(g, u, y)
            }
            (Activation::Relu, Tolerance::Micro) => {
                intrinsics::__gated_relu_f32_within_micro(g, u, y)
            }
            (Activation::Relu, Tolerance::Milli) => {
                intrinsics::__gated_relu_f32_within_milli(g, u, y)
            }
        }
    }
}
