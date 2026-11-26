//! Every constant of this crate.

use ::core::marker::ConstParamTy;

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "lane";

/// The largest finite magnitude of an FP8 E4M3 lane.
pub(crate) const F8E4M3_LARGEST: f32 = 448.0;

/// The activation of the gate of a gated product.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Activation {
    /// `gate · sigmoid(gate)`.
    Silu,
    /// `((erf(gate / √2) + 1) · gate) / 2`.
    Gelu,
    /// `sigmoid(gate)`.
    Sigmoid,
    /// The larger of the gate and zero.
    Relu,
}

/// The fold of a running scan.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Running {
    /// The running sum.
    Sum,
    /// The running product.
    Product,
    /// The running maximum.
    Largest,
    /// The running minimum.
    Smallest,
}

/// The codes of one MXFP4 block: the codes one E8M0 exponent scales.
pub const MXFP4_BLOCK: usize = 32;

/// The bias of an E8M0 exponent.
pub(crate) const E8M0_BIAS: i32 = 127;

/// The E8M0 exponent that names NaN.
pub(crate) const E8M0_NAN: u8 = 255;

/// The sixteen values an E2M1 code names, the sign bit the top one.
pub(crate) const E2M1: [f32; 16] = [
    0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0,
    -4.0, -6.0,
];

/// The bits of one E2M1 code.
pub(crate) const E2M1_BITS: u32 = 4;

/// The mask of one E2M1 code.
pub(crate) const E2M1_MASK: u8 = 0x0f;

/// The order of the ranks of a selection.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Order {
    /// The largest element first.
    Largest,
    /// The smallest element first.
    Smallest,
}

/// The spatial axes of one window.
pub const WINDOW_AXES: usize = 3;

/// The fold of the windows of a pooling.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Pooling {
    /// The largest element of each window.
    Largest,
    /// The mean of the positions of each window within the input.
    Mean,
    /// The mean over every position of each window, padding included.
    MeanPadded,
}

/// The offset [`crate::Reach::reach`] answers for a position past the input.
pub const OUTSIDE: usize = usize::MAX;

/// The largest finite magnitude of a BF16 lane.
pub(crate) const BF16_LARGEST: f32 = f32::from_bits(0x7f7f_0000);

/// The largest finite magnitude of a binary16 lane.
pub(crate) const F16_LARGEST: f32 = 65504.0;

/// The largest finite magnitude of an E5M2 lane.
pub(crate) const F8E5M2_LARGEST: f32 = 57344.0;
