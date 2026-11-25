//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "function";

/// The bound past which the complement of the error function rounds to one
/// half unit of binary64 and the error function answers its sign.
pub(crate) const ERF_ONE: f64 = 6.0;

/// The bound below which the error function sums its Maclaurin series, and
/// above which it takes the continued fraction of its complement.
pub(crate) const ERF_SERIES: f64 = 2.0;

/// The ratio of a term to the sum below which the Maclaurin series of the
/// error function stops.
pub(crate) const ERF_STOP: f64 = 1.0e-17;

/// The terms of the continued fraction of the complement of the error
/// function.
pub(crate) const ERF_TERMS: i32 = 60;

/// The exponent bias of binary32.
pub(crate) const F32_BIAS: i32 = 127;

/// The bits of the fraction of binary32.
pub(crate) const F32_FRACTION: u32 = 23;

/// The terms of the `atanh` series of the logarithm.
pub(crate) const LOG_TERMS: i32 = 18;

/// The scale and the exponent shift that carry a subnormal binary32 value into
/// the normal range ahead of its logarithm.
pub(crate) const LOG_SUBNORMAL: (f32, i32) = (16_777_216.0, 24);

/// The magnitude past which the hyperbolic tangent answers its sign.
pub(crate) const TANH_ONE: f64 = 22.0;

/// The magnitude below which the hyperbolic tangent answers its argument.
pub(crate) const TANH_SMALL: f64 = 1.0e-9;
