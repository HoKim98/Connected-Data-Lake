//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "math";

/// The bounds the exponential clamps its 32-bit argument to, where the answer
/// already rounds to zero and to infinity.
pub(crate) const EXP_BOUNDS_F32: [f32; 2] = [-104.0, 89.0];

/// The bounds the exponential clamps its 64-bit argument to, where the answer
/// already rounds to zero and to infinity.
pub(crate) const EXP_BOUNDS_F64: [f64; 2] = [-746.0, 710.0];

/// `ln(2)` at 32 bits, split into a high part whose low bits hold zero and the
/// low part left over.
pub(crate) const EXP_LN2_F32: [f32; 2] =
    [f32::from_bits(0x3f31_8000), f32::from_bits(0xb95e_8083)];

/// `ln(2)` at 64 bits, split into a high part whose low bits hold zero and the
/// low part left over.
pub(crate) const EXP_LN2_F64: [f64; 2] = [
    f64::from_bits(0x3fe6_2e42_fee0_0000),
    f64::from_bits(0x3dea_39ef_3579_3c76),
];

/// The series `1 / k!` from `k = 0` the exponential sums at 32 bits.
pub(crate) const EXP_SERIES_F32: [f32; 8] = [
    1.0,
    1.0,
    1.0 / 2.0,
    1.0 / 6.0,
    1.0 / 24.0,
    1.0 / 120.0,
    1.0 / 720.0,
    1.0 / 5040.0,
];

/// The series `1 / k!` from `k = 0` the exponential sums at 64 bits.
pub(crate) const EXP_SERIES_F64: [f64; 14] = [
    1.0,
    1.0,
    1.0 / 2.0,
    1.0 / 6.0,
    1.0 / 24.0,
    1.0 / 120.0,
    1.0 / 720.0,
    1.0 / 5040.0,
    1.0 / 40320.0,
    1.0 / 362_880.0,
    1.0 / 3_628_800.0,
    1.0 / 39_916_800.0,
    1.0 / 479_001_600.0,
    1.0 / 6_227_020_800.0,
];
