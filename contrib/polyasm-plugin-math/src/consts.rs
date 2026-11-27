//! Every constant of this crate.

use ::core::marker::ConstParamTy;

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "math";

/// The count of elements from which the binary32 exponentials of a softmax
/// raise sixteen lanes at a time; fewer raise one by one: one element raised
/// through the vector of sixteen lanes took 1.9 times as long as alone, eight
/// elements 0.93 of the time one by one (attention rows of the tensor grid,
/// 2026-11-27).
pub(crate) const RAISED: usize = 4;

/// The binary32 values the exponential reduces its argument with: the bound
/// of the size of the argument, past which it answers zero for a negative
/// argument and infinity for a positive one; `log2(e)`; `1.5 · 2^23`, whose
/// sum with a value below `2^22` rounds that value to its nearest whole
/// number `k` in the low bits of the sum; and the high part of few bits of
/// `-ln(2)` and the rest, whose two fused steps take `k · ln(2)` from the
/// argument.
pub(crate) const EXP_F32: [f32; 5] = [
    104.0,
    ::core::f32::consts::LOG2_E,
    12_582_912.0,
    -0.693_359_4,
    0.000_212_194_44,
];

/// The binary64 values the exponential reduces its argument with: the bound
/// of the size of the argument, past which it answers zero for a negative
/// argument and infinity for a positive one; `log2(e)`; `1.5 · 2^52`, whose
/// sum with a value below `2^51` rounds that value to its nearest whole
/// number `k` in the low bits of the sum; and the high part of `-ln(2)` whose
/// low bits hold zero and the rest, whose two fused steps take `k · ln(2)`
/// from the argument.
pub(crate) const EXP_F64: [f64; 5] = [
    746.0,
    ::core::f64::consts::LOG2_E,
    6_755_399_441_055_744.0,
    f64::from_bits(0xbfe6_2e42_fee0_0000),
    f64::from_bits(0xbdea_39ef_3579_3c76),
];

/// The series the binary32 exponential sums for `(e^r - 1 - r) / r^2`,
/// `|r| <= ln(2) / 2`, from its highest power on: the series of degree 4 of
/// least greatest relative error over that range.
pub(crate) const EXP_SERIES_F32: [f32; 5] = [
    0.001_381_454,
    0.008_368_745,
    0.041_668_39,
    0.166_665_21,
    0.499_999_94,
];

/// The series `1 / k!` the binary64 exponential sums for
/// `(e^r - 1 - r) / r^2`, from `k = 13` down to `k = 2`.
pub(crate) const EXP_SERIES_F64: [f64; 12] = [
    1.0 / 6_227_020_800.0,
    1.0 / 479_001_600.0,
    1.0 / 39_916_800.0,
    1.0 / 3_628_800.0,
    1.0 / 362_880.0,
    1.0 / 40320.0,
    1.0 / 5040.0,
    1.0 / 720.0,
    1.0 / 120.0,
    1.0 / 24.0,
    1.0 / 6.0,
    1.0 / 2.0,
];

/// The series the binary32 power sums for `log2(1 + t) / t`,
/// `sqrt(1/2) - 1 <= t < sqrt(2) - 1`, from its lowest power on.
pub(crate) const POW_LOGARITHM: [f64; 11] = [
    f64::from_bits(0x3ff7_1547_656a_33d0),
    f64::from_bits(0xbfe7_1547_62ca_65d0),
    f64::from_bits(0x3fde_c707_f015_7edb),
    f64::from_bits(0xbfd7_1548_d347_c620),
    f64::from_bits(0x3fd2_7808_3daa_651e),
    f64::from_bits(0xbfce_c7b0_5481_54f6),
    f64::from_bits(0x3fca_3ee6_a346_ec11),
    f64::from_bits(0xbfc6_e5a2_e5f7_b6a3),
    f64::from_bits(0x3fc6_04f1_be21_48e1),
    f64::from_bits(0xbfc5_a7f5_19d9_7cd7),
    f64::from_bits(0x3fb8_e4c9_4e91_5665),
];

/// The series the binary32 power sums for `(2^f - 1) / f`, `|f| <= 1/2`,
/// from its lowest power on.
pub(crate) const POW_SERIES: [f64; 6] = [
    f64::from_bits(0x3fe6_2e43_02fc_cffa),
    f64::from_bits(0x3fce_bfbe_045f_98f9),
    f64::from_bits(0x3fac_6af6_cce0_b67b),
    f64::from_bits(0x3f83_b2a1_b6c9_562b),
    f64::from_bits(0x3f55_f089_6ef8_0855),
    f64::from_bits(0x3f24_4400_3945_e4b6),
];

/// The binary64 values the binary32 power takes the exponent `E` of its
/// answer apart with: `1.5 · 2^52`, whose sum with a value below `2^51`
/// rounds that value to its nearest whole number `k` in the low bits of the
/// sum; the bound of `|E|` below which the answer stays a normal binary32
/// value, from which on the power over every argument answers; and the bounds
/// that function clamps `E` to, past which the answer rounds to zero and to
/// infinity.
pub(crate) const POW_BOUNDS: [f64; 4] =
    [6_755_399_441_055_744.0, 126.0, -160.0, 130.0];

/// The binary32 values the binary32 sine and cosine reduce their argument
/// with: `1 / π`; `1.5 · 2^23`, whose sum with a value below `2^22` rounds
/// that value to its nearest whole number `n` in the low bits of the sum; `π`
/// in a high part and two rests, whose three fused steps take `n · π` from the
/// argument; `2^20`, from which on the function of the large arguments
/// answers; and `2^-12`, below which the sine answers its argument and the
/// cosine one.
pub(crate) const WAVE: [f32; 7] = [
    f32::from_bits(0x3ea2_f983),
    12_582_912.0,
    f32::from_bits(0x4049_0fdb),
    f32::from_bits(0xb3bb_bd2e),
    f32::from_bits(0xa777_2ced),
    1_048_576.0,
    f32::from_bits(0x3980_0000),
];

/// The series the binary32 sine and cosine sum for `(sin(r) - r) / r^3`,
/// `|r| <= π / 2`, from its lowest power on.
pub(crate) const SINE: [f32; 4] = [
    f32::from_bits(0xbe2a_aaa4),
    f32::from_bits(0x3c08_86fa),
    f32::from_bits(0xb94f_a175),
    f32::from_bits(0x362d_973b),
];

/// `2^256 / π` rounded down, in words of 64 bits from the high one on, of
/// whose bits the binary32 sine and cosine of the large arguments take the 96
/// the exponent of each argument reaches.
pub(crate) const INVERSE_PI: [u64; 4] = [
    0x517c_c1b7_2722_0a94,
    0xfe13_abe8_fa9a_6ee0,
    0x6db1_4acc_9e21_c820,
    0xff28_b1d5_ef5d_e2b0,
];

/// `π / 2^63`, which takes the rest of the large arguments of the binary32
/// sine and cosine, a 64-bit integer with 63 bits below its point, to radians.
pub(crate) const WAVE_SCALE: f64 =
    ::core::f64::consts::PI / 9_223_372_036_854_775_808.0;

/// How far an answer stands at most from the exact answer, as one class of
/// relative bound; each class is its own instruction of every function that
/// takes it, and a machine answers each by any means that keeps the bound.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Tolerance {
    /// The exact answer, bit for bit.
    Exact,
    /// Any answer within one part in a million of the exact answer.
    Micro,
    /// Any answer within one part in a thousand of the exact answer.
    Milli,
}

/// The terms of the series of the binary32 logarithm.
pub(crate) const LOG_TERMS: usize = 18;

/// The scale that lifts a subnormal binary32 value into the normal range,
/// two to the power [`SUBNORMAL_SHIFT`].
pub(crate) const SUBNORMAL_SCALE: f32 = 16_777_216.0;

/// The binary exponent [`SUBNORMAL_SCALE`] adds.
pub(crate) const SUBNORMAL_SHIFT: i32 = 24;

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
/// The magnitude past which the hyperbolic tangent answers its sign.
pub(crate) const TANH_ONE: f64 = 22.0;

/// The magnitude below which the hyperbolic tangent answers its argument.
pub(crate) const TANH_SMALL: f64 = 1.0e-9;
