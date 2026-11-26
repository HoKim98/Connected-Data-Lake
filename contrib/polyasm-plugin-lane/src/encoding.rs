//! The conversions of one narrow encoding to and from its wide type.

use crate::intrinsics;

/// The bfloat16 encoding, its bits in a `u16`.
pub enum Bf16 {}

/// The IEEE binary16 encoding, its bits in a `u16`.
pub enum F16 {}

/// The OCP FP8 E4M3 encoding, its bits in a `u8`.
pub enum F8e4m3 {}

/// The OCP FP8 E5M2 encoding, its bits in a `u8`.
pub enum F8e5m2 {}

/// The OCP E2M1 encoding, one code in the low four bits of a `u8`, its sign
/// the fourth bit.
pub enum E2m1 {}

/// The OCP E8M0 encoding of a power of two, its bits in a `u8`, `0xff` NaN.
pub enum E8m0 {}

/// The OCP MXFP4 encoding of weights: E2M1 codes two a byte, the low code
/// first, under one E8M0 exponent a block of
/// [`MXFP4_BLOCK`](crate::consts::MXFP4_BLOCK) elements, its activations in
/// BF16.
pub enum Mxfp4 {}

/// The conversions of one narrow encoding to and from its wide type: binary32
/// for a narrow float, binary64 for E8M0 and `i32` for a narrow integer.
pub trait Encoding {
    /// The bits of one element.
    type Bits;

    /// The wide type the encoding widens into.
    type Wide;

    /// Answers the wide value of `bits`, exactly.
    fn widen(bits: Self::Bits) -> Self::Wide;

    /// Answers the bits of `value`: the nearest element, ties to even, for a
    /// float encoding; the low bits for an integer one.
    fn narrow(value: Self::Wide) -> Self::Bits;

    /// Answers the bits of `value` held within the largest finite magnitude
    /// of the encoding.
    fn narrow_sat(value: Self::Wide) -> Self::Bits;

    /// Writes into each element of `to` the wide value of the element of
    /// `from` at its place.
    fn widen_run(from: &[Self::Bits], to: &mut [Self::Wide]);

    /// Writes into each element of `to` the bits of the element of `from` at
    /// its place, as [`Encoding::narrow`] answers.
    fn narrow_run(from: &[Self::Wide], to: &mut [Self::Bits]);

    /// Writes into each element of `to` the bits of the element of `from` at
    /// its place, as [`Encoding::narrow_sat`] answers.
    fn narrow_sat_run(from: &[Self::Wide], to: &mut [Self::Bits]);
}

/// Writes the impl of [`Encoding`] for each encoding, each method one
/// instruction; an encoding whose narrowing holds every value within its
/// largest finite magnitude names that narrowing for both.
macro_rules! impl_encoding {
    [ $( {
        $ty:ty: $bits:ty => $wide:ty;
        $widen:ident, $narrow:ident, $narrow_sat:ident;
        $widen_run:ident, $narrow_run:ident, $narrow_sat_run:ident;
    } ),* $(,)? ] => {
        $(
            #[cfg(not(bootstrap))]
            impl Encoding for $ty {
                type Bits = $bits;
                type Wide = $wide;

                #[inline(always)]
                fn widen(bits: $bits) -> $wide {
                    intrinsics::$widen(bits)
                }

                #[inline(always)]
                fn narrow(value: $wide) -> $bits {
                    intrinsics::$narrow(value)
                }

                #[inline(always)]
                fn narrow_sat(value: $wide) -> $bits {
                    intrinsics::$narrow_sat(value)
                }

                #[inline(always)]
                fn widen_run(from: &[$bits], to: &mut [$wide]) {
                    intrinsics::$widen_run(from, to)
                }

                #[inline(always)]
                fn narrow_run(from: &[$wide], to: &mut [$bits]) {
                    intrinsics::$narrow_run(from, to)
                }

                #[inline(always)]
                fn narrow_sat_run(from: &[$wide], to: &mut [$bits]) {
                    intrinsics::$narrow_sat_run(from, to)
                }
            }
        )*
    };
}

impl_encoding![
    {
        Bf16: u16 => f32;
        __widen_bf16, __narrow_bf16, __narrow_bf16_sat;
        __widen_bf16_run, __narrow_bf16_run, __narrow_bf16_sat_run;
    },
    {
        F16: u16 => f32;
        __widen_f16, __narrow_f16, __narrow_f16_sat;
        __widen_f16_run, __narrow_f16_run, __narrow_f16_sat_run;
    },
    {
        F8e4m3: u8 => f32;
        __widen_f8e4m3, __narrow_f8e4m3, __narrow_f8e4m3_sat;
        __widen_f8e4m3_run, __narrow_f8e4m3_run, __narrow_f8e4m3_sat_run;
    },
    {
        F8e5m2: u8 => f32;
        __widen_f8e5m2, __narrow_f8e5m2, __narrow_f8e5m2_sat;
        __widen_f8e5m2_run, __narrow_f8e5m2_run, __narrow_f8e5m2_sat_run;
    },
    {
        E2m1: u8 => f32;
        __widen_e2m1, __narrow_e2m1, __narrow_e2m1;
        __widen_e2m1_run, __narrow_e2m1_run, __narrow_e2m1_run;
    },
    {
        E8m0: u8 => f64;
        __widen_e8m0, __narrow_e8m0, __narrow_e8m0;
        __widen_e8m0_run, __narrow_e8m0_run, __narrow_e8m0_run;
    },
    {
        i8: i8 => i32;
        __widen_i8, __narrow_i8_wrapping, __narrow_i8;
        __widen_i8_run, __narrow_i8_wrapping_run, __narrow_i8_run;
    },
    {
        i16: i16 => i32;
        __widen_i16, __narrow_i16_wrapping, __narrow_i16;
        __widen_i16_run, __narrow_i16_wrapping_run, __narrow_i16_run;
    },
];
