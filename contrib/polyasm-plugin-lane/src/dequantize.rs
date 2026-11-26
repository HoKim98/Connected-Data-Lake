//! The values of MXFP4 blocks in one encoding.

use crate::{Bf16, intrinsics};

/// The values of MXFP4 blocks in one encoding.
pub trait Dequantize {
    /// The bits of one value.
    type Bits;

    /// Writes into each element of `to` the value of the E2M1 code at its
    /// place in `codes`, two codes a byte, the low code first, times two to
    /// the E8M0 exponent of its block of
    /// [`MXFP4_BLOCK`](crate::consts::MXFP4_BLOCK) codes in `exponents` less
    /// its bias.
    fn dequantize(codes: &[u8], exponents: &[u8], to: &mut [Self::Bits]);
}

#[cfg(not(bootstrap))]
impl Dequantize for Bf16 {
    type Bits = u16;

    #[inline(always)]
    fn dequantize(codes: &[u8], exponents: &[u8], to: &mut [u16]) {
        intrinsics::__dequantize_mxfp4_bf16(codes, exponents, to)
    }
}
