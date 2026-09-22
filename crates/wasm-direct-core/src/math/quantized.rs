//! GGML block decoding using explicit little-endian scales.

use super::{
    consts::*,
    weights::{Encoding, Float16},
};

#[derive(Clone, Copy, Debug)]
pub struct Q4_0;
/// Micro-scaled four-bit floats: one eight-bit power-of-two exponent followed
/// by thirty-two packed codes, each carrying one sign bit, two exponent bits
/// and one mantissa bit. This is the encoding an MXFP4 expert ships in.
#[derive(Clone, Copy, Debug)]
pub struct Mxfp4;
#[derive(Clone, Copy, Debug)]
pub struct Q8_0;

macro_rules! encoding {
    ($name:ident, $bytes:ident, $decode:expr) => {
        impl Encoding for $name {
            const BYTES: Option<usize> = Some($bytes);
            const ELEMENTS: Option<usize> = Some(QUANT_BLOCK_ELEMENTS);

            fn bytes(&self) -> usize {
                $bytes
            }

            fn elements(&self) -> usize {
                QUANT_BLOCK_ELEMENTS
            }

            fn decode(&self, bytes: &[u8]) -> Option<f32> {
                self.decode_at(bytes, ZERO)
            }

            fn decode_block(
                &self,
                bytes: &[u8],
                output: &mut [f32],
            ) -> Option<()> {
                if bytes.len() != $bytes || output.len() != QUANT_BLOCK_ELEMENTS
                {
                    return None;
                }
                let scale = Float16.decode(&bytes[..WEIGHT_F16_BYTES])?;
                for (index, value) in output.iter_mut().enumerate() {
                    *value =
                        ($decode)(&bytes[WEIGHT_F16_BYTES..], index) * scale;
                }
                Some(())
            }

            fn decode_at(&self, bytes: &[u8], index: usize) -> Option<f32> {
                if bytes.len() != $bytes || index >= QUANT_BLOCK_ELEMENTS {
                    return None;
                }
                let scale = Float16.decode(&bytes[..WEIGHT_F16_BYTES])?;
                Some(($decode)(&bytes[WEIGHT_F16_BYTES..], index) * scale)
            }
        }
    };
}
encoding!(Q4_0, Q4_BLOCK_BYTES, |bytes: &[u8], index: usize| {
    let packed = bytes[index % QUANT_HALF_BLOCK];
    let nibble = if index < QUANT_HALF_BLOCK {
        packed & QUANT_NIBBLE_MASK
    } else {
        packed >> QUANT_NIBBLE_SHIFT
    };
    f32::from(i16::from(nibble) - QUANT_Q4_ZERO)
});
encoding!(Q8_0, Q8_BLOCK_BYTES, |bytes: &[u8], index: usize| {
    f32::from(i8::from_le_bytes([bytes[index]]))
});

/// The value one micro-scaled four-bit float code carries, before the block
/// exponent multiplies it.
fn micro_float(code: u8) -> f32 {
    let magnitude = MXFP4_LEVELS[usize::from(code & MXFP4_MAGNITUDE_MASK)];
    if code & MXFP4_SIGN_MASK == 0 { magnitude } else { -magnitude }
}

/// Two raised to `exponent`, built from the binary32 exponent field so no
/// transcendental routine is required.
fn power_of_two(exponent: i32) -> f32 {
    if exponent < -126 {
        return 0.0;
    }
    if exponent > 127 {
        return f32::INFINITY;
    }
    let biased = u32::try_from(exponent + MXFP4_EXPONENT_BIAS).unwrap_or(0);
    f32::from_bits(biased << 23)
}

/// The code at `index` inside one packed micro-scaled block. The first
/// sixteen values take the low nibbles and the rest take the high nibbles, so
/// the layout matches the packed expert tensors.
fn micro_code(bytes: &[u8], index: usize) -> u8 {
    let packed = bytes[index % QUANT_HALF_BLOCK];
    if index < QUANT_HALF_BLOCK {
        packed & QUANT_NIBBLE_MASK
    } else {
        packed >> QUANT_NIBBLE_SHIFT
    }
}

impl Encoding for Mxfp4 {
    const BYTES: Option<usize> = Some(MXFP4_BLOCK_BYTES);
    const ELEMENTS: Option<usize> = Some(QUANT_BLOCK_ELEMENTS);

    fn bytes(&self) -> usize {
        MXFP4_BLOCK_BYTES
    }

    fn elements(&self) -> usize {
        QUANT_BLOCK_ELEMENTS
    }

    fn decode(&self, bytes: &[u8]) -> Option<f32> {
        self.decode_at(bytes, ZERO)
    }

    fn decode_block(&self, bytes: &[u8], output: &mut [f32]) -> Option<()> {
        if bytes.len() != MXFP4_BLOCK_BYTES
            || output.len() != QUANT_BLOCK_ELEMENTS
        {
            return None;
        }
        let scale = power_of_two(i32::from(bytes[ZERO]) - MXFP4_EXPONENT_BIAS);
        for (index, value) in output.iter_mut().enumerate() {
            *value = micro_float(micro_code(&bytes[ONE..], index)) * scale;
        }
        Some(())
    }

    fn decode_at(&self, bytes: &[u8], index: usize) -> Option<f32> {
        if bytes.len() != MXFP4_BLOCK_BYTES || index >= QUANT_BLOCK_ELEMENTS {
            return None;
        }
        let scale = power_of_two(i32::from(bytes[ZERO]) - MXFP4_EXPONENT_BIAS);
        Some(micro_float(micro_code(&bytes[ONE..], index)) * scale)
    }
}
