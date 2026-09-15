//! GGML block decoding using explicit little-endian scales.

use super::{
    consts::*,
    weights::{Encoding, Float16},
};

#[derive(Clone, Copy, Debug)]
pub struct Q4_0;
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
