//! Borrowed checkpoint scalar decoding without alignment casts or allocation.

use super::consts::*;

/// A static or runtime encoding of fixed-size blocks decoded to f32.
pub trait Encoding {
    /// Encoded bytes per block; `None` means runtime-selected.
    const BYTES: Option<usize>;
    const ELEMENTS: Option<usize> = Some(ONE);
    fn bytes(&self) -> usize;
    fn elements(&self) -> usize {
        ONE
    }
    /// Decodes the first element of one complete block.
    fn decode(&self, bytes: &[u8]) -> Option<f32>;
    fn decode_at(&self, bytes: &[u8], index: usize) -> Option<f32> {
        if index == ZERO {
            self.decode(bytes)
        } else {
            None
        }
    }
    fn decode_block(&self, bytes: &[u8], output: &mut [f32]) -> Option<()> {
        if bytes.len() != self.bytes() || output.len() != self.elements() {
            return None;
        }
        for (index, value) in output.iter_mut().enumerate() {
            *value = self.decode_at(bytes, index)?;
        }
        Some(())
    }

    /// Decodes complete blocks with one encoding selection per range.
    /// Invalid lengths leave output unchanged; a decoder may fail after
    /// writing an earlier block.
    fn decode_into(&self, bytes: &[u8], output: &mut [f32]) -> Option<()> {
        let width = self.bytes();
        let elements = self.elements();
        if width == ZERO
            || elements == ZERO
            || bytes.len() % width != ZERO
            || (bytes.len() / width).checked_mul(elements)? != output.len()
        {
            return None;
        }
        for (bytes, output) in bytes
            .chunks_exact(width)
            .zip(output.chunks_exact_mut(elements))
        {
            self.decode_block(bytes, output)?;
        }
        Some(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Float32;
#[derive(Clone, Copy, Debug)]
pub struct Float16;
#[derive(Clone, Copy, Debug)]
pub struct BFloat16;

impl Encoding for Float32 {
    const BYTES: Option<usize> = Some(WEIGHT_F32_BYTES);

    fn bytes(&self) -> usize {
        WEIGHT_F32_BYTES
    }

    fn decode(&self, bytes: &[u8]) -> Option<f32> {
        Some(f32::from_le_bytes(bytes.try_into().ok()?))
    }
}

impl Encoding for BFloat16 {
    const BYTES: Option<usize> = Some(WEIGHT_F16_BYTES);

    fn bytes(&self) -> usize {
        WEIGHT_F16_BYTES
    }

    fn decode(&self, bytes: &[u8]) -> Option<f32> {
        let bits = u16::from_le_bytes(bytes.try_into().ok()?);
        Some(f32::from_bits(u32::from(bits) << BF16_SHIFT))
    }
}

impl Encoding for Float16 {
    const BYTES: Option<usize> = Some(WEIGHT_F16_BYTES);

    fn bytes(&self) -> usize {
        WEIGHT_F16_BYTES
    }

    fn decode(&self, bytes: &[u8]) -> Option<f32> {
        let bits = u16::from_le_bytes(bytes.try_into().ok()?);
        let sign = u32::from(bits & F16_SIGN_MASK) << BF16_SHIFT;
        let exponent = bits & F16_EXPONENT_MASK;
        let fraction = u32::from(bits & F16_FRACTION_MASK);
        if exponent == U32_ZERO as u16 {
            let value = fraction as f32 * F16_SUBNORMAL_SCALE;
            return Some(f32::from_bits(value.to_bits() | sign));
        }
        let exponent = if exponent == F16_EXPONENT_MASK {
            F32_INFINITY_BITS
        } else {
            (u32::from(exponent >> F16_EXPONENT_SHIFT)
                + F16_EXPONENT_BIAS_DELTA)
                << F32_EXPONENT_SHIFT
        };
        Some(f32::from_bits(
            sign | exponent | (fraction << F16_FRACTION_SHIFT),
        ))
    }
}

/// Runtime checkpoint dtype, retaining the same access API as static encodings.
#[derive(Clone, Copy, Debug)]
pub enum Dtype {
    F32,
    F16,
    BF16,
    Q4_0,
    Q8_0,
}

impl Encoding for Dtype {
    const BYTES: Option<usize> = None;
    const ELEMENTS: Option<usize> = None;

    fn decode_into(&self, bytes: &[u8], output: &mut [f32]) -> Option<()> {
        match self {
            Self::F32 => Float32.decode_into(bytes, output),
            Self::F16 => Float16.decode_into(bytes, output),
            Self::BF16 => BFloat16.decode_into(bytes, output),
            Self::Q4_0 => super::quantized::Q4_0.decode_into(bytes, output),
            Self::Q8_0 => super::quantized::Q8_0.decode_into(bytes, output),
        }
    }

    fn decode_block(&self, bytes: &[u8], output: &mut [f32]) -> Option<()> {
        match self {
            Self::Q4_0 => super::quantized::Q4_0.decode_block(bytes, output),
            Self::Q8_0 => super::quantized::Q8_0.decode_block(bytes, output),
            _ if output.len() == ONE => {
                output[ZERO] = self.decode(bytes)?;
                Some(())
            }
            _ => None,
        }
    }

    fn elements(&self) -> usize {
        match self {
            Self::Q4_0 | Self::Q8_0 => QUANT_BLOCK_ELEMENTS,
            _ => ONE,
        }
    }

    fn decode_at(&self, bytes: &[u8], index: usize) -> Option<f32> {
        match self {
            Self::Q4_0 => super::quantized::Q4_0.decode_at(bytes, index),
            Self::Q8_0 => super::quantized::Q8_0.decode_at(bytes, index),
            _ if index == ZERO => self.decode(bytes),
            _ => None,
        }
    }

    fn bytes(&self) -> usize {
        match self {
            Self::F32 => Float32.bytes(),
            Self::F16 => Float16.bytes(),
            Self::BF16 => BFloat16.bytes(),
            Self::Q4_0 => super::quantized::Q4_0.bytes(),
            Self::Q8_0 => super::quantized::Q8_0.bytes(),
        }
    }

    fn decode(&self, bytes: &[u8]) -> Option<f32> {
        match self {
            Self::F32 => Float32.decode(bytes),
            Self::F16 => Float16.decode(bytes),
            Self::BF16 => BFloat16.decode(bytes),
            Self::Q4_0 => super::quantized::Q4_0.decode(bytes),
            Self::Q8_0 => super::quantized::Q8_0.decode(bytes),
        }
    }
}

/// A checked raw tensor payload from a checkpoint container.
#[derive(Clone, Copy, Debug)]
pub struct Weights<'a, E> {
    bytes: &'a [u8],
    encoding: E,
    width: usize,
    elements: usize,
    len: usize,
}

impl<'a, E: Encoding> Weights<'a, E> {
    pub fn new(bytes: &'a [u8], encoding: E) -> Option<Self> {
        let width = encoding.bytes();
        let elements = encoding.elements();
        if width == ZERO || elements == ZERO || bytes.len() % width != ZERO {
            return None;
        }
        let len = (bytes.len() / width).checked_mul(elements)?;
        Some(Self {
            bytes,
            encoding,
            width,
            elements,
            len,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Decodes complete blocks, allowing each block scale to be reused.
    /// A custom decoder may fail after writing part of the destination.
    pub fn decode_into(&self, output: &mut [f32]) -> Option<()> {
        if output.len() != self.len {
            return None;
        }
        self.encoding.decode_into(self.bytes, output)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Decodes a scalar range without materializing the rest of the tensor.
    /// Complete blocks use bulk decoding; only boundary fragments use scalar
    /// decoding. Invalid ranges leave output unchanged. A custom decoder can
    /// fail after writing an earlier part of an otherwise valid range.
    pub fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        let end = start.checked_add(output.len())?;
        if end > self.len {
            return None;
        }
        let mut index = start;
        let mut written = ZERO;
        while index < end {
            let offset = index % self.elements;
            let remaining = end - index;
            let block = (index / self.elements) * self.width;
            let count = if offset == ZERO && remaining >= self.elements {
                let blocks = remaining / self.elements;
                let count = blocks * self.elements;
                self.encoding.decode_into(
                    &self.bytes[block..block + blocks * self.width],
                    &mut output[written..written + count],
                )?;
                count
            } else {
                let count = (self.elements - offset).min(remaining);
                let bytes = &self.bytes[block..block + self.width];
                let destination = &mut output[written..written + count];
                for (lane, value) in destination.iter_mut().enumerate() {
                    *value = self.encoding.decode_at(bytes, offset + lane)?;
                }
                count
            };
            index += count;
            written += count;
        }
        Some(())
    }

    pub fn get(&self, index: usize) -> Option<f32> {
        let width = self.width;
        if index >= self.len {
            return None;
        }
        let start = (index / self.elements).checked_mul(width)?;
        self.encoding.decode_at(
            self.bytes.get(start..start.checked_add(width)?)?,
            index % self.elements,
        )
    }
}
