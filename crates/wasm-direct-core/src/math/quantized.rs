//! Block-quantized checkpoint decoding, with every scale read explicitly.
//!
//! Two families stand here. [`Q4_0`] and [`Q8_0`] are the GGML blocks, whose
//! shared scale is a little-endian binary16 and whose four-bit codes take
//! the low nibbles for the first half of the block and the high nibbles for
//! the second. [`Mxfp4`] and [`Mxfp4Planes`] are the micro-scaled four-bit
//! floats the open-weight mixture releases ship their experts in, whose
//! shared scale is a power-of-two exponent byte and whose codes interleave,
//! the low nibble of each byte carrying the even value and the high nibble
//! the odd one. The two nibble orders are not the same order, and reading
//! one family with the other's order answers a permutation of the tensor.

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
/// exponent scales it.
///
/// The sixteen codes stand for the sixteen values the published table names,
/// with the magnitude bits selecting a magnitude and the sign bit its sign,
/// so code eight is negative zero and not positive zero.
fn micro_float(code: u8) -> f32 {
    let magnitude = MXFP4_LEVELS[usize::from(code & MXFP4_MAGNITUDE_MASK)];
    if code & MXFP4_SIGN_MASK == 0 {
        magnitude
    } else {
        -magnitude
    }
}

/// Two raised to `exponent`, for an exponent binary32 carries as a normal
/// value. Every other exponent answers zero, which is why each caller
/// reaches this through [`scale_by_power_of_two`].
fn normal_power_of_two(exponent: i32) -> f32 {
    if exponent < F32_MIN_NORMAL_EXPONENT || exponent > F32_MAX_EXPONENT {
        return F32_ZERO;
    }
    let biased = u32::try_from(exponent + ELEMENTARY_F32_BIAS).unwrap_or(0);
    f32::from_bits(biased << F32_EXPONENT_SHIFT)
}

/// `value` multiplied by two raised to `exponent`, rounded once.
///
/// This is `scaleB` of IEEE 754-2019 over binary32, the operation C names
/// `ldexpf` and PyTorch names `torch.ldexp`. Staging the scale through
/// exponents binary32 carries as normal values keeps every intermediate
/// exact until the answer itself overflows or underflows: a scale reaching
/// into the subnormals answers the subnormal rather than zero, and a value
/// of zero answers zero however large the exponent is.
///
/// Accuracy: exact whenever the product is representable, and otherwise the
/// correctly rounded nearest binary32, because every staging factor is an
/// exact power of two and only the final multiplication rounds.
pub fn scale_by_power_of_two(value: f32, exponent: i32) -> f32 {
    let stage = F32_MIN_NORMAL_EXPONENT + F32_SUBNORMAL_STAGE;
    let mut value = value;
    let mut exponent = exponent;
    if exponent > F32_MAX_EXPONENT {
        value *= normal_power_of_two(F32_MAX_EXPONENT);
        exponent -= F32_MAX_EXPONENT;
        if exponent > F32_MAX_EXPONENT {
            value *= normal_power_of_two(F32_MAX_EXPONENT);
            exponent -= F32_MAX_EXPONENT;
            if exponent > F32_MAX_EXPONENT {
                exponent = F32_MAX_EXPONENT;
            }
        }
    } else if exponent < F32_MIN_NORMAL_EXPONENT {
        value *= normal_power_of_two(stage);
        exponent -= stage;
        if exponent < F32_MIN_NORMAL_EXPONENT {
            value *= normal_power_of_two(stage);
            exponent -= stage;
            if exponent < F32_MIN_NORMAL_EXPONENT {
                exponent = F32_MIN_NORMAL_EXPONENT;
            }
        }
    }
    value * normal_power_of_two(exponent)
}

/// The code at `index` inside one packed micro-scaled block.
///
/// Two codes share one byte, the low nibble carrying the value at the even
/// index and the high nibble the value at the odd index, which is the
/// pairing the published dequantizer makes when it writes the low nibbles to
/// the even lanes and the high nibbles to the odd ones.
fn micro_code(bytes: &[u8], index: usize) -> u8 {
    let packed = bytes[index / MXFP4_PAIR];
    if index % MXFP4_PAIR == ZERO {
        packed & QUANT_NIBBLE_MASK
    } else {
        packed >> QUANT_NIBBLE_SHIFT
    }
}

/// The value one block exponent byte and one code stand for.
fn micro_value(exponent: u8, code: u8) -> f32 {
    scale_by_power_of_two(
        micro_float(code),
        i32::from(exponent) - MXFP4_EXPONENT_BIAS,
    )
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
        let exponent = bytes[ZERO];
        for (index, value) in output.iter_mut().enumerate() {
            *value = micro_value(exponent, micro_code(&bytes[ONE..], index));
        }
        Some(())
    }

    fn decode_at(&self, bytes: &[u8], index: usize) -> Option<f32> {
        if bytes.len() != MXFP4_BLOCK_BYTES || index >= QUANT_BLOCK_ELEMENTS {
            return None;
        }
        Some(micro_value(bytes[ZERO], micro_code(&bytes[ONE..], index)))
    }
}

/// The micro-scaled expert tensors as the published release stores them:
/// the packed codes in one plane and the block exponents in another.
///
/// A released checkpoint holds `<name>_blocks`, sixteen bytes per block of
/// thirty-two values, beside `<name>_scales`, one exponent byte per block,
/// so the seventeen-byte block [`Mxfp4`] reads stands in neither tensor and
/// a reader of one plane alone reads no value at all. This holds the two
/// planes and answers the same values out of them, pairing the block at
/// `index / 32` with the exponent at that same block index, which is the
/// pairing the published dequantizer makes.
///
/// Nothing is copied and nothing is allocated: both planes stay borrowed for
/// the life of this reader, as they do for [`super::weights::Weights`].
#[derive(Clone, Copy, Debug)]
pub struct Mxfp4Planes<'a> {
    blocks: &'a [u8],
    scales: &'a [u8],
    len: usize,
}

impl<'a> Mxfp4Planes<'a> {
    /// The two planes of one tensor.
    ///
    /// A code plane that is not a whole number of blocks, and an exponent
    /// plane carrying a different count of blocks than the code plane,
    /// answer `None`.
    pub fn new(blocks: &'a [u8], scales: &'a [u8]) -> Option<Self> {
        if blocks.len() % QUANT_HALF_BLOCK != ZERO {
            return None;
        }
        let count = blocks.len() / QUANT_HALF_BLOCK;
        if count != scales.len() {
            return None;
        }
        Some(Self {
            blocks,
            scales,
            len: count.checked_mul(QUANT_BLOCK_ELEMENTS)?,
        })
    }

    /// How many values the two planes carry together.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Borrow the original packed code and exponent planes for a caller that
    /// performs their decoding through a checked matrix function.
    pub fn planes(&self) -> (&'a [u8], &'a [u8]) {
        (self.blocks, self.scales)
    }

    pub fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    /// The value at `index`, decoded from its own block alone.
    pub fn get(&self, index: usize) -> Option<f32> {
        if index >= self.len {
            return None;
        }
        let block = index / QUANT_BLOCK_ELEMENTS;
        let start = block.checked_mul(QUANT_HALF_BLOCK)?;
        let codes = self
            .blocks
            .get(start..start.checked_add(QUANT_HALF_BLOCK)?)?;
        Some(micro_value(
            *self.scales.get(block)?,
            micro_code(codes, index % QUANT_BLOCK_ELEMENTS),
        ))
    }

    /// Decodes a scalar range without materializing the rest of the tensor.
    /// A range reaching past the end leaves the output unchanged.
    pub fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        let end = start.checked_add(output.len())?;
        if end > self.len {
            return None;
        }
        if start % QUANT_BLOCK_ELEMENTS == ZERO
            && output.len() % QUANT_BLOCK_ELEMENTS == ZERO
            && super::kernel::convert_micro_scaled(
                self.blocks,
                self.scales,
                start,
                output,
            )
            .is_some()
        {
            return Some(());
        }
        for (offset, value) in output.iter_mut().enumerate() {
            *value = self.get(start.checked_add(offset)?)?;
        }
        Some(())
    }

    /// Decodes the whole tensor. A destination of another length leaves it
    /// unchanged.
    pub fn decode_into(&self, output: &mut [f32]) -> Option<()> {
        if output.len() != self.len {
            return None;
        }
        self.decode_range(ZERO, output)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::approx::near, *};

    /// One packed micro-scaled block whose sixteen bytes name every code
    /// once in each nibble position, so a reader that pairs the nibbles the
    /// wrong way answers a visibly different permutation.
    const PACKED: [u8; QUANT_HALF_BLOCK] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef,
    ];

    /// What `transformers.integrations.mxfp4._convert_moe_packed_tensors`
    /// answers for [`PACKED`] at an exponent byte of 127, as binary32 bits.
    ///
    /// Source: transformers 5.17.0 with torch 2.14.0, run at
    /// `/mnt/build/polytime-npu-work/math-stream/reference.py`, section 1.
    const AT_UNIT: [u32; QUANT_BLOCK_ELEMENTS] = [
        0x0000_0000,
        0x3f00_0000,
        0x3f80_0000,
        0x3fc0_0000,
        0x4000_0000,
        0x4040_0000,
        0x4080_0000,
        0x40c0_0000,
        0x8000_0000,
        0xbf00_0000,
        0xbf80_0000,
        0xbfc0_0000,
        0xc000_0000,
        0xc040_0000,
        0xc080_0000,
        0xc0c0_0000,
        0x3f00_0000,
        0x0000_0000,
        0x3fc0_0000,
        0x3f80_0000,
        0x4040_0000,
        0x4000_0000,
        0x40c0_0000,
        0x4080_0000,
        0xbf00_0000,
        0x8000_0000,
        0xbfc0_0000,
        0xbf80_0000,
        0xc040_0000,
        0xc000_0000,
        0xc0c0_0000,
        0xc080_0000,
    ];

    /// The same block at an exponent byte of zero, where every value is a
    /// binary32 subnormal. Same source, same run.
    const AT_SMALLEST: [u32; QUANT_BLOCK_ELEMENTS] = [
        0x0000_0000,
        0x0020_0000,
        0x0040_0000,
        0x0060_0000,
        0x0080_0000,
        0x00c0_0000,
        0x0100_0000,
        0x0140_0000,
        0x8000_0000,
        0x8020_0000,
        0x8040_0000,
        0x8060_0000,
        0x8080_0000,
        0x80c0_0000,
        0x8100_0000,
        0x8140_0000,
        0x0020_0000,
        0x0000_0000,
        0x0060_0000,
        0x0040_0000,
        0x00c0_0000,
        0x0080_0000,
        0x0140_0000,
        0x0100_0000,
        0x8020_0000,
        0x8000_0000,
        0x8060_0000,
        0x8040_0000,
        0x80c0_0000,
        0x8080_0000,
        0x8140_0000,
        0x8100_0000,
    ];

    /// One whole block, exponent byte first.
    fn block(exponent: u8) -> [u8; MXFP4_BLOCK_BYTES] {
        let mut bytes = [exponent; MXFP4_BLOCK_BYTES];
        bytes[ONE..].copy_from_slice(&PACKED);
        bytes
    }

    fn decoded(exponent: u8) -> [f32; QUANT_BLOCK_ELEMENTS] {
        let mut output = [F32_ZERO; QUANT_BLOCK_ELEMENTS];
        Mxfp4
            .decode_block(&block(exponent), &mut output)
            .expect("one whole block decodes");
        output
    }

    #[test]
    fn a_micro_scaled_block_answers_the_published_values() {
        for (index, (value, expected)) in
            decoded(127).iter().zip(&AT_UNIT).enumerate()
        {
            assert_eq!(
                value.to_bits(),
                *expected,
                "value {index} of the unit-scaled block"
            );
        }
    }

    #[test]
    fn a_micro_scaled_block_reaches_the_subnormals() {
        for (index, (value, expected)) in
            decoded(0).iter().zip(&AT_SMALLEST).enumerate()
        {
            assert_eq!(
                value.to_bits(),
                *expected,
                "value {index} at the smallest exponent"
            );
        }
    }

    #[test]
    fn a_micro_scaled_block_scales_by_whole_powers_of_two() {
        // Exponent bytes 125 and 128 stand two below and one above unit, so
        // the published values are the unit block times a quarter and twice.
        // Source: the same reference run, section 1.
        for (byte, factor) in [(125_u8, 0.25_f32), (128, 2.0)] {
            for (index, (value, unit)) in
                decoded(byte).iter().zip(&AT_UNIT).enumerate()
            {
                let expected = f32::from_bits(*unit) * factor;
                assert_eq!(
                    value.to_bits(),
                    expected.to_bits(),
                    "value {index} at exponent byte {byte}"
                );
            }
        }
    }

    #[test]
    fn one_value_at_a_time_answers_the_whole_block() {
        let bytes = block(127);
        for (index, expected) in decoded(127).iter().enumerate() {
            let one = Mxfp4
                .decode_at(&bytes, index)
                .expect("an index inside the block decodes");
            assert_eq!(one.to_bits(), expected.to_bits(), "value {index}");
        }
        assert_eq!(Mxfp4.decode_at(&bytes, QUANT_BLOCK_ELEMENTS), None);
        assert_eq!(Mxfp4.decode_at(&bytes[ONE..], ZERO), None);
    }

    #[test]
    fn scaling_by_a_power_of_two_answers_what_ldexp_answers() {
        // Source: torch 2.14.0 `torch.ldexp` over binary32, run at
        // `/mnt/build/polytime-npu-work/math-stream/reference.py`, section 3.
        const CASES: [(f32, i32, u32); 13] = [
            (1.0, 0, 0x3f80_0000),
            (6.0, -127, 0x0140_0000),
            (0.5, -127, 0x0020_0000),
            (1.5, -140, 0x0000_0300),
            (1.0, -149, 0x0000_0001),
            (6.0, 1, 0x4140_0000),
            (0.5, 128, 0x7f00_0000),
            (1.0, 127, 0x7f00_0000),
            (1.0, -126, 0x0080_0000),
            (1.0, -127, 0x0040_0000),
            (3.0, -150, 0x0000_0002),
            (0.0, 128, 0x0000_0000),
            (6.0, 128, 0x7f80_0000),
        ];
        for (value, exponent, expected) in CASES {
            assert_eq!(
                scale_by_power_of_two(value, exponent).to_bits(),
                expected,
                "scaling {value} by two to the {exponent}"
            );
        }
    }

    #[test]
    fn scaling_answers_a_value_however_far_the_exponent_reaches() {
        assert_eq!(scale_by_power_of_two(1.0, -400), F32_ZERO);
        assert_eq!(scale_by_power_of_two(1.0, 400), f32::INFINITY);
        assert_eq!(scale_by_power_of_two(-1.0, 400), f32::NEG_INFINITY);
        assert_eq!(scale_by_power_of_two(F32_ZERO, 400), F32_ZERO);
        assert!(scale_by_power_of_two(f32::NAN, 8).is_nan());
    }

    #[test]
    fn the_two_planes_answer_what_one_stream_answers() {
        let mut blocks = [0_u8; QUANT_HALF_BLOCK * 2];
        blocks[..QUANT_HALF_BLOCK].copy_from_slice(&PACKED);
        blocks[QUANT_HALF_BLOCK..].copy_from_slice(&PACKED);
        let scales = [127_u8, 0];
        let planes =
            Mxfp4Planes::new(&blocks, &scales).expect("the planes agree");
        assert_eq!(planes.len(), QUANT_BLOCK_ELEMENTS * 2);
        assert!(!planes.is_empty());
        let mut whole = [F32_ZERO; QUANT_BLOCK_ELEMENTS * 2];
        planes
            .decode_into(&mut whole)
            .expect("the whole tensor decodes");
        for (index, expected) in AT_UNIT.iter().enumerate() {
            assert_eq!(whole[index].to_bits(), *expected, "value {index}");
        }
        for (index, expected) in AT_SMALLEST.iter().enumerate() {
            assert_eq!(
                whole[QUANT_BLOCK_ELEMENTS + index].to_bits(),
                *expected,
                "value {index} of the second block"
            );
        }
    }

    #[test]
    fn a_plane_range_starts_and_stops_where_it_is_asked_to() {
        let mut blocks = [0_u8; QUANT_HALF_BLOCK * 2];
        blocks[..QUANT_HALF_BLOCK].copy_from_slice(&PACKED);
        blocks[QUANT_HALF_BLOCK..].copy_from_slice(&PACKED);
        let scales = [127_u8, 127];
        let planes =
            Mxfp4Planes::new(&blocks, &scales).expect("the planes agree");
        let mut window = [F32_ZERO; 8];
        planes
            .decode_range(QUANT_BLOCK_ELEMENTS - 4, &mut window)
            .expect("a range crossing the block boundary decodes");
        for (offset, value) in window.iter().enumerate() {
            let index =
                (QUANT_BLOCK_ELEMENTS - 4 + offset) % QUANT_BLOCK_ELEMENTS;
            assert_eq!(value.to_bits(), AT_UNIT[index], "offset {offset}");
        }
        let mut past = [F32_ZERO; 1];
        assert_eq!(
            planes.decode_range(QUANT_BLOCK_ELEMENTS * 2, &mut past),
            None
        );
        assert_eq!(past[ZERO], F32_ZERO);
        assert_eq!(planes.get(QUANT_BLOCK_ELEMENTS * 2), None);
    }

    #[test]
    fn planes_that_disagree_answer_nothing() {
        let blocks = [0_u8; QUANT_HALF_BLOCK];
        assert!(Mxfp4Planes::new(&blocks, &[0_u8, 0]).is_none());
        assert!(Mxfp4Planes::new(&blocks[..3], &[0_u8]).is_none());
        assert!(Mxfp4Planes::new(&blocks, &[0_u8]).is_some());
    }

    #[test]
    fn the_ggml_blocks_keep_their_own_nibble_order() {
        // GGML's `dequantize_row_q4_0` takes the low nibble of byte `j` to
        // value `j` and its high nibble to value `j + 16`, which is not the
        // order a micro-scaled block takes. One block of scale one, whose
        // low nibbles are all 9 and high nibbles all 7, therefore answers
        // one for the first half and minus one for the second.
        let mut bytes = [0_u8; Q4_BLOCK_BYTES];
        bytes[..WEIGHT_F16_BYTES].copy_from_slice(&[0x00, 0x3c]);
        for byte in bytes[WEIGHT_F16_BYTES..].iter_mut() {
            *byte = 0x79;
        }
        let mut output = [F32_ZERO; QUANT_BLOCK_ELEMENTS];
        Q4_0.decode_block(&bytes, &mut output)
            .expect("one block decodes");
        for (index, value) in output.iter().enumerate() {
            let expected = if index < QUANT_HALF_BLOCK { 1.0 } else { -1.0 };
            assert!(near(*value, expected, 0), "value {index} is {value}");
        }
    }
}

#[cfg(test)]
mod released {
    use super::{super::weights::Encoding, *};

    /// The first two code blocks of the published GPT-OSS-120B checkpoint's
    /// first expert down-projection row, read straight out of the release.
    ///
    /// Source: `model.layers.0.mlp.experts.down_proj_blocks[0, 0, 0..2, :]`
    /// of `/mnt/build/models/furiosa-ai/gpt-oss-120b`, whose shards
    /// `model-00009-of-00014.safetensors` holds. The tensor is uint8 of
    /// shape `[128, 2880, 90, 16]`, one row of 2880 inputs per output
    /// component, ninety blocks of thirty-two values each.
    const BLOCKS: [u8; QUANT_HALF_BLOCK * 2] = [
        0x3b, 0x23, 0x66, 0x61, 0x99, 0xa4, 0xa0, 0x21, 0xb4, 0x4a, 0xa5, 0x43,
        0x20, 0xc9, 0xc4, 0x6a, 0xe3, 0xc6, 0x3d, 0x93, 0x49, 0x85, 0x8c, 0x39,
        0xb9, 0xa8, 0xc3, 0xa1, 0xe2, 0x40, 0x14, 0x95,
    ];

    /// The exponent bytes those two blocks carry, from
    /// `model.layers.0.mlp.experts.down_proj_scales[0, 0, 0..2]`.
    const SCALES: [u8; 2] = [120, 120];

    /// What the released dequantizer answers for those two blocks.
    ///
    /// Source: `_convert_moe_packed_tensors` of transformers 5.17.0 under
    /// torch 2.14.0, given exactly the bytes above with `dtype=float32`.
    /// Run at `/mnt/build/polytime-npu-work/math-stream/real-block.txt`.
    const RELEASED: [u32; QUANT_BLOCK_ELEMENTS * 2] = [
        0xbc40_0000,
        0x3c40_0000,
        0x3c40_0000,
        0x3c00_0000,
        0x3d00_0000,
        0x3d00_0000,
        0x3b80_0000,
        0x3d00_0000,
        0xbb80_0000,
        0xbb80_0000,
        0x3c80_0000,
        0xbc00_0000,
        0x0000_0000,
        0xbc00_0000,
        0x3b80_0000,
        0x3c00_0000,
        0x3c80_0000,
        0xbc40_0000,
        0xbc00_0000,
        0x3c80_0000,
        0x3cc0_0000,
        0xbc00_0000,
        0x3c40_0000,
        0x3c80_0000,
        0x0000_0000,
        0x3c00_0000,
        0xbb80_0000,
        0xbc80_0000,
        0x3c80_0000,
        0xbc80_0000,
        0xbc00_0000,
        0x3d00_0000,
        0x3c40_0000,
        0xbd00_0000,
        0x3d00_0000,
        0xbc80_0000,
        0xbcc0_0000,
        0x3c40_0000,
        0x3c40_0000,
        0xbb80_0000,
        0xbb80_0000,
        0x3c80_0000,
        0x3cc0_0000,
        0x8000_0000,
        0xbc80_0000,
        0x8000_0000,
        0xbb80_0000,
        0x3c40_0000,
        0xbb80_0000,
        0xbc40_0000,
        0x8000_0000,
        0xbc00_0000,
        0x3c40_0000,
        0xbc80_0000,
        0x3b80_0000,
        0xbc00_0000,
        0x3c00_0000,
        0xbd00_0000,
        0x0000_0000,
        0x3c80_0000,
        0x3c80_0000,
        0x3b80_0000,
        0x3cc0_0000,
        0xbb80_0000,
    ];

    #[test]
    fn the_two_planes_answer_the_released_checkpoint_bit_for_bit() {
        let planes = Mxfp4Planes::new(&BLOCKS, &SCALES)
            .expect("two code blocks and two exponents agree");
        assert_eq!(planes.len(), RELEASED.len());
        let mut output = [F32_ZERO; QUANT_BLOCK_ELEMENTS * 2];
        planes.decode_into(&mut output).expect("both blocks decode");
        for (index, (answer, expected)) in
            output.iter().zip(&RELEASED).enumerate()
        {
            assert_eq!(answer.to_bits(), *expected, "value {index}");
        }
    }

    #[test]
    fn one_stream_answers_the_released_checkpoint_bit_for_bit() {
        // The same two blocks, restacked into the seventeen-byte stream
        // `Mxfp4` reads, which is what a loader that repacks the two planes
        // hands `Weights`.
        let mut stream = [0_u8; MXFP4_BLOCK_BYTES * 2];
        for block in ZERO..2 {
            let at = block * MXFP4_BLOCK_BYTES;
            stream[at] = SCALES[block];
            stream[at + ONE..at + MXFP4_BLOCK_BYTES].copy_from_slice(
                &BLOCKS[block * QUANT_HALF_BLOCK
                    ..(block + ONE) * QUANT_HALF_BLOCK],
            );
        }
        let mut output = [F32_ZERO; QUANT_BLOCK_ELEMENTS * 2];
        Mxfp4
            .decode_into(&stream, &mut output)
            .expect("two whole blocks decode");
        for (index, (answer, expected)) in
            output.iter().zip(&RELEASED).enumerate()
        {
            assert_eq!(answer.to_bits(), *expected, "value {index}");
        }
    }
}
