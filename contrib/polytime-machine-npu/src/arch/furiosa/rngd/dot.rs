//! BF16 8×16 matrix/vector kernel for the pinned RNGD firmware.
//! Inputs and weights use separate DMA windows. All arithmetic runs in DPE.
use super::{copy, tuc};
use crate::{Error, Result};

/// Bytes the emitted matrix-vector task image occupies.
pub const TASK_BYTES: usize = 3584;
/// Bytes the packed TRF weight image occupies.
pub const PACKED_WEIGHT_BYTES: usize = 2048;
pub(crate) const EXIT_OFFSET: usize = 0x27c;

/// Pack a row-major 8×16 BF16 matrix for the verified TRF spatial layout.
/// Values are raw BF16 bits, which the packer places unchanged.
pub fn pack_weights(weights: &[[u16; 16]; 8]) -> [u8; PACKED_WEIGHT_BYTES] {
    let mut packed = [0; PACKED_WEIGHT_BYTES];
    for slice in (0..64).step_by(2) {
        let row = (slice / 2) % 8;
        for physical in 0..16 {
            let column = physical / 2 + 8 * (physical % 2);
            let offset = slice * 32 + physical * 2;
            packed[offset..offset + 2]
                .copy_from_slice(&weights[row][column].to_le_bytes());
        }
    }
    packed
}

/// Main-map configuration: 16 BF16 input values, eight FP32 dot products.
/// The caller owns 32 bytes at both local SRAM addresses on every slice.
/// This fixed geometry is verified for finite, exactly represented fixtures,
/// and the special values and the general rounding modes stay open.
pub fn configuration(source: u32, destination: u32) -> Result<[u8; 1320]> {
    let mut map = [0; 1320];
    map[..352].copy_from_slice(&copy::configuration_32(source, destination)?);
    map[0x1c] = 32;
    map[0x20..0x22].copy_from_slice(&1_u16.to_le_bytes());
    map[0x30..0x34].copy_from_slice(&32_i32.to_le_bytes());
    map[0x54..0x56].copy_from_slice(&8_u16.to_le_bytes());
    map[0x80] = 9;
    map[0x90..0x98].copy_from_slice(&[2, 1, 8, 1, 1, 1, 0, 3]);
    for pair in map[0xa0..0xb0].as_chunks_mut::<2>().0 {
        pair.copy_from_slice(&1_u16.to_le_bytes());
    }
    map[0xb0..0xb4].copy_from_slice(&16_i32.to_le_bytes());
    // Nonzero accumulator columns are required: zero stalls WAIT_TU.
    map[0xe0..0xe4].copy_from_slice(&0x10010001_u32.to_le_bytes());
    map[0xe8..0xf0].copy_from_slice(&[0, 4, 4, 8, 0, 0, 0, 0]);
    map[0xf0..0xf4].copy_from_slice(&[3, 4, 0, 0]);
    map[0x164] = 63;
    map[0x1c8..0x1d0].copy_from_slice(&0x50000_u64.to_le_bytes());
    map[0x230..].copy_from_slice(&super::vector::arithmetic_defaults());
    Ok(map)
}

/// Emit a matrix-vector task directly as ARM control and TUC bytecode.
///
/// `source` holds 16 BF16 values (32 bytes), `weights` holds the 2048 bytes
/// from `pack_weights`, and `destination` receives eight FP32 values.
/// Windows must be distinct, non-overlapping, 32-byte aligned device DRAM.
/// Requires exclusive PE0, TUC registers 0–19, SRAM [0,64) and
/// [0x1000,0x1020) on every active slice, and a 256-byte aligned task load.
/// Status: 0 success, 1 busy, 2 bounded timeout, 3 unsuitable stack.
/// Firmware identity and DMA ownership must be checked by the launcher.
pub fn task(
    source: u64,
    weights: u64,
    destination: u64,
) -> Result<[u8; TASK_BYTES]> {
    let windows = [(source, 32), (weights, 2048), (destination, 32)];
    validate_windows(&windows)?;
    let mut bytes = [0; TASK_BYTES];
    for word in bytes[..1024].as_chunks_mut::<4>().0 {
        word.copy_from_slice(&0xd503201f_u32.to_le_bytes());
    }
    for (out, word) in
        bytes[..640].as_chunks_mut::<4>().0.iter_mut().zip(CONTROL)
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    for (offset, src, dst, broadcast, per_slice) in [
        (1024, source, 0x10000000, true, false),
        (1280, 0x10001000, destination, false, false),
        (3072, destination, 0x10001000, true, false),
        (3328, weights, 0x10000020, true, true),
    ] {
        let mut descriptor = tuc::TensorDma {
            source: src,
            destination: dst,
            source_limits: [1; 8],
            destination_limits: [1; 8],
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        };
        if broadcast {
            descriptor.source_limits[1] = 64;
            descriptor.destination_limits[1] = 64;
            descriptor.destination_strides[1] = 0x400000;
            if per_slice {
                descriptor.source_strides[1] = 32;
            }
        }
        bytes[offset..offset + 256].copy_from_slice(&descriptor.encode()?);
    }
    bytes[1536..2856].copy_from_slice(&configuration(0, 0x1000)?);
    for word in bytes[2856..3072].as_chunks_mut::<4>().0 {
        word.copy_from_slice(&0xd503201f_u32.to_le_bytes());
    }
    Ok(bytes)
}

pub(crate) fn validate_windows(windows: &[(u64, u64)]) -> Result<()> {
    for (index, &(address, length)) in windows.iter().enumerate() {
        let end = address
            .checked_add(length)
            .ok_or(Error::Invalid("device window wraps"))?;
        if address & 31 != 0 {
            return Err(Error::Invalid(
                "device window must be 32-byte aligned",
            ));
        }
        for &(other, size) in &windows[..index] {
            if address < other + size && other < end {
                return Err(Error::Invalid("device windows overlap"));
            }
        }
    }
    Ok(())
}

// Independently authored control sequence, compared to GNU AArch64 assembly.
// Four DMA descriptors at 0x400, 0x500, 0xc00, 0xd00; main map at 0x600.
// TRF args in registers 9–11: 0x20000020, 0x10106040809, 0x1000180020000.
// Twelve TUC commands: initialize output, input, weights (each DMA+WAIT),
// TRF load, SFR load, EXEC 0x27, WAIT_TU, output DMA, WAIT_DMA.
const CONTROL: [u32; 160] = [
    0xd2a1800a, 0xf940114b, 0xf940154c, 0xeb0c017f, 0x54001301, 0xd114c3ff,
    0x910003e3, 0xd358fc64, 0xb50011c4, 0x10002ee5, 0xd28014a6, 0xf84084a7,
    0xf8008467, 0xd10004c6, 0xb5ffffa6, 0x910003e3, 0xd28002c6, 0xd50b7a23,
    0x91010063, 0xf10004c6, 0x54ffffa1, 0xd5033f9f, 0x910003e3, 0xd2b4a001,
    0xf2c20001, 0xf2e01fe1, 0xaa030021, 0xf9012141, 0x10001c81, 0xf9010141,
    0xb2407fe1, 0xf9010541, 0xf9010941, 0xf9010d41, 0x100023c1, 0xf9011141,
    0xb2407fe1, 0xf9011541, 0xf9011941, 0xf9011d41, 0x10005b01, 0xf9013141,
    0xb2407fe1, 0xf9013541, 0xf9013941, 0xf9013d41, 0x10006241, 0xf9014141,
    0xb2407fe1, 0xf9014541, 0xf9014941, 0xf9014d41, 0xd2800401, 0xf2a40001,
    0xf2c00001, 0xf2e00001, 0xf9012541, 0xd2810121, 0xf2a0c081, 0xf2c02021,
    0xf2e00001, 0xf9012941, 0xd2800001, 0xf2b00041, 0xf2c00021, 0xf2e00021,
    0xf9012d41, 0x9104014d, 0x5294e3c1, 0x72a58c21, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x528420c1, 0x72a58001, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x528524c1, 0x72a59041, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x5288b001, 0x72a30921, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a10801, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x528004e1, 0x72a40001, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a44001, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x529461c1, 0x72a58401, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1,
    0x9100058c, 0x9240158c, 0xd5033f9f, 0xf900154c, 0xd2a0020f, 0xf940114b,
    0xeb0c017f, 0x540000e0, 0xf10005ef, 0x54ffff81, 0xd2800040, 0x14000005,
    0xd2800060, 0x14000003, 0xd5033f9f, 0xd2800000, 0x9114c3ff, 0x14000002,
    0xd2800020, 0xd2821809, 0xf2a00029, 0xd61f0120,
];

/// Scalar BF16 dot tile seeded with the previous FP32 value at destination.
/// All eight rows must contain the same weights. The eight output lanes are
/// identical. Initialize destination's first FP32 word to zero or the bias
/// before the first tile; subsequent tiles accumulate entirely on device.
/// ARM only loads the seed and writes its bits to SFR configuration; DPE
/// performs the floating addition and all products.
pub fn scalar_task(
    source: u64,
    weights: u64,
    destination: u64,
) -> Result<[u8; TASK_BYTES]> {
    let mut bytes = task(source, weights, destination)?;
    let mut words = [0_u32; 10];
    for (i, word) in words[..4].iter_mut().enumerate() {
        let index = u32::try_from(i)
            .map_err(|_| Error::Invalid("seed word index"))?;
        let half = u32::try_from((destination >> (i * 16)) & 65535)
            .map_err(|_| Error::Invalid("seed address half word"))?;
        *word = (if i == 0 {
            0xd2800011
        } else {
            0xf2800011 | (index << 21)
        }) | (half << 5);
    }
    words[4..].copy_from_slice(&[
        0xd5087631,
        0xd5033f9f,
        0xb9400227,
        0xb900e7e7,
        0x910003e3,
        0x14000000 | (((0x40_i32 - 0x324) / 4).cast_unsigned() & 0x03ffffff),
    ]);
    bytes[0x3c..0x40].copy_from_slice(
        &(0x14000000_u32 | ((0x300 - 0x3c) / 4)).to_le_bytes(),
    );
    for (out, word) in bytes[0x300..0x328]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(words)
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

/// Source element precision the pinned contraction field tables name.
/// Each variant names an encoding the fetch unit reads from the source
/// window; the element width follows the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision {
    /// Four-bit two's complement elements, two to a byte.
    Int4,
    /// Eight-bit two's complement elements.
    Int8,
    /// Sixteen-bit two's complement elements.
    Int16,
    /// Eight-bit float with a four-bit exponent and a three-bit mantissa.
    Float8e4m3,
    /// Eight-bit float with a five-bit exponent and a two-bit mantissa.
    Float8e5m2,
    /// Sixteen-bit float carrying the high half of a 32-bit float.
    Bfloat16,
    /// Sixteen-bit float with a five-bit exponent and a ten-bit mantissa.
    Float16,
    /// Thirty-two-bit IEEE 754 binary32.
    Float32,
}

impl Precision {
    /// Every precision the pinned conversion and cast tables name.
    pub const ALL: [Self; 8] = [
        Self::Int4,
        Self::Int8,
        Self::Int16,
        Self::Float8e4m3,
        Self::Float8e5m2,
        Self::Bfloat16,
        Self::Float16,
        Self::Float32,
    ];

    /// Bits one element of this precision occupies in the fetch window.
    pub const fn element_bits(self) -> u32 {
        match self {
            Self::Int4 => 4,
            Self::Int8 | Self::Float8e4m3 | Self::Float8e5m2 => 8,
            Self::Int16 | Self::Bfloat16 | Self::Float16 => 16,
            Self::Float32 => 32,
        }
    }

    /// Contraction columns the 32-byte fetch window holds at this width,
    /// capped by the sixteen weight slots of the verified spatial layout.
    pub const fn columns(self) -> usize {
        match self {
            Self::Float32 => 8,
            _ => 16,
        }
    }

    /// Name the evidence rows carry for this precision.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Int4 => "int4",
            Self::Int8 => "int8",
            Self::Int16 => "int16",
            Self::Float8e4m3 => "float8e4m3",
            Self::Float8e5m2 => "float8e5m2",
            Self::Bfloat16 => "bfloat16",
            Self::Float16 => "float16",
            Self::Float32 => "float32",
        }
    }
}

/// Width the fetch unit presents to the MAC tree, named by the target half of
/// the pinned `FetchTypeConversion` codes. Products form at this width and
/// accumulate at the width the `mac_tree_types` byte selects. A code reaches
/// a wider element for the integer and Float8 sources, and a narrower one for
/// `Int16ToInt9` and `Float32ToBfloat16`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Widened {
    /// Five-bit two's complement feed.
    Int5,
    /// Nine-bit two's complement feed.
    Int9,
    /// Thirty-two-bit two's complement feed.
    Int32,
    /// Sixteen-bit bfloat16 feed.
    Bfloat16,
    /// Thirty-two-bit IEEE 754 binary32 feed.
    Float32,
}

impl Widened {
    /// Every widened feed width the conversion targets name.
    pub const ALL: [Self; 5] = [
        Self::Int5,
        Self::Int9,
        Self::Int32,
        Self::Bfloat16,
        Self::Float32,
    ];

    /// Bits the widened feed element carries.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Int5 => 5,
            Self::Int9 => 9,
            Self::Int32 | Self::Float32 => 32,
            Self::Bfloat16 => 16,
        }
    }

    /// True when the widened feed element is a two's complement integer.
    pub const fn is_integer(self) -> bool {
        matches!(self, Self::Int5 | Self::Int9 | Self::Int32)
    }

    /// Name the evidence rows carry for this widened feed width.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Int5 => "int5",
            Self::Int9 => "int9",
            Self::Int32 => "int32",
            Self::Bfloat16 => "bfloat16",
            Self::Float32 => "float32",
        }
    }

    /// Element-type code the dot product engine bytes carry for this feed
    /// width. The code is the position the pinned conversion table gives the
    /// width, so the five widths cover the five element-type codes the
    /// `mac_tree_types` field retires.
    pub const fn code(self) -> u8 {
        match self {
            Self::Int5 => 0,
            Self::Int9 => 1,
            Self::Int32 => 2,
            Self::Bfloat16 => 3,
            Self::Float32 => 4,
        }
    }

    /// Feed width one element-type code names. Codes five through seven
    /// reach past the named widths, and the controller holds a task that
    /// carries one of them.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Int5),
            1 => Some(Self::Int9),
            2 => Some(Self::Int32),
            3 => Some(Self::Bfloat16),
            4 => Some(Self::Float32),
            _ => None,
        }
    }

    /// True when a two-bit element-type byte reaches this width. The
    /// `feed_data_type` and `reg_types` bytes carry two bits, so the operand
    /// codes stop at Bfloat16 and the MAC tree alone reaches Float32.
    pub const fn fits_operand_byte(self) -> bool {
        self.code() < 1 << REG_TYPES_BITS
    }

}

/// Rendering of one exact contraction into the 32-bit lane word the commit
/// unit publishes. The `mac_tree_types` code selects the rendering, and one
/// hardware sweep of that byte over the verified BF16 8x16 carrier pins the
/// rendering each code reaches in `MAC_CODE_RENDERINGS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneRendering {
    /// Two's complement integer bits, which the integer MAC tree publishes.
    TwosComplement,
    /// Bfloat16 bits in the high half of the lane, with the low half clear.
    Bfloat16,
    /// IEEE 754 binary32 bits.
    Binary32,
}

impl LaneRendering {
    /// Name the evidence rows carry for this rendering.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TwosComplement => "twos-complement",
            Self::Bfloat16 => "bfloat16",
            Self::Binary32 => "binary32",
        }
    }
}

/// One value of the four-bit fetch `type_conversion` field at main-map byte
/// `0x0e`. The pinned `MainFetchLastDimInfo` decoder places the field at bit
/// 48 with a width of four, so the field encodes sixteen values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversionCode(u8);

impl ConversionCode {
    /// Values the four-bit `type_conversion` field encodes.
    pub const VALUES: u8 = 16;

    /// The code that leaves the fetched element at its own width.
    pub const NONE: Self = Self(0);

    /// The code one named fetch conversion carries.
    pub const fn named(conversion: super::fetch::Conversion) -> Self {
        Self(conversion.code())
    }

    /// The code one field value carries.
    ///
    /// # Errors
    /// Rejects a value beyond the four bits the field holds.
    pub fn new(value: u8) -> Result<Self> {
        if value < Self::VALUES {
            Ok(Self(value))
        } else {
            Err(Error::Invalid("fetch type conversion exceeds four bits"))
        }
    }

    /// Field value this code carries.
    pub const fn code(self) -> u8 {
        self.0
    }
}

/// One contraction mode: the fetch `type_conversion` code, the element
/// encoding the probe packs the fetch window in, and the feed width the
/// pinned table names for that code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractionMode {
    /// Case name the probe and the evidence rows carry.
    pub name: &'static str,
    /// Fetch `type_conversion` code that selects the mode.
    pub conversion: ConversionCode,
    /// Element encoding the fetch window holds.
    pub precision: Precision,
    /// Width the fetch unit presents to the MAC tree, named for the fifteen
    /// codes the pinned table covers and open for code fifteen.
    pub widened: Option<Widened>,
}

/// Every value the four-bit fetch `type_conversion` field encodes. Code 0
/// leaves the fetched element at its own width, so the DPE element-type bytes
/// carry the precision; codes 1 through 14 carry a named source precision
/// into a named feed width; code 15 stays open in the pinned table and reads
/// its own answer from the hardware.
pub const CONTRACTION_MODES: [ContractionMode; 16] = [
    ContractionMode {
        name: "none-bfloat16-float32",
        conversion: ConversionCode::named(super::fetch::Conversion::None),
        precision: Precision::Bfloat16,
        widened: Some(Widened::Float32),
    },
    ContractionMode {
        name: "int4-int5",
        conversion: ConversionCode::named(super::fetch::Conversion::Int4ToInt5),
        precision: Precision::Int4,
        widened: Some(Widened::Int5),
    },
    ContractionMode {
        name: "int4-int32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Int4ToInt32,
        ),
        precision: Precision::Int4,
        widened: Some(Widened::Int32),
    },
    ContractionMode {
        name: "int8-int9",
        conversion: ConversionCode::named(super::fetch::Conversion::Int8ToInt9),
        precision: Precision::Int8,
        widened: Some(Widened::Int9),
    },
    ContractionMode {
        name: "int8-int32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Int8ToInt32,
        ),
        precision: Precision::Int8,
        widened: Some(Widened::Int32),
    },
    ContractionMode {
        name: "int16-int32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Int16ToInt32,
        ),
        precision: Precision::Int16,
        widened: Some(Widened::Int32),
    },
    ContractionMode {
        name: "float8e4m3-float32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float8e4m3ToFloat32,
        ),
        precision: Precision::Float8e4m3,
        widened: Some(Widened::Float32),
    },
    ContractionMode {
        name: "float8e5m2-float32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float8e5m2ToFloat32,
        ),
        precision: Precision::Float8e5m2,
        widened: Some(Widened::Float32),
    },
    ContractionMode {
        name: "bfloat16-float32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Bfloat16ToFloat32,
        ),
        precision: Precision::Bfloat16,
        widened: Some(Widened::Float32),
    },
    ContractionMode {
        name: "float16-float32",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float16ToFloat32,
        ),
        precision: Precision::Float16,
        widened: Some(Widened::Float32),
    },
    ContractionMode {
        name: "float32-bfloat16",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float32ToBfloat16,
        ),
        precision: Precision::Float32,
        widened: Some(Widened::Bfloat16),
    },
    ContractionMode {
        name: "int4-int9",
        conversion: ConversionCode::named(super::fetch::Conversion::Int4ToInt9),
        precision: Precision::Int4,
        widened: Some(Widened::Int9),
    },
    ContractionMode {
        name: "int16-int9",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Int16ToInt9,
        ),
        precision: Precision::Int16,
        widened: Some(Widened::Int9),
    },
    ContractionMode {
        name: "float8e4m3-bfloat16",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float8e4m3ToBfloat16,
        ),
        precision: Precision::Float8e4m3,
        widened: Some(Widened::Bfloat16),
    },
    ContractionMode {
        name: "float8e5m2-bfloat16",
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float8e5m2ToBfloat16,
        ),
        precision: Precision::Float8e5m2,
        widened: Some(Widened::Bfloat16),
    },
    ContractionMode {
        name: "open-15",
        conversion: ConversionCode(15),
        precision: Precision::Bfloat16,
        widened: None,
    },
];

/// Byte of the 1320-byte main map holding the fetch `type_conversion` field,
/// byte six of the eight-byte `last_dim_info` word at fetch offset 8. The
/// field occupies the low nibble of the byte.
pub const TYPE_CONVERSION_OFFSET: usize = 0x0e;
/// Offset of the `dot_product_engine` component inside the main map, from the
/// pinned component table.
pub const DOT_PRODUCT_ENGINE_OFFSET: usize = 136;
/// Byte of the main map holding the DPE `feed_data_type` field, component
/// offset `0x0f`.
pub const FEED_DATA_TYPE_OFFSET: usize = DOT_PRODUCT_ENGINE_OFFSET + 0x0f;
/// Byte of the main map holding the DPE `mac_tree_types` field, component
/// offset `0x62`.
pub const MAC_TREE_TYPES_OFFSET: usize = DOT_PRODUCT_ENGINE_OFFSET + 0x62;
/// Byte of the main map holding the DPE `reg_types` field, component offset
/// `0x68`.
pub const REG_TYPES_OFFSET: usize = DOT_PRODUCT_ENGINE_OFFSET + 0x68;
/// Values one DPE element-type byte carries. The pinned `DotProductEngine`
/// formatter reads each of the three fields as a whole byte of the component,
/// which places the neighbouring fields one byte apart, so each field encodes
/// 256 values.
pub const TYPE_FIELD_VALUES: usize = 256;

/// Bits the engine decodes from the `feed_data_type` byte. A sweep of all
/// 256 values of the byte answers with four distinct lane sets, one for each
/// value of the low two bits, so the field is two bits wide and the higher
/// bits ride along without reaching the datapath.
pub const FEED_DATA_TYPE_BITS: u32 = 2;
/// Bits the engine decodes from the `mac_tree_types` byte. A sweep of all
/// 256 values answers with eight distinct outcomes, one for each value of
/// the low three bits, so the field is three bits wide.
pub const MAC_TREE_TYPES_BITS: u32 = 3;
/// Bits the engine decodes from the `reg_types` byte, two by the same sweep.
pub const REG_TYPES_BITS: u32 = 2;

/// The three DPE element-type bytes of the 1320-byte main map, named by the
/// pinned `DotProductEngine` formatter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DpeTypes {
    /// `feed_data_type` at main-map offset `0x97`.
    pub feed_data_type: u8,
    /// `mac_tree_types` at main-map offset `0xea`.
    pub mac_tree_types: u8,
    /// `reg_types` at main-map offset `0xf0`.
    pub reg_types: u8,
}

impl DpeTypes {
    /// The triple the verified BF16 8x16 kernel carries.
    pub const BFLOAT16: Self = Self {
        feed_data_type: 3,
        mac_tree_types: 4,
        reg_types: 3,
    };

    /// The triple one widened feed width names. The MAC tree byte carries the
    /// width's own code, and the two operand bytes carry that code while two
    /// bits hold it, with Bfloat16 serving the Float32 MAC tree. The Float32
    /// width reproduces the verified BF16 triple.
    pub const fn for_widened(widened: Widened) -> Self {
        let mac = widened.code();
        let operand = if widened.fits_operand_byte() {
            mac
        } else {
            Widened::Bfloat16.code()
        };
        Self {
            feed_data_type: operand,
            mac_tree_types: mac,
            reg_types: operand,
        }
    }

    /// Code the engine decodes from the `feed_data_type` byte.
    pub const fn feed_code(self) -> u8 {
        self.feed_data_type & ((1_u8 << FEED_DATA_TYPE_BITS) - 1)
    }

    /// Code the engine decodes from the `mac_tree_types` byte.
    pub const fn mac_code(self) -> u8 {
        self.mac_tree_types & ((1_u8 << MAC_TREE_TYPES_BITS) - 1)
    }

    /// Code the engine decodes from the `reg_types` byte.
    pub const fn reg_code(self) -> u8 {
        self.reg_types & ((1_u8 << REG_TYPES_BITS) - 1)
    }

    /// The triple the three decoded codes name, with every higher bit clear.
    /// Two bytes that share their decoded codes drive the same contraction.
    pub const fn decoded(self) -> Self {
        Self {
            feed_data_type: self.feed_code(),
            mac_tree_types: self.mac_code(),
            reg_types: self.reg_code(),
        }
    }
}

/// One contraction mode at its full precision state: the width the MAC tree
/// forms products and sums in, the fetch conversion that carries a source
/// encoding to that width, the element encoding the uploaded images hold, and
/// the three element-type codes the dot product engine bytes carry. A mode
/// holds these as one set, and `conversion_retires` names the fetch codes
/// that reach a retiring task while `integer_contraction_lanes` gives the
/// lane words a retiring integer mode publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidenedMode {
    /// Name the probe and the evidence rows carry.
    pub name: &'static str,
    /// Width products and sums form in.
    pub widened: Widened,
    /// Fetch conversion that carries the source encoding to that width.
    pub conversion: ConversionCode,
    /// Element encoding the uploaded source and weight images hold.
    pub precision: Precision,
    /// Element-type codes the three dot product engine bytes carry.
    pub types: DpeTypes,
}

/// One mode for each width the pinned conversion table targets. The Float32
/// row is the verified BF16 8x16 kernel: bfloat16 operands, binary32 products
/// and sums, and the fetch conversion that keeps the source encoding.
pub const WIDENED_MODES: [WidenedMode; 5] = [
    WidenedMode {
        name: "int4-int5",
        widened: Widened::Int5,
        conversion: ConversionCode::named(super::fetch::Conversion::Int4ToInt5),
        precision: Precision::Int4,
        types: DpeTypes::for_widened(Widened::Int5),
    },
    WidenedMode {
        name: "int8-int9",
        widened: Widened::Int9,
        conversion: ConversionCode::named(super::fetch::Conversion::Int8ToInt9),
        precision: Precision::Int8,
        types: DpeTypes::for_widened(Widened::Int9),
    },
    WidenedMode {
        name: "int16-int32",
        widened: Widened::Int32,
        conversion: ConversionCode::named(
            super::fetch::Conversion::Int16ToInt32,
        ),
        precision: Precision::Int16,
        types: DpeTypes::for_widened(Widened::Int32),
    },
    WidenedMode {
        name: "float8e4m3-bfloat16",
        widened: Widened::Bfloat16,
        conversion: ConversionCode::named(
            super::fetch::Conversion::Float8e4m3ToBfloat16,
        ),
        precision: Precision::Float8e4m3,
        types: DpeTypes::for_widened(Widened::Bfloat16),
    },
    WidenedMode {
        name: "bfloat16-float32",
        widened: Widened::Float32,
        conversion: ConversionCode::NONE,
        precision: Precision::Bfloat16,
        types: DpeTypes::for_widened(Widened::Float32),
    },
];

/// The full precision state one element-type code names. A code past the
/// named widths leaves the mode open, and the controller holds a task that
/// carries it.
pub fn mode_for_code(code: u8) -> Option<WidenedMode> {
    WIDENED_MODES
        .into_iter()
        .find(|mode| mode.widened.code() == code)
}

/// The full precision state one operand code names. The `feed_data_type` and
/// `reg_types` bytes hold two bits, so operand code 3 names bfloat16 operands
/// and pairs with the Float32 MAC tree the verified BF16 8x16 kernel carries.
pub fn mode_for_operand_code(code: u8) -> Option<WidenedMode> {
    WIDENED_MODES.into_iter().rev().find(|mode| {
        mode.types.feed_code() == code && mode.types.reg_code() == code
    })
}

/// The full precision state one fetch `type_conversion` code names, through
/// the width the pinned conversion table gives that code.
pub fn mode_for_conversion(conversion: ConversionCode) -> Option<WidenedMode> {
    let named = CONTRACTION_MODES
        .into_iter()
        .find(|mode| mode.conversion == conversion)?;
    let widened = named.widened?;
    Some(WidenedMode {
        name: named.name,
        widened,
        conversion,
        precision: named.precision,
        types: DpeTypes::for_widened(widened),
    })
}

/// Output lanes one contraction task publishes.
pub const CONTRACTION_LANES: usize = 8;

/// Lane rendering the MAC tree publishes for each element-type code, in code
/// order 0 through 4. One hardware sweep of the `mac_tree_types` byte over
/// the verified BF16 8x16 carrier pins all five: codes 0 and 1 answer with
/// two's complement lanes, code 2 answers with binary32 lanes, code 3 answers
/// with a bfloat16 word in the high half of the lane, and code 4 answers with
/// the binary32 lanes of the verified kernel. The rendering follows the code
/// while the operand bytes hold bfloat16, so the code alone fixes it.
pub const MAC_CODE_RENDERINGS: [LaneRendering; 5] = [
    LaneRendering::TwosComplement,
    LaneRendering::TwosComplement,
    LaneRendering::Binary32,
    LaneRendering::Bfloat16,
    LaneRendering::Binary32,
];

/// Lane rendering one element-type code publishes. Codes five through seven
/// reach past the five named widths, and the controller holds a task that
/// carries one of them.
pub fn rendering_for_code(code: u8) -> Option<LaneRendering> {
    MAC_CODE_RENDERINGS.get(usize::from(code)).copied()
}

/// Fetch `type_conversion` codes that reach a retiring contraction task. The
/// conversion sweep of both probe families pins the set: code 0 names no
/// conversion, code 1 names `Int4ToInt5` and code 3 names `Int8ToInt9`, and
/// the controller retires those three while it holds the other thirteen,
/// whatever the three element-type bytes carry.
pub const RETIRING_CONVERSIONS: [u8; 3] = [0, 1, 3];

/// True when one fetch `type_conversion` code reaches a retiring task.
pub fn conversion_retires(conversion: ConversionCode) -> bool {
    RETIRING_CONVERSIONS.contains(&conversion.code())
}

/// Columns a retiring integer contraction forms. The engine reads the first
/// eight bytes of each TRF weight slice, one column per byte.
pub const INTEGER_CONTRACTION_COLUMNS: usize = 8;

/// Source encoding one retiring integer conversion reads. Code 1 reads
/// four-bit elements and code 3 reads eight-bit elements, and every other
/// conversion code leaves the integer feed.
pub const fn integer_conversion_precision(
    conversion: ConversionCode,
) -> Option<Precision> {
    match conversion.code() {
        1 => Some(Precision::Int4),
        3 => Some(Precision::Int8),
        _ => None,
    }
}

/// Value one retiring integer conversion presents at one feed column, sign
/// extended from the width the source encoding holds.
///
/// `Int8ToInt9` keeps the source byte pitch, so column `column` presents
/// source byte `column`. `Int4ToInt5` widens each four-bit element into an
/// eight-bit two's complement byte and clears the byte that follows it, so an
/// even column presents source element `column / 2` and an odd column
/// presents zero.
///
/// # Errors
/// Rejects a conversion code outside the retiring integer pair and a column
/// beyond the eight the engine reads.
pub fn integer_feed_element(
    conversion: ConversionCode,
    window: &[u8; 32],
    column: usize,
) -> Result<i32> {
    if column >= INTEGER_CONTRACTION_COLUMNS {
        return Err(Error::Invalid("integer feed column leaves the engine"));
    }
    let byte = |index: usize| {
        window
            .get(index)
            .copied()
            .ok_or(Error::Invalid("integer feed byte leaves the window"))
    };
    match integer_conversion_precision(conversion) {
        Some(Precision::Int8) => Ok(i32::from(i8::from_le_bytes([byte(
            column,
        )?]))),
        Some(Precision::Int4) => {
            if column % 2 == 1 {
                return Ok(0);
            }
            let slot = column / 2;
            let pair = byte(slot / 2)?;
            let nibble =
                i32::from(if slot % 2 == 0 { pair & 0x0f } else { pair >> 4 });
            Ok(if nibble >= 8 { nibble - 16 } else { nibble })
        }
        _ => Err(Error::Invalid("conversion leaves the integer feed")),
    }
}

/// Weight one integer MAC tree reads at one column of one TRF slice. The
/// register file presents the low four bits of the weight byte, zero
/// extended, so a weight column carries an unsigned four-bit value while the
/// feed stays two's complement.
///
/// # Errors
/// Rejects a column beyond the eight the engine reads and a row beyond the
/// eight lanes the commit unit publishes.
pub fn integer_weight_element(
    image: &[u8; PACKED_WEIGHT_BYTES],
    row: usize,
    column: usize,
) -> Result<i32> {
    if column >= INTEGER_CONTRACTION_COLUMNS || row >= CONTRACTION_LANES {
        return Err(Error::Invalid("integer weight leaves the engine"));
    }
    let offset = row * 64 + column;
    let byte = image
        .get(offset)
        .copied()
        .ok_or(Error::Invalid("integer weight leaves the image"))?;
    Ok(i32::from(byte & 0x0f))
}

/// Lane words one retiring integer contraction publishes for the images the
/// caller uploads. Each lane sums eight products of the sign-extended feed
/// element and the zero-extended low nibble of the TRF weight byte at the
/// same column, and the accumulator keeps the whole two's complement sum.
///
/// # Errors
/// Rejects a conversion code outside the retiring integer pair.
pub fn integer_contraction_lanes(
    conversion: ConversionCode,
    window: &[u8; 32],
    image: &[u8; PACKED_WEIGHT_BYTES],
) -> Result<[u32; CONTRACTION_LANES]> {
    let mut lanes = [0; CONTRACTION_LANES];
    for (row, lane) in lanes.iter_mut().enumerate() {
        let mut total = 0_i32;
        for column in 0..INTEGER_CONTRACTION_COLUMNS {
            let feed = integer_feed_element(conversion, window, column)?;
            let weight = integer_weight_element(image, row, column)?;
            total = total.wrapping_add(feed.wrapping_mul(weight));
        }
        *lane = u32::from_le_bytes(total.to_le_bytes());
    }
    Ok(lanes)
}

/// Outcome one decoded code of one swept precision field reaches while every
/// other precision field holds the verified BF16 8x16 carrier: the verified
/// triple (3, 4, 3), fetch conversion 0 and a bfloat16 fetch window. The
/// fetch conversion sweep keeps the same triple and packs the source encoding
/// its own code names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierOutcome {
    /// Decoded code the swept field carries.
    pub code: u8,
    /// Lane words the engine publishes. A held task carries `None`.
    pub lanes: Option<[u32; CONTRACTION_LANES]>,
}

/// Outcome each `feed_data_type` code reaches over the verified carrier, from
/// one hardware sweep of all 256 values of the byte. The four codes cover all
/// 256 values, and code 3 reaches the verified BF16 lanes.
pub const VERIFIED_CARRIER_FEED: [CarrierOutcome; 4] = [
    CarrierOutcome {
        code: 0,
        lanes: Some([
                0x4d97_bfb7, 0xcda4_7ff4, 0x4ccc_01d0, 0x4d98_bf92, 0xce1e_5fe8,
                0x4e19_0049, 0xcd16_c10c, 0x4e1e_dff1,
        ]),
    },
    CarrierOutcome {
        code: 1,
        lanes: Some([
                0xc250_2000, 0xc197_e000, 0xc303_5400, 0x4227_b000, 0x4024_0000,
                0x4297_c000, 0x4276_7000, 0xc127_0000,
        ]),
    },
    CarrierOutcome {
        code: 2,
        lanes: Some([
                0x424c_2000, 0x420f_8000, 0x4314_c400, 0x40fd_0000, 0xc1d8_a000,
                0x4283_b000, 0xc25c_2000, 0x428d_8800,
        ]),
    },
    CarrierOutcome { code: 3, lanes: Some(VERIFIED_CARRIER_LANES) },
];

/// Outcome each `mac_tree_types` code reaches over the verified carrier. The
/// eight codes cover all 256 values of the byte, codes 0 through 4 retire,
/// and codes 5 through 7 hold the queue.
pub const VERIFIED_CARRIER_MAC: [CarrierOutcome; 8] = [
    CarrierOutcome {
        code: 0,
        lanes: Some([
                0x0000_0170, 0x0000_019c, 0x0000_01c8, 0x0000_02a6, 0x0000_00a0,
                0x0000_0240, 0x0000_021b, 0x0000_0170,
        ]),
    },
    CarrierOutcome {
        code: 1,
        lanes: Some([
                0x0001_916f, 0x0003_37ef, 0x0002_a600, 0x0000_c190, 0xffff_a680,
                0x0003_5980, 0x0002_fa31, 0x0001_8100,
        ]),
    },
    CarrierOutcome {
        code: 2,
        lanes: Some([
                0x4170_8000, 0xc087_0000, 0x4070_0000, 0xc147_4000, 0xc070_0000,
                0x4070_0000, 0xc0e8_0000, 0x4160_0000,
        ]),
    },
    CarrierOutcome {
        code: 3,
        lanes: Some([
                0x4162_0000, 0xc08c_0000, 0x4060_0000, 0xc14d_0000, 0xc060_0000,
                0x4060_0000, 0xc0d0_0000, 0x4140_0000,
        ]),
    },
    CarrierOutcome { code: 4, lanes: Some(VERIFIED_CARRIER_LANES) },
    CarrierOutcome { code: 5, lanes: None },
    CarrierOutcome { code: 6, lanes: None },
    CarrierOutcome { code: 7, lanes: None },
];

/// Outcome each `reg_types` code reaches over the verified carrier. The four
/// codes cover all 256 values, and code 3 reaches the verified BF16 lanes.
pub const VERIFIED_CARRIER_REG: [CarrierOutcome; 4] = [
    CarrierOutcome {
        code: 0,
        lanes: Some([
                0x4248_0000, 0x4288_0000, 0xc280_0000, 0x4000_0000, 0xc294_0000,
                0x4260_0000, 0xc2a0_0000, 0xc1b0_0000,
        ]),
    },
    CarrierOutcome {
        code: 1,
        lanes: Some([
                0x8d7f_fe80, 0x0c65_0400, 0x8cff_ff00, 0x8dc0_1fdc, 0x0d80_0060,
                0x8c7d_0200, 0x0da0_601c, 0x8d80_ff40,
        ]),
    },
    CarrierOutcome {
        code: 2,
        lanes: Some([
                0x4250_0000, 0xc1f0_0000, 0x4218_0000, 0xc248_0000, 0xc208_0000,
                0xc080_0000, 0xc228_0000, 0x4100_0000,
        ]),
    },
    CarrierOutcome { code: 3, lanes: Some(VERIFIED_CARRIER_LANES) },
];

/// Outcome each fetch `type_conversion` code reaches over the verified
/// carrier, with the fetch window packed in the source encoding the code
/// names. Codes 0, 1 and 3 retire, and the remaining thirteen hold the queue
/// while the three element-type bytes keep the bfloat16 triple.
pub const VERIFIED_CARRIER_CONVERSION: [CarrierOutcome; 16] = [
    CarrierOutcome { code: 0, lanes: Some(VERIFIED_CARRIER_LANES) },
    CarrierOutcome {
        code: 1,
        lanes: Some([
                0x7f80_0000, 0xb065_b435, 0xe849_7600, 0x739a_f400, 0xc685_ae00,
                0xff80_0000, 0x698f_1800, 0x7f80_0000,
        ]),
    },
    CarrierOutcome { code: 2, lanes: None },
    CarrierOutcome {
        code: 3,
        lanes: Some([
                0x7f80_0000, 0x7f80_0000, 0x7f80_0000, 0x7f80_0000, 0xc1c5_cc80,
                0x7f80_0000, 0x7fc0_0000, 0x7f80_0000,
        ]),
    },
    CarrierOutcome { code: 4, lanes: None },
    CarrierOutcome { code: 5, lanes: None },
    CarrierOutcome { code: 6, lanes: None },
    CarrierOutcome { code: 7, lanes: None },
    CarrierOutcome { code: 8, lanes: None },
    CarrierOutcome { code: 9, lanes: None },
    CarrierOutcome { code: 10, lanes: None },
    CarrierOutcome { code: 11, lanes: None },
    CarrierOutcome { code: 12, lanes: None },
    CarrierOutcome { code: 13, lanes: None },
    CarrierOutcome { code: 14, lanes: None },
    CarrierOutcome { code: 15, lanes: None },
];

/// Lane words the verified BF16 8x16 kernel publishes for the probe fixture:
/// the binary32 form of the exact contractions 0, 1, -1, 2, -2, 3, -3 and 4.
pub const VERIFIED_CARRIER_LANES: [u32; CONTRACTION_LANES] = [
    0x0000_0000,
    0x3f80_0000,
    0xbf80_0000,
    0x4000_0000,
    0xc000_0000,
    0x4040_0000,
    0xc040_0000,
    0x4080_0000,
];

/// Outcome one decoded code reaches in one pinned carrier table.
pub fn carrier_outcome(
    table: &[CarrierOutcome],
    code: u8,
) -> Option<CarrierOutcome> {
    table.iter().copied().find(|outcome| outcome.code == code)
}

/// Main-map configuration for one contraction mode. The verified BF16 8x16
/// geometry stays in place; the low nibble of the fetch `type_conversion`
/// byte and the three DPE element-type bytes carry the probed mode, and every
/// other byte of the map keeps the verified value.
///
/// # Errors
/// Rejects the SRAM windows `configuration` rejects.
pub fn contraction_configuration(
    source: u32,
    destination: u32,
    conversion: ConversionCode,
    types: DpeTypes,
) -> Result<[u8; 1320]> {
    let mut map = configuration(source, destination)?;
    map[TYPE_CONVERSION_OFFSET] =
        (map[TYPE_CONVERSION_OFFSET] & 0xf0) | conversion.code();
    map[FEED_DATA_TYPE_OFFSET] = types.feed_data_type;
    map[MAC_TREE_TYPES_OFFSET] = types.mac_tree_types;
    map[REG_TYPES_OFFSET] = types.reg_types;
    Ok(map)
}

/// Emit the matrix-vector task of `task` with one contraction mode selected.
///
/// `source` holds the 32-byte fetch window, `weights` the 2048 bytes from
/// `pack_precision_weights`, and `destination` receives eight 32-bit lanes.
/// Window, ownership and firmware requirements match `task`.
///
/// # Errors
/// Rejects the windows `task` rejects and the fields
/// `contraction_configuration` rejects.
pub fn contraction_task(
    source: u64,
    weights: u64,
    destination: u64,
    conversion: ConversionCode,
    types: DpeTypes,
) -> Result<[u8; TASK_BYTES]> {
    let mut bytes = task(source, weights, destination)?;
    bytes[1536..2856].copy_from_slice(&contraction_configuration(
        0, 0x1000, conversion, types,
    )?);
    Ok(bytes)
}

/// Write one raw element into a packed block at its slot.
fn place(block: &mut [u8], slot: usize, bits: u32, value: u32) -> Result<()> {
    let short = || Error::Invalid("contraction element leaves the block");
    match bits {
        4 => {
            let byte = block.get_mut(slot / 2).ok_or_else(short)?;
            let nibble = u8::try_from(value & 0xf)
                .map_err(|_| Error::Invalid("nibble element"))?;
            *byte = if slot % 2 == 0 {
                (*byte & 0xf0) | nibble
            } else {
                (*byte & 0x0f) | (nibble << 4)
            };
        }
        8 => {
            let byte = block.get_mut(slot).ok_or_else(short)?;
            *byte = u8::try_from(value & 0xff)
                .map_err(|_| Error::Invalid("byte element"))?;
        }
        16 => {
            let half = u16::try_from(value & 0xffff)
                .map_err(|_| Error::Invalid("halfword element"))?;
            block
                .get_mut(slot * 2..slot * 2 + 2)
                .ok_or_else(short)?
                .copy_from_slice(&half.to_le_bytes());
        }
        32 => {
            block
                .get_mut(slot * 4..slot * 4 + 4)
                .ok_or_else(short)?
                .copy_from_slice(&value.to_le_bytes());
        }
        _ => return Err(Error::Invalid("contraction element width")),
    }
    Ok(())
}

/// Pack one contraction column vector into the 32-byte fetch window.
/// Elements beyond `precision.columns()` stay out of the window.
///
/// # Errors
/// Rejects a precision whose element width leaves the 32-byte window.
pub fn pack_precision_inputs(
    precision: Precision,
    elements: &[u32; 16],
) -> Result<[u8; 32]> {
    let mut window = [0; 32];
    let bits = precision.element_bits();
    for (slot, &element) in elements.iter().take(precision.columns()).enumerate()
    {
        place(&mut window, slot, bits, element)?;
    }
    Ok(window)
}

/// Pack a row-major 8×16 weight block of raw elements for the verified TRF
/// spatial layout: output row `r` reads logical slice `2*r`, and physical
/// slot `p` of a block carries logical column `p/2 + (columns/2) * (p%2)`.
///
/// # Errors
/// Rejects a precision whose element width leaves the 32-byte slice block.
pub fn pack_precision_weights(
    precision: Precision,
    weights: &[[u32; 16]; 8],
) -> Result<[u8; PACKED_WEIGHT_BYTES]> {
    let mut packed = [0; PACKED_WEIGHT_BYTES];
    let bits = precision.element_bits();
    let columns = precision.columns();
    for slice in (0..64).step_by(2) {
        let row = (slice / 2) % 8;
        let block = packed
            .get_mut(slice * 32..slice * 32 + 32)
            .ok_or(Error::Invalid("weight slice leaves the packed image"))?;
        for physical in 0..columns {
            let column = physical / 2 + (columns / 2) * (physical % 2);
            let weight = weights
                .get(row)
                .and_then(|row| row.get(column))
                .ok_or(Error::Invalid("weight column leaves the block"))?;
            place(block, physical, bits, *weight)?;
        }
    }
    Ok(packed)
}
