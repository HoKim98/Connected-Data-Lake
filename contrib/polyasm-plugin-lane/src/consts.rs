//! Every constant of this crate.

use crate::Form;

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "lane";

/// The form of a BF16 lane: the upper half of a binary32 value.
pub(crate) const BF16: Form = Form {
    exponent: 8,
    fraction: 7,
    bias: 127,
    infinite: true,
    unit: f32::from_bits(0x0001_0000),
};

/// The form of a binary16 lane.
pub(crate) const F16: Form = Form {
    exponent: 5,
    fraction: 10,
    bias: 15,
    infinite: true,
    unit: f32::from_bits(0x3380_0000),
};

/// The form of an FP8 E4M3 lane, whose top exponent carries values and whose
/// one pattern of all ones past the sign is NaN.
pub(crate) const F8E4M3: Form = Form {
    exponent: 4,
    fraction: 3,
    bias: 7,
    infinite: false,
    unit: f32::from_bits(0x3b00_0000),
};

/// The largest finite magnitude of an FP8 E4M3 lane.
pub(crate) const F8E4M3_LARGEST: f32 = 448.0;

/// The form of an FP8 E5M2 lane: the upper half of a binary16 value.
pub(crate) const F8E5M2: Form = Form {
    exponent: 5,
    fraction: 2,
    bias: 15,
    infinite: true,
    unit: f32::from_bits(0x3780_0000),
};

/// The exponent bias of binary32.
pub(crate) const F32_BIAS: i32 = 127;

/// The bits of the fraction of binary32.
pub(crate) const F32_FRACTION: u32 = 23;

/// The shift from the fraction field of a binary32 value at which a narrowed
/// value rounds to zero whatever its form.
pub(crate) const F32_ZERO_SHIFT: u32 = 25;
