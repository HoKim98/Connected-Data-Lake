//! Recovered fields of the native RNGD `VectorUnitOpMode` word.
//! Arithmetic mode selection and complete SFR serialization remain separate.

use crate::{Error, Result};

/// Byte extent of the arithmetic block in the recovered SFR configuration.
pub const ARITHMETIC_BYTES: usize = 0x2f8;

/// Emit the pinned implementation's default arithmetic block.
///
/// Four routing words are nonzero; a zero-filled block is not equivalent.
/// This initializes the arithmetic region only. Tensor addresses, sequencing,
/// operation modes and the rest of the SFR configuration must be supplied
/// before execution. See `verify-rngd-vector-default.py` for the independent
/// full-buffer comparison with the recovered initializer.
pub fn arithmetic_defaults() -> [u8; ARITHMETIC_BYTES] {
    let mut bytes = [0; ARITHMETIC_BYTES];
    for (offset, value) in [
        (0x20, 0x60_0000_u64),
        (0xa0, 0x05_0000),
        (0x108, 0x60_0000),
        (0x1c8, 0x4000),
    ] {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Native mode for the fixed-point left-shift unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpLeftShiftMode {
    Wrapping,
    Saturating,
}

impl FxpLeftShiftMode {
    /// Patch the mode nibble, preserving all other fields.
    pub fn apply(self, word: &mut [u8; 8]) {
        let code = match self {
            Self::Wrapping => 2,
            Self::Saturating => 1,
        };
        word[0] = (word[0] & 0xf0) | code;
    }
}

/// Native mode for the fixed-point right-shift unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpRightShiftMode {
    Arithmetic,
    ArithmeticRounded,
    Logical,
}

impl FxpRightShiftMode {
    /// Patch the mode nibble, preserving all other fields.
    pub fn apply(self, word: &mut [u8; 8]) {
        let code = match self {
            Self::Arithmetic => 2,
            Self::ArithmeticRounded => 1,
            Self::Logical => 3,
        };
        word[0] = (word[0] & 0xf0) | code;
    }
}

/// Native arithmetic mode for the fixed-point multiply unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpMulMode {
    FixedPoint,
    Integer,
}

impl FxpMulMode {
    /// Patch only the low four bits of the multiply unit's mode word.
    pub fn apply(self, word: &mut [u8; 8]) {
        let mode = match self {
            Self::FixedPoint => 1,
            Self::Integer => 2,
        };
        word[0] = (word[0] & 0xf0) | mode;
    }
}

/// Arithmetic mode for the fixed-point add unit's native mode word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpAddMode {
    Add,
    SaturatingAdd,
    Subtract,
    SaturatingSubtract,
}

impl FxpAddMode {
    /// Set the low four mode bits, preserving predicates and reserved bits.
    /// The caller must place this word in the fixed-point add unit.
    pub fn apply(self, word: &mut [u8; 8]) {
        let mode = match self {
            Self::Add => 1,
            Self::SaturatingAdd => 2,
            Self::Subtract => 3,
            Self::SaturatingSubtract => 4,
        };
        word[0] = (word[0] & 0xf0) | mode;
    }
}

/// Encoded selection in `VectorUnitFxpClusterSource`.
/// Names follow the recovered native enum; they do not specify SFR placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FxpRoute {
    Hang = 0,
    ToAdd = 1,
    ToLshift = 2,
    ToMul = 3,
    ToRshift = 4,
    ToClusterIo = 5,
}

impl FxpRoute {
    const fn encoded(self) -> u8 {
        match self {
            Self::Hang => 0,
            Self::ToAdd => 1,
            Self::ToLshift => 2,
            Self::ToMul => 3,
            Self::ToRshift => 4,
            Self::ToClusterIo => 5,
        }
    }
}

/// Source selections within the packed fixed-point cluster configuration.
/// This is a field encoder, not a complete vector program or SFR image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxpClusterSources {
    pub add: FxpRoute,
    pub lshift: FxpRoute,
    pub mul: FxpRoute,
    pub rshift: FxpRoute,
    pub cluster_io: FxpRoute,
}

impl FxpClusterSources {
    /// Patch the three bytes containing these fields, preserving reserved bits.
    pub fn apply(self, bytes: &mut [u8; 3]) {
        bytes[0] = (bytes[0] & 0x88)
            | self.add.encoded()
            | (self.lshift.encoded() << 4);
        bytes[1] = (bytes[1] & 0x88)
            | self.mul.encoded()
            | (self.rshift.encoded() << 4);
        bytes[2] = (bytes[2] & 0xf8) | self.cluster_io.encoded();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PredicateTarget {
    Register0,
    Register1,
    Register2,
    RhsOrRegisterFile,
    Accumulator,
}

impl PredicateTarget {
    const fn offsets(self) -> (u32, u32) {
        match self {
            Self::Register0 => (8, 24),
            Self::Register1 => (10, 32),
            Self::Register2 => (12, 40),
            Self::RhsOrRegisterFile => (16, 48),
            Self::Accumulator => (18, 56),
        }
    }
}

/// Raw hardware condition fields. Comparisons are accepted as encoded values;
/// this API does not assign unverified semantics to their numeric codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Predicate {
    pub comparison: u8,
    pub execution_id: u8,
    pub execution_id_mask: u8,
}

impl Predicate {
    /// Patch a native mode word, preserving every field outside this target.
    /// Validation happens before modification, including on failure.
    pub fn apply(
        self,
        target: PredicateTarget,
        word: &mut [u8; 8],
    ) -> Result<()> {
        if self.comparison >= 4
            || self.execution_id >= 16
            || self.execution_id_mask >= 16
        {
            return Err(Error::Invalid(
                "RNGD vector predicate field out of range",
            ));
        }
        let (comparison, execution) = target.offsets();
        let mask = (3_u64 << comparison) | (255_u64 << execution);
        let value = (u64::from(self.comparison) << comparison)
            | (u64::from(self.execution_id) << execution)
            | (u64::from(self.execution_id_mask) << (execution + 4));
        *word = ((u64::from_le_bytes(*word) & !mask) | value).to_le_bytes();
        Ok(())
    }
}
