//! Native commit-engine activation for one eight-element FP32 packet, and the
//! catalog of nonlinear modes the FP cluster encodes.
use super::{commit, copy, float::NonlinearUnit};

/// Configure FP32 ReLU followed by BF16 conversion for eight elements.
///
/// Local SRAM windows must satisfy `copy::configuration_32` ownership and
/// alignment requirements. Reads 32 bytes and writes 16 bytes. Native tests
/// establish finite, exactly representable inputs; the nonlinear probe
/// establishes the special-value rows.
pub fn relu_bf16_8_configuration(
    source: u32,
    destination: u32,
) -> crate::Result<[u8; 352]> {
    conversion_bf16_8_configuration(
        source,
        destination,
        commit::Conversion::F32ToBf16Relu.code(),
    )
}

/// Configure the commit engine with a chosen conversion code over eight FP32
/// elements, keeping the 16-byte BF16 output geometry.
///
/// This exposes the whole conversion field, so one hardware sweep separates
/// the named codes from the rest of the field space. Code 1 rounds FP32 to
/// BF16 and code 2 applies ReLU ahead of that rounding. Local SRAM windows
/// follow `copy::configuration_32` ownership and alignment requirements.
pub fn conversion_bf16_8_configuration(
    source: u32,
    destination: u32,
    conversion: u8,
) -> crate::Result<[u8; 352]> {
    let mut config = copy::configuration_32(source, destination)?;
    config[0x100] = conversion;
    config[0x10d] = 16;
    config[0x120..0x124].copy_from_slice(&16_i32.to_le_bytes());
    Ok(config)
}

/// Commit-engine conversion codes the lowered CommitUnit names:
/// `NoCommitConversion`, `CommitF32ToBf16` and `CommitF32ToBf16Relu`.
pub const NAMED_CONVERSIONS: [u8; 3] = [0, 1, 2];

/// Conversion codes that carry a rounding model: code 1 rounds FP32 to BF16
/// and code 2 applies the rectifier ahead of that rounding.
pub const MODELED_CONVERSIONS: [u8; 2] = [1, 2];

/// Count of values the commit-engine conversion selector encodes. The
/// selector occupies one byte at commit block offset 0, and the pinned
/// constructor evidence in `tests/reference/rngd-commit.json` records a
/// 256-case conversion patch over that byte while the field's high byte
/// stays zero. A sweep of the whole nonlinear space drives all 256.
pub const CONVERSION_FIELD_VALUES: u16 = 256;

/// Report whether the lowered CommitUnit names this conversion code.
pub fn conversion_is_named(conversion: u8) -> bool {
    NAMED_CONVERSIONS.contains(&conversion)
}

/// Report whether this conversion code carries a BF16 rounding model.
pub fn conversion_is_modeled(conversion: u8) -> bool {
    MODELED_CONVERSIONS.contains(&conversion)
}

/// Hardware mode values the vendor mode conversion table publishes for the
/// multi-function unit. The converter at `0x6c8c660` reads the ten-byte
/// table at `0x15aac38`, `00 01 02 04 05 06 07 08 09 0a`, under mode tag 14,
/// so a supported program reaches these ten nibbles and leaves 3 and 11
/// through 15 for the sweep to classify.
pub const FPU_TABLE_MODES: [u8; 10] = [0, 1, 2, 4, 5, 6, 7, 8, 9, 10];

/// Function the pinned native sweep assigns to a multi-function unit mode.
pub const fn fpu_mode_function(mode: u8) -> Option<&'static str> {
    match mode {
        1 => Some("divide"),
        2 => Some("sqrt"),
        5 => Some("tanh"),
        6 => Some("sigmoid"),
        7 => Some("erf"),
        8 => Some("log"),
        9 => Some("sin"),
        10 => Some("cos"),
        _ => None,
    }
}

/// Function the pinned native sweep assigns to an exponential unit mode.
pub const fn exponential_mode_function(mode: u8) -> Option<&'static str> {
    match mode {
        1 => Some("exp"),
        2 => Some("negexp"),
        _ => None,
    }
}

/// Function a nonlinear unit mode evaluates, when the pinned sweep names one.
pub const fn mode_function(
    unit: NonlinearUnit,
    mode: u8,
) -> Option<&'static str> {
    match unit {
        NonlinearUnit::Fpu => fpu_mode_function(mode),
        NonlinearUnit::Exponential => exponential_mode_function(mode),
    }
}

/// Report whether a supported vendor program reaches this mode nibble. The
/// mode conversion table at `0x15aac38` bounds the multi-function unit and
/// publishes ten of its sixteen nibbles. The exponential unit holds its
/// selection in the lowering constructor instead of a table, so its pinned
/// pair of named modes bounds it.
pub fn table_reaches(unit: NonlinearUnit, mode: u8) -> bool {
    match unit {
        NonlinearUnit::Fpu => FPU_TABLE_MODES.contains(&mode),
        NonlinearUnit::Exponential => exponential_mode_function(mode).is_some(),
    }
}
