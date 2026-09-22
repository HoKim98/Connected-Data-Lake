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

/// Count of values the commit-engine conversion selector byte holds. The
/// selector occupies one byte at commit block offset 0, and the pinned
/// constructor evidence in `tests/reference/rngd-commit.json` records a
/// 256-case conversion patch over that byte. A sweep of the whole nonlinear
/// space drives all 256.
pub const CONVERSION_FIELD_VALUES: u16 = 256;

/// Width of the field the commit engine reads out of the conversion selector
/// byte. The hardware sweep drives all 256 codes and separates them into
/// three result classes by the low two bits alone, so the decision rests on
/// bits 0 and 1 and bits 2 through 7 leave the result unchanged.
pub const CONVERSION_SELECT_BITS: u32 = 2;

/// Mask the commit engine applies to the conversion selector byte.
pub const CONVERSION_SELECT_MASK: u8 = (1 << CONVERSION_SELECT_BITS) - 1;

/// Result class the commit engine takes for one conversion selector value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversionClass {
    /// Selector bits 00. The commit engine writes the FP32 source words
    /// through unchanged and the packet keeps its 32-byte FP32 geometry.
    Raw,
    /// Selector bits 01 and 11. The commit engine rounds FP32 to BF16 with
    /// round-to-nearest-even and the packet holds eight half words.
    Bf16,
    /// Selector bits 10. The commit engine applies the rectifier ahead of
    /// BF16 round-to-nearest-even.
    RectifiedBf16,
}

impl ConversionClass {
    /// Stable identifier for this class in evidence rows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw-f32",
            Self::Bf16 => "bf16",
            Self::RectifiedBf16 => "relu-bf16",
        }
    }

    /// Bytes one committed element occupies under this class.
    pub const fn element_bytes(self) -> usize {
        match self {
            Self::Raw => 4,
            Self::Bf16 | Self::RectifiedBf16 => 2,
        }
    }

    /// Rule this class applies, in one sentence.
    pub const fn rule(self) -> &'static str {
        match self {
            Self::Raw => {
                "commit selector bits 00 leave the FP32 source words unconverted"
            }
            Self::Bf16 => {
                "commit selector bits 01 and 11 round FP32 to BF16 with round-to-nearest-even"
            }
            Self::RectifiedBf16 => {
                "commit selector bits 10 rectify ahead of BF16 round-to-nearest-even"
            }
        }
    }
}

/// Result class one conversion selector value reaches. The selector reads its
/// low two bits, so each of the 256 codes lands on one of three classes and
/// codes 3, 5, 7 and every other odd value repeat the BF16 conversion.
pub const fn conversion_class(conversion: u8) -> ConversionClass {
    match conversion & CONVERSION_SELECT_MASK {
        0 => ConversionClass::Raw,
        2 => ConversionClass::RectifiedBf16,
        _ => ConversionClass::Bf16,
    }
}

/// Report whether the lowered CommitUnit names this conversion code.
pub fn conversion_is_named(conversion: u8) -> bool {
    NAMED_CONVERSIONS.contains(&conversion)
}

/// Report whether this conversion code selects a conversion the commit unit
/// models. The raw class passes the accumulator word through untouched, so it
/// names no conversion; every other class converts.
pub const fn conversion_is_modeled(conversion: u8) -> bool {
    !matches!(conversion_class(conversion), ConversionClass::Raw)
}

/// Rule one conversion selector value applies, in one sentence.
pub const fn conversion_rule(conversion: u8) -> &'static str {
    conversion_class(conversion).rule()
}

/// Hardware mode values the vendor mode conversion table publishes for the
/// multi-function unit. The converter at `0x6c8c660` reads the ten-byte
/// table at `0x15aac38`, `00 01 02 04 05 06 07 08 09 0a`, under mode tag 14,
/// so a supported program reaches these ten nibbles. The hardware sweep
/// names the function every remaining nibble evaluates.
pub const FPU_TABLE_MODES: [u8; 10] = [0, 1, 2, 4, 5, 6, 7, 8, 9, 10];

/// Mode values the pinned lowering constructor selects on the exponential
/// unit.
pub const EXPONENTIAL_TABLE_MODES: [u8; 2] = [1, 2];

/// Agreement the recovered model demands of one result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agreement {
    /// The model names the result bits, and the hardware writes those bits.
    Exact,
    /// The model names the correctly rounded FP32 value, and the
    /// transcendental core writes that value or the neighbour one unit in the
    /// last place toward zero. The sweep records 768 unit observations, 750
    /// of them the correctly rounded word and 18 of them one unit in the last
    /// place below it in magnitude, which fixes the window on the toward-zero
    /// side alone.
    UlpTowardZero,
}

impl Agreement {
    /// Stable identifier for this agreement in evidence rows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::UlpTowardZero => "ulp-toward-zero",
        }
    }

    /// Words this agreement accepts for a model word. An expectation that
    /// names a zero, an infinity or a NaN holds the device to that word, and
    /// a transcendental expectation opens the neighbour one unit in the last
    /// place toward zero beside it.
    pub fn accepts(self, expected: u32, observed: u32) -> bool {
        if expected == observed {
            return true;
        }
        match self {
            Self::Exact => false,
            Self::UlpTowardZero => {
                let sign = expected & 0x8000_0000;
                f32::from_bits(expected).is_finite()
                    && (expected & 0x7fff_ffff)
                        .checked_sub(1)
                        .is_some_and(|level| observed == sign | level)
            }
        }
    }
}

/// Function one nonlinear unit mode evaluates. The hardware sweep drives all
/// sixteen nibbles of both units against twenty-four IEEE special values and
/// names every one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonlinearFunction {
    /// Copy the source word bit for bit, subnormals and NaN payloads included.
    PassThrough,
    /// Divide the source by the unit's immediate operand.
    Divide,
    /// Square root.
    Sqrt,
    /// Write positive zero for every source.
    Zero,
    /// Natural exponential.
    Exp,
    /// Natural exponential of the negated source.
    NegExp,
    /// Hyperbolic tangent.
    Tanh,
    /// Logistic sigmoid.
    Sigmoid,
    /// Error function.
    Erf,
    /// Natural logarithm.
    Log,
    /// Sine.
    Sin,
    /// Cosine.
    Cos,
}

impl NonlinearFunction {
    /// Stable identifier for this function in evidence rows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::PassThrough => "passthrough",
            Self::Divide => "divide",
            Self::Sqrt => "sqrt",
            Self::Zero => "zero",
            Self::Exp => "exp",
            Self::NegExp => "negexp",
            Self::Tanh => "tanh",
            Self::Sigmoid => "sigmoid",
            Self::Erf => "erf",
            Self::Log => "log",
            Self::Sin => "sin",
            Self::Cos => "cos",
        }
    }

    /// Report whether this mode routes its source through the shared FP
    /// pipeline, which flushes a subnormal source to zero of the same sign
    /// and answers the canonical quiet NaN. The pass-through and constant
    /// modes stand outside that pipeline.
    pub const fn evaluates(self) -> bool {
        !matches!(self, Self::PassThrough | Self::Zero)
    }

    /// Agreement the model demands of this function. The algebraic modes
    /// carry the exact IEEE result; the transcendental core lands within one
    /// unit in the last place of the correctly rounded value.
    pub const fn agreement(self) -> Agreement {
        match self {
            Self::PassThrough | Self::Zero | Self::Divide | Self::Sqrt => {
                Agreement::Exact
            }
            _ => Agreement::UlpTowardZero,
        }
    }

    /// Report whether this function reduces its argument, which bounds the
    /// sine and cosine modes at [`TRIGONOMETRIC_REDUCTION_LIMIT`].
    pub const fn reduces_argument(self) -> bool {
        matches!(self, Self::Sin | Self::Cos)
    }

    /// Rule this function applies, in one sentence.
    pub const fn rule(self) -> &'static str {
        match self {
            Self::PassThrough => {
                "mode 0 copies the source word bit for bit"
            }
            Self::Zero => {
                "an unassigned multi-function mode writes positive zero"
            }
            Self::Divide => {
                "the multi-function unit divides by its immediate operand and carries the exact quotient"
            }
            Self::Sqrt => {
                "the multi-function unit carries the exact square root"
            }
            Self::Exp => {
                "the exponential core raises e to the source within one unit in the last place"
            }
            Self::NegExp => {
                "the exponential core raises e to the negated source within one unit in the last place"
            }
            Self::Tanh => {
                "the transcendental core takes the hyperbolic tangent within one unit in the last place"
            }
            Self::Sigmoid => {
                "the transcendental core takes the logistic sigmoid within one unit in the last place"
            }
            Self::Erf => {
                "the transcendental core takes the error function within one unit in the last place"
            }
            Self::Log => {
                "the transcendental core takes the natural logarithm within one unit in the last place and answers negative infinity for a zero source of either sign"
            }
            Self::Sin => {
                "the trigonometric core takes the sine within one unit in the last place and answers the canonical quiet NaN beyond the reduction limit"
            }
            Self::Cos => {
                "the trigonometric core takes the cosine within one unit in the last place and answers the canonical quiet NaN beyond the reduction limit"
            }
        }
    }
}

/// Source magnitude beyond which the sine and cosine modes answer the
/// canonical quiet NaN. The hardware sweep drives both trigonometric modes
/// with the BF16 and FP32 finite maxima and with both infinities, and each
/// answers 0x7fc00000, while every source inside the limit answers a value
/// in the unit interval.
pub const TRIGONOMETRIC_REDUCTION_LIMIT: f32 = 16_777_216.0;

/// Quiet NaN every evaluating FP cluster mode answers for a NaN source and
/// for a source outside a function's domain. The sweep records this word for
/// both quiet NaNs, both signaling NaNs and every domain rejection, so the
/// sign and the payload of the source leave no trace.
pub const CANONICAL_QUIET_NAN: u32 = 0x7fc0_0000;

/// Quiet NaN the commit engine writes for a NaN source, the BF16 half word
/// of [`CANONICAL_QUIET_NAN`].
pub const CANONICAL_QUIET_NAN_BF16: u16 = 0x7fc0;

/// Function a multi-function unit mode evaluates. The hardware sweep names
/// divide, square root, the exponential, hyperbolic tangent, logistic
/// sigmoid, error function, logarithm, sine and cosine, holds mode 0 as a
/// bit-exact pass-through, and records positive zero from modes 3 and 11
/// through 15.
pub const fn fpu_mode(mode: u8) -> NonlinearFunction {
    match mode {
        0 => NonlinearFunction::PassThrough,
        1 => NonlinearFunction::Divide,
        2 => NonlinearFunction::Sqrt,
        4 => NonlinearFunction::Exp,
        5 => NonlinearFunction::Tanh,
        6 => NonlinearFunction::Sigmoid,
        7 => NonlinearFunction::Erf,
        8 => NonlinearFunction::Log,
        9 => NonlinearFunction::Sin,
        10 => NonlinearFunction::Cos,
        _ => NonlinearFunction::Zero,
    }
}

/// Function an exponential unit mode evaluates. Mode 0 holds a bit-exact
/// pass-through, mode 2 negates the source ahead of the exponential, and
/// mode 1 together with every mode above 2 folds onto the exponential.
pub const fn exponential_mode(mode: u8) -> NonlinearFunction {
    match mode {
        0 => NonlinearFunction::PassThrough,
        2 => NonlinearFunction::NegExp,
        _ => NonlinearFunction::Exp,
    }
}

/// Function a nonlinear unit mode evaluates.
pub const fn unit_mode(
    unit: NonlinearUnit,
    mode: u8,
) -> NonlinearFunction {
    match unit {
        NonlinearUnit::Fpu => fpu_mode(mode),
        NonlinearUnit::Exponential => exponential_mode(mode),
    }
}

/// Name the pinned sweep assigns to a multi-function unit mode.
pub const fn fpu_mode_function(mode: u8) -> &'static str {
    fpu_mode(mode).name()
}

/// Name the pinned sweep assigns to an exponential unit mode.
pub const fn exponential_mode_function(mode: u8) -> &'static str {
    exponential_mode(mode).name()
}

/// Name a nonlinear unit mode carries in evidence rows.
pub const fn mode_function(unit: NonlinearUnit, mode: u8) -> &'static str {
    unit_mode(unit, mode).name()
}

/// Report whether a supported vendor program reaches this mode nibble. The
/// mode conversion table at `0x15aac38` bounds the multi-function unit and
/// publishes ten of its sixteen nibbles. The exponential unit holds its
/// selection in the lowering constructor instead of a table, so its pinned
/// pair of modes bounds it. Every remaining nibble stays reachable through a
/// directly emitted operation word, and the hardware sweep names what it
/// evaluates.
pub fn table_reaches(unit: NonlinearUnit, mode: u8) -> bool {
    match unit {
        NonlinearUnit::Fpu => FPU_TABLE_MODES.contains(&mode),
        NonlinearUnit::Exponential => EXPONENTIAL_TABLE_MODES.contains(&mode),
    }
}
