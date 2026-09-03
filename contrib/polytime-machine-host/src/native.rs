//! The machine that compiles a record into host instructions.
//!
//! Handed over from `contrib/polytime-backend-jit`, where the register cache
//! and the entry contract below are that backend's `src/lower.rs` and its
//! `src/image.rs`, and the assembler is its `src/encode.rs`. Emission is
//! ruled to be the machine's work, so they live here;
//! what the backend kept is the decision of which records to open and when.
//!
//! What a body is entered with is fixed, and every part of it is chosen so a
//! body that enters nothing needs no prologue at all:
//!
//! * the guest register file is entered through `rdi`,
//! * the guest linear memory through `rsi`,
//! * a status is answered in `eax`,
//! * every host register a guest register is held in is caller-saved, so a body
//!   owes its caller nothing and never has to save one,
//! * a host operation is entered by its own symbol, one per registered
//!   operation, because its code stands in the process the emitted library is
//!   loaded into and no distance inside the image reaches it.
//!
//! A guest register is held in a host register only for as long as one
//! straight run lasts. A landing, a transfer or an entry into anything ends
//! the run and writes every held register back, which is what makes a second
//! read of a guest register inside one run cost nothing.

use ::polyasm_format::ir::Program;
use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    bank::Bank,
    executable::{AtomicOperation, ByteOrder, Opcode},
    ir::Step,
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine, Promoted},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, UnsignedPrimitive},
};

/// Every guest register at once.
///
/// What a write-back is held to before a walk names a narrower set, and what
/// it is held to for good where the option that reads the narrower set is off.
/// The whole file is the safe answer: a write-back that names too many
/// registers costs an instruction, and one that names too few loses a value.
const EVERY_REGISTER: u32 = u32::MAX;

pub use crate::consts::SAVES_NOTHING;
use crate::{
    consts::{
        ADD_EXTENSION, ADDRESSED_BYTES, AND_EXTENSION, ATOMIC_ADDRESS,
        ATOMIC_FOLD, ATOMIC_OPERAND, DOUBLE_SIGN_MASK, FLOOR, NEGATE_EXTENSION,
        NOT_EXTENSION, OR_EXTENSION, PAIRED_HIGH_HALF, PAIRED_OPERAND,
        POINTER_BYTES, ROTATE_LEFT_EXTENSION, ROTATE_RIGHT_EXTENSION,
        SAVED_BANK_FIRST, SAVED_BANK_WIDTH, SCAN_ANSWER_FOR_ZERO,
        SELECTED_REGISTERS, SELECTIONS_PER_STEP, SHIFT_COUNT,
        SHIFT_LEFT_EXTENSION, SHIFT_RIGHT_ARITHMETIC_EXTENSION,
        SHIFT_RIGHT_LOGICAL_EXTENSION, SINGLE_SIGN_MASK, SUBTRACT_EXTENSION,
        VECTOR_BYTES, VECTOR_COUNT, VECTOR_LANE_BITS, VECTOR_LANE_SLOTS,
        VECTOR_LANE_ZEROED, VECTOR_LANES, VECTOR_MASK, VECTOR_OPERAND,
        VECTOR_PACKED_SHIFT_BITS, VECTOR_SCRATCH, WIDE_HIGH_OPERAND,
        WORD_BYTES, XOR_EXTENSION,
    },
    encode::{
        Assembler, Condition, Entry, FILE, FLOAT_MASK, FLOAT_OPERAND,
        FLOAT_SCRATCH, FRAME, GUEST_STACK_POINTER, HELD, HELD_VOLATILE,
        INDIRECT_ARGUMENT, Indivisible, Kind, MEMORY, Packed, SCRATCH,
        Transfer, Width,
    },
    options::NativeMachineOptions,
};

/// Answers the width and signedness one load or store tag carries.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it
/// rather than derived here from the tag's position in the registry's run.
/// Deriving it is a second statement of that layout, and it would have gone
/// quietly wrong the first time the run grew, which it since has.
///
/// Which answers this backend acts on stays its own. Only the families whose
/// address is a base register and a four-byte displacement are answered: a
/// guarded access carries a bound this backend has no register to compare
/// against, and an eight-byte address is not one its addressing modes form,
/// so both are refused rather than guessed at.
pub fn access(opcode: Opcode) -> Option<(Direction, Width, Bank)> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    let bank = match shape.value {
        Value::Integer { .. } => Bank::Integer,
        Value::Float => Bank::Float,
        Value::Vector {
            lane_bytes,
            lane_register_bytes,
            ..
        } if lane_bytes == lane_register_bytes
            && shape.width == VECTOR_BYTES =>
        {
            Bank::Vector
        }
        Value::Vector { .. } => return None,
    };
    Some((
        shape.direction,
        Width {
            bytes: shape.width,
            signed: matches!(shape.value, Value::Integer { signed: true }),
        },
        bank,
    ))
}

/// Answers the operation and the width one atomic tag carries.
///
/// Read off `polyasm_format`'s own access table, exactly as [`access`] reads
/// the plain accesses, so which opcodes are atomic and how wide each one is
/// stays one statement in the registry and never a second one here.
///
/// A big-endian spelling answers nothing. This host keeps its memory
/// little-endian, so a big-endian atomic is a byte reversal and a
/// read-modify-write that no thread may observe between, and the reversal
/// would have to happen inside the indivisible instruction, which no
/// instruction here does. Refusing it by name is what stops it from being
/// spelled as its little-endian twin, which is the same width, the same
/// operation and a different answer.
///
/// An address wider than [`ADDRESSED_BYTES`] answers nothing for the reason
/// [`access`] refuses one: this machine forms an address as a base register
/// and a four-byte displacement, and nothing here widens it.
pub fn atomic(opcode: Opcode) -> Option<(AtomicOperation, u8)> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    Some((shape.atomic?, shape.width))
}

/// Answers the two byte-shuffle masks one PolyASM shuffle mask becomes.
///
/// This silicon shuffles one source, and the format's shuffle names two, so
/// it is spelled as one shuffle of each followed by their union. That only
/// answers what the format means if the two never write the same output lane,
/// which is what [`VECTOR_LANE_ZEROED`] is for: a lane the first mask selects
/// is zeroed in the second and the other way round, so every lane is written
/// by exactly one of the two and the union is the whole answer.
///
/// An index naming neither source is zeroed in both, and that is the format's
/// own answer rather than an invention here: the mask counts lanes over the
/// two sources, so an index at or above twice [`VECTOR_LANES`] names nothing,
/// exactly as an index with the high bit set does on this silicon.
///
/// Public because it is the whole of what a byte shuffle computes, and an
/// assertion about it read out of emitted bytes would be an assertion about
/// the constant emitter instead.
pub fn shuffle_masks(mask: u128) -> Result<(u128, u128)> {
    let Some(across) = VECTOR_LANES.checked_mul(2) else {
        bail!(InvalidData, "a vector holds more lanes than one names")
    };
    let mut low = [VECTOR_LANE_ZEROED; VECTOR_LANE_SLOTS];
    let mut high = [VECTOR_LANE_ZEROED; VECTOR_LANE_SLOTS];
    for (lane, byte) in mask.to_le_bytes().iter().enumerate() {
        let (Some(first), Some(second)) =
            (low.get_mut(lane), high.get_mut(lane))
        else {
            bail!(InvalidData, "a shuffle names more lanes than a vector")
        };
        if *byte < VECTOR_LANES {
            *first = *byte;
        } else if *byte < across {
            *second = byte.wrapping_sub(VECTOR_LANES);
        }
    }
    Ok((u128::from_le_bytes(low), u128::from_le_bytes(high)))
}

/// Which way one byte-lane packed shift moves, and what fills in behind it.
///
/// A closed set of three and never a pair of flags, because the three are not
/// two independent questions: there is no left shift that fills with a sign,
/// and answering one would be answering an instruction the format has not
/// got.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LaneShift {
    /// Bits move towards the high end and zeroes fill in behind them.
    Left,
    /// Bits move towards the low end and zeroes fill in above them.
    RightUnsigned,
    /// Bits move towards the low end and each lane's own sign fills in above
    /// them.
    RightSigned,
}

/// Answers the byte-lane shift one opcode names, or nothing where it names
/// none.
///
/// Three rows, named because they are the three the format spells at this
/// width, and every one of them is a vector shifted by a count in the integer
/// file rather than by a second vector.
const fn lane_shift(opcode: Opcode) -> Option<LaneShift> {
    Some(match opcode {
        Opcode::VectorShiftLeft8X128 => LaneShift::Left,
        Opcode::VectorShiftRightUnsigned8X128 => LaneShift::RightUnsigned,
        Opcode::VectorShiftRightSigned8X128 => LaneShift::RightSigned,
        _ => return None,
    })
}

/// Answers the comparison one branch tag carries.
///
/// The answer names the condition, whether a second register is read, and
/// whether a constant is compared against.
pub fn comparison(opcode: Opcode) -> Option<(Condition, bool, bool)> {
    Some(match opcode {
        Opcode::BrIf => (Condition::NotZero, false, false),
        Opcode::BrIfNot => (Condition::Zero, false, false),
        Opcode::BrIfXeq32 | Opcode::BrIfXeq64 => (Condition::Zero, true, false),
        Opcode::BrIfXneq32 | Opcode::BrIfXneq64 => {
            (Condition::NotZero, true, false)
        }
        Opcode::BrIfXult32 | Opcode::BrIfXult64 => {
            (Condition::Below, true, false)
        }
        Opcode::BrIfXulteq32 | Opcode::BrIfXulteq64 => {
            (Condition::BelowOrEqual, true, false)
        }
        Opcode::BrIfXslt32 | Opcode::BrIfXslt64 => {
            (Condition::Less, true, false)
        }
        Opcode::BrIfXslteq32 | Opcode::BrIfXslteq64 => {
            (Condition::LessOrEqual, true, false)
        }
        Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => (Condition::Zero, false, true),
        Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => (Condition::NotZero, false, true),
        Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => (Condition::Below, false, true),
        Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => (Condition::BelowOrEqual, false, true),
        Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => (Condition::Above, false, true),
        Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => (Condition::AboveOrEqual, false, true),
        Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => (Condition::Less, false, true),
        Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => (Condition::LessOrEqual, false, true),
        Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => (Condition::Greater, false, true),
        Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => (Condition::GreaterOrEqual, false, true),
        _ => return None,
    })
}

/// Answers whether one step means the whole sixty-four-bit register.
///
/// Every PolyASM arithmetic opcode is spelled at one of two widths and the
/// narrow one is not a subset: it answers a thirty-two-bit result, and this
/// machine emits that as the narrow operand size so the register's upper half
/// is cleared. A step this table does not name is emitted wide, which is what
/// the sixty-four-bit spellings and the address arithmetic want.
///
/// The conditional transfers are named here too, and they are the reason the
/// question is not only about a result: a branch writes no register and still
/// has a width, because the width decides which half of the register the
/// flags are set from. A narrow branch emitted wide compares a value the
/// guest zero-extended into sixty-four bits against an immediate this host
/// sign-extends into sixty-four bits, so `cap == usize::MAX` on a
/// thirty-two-bit guest asked whether `0x0000_0000_ffff_ffff` equals
/// `0xffff_ffff_ffff_ffff` and answered no. The niche of an
/// `Option<Vec<u8>>` reads that way, so every `None` was dropped as a `Some`
/// and the guest freed a null pointer with a length of `u32::MAX`.
const fn wide(opcode: Opcode) -> bool {
    !matches!(
        opcode,
        Opcode::Xadd32
            | Opcode::Xsub32
            | Opcode::XMul32
            | Opcode::XBand32
            | Opcode::XBor32
            | Opcode::XBxor32
            | Opcode::Xshl32
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xrotl32
            | Opcode::Xrotr32
            | Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::Xmin32S
            | Opcode::Xmin32U
            | Opcode::Xmax32S
            | Opcode::Xmax32U
            | Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32
            | Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6
            | Opcode::Xclz32
            | Opcode::Xctz32
            | Opcode::Xpopcnt32
            | Opcode::XAbs32
            | Opcode::XBnot32
            | Opcode::Xneg32
            | Opcode::Bswap32
            | Opcode::XSelect32
            | Opcode::Xmadd32
            | Opcode::FConst32
            | Opcode::BrIfXeq32
            | Opcode::BrIfXneq32
            | Opcode::BrIfXult32
            | Opcode::BrIfXulteq32
            | Opcode::BrIfXslt32
            | Opcode::BrIfXslteq32
            | Opcode::BrIfXeq32I8
            | Opcode::BrIfXeq32I32
            | Opcode::BrIfXneq32I8
            | Opcode::BrIfXneq32I32
            | Opcode::BrIfXult32U8
            | Opcode::BrIfXult32U32
            | Opcode::BrIfXulteq32U8
            | Opcode::BrIfXulteq32U32
            | Opcode::BrIfXugt32U8
            | Opcode::BrIfXugt32U32
            | Opcode::BrIfXugteq32U8
            | Opcode::BrIfXugteq32U32
            | Opcode::BrIfXslt32I8
            | Opcode::BrIfXslt32I32
            | Opcode::BrIfXslteq32I8
            | Opcode::BrIfXslteq32I32
            | Opcode::BrIfXsgt32I8
            | Opcode::BrIfXsgt32I32
            | Opcode::BrIfXsgteq32I8
            | Opcode::BrIfXsgteq32I32
    )
}

/// What one floating step with two operands and a floating answer is.
///
/// The byte is the architecture's second opcode byte and the flag the
/// precision, which together are the whole of what the encoder needs.
const fn floating_arithmetic(opcode: Opcode) -> Option<(u8, bool)> {
    Some(match opcode {
        Opcode::Fadd32 => (0x58, false),
        Opcode::Fadd64 => (0x58, true),
        Opcode::Fsub32 => (0x5c, false),
        Opcode::Fsub64 => (0x5c, true),
        Opcode::Fmul32 => (0x59, false),
        Opcode::Fmul64 => (0x59, true),
        Opcode::Fdiv32 => (0x5e, false),
        Opcode::Fdiv64 => (0x5e, true),
        _ => return None,
    })
}

/// What one floating comparison answers, and at which precision.
///
/// A floating comparison writes an *integer* register, which is the one place
/// a step reads one bank and writes the other, and why the bank cannot be one
/// answer per opcode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ordering {
    /// Equal, and neither operand a value that is not a number.
    Equal,
    /// Not equal, or either operand not a number.
    NotEqual,
    /// Ordered, by this condition read with the operands exchanged.
    ///
    /// The exchange is what makes "not a number" answer false: an unordered
    /// comparison sets carry, zero and parity together, and the two
    /// conditions named here are exactly the two that are false when carry is
    /// set. Reading the operands in their written order and asking for
    /// "below" instead would answer true for a value that is not a number.
    Ordered(Condition),
}

/// Answers what one floating comparison is, and at which precision.
const fn floating_comparison(opcode: Opcode) -> Option<(Ordering, bool)> {
    Some(match opcode {
        Opcode::Feq32 => (Ordering::Equal, false),
        Opcode::Feq64 => (Ordering::Equal, true),
        Opcode::Fneq32 => (Ordering::NotEqual, false),
        Opcode::Fneq64 => (Ordering::NotEqual, true),
        Opcode::Flt32 => (Ordering::Ordered(Condition::Above), false),
        Opcode::Flt64 => (Ordering::Ordered(Condition::Above), true),
        Opcode::Flteq32 => (Ordering::Ordered(Condition::AboveOrEqual), false),
        Opcode::Flteq64 => (Ordering::Ordered(Condition::AboveOrEqual), true),
        _ => return None,
    })
}

/// What one floating step with a single operand does.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Single {
    /// The bits are masked by this pattern, through this bitwise opcode byte.
    Masked(u8, u64),
    /// One floating instruction, named by its second opcode byte.
    Arithmetic(u8),
    /// The value is rounded, by this rounding immediate.
    Rounded(u8),
    /// The precision changes, and `wide` names the *source*'s.
    Reprecision,
    /// An integer of this width becomes a number.
    FromInteger(bool),
    /// A thirty-two-bit unsigned integer becomes a number.
    ///
    /// It carries no width because there is only one: this silicon reads an
    /// integer operand as signed at both of its widths, and the one unsigned
    /// source it can answer exactly without a sequence is the narrow one,
    /// which every value of fits in the wide signed form. A sixty-four-bit
    /// unsigned source has values that do not, and is a different question
    /// this does not pretend to answer.
    FromNarrowUnsigned,
    /// A number becomes an integer of this width, towards zero.
    ToInteger(bool),
    /// The bits of an integer register become a floating one's, unchanged.
    FromBits,
    /// The bits of a floating register become an integer one's, unchanged.
    ToBits,
}

/// Answers what one single-operand floating step does, and at which
/// precision.
///
/// The precision is the *floating* side's at every spelling, so a conversion
/// carries the integer width inside the answer instead: the two are
/// independent, and a thirty-two-bit integer becomes either precision.
const fn floating_single(opcode: Opcode) -> Option<(Single, bool)> {
    Some(match opcode {
        Opcode::Fabs32 => (Single::Masked(0x54, !SINGLE_SIGN_MASK), false),
        Opcode::Fabs64 => (Single::Masked(0x54, !DOUBLE_SIGN_MASK), true),
        Opcode::Fneg32 => (Single::Masked(0x57, SINGLE_SIGN_MASK), false),
        Opcode::Fneg64 => (Single::Masked(0x57, DOUBLE_SIGN_MASK), true),
        Opcode::Fsqrt32 => (Single::Arithmetic(0x51), false),
        Opcode::Fsqrt64 => (Single::Arithmetic(0x51), true),
        Opcode::Fnearest32 => (Single::Rounded(0b1000), false),
        Opcode::Fnearest64 => (Single::Rounded(0b1000), true),
        Opcode::Ffloor32 => (Single::Rounded(0b1001), false),
        Opcode::Ffloor64 => (Single::Rounded(0b1001), true),
        Opcode::Fceil32 => (Single::Rounded(0b1010), false),
        Opcode::Fceil64 => (Single::Rounded(0b1010), true),
        Opcode::Ftrunc32 => (Single::Rounded(0b1011), false),
        Opcode::Ftrunc64 => (Single::Rounded(0b1011), true),
        Opcode::F32FromF64 => (Single::Reprecision, true),
        Opcode::F64FromF32 => (Single::Reprecision, false),
        Opcode::F32FromX32U => (Single::FromNarrowUnsigned, false),
        Opcode::F64FromX32U => (Single::FromNarrowUnsigned, true),
        Opcode::F32FromX32S => (Single::FromInteger(false), false),
        Opcode::F32FromX64S => (Single::FromInteger(true), false),
        Opcode::F64FromX32S => (Single::FromInteger(false), true),
        Opcode::F64FromX64S => (Single::FromInteger(true), true),
        Opcode::X32FromF32S => (Single::ToInteger(false), false),
        Opcode::X64FromF32S => (Single::ToInteger(true), false),
        Opcode::X32FromF64S => (Single::ToInteger(false), true),
        Opcode::X64FromF64S => (Single::ToInteger(true), true),
        Opcode::BitcastFloatFromInt32 => (Single::FromBits, false),
        Opcode::BitcastFloatFromInt64 => (Single::FromBits, true),
        Opcode::BitcastIntFromFloat32 => (Single::ToBits, false),
        Opcode::BitcastIntFromFloat64 => (Single::ToBits, true),
        _ => return None,
    })
}

/// Answers whether one step is a high-half multiply, and whether it is signed.
const fn high_multiply(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::XMulHi64S => true,
        Opcode::XMulHi64U => false,
        _ => return None,
    })
}

/// Answers whether one step is a division, and which half of one it answers.
///
/// The first flag names the remainder rather than the quotient and the second
/// a signed division, because the encoding needs
/// both and the opcode is the only thing that says either.
const fn division(opcode: Opcode) -> Option<(bool, bool)> {
    Some(match opcode {
        Opcode::XDiv32S | Opcode::XDiv64S => (false, true),
        Opcode::XDiv32U | Opcode::XDiv64U => (false, false),
        Opcode::XRem32S | Opcode::XRem64S => (true, true),
        Opcode::XRem32U | Opcode::XRem64U => (true, false),
        _ => return None,
    })
}

/// Answers the group-two extension digit one register-counted shift spells.
const fn variable_shift(opcode: Opcode) -> Option<u8> {
    Some(match opcode {
        Opcode::Xshl32 | Opcode::Xshl64 => SHIFT_LEFT_EXTENSION,
        Opcode::Xshr32U | Opcode::Xshr64U => SHIFT_RIGHT_LOGICAL_EXTENSION,
        Opcode::Xshr32S | Opcode::Xshr64S => SHIFT_RIGHT_ARITHMETIC_EXTENSION,
        Opcode::Xrotl32 | Opcode::Xrotl64 => ROTATE_LEFT_EXTENSION,
        Opcode::Xrotr32 | Opcode::Xrotr64 => ROTATE_RIGHT_EXTENSION,
        _ => return None,
    })
}

/// Answers which condition takes the second operand of a smallest-or-largest
/// step.
///
/// The destination holds the first operand by the time this is used,
/// so the condition is the one under which the first loses: a smallest takes
/// the second when the first is the larger of the two, and a largest when it
/// is the smaller.
const fn extremum(opcode: Opcode) -> Option<Condition> {
    Some(match opcode {
        Opcode::Xmin32S | Opcode::Xmin64S => Condition::Greater,
        Opcode::Xmin32U | Opcode::Xmin64U => Condition::Above,
        Opcode::Xmax32S | Opcode::Xmax64S => Condition::Less,
        Opcode::Xmax32U | Opcode::Xmax64U => Condition::Below,
        _ => return None,
    })
}

/// Answers how many bits one bit-counting step counts over.
const fn counted_bits(opcode: Opcode) -> Option<i64> {
    Some(match opcode {
        Opcode::Xclz32 | Opcode::Xctz32 | Opcode::Xpopcnt32 => 32,
        Opcode::Xclz64 | Opcode::Xctz64 | Opcode::Xpopcnt64 => 64,
        _ => return None,
    })
}

/// Answers whether a promoted cell lies clear of the bank its frame preserves.
///
/// A frame that saves registers writes one word per named register into the
/// top of its own storage, descending from the frame pointer in bit order,
/// which is the layout `preserve` writes and reads. So the bank is the
/// [`POINTER_BYTES`]-strided window of `popcount(saved)` words immediately
/// below the frame pointer, and everything under it is storage the guest
/// alone addresses.
///
/// A cell that reaches into that window is a cell the opening overwrites and
/// the closing reads back, so a host register standing for it would answer
/// with a preserved register's value and the closing would restore whatever
/// the body last wrote into the cell. Every cell below the window is
/// untouched by either, and is exactly what may be promoted.
///
/// Bits above the bank's width are counted even though `preserve` walks past
/// them, because counting them can only widen the window this refuses inside
/// of, and a refusal is the safe direction. Anything that will not fit a
/// displacement answers no for the same reason.
#[inline]
fn clears_bank(cell: &Promoted) -> bool {
    let words = i32::try_from(cell.saved.count_ones()).ok();
    let (Some(bank), Ok(frame), Ok(above)) = (
        words.and_then(|words| words.checked_mul(POINTER_BYTES)),
        i32::try_from(cell.frame),
        i32::try_from(cell.offset),
    ) else {
        return false;
    };
    let (Some(ends), Some(storage)) = (
        above.checked_add(i32::from(cell.bytes)),
        frame.checked_sub(bank),
    ) else {
        return false;
    };
    ends <= storage
}

/// Narrows a cache width to one whose saving leaves this host's stack where
/// it found it.
///
/// A body is entered by a call, so the return address alone puts this host's
/// stack half an alignment unit off a boundary, and the entries the body
/// makes are compiled for the alignment the whole of the rest of this machine
/// already stands under. Every register a record saves moves the stack
/// another half unit, so an odd saving inverts that alignment and an even one
/// leaves it. A width whose saving would be odd is narrowed by one rather
/// than being served, because a register is worth less than an entry that
/// faults on a whole-vector store.
/// The host registers a record of this width puts on this host's stack at its
/// opening and takes back at each of its exits.
///
/// The preserved half of [`HELD`] as far as the width reaches, which is empty
/// for a machine holding only the volatile six. It is read off the width
/// rather than off what a body turned out to use, because the pops are
/// emitted at exits the pushes cannot see: a body with two returns has two of
/// them, and one that saved what it needed and popped what it used would
/// answer its caller with a stack it moved.
#[inline]
fn saving(width: usize) -> &'static [u8] {
    HELD.get(HELD_VOLATILE.len()..width).unwrap_or(&[])
}

#[inline]
const fn saveable(width: usize) -> usize {
    match width.checked_sub(HELD_VOLATILE.len()) {
        Some(saved) if saved % 2 != 0 => width.saturating_sub(1),
        _ => width,
    }
}

/// One guest register a host register stands for.
///
/// The two facts travel together because neither means anything without the
/// other: a slot that holds nothing has nothing to write back, so the whole
/// pair is one [`Option`], with no value beside a flag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Held {
    /// Whether the host register is written since it is loaded.
    dirty: bool,

    /// The guest register the host register stands for.
    guest: u8,
}

/// The host registers a guest register is held in, while a run lasts.
#[derive(Copy, Clone, Debug)]
struct Cache {
    /// How many of the top slots stand for one guest register apiece for the
    /// whole record.
    ///
    /// They are taken from the top because the bottom three are the ones a
    /// fixed-purpose operation claims: a division wants this host's quotient
    /// pair, a variable shift wants its count register and an indivisible
    /// operation wants three of its own, and every one of those is
    /// [`HELD`]`[0..3]`. A slot above them is claimed by nothing, so a
    /// register resident in one survives every operation that frees the
    /// others.
    bank: usize,
    held: usize,
    /// The guest registers the step being emitted still has a reader for.
    ///
    /// Kept here rather than passed down because an eviction happens inside
    /// [`Self::read`] and [`Self::write`], which every directive calls and
    /// none of which has any other use for the set. Every bit until a walk
    /// narrows it, so a cache nobody tells anything writes every evicted
    /// register back.
    live: u32,
    /// The guest registers whose value this run has already counted the upper
    /// half of, and found it zero.
    ///
    /// A thirty-two-bit step of this host writes the low half of a register
    /// and clears the high half, so a guest register a zero extension wrote
    /// carries a value the *next* zero extension of the same register would
    /// answer unchanged. The guest re-states the extension at every access of
    /// an index it already narrowed, and this is what lets the second
    /// statement emit nothing.
    ///
    /// A bit is set only where a zero extension wrote the register and
    /// cleared wherever the register is written by anything else, wherever
    /// the file is emptied at a landing, and wherever it is handed to
    /// somebody who may write it. A register the set cannot speak about is
    /// never in it, so a file wider than the set costs a truncation rather
    /// than losing one.
    narrow: u32,
    next: usize,
    slots: [Option<Held>; HELD.len()],
}

impl Cache {
    /// Clamps the requested width into what this host can actually hold.
    ///
    /// Below `FLOOR` the cache cannot spell a three-operand step at all, so a
    /// machine that answered fewer is held to three rather than being allowed
    /// to refuse almost every step. Above [`HELD`]'s length there are no
    /// more host registers to give, so the request is truncated instead of
    /// indexing past the table. Both clamps are silent because neither is a
    /// caller error: the capability answer is a statement about a machine,
    /// not a request this code could grant.
    const fn new(held: usize) -> Self {
        Self {
            bank: 0,
            held: if held < FLOOR {
                FLOOR
            } else if held > HELD.len() {
                HELD.len()
            } else {
                held
            },
            live: EVERY_REGISTER,
            narrow: !EVERY_REGISTER,
            next: 0,
            slots: [None; HELD.len()],
        }
    }

    /// How many slots are still allocated from point to point.
    ///
    /// The resident bank is the top of the range, so what is left is the
    /// bottom of it, and everything below that walks these slots and no
    /// others.
    #[inline]
    const fn dynamic(&self) -> usize {
        self.held - self.bank
    }

    /// Takes guest registers into the top slots for the whole of a record.
    ///
    /// The registers are taken in the order they are named, lowest first, and
    /// each is read out of the file straight away: the read has to happen
    /// where the record begins and nowhere later, because a landing reached
    /// before it would be a point where the slot holds nothing and the
    /// emitter believes it holds a value.
    ///
    /// The bank is bounded by what is left one above [`FLOOR`]. The floor is
    /// the width a *three*-operand step needs out of registers nothing is
    /// holding, and the widest step this machine spells names four: a select
    /// reads three and writes a fourth, and so does a multiply-add. Leaving
    /// only the floor free refused thirty-two records of `demo-guest-yield`
    /// with "every held register is pinned at once", which is a body this
    /// machine can no longer emit rather than one it emits slowly. A cache
    /// with nothing to spare takes nothing and the record is emitted exactly
    /// as it was.
    fn install(
        &mut self,
        registers: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<()> {
        self.forget_narrow();
        let Some(room) = self.held.checked_sub(FLOOR + 1) else {
            return Ok(());
        };
        for guest in 0..u32::BITS {
            if self.bank >= room {
                break;
            }
            if registers & (1_u32 << guest) == 0 {
                continue;
            }
            let Ok(named) = u8::try_from(guest) else {
                continue;
            };
            let Some(slot) = self.held.checked_sub(self.bank + 1) else {
                break;
            };
            let host = Self::host(slot)?;
            let evicted = self.slot_mut(slot)?.replace(Held {
                dirty: false,
                guest: named,
            });
            if evicted.is_some() {
                bail!(InvalidInput, "a bank is taken after a record begins")
            }
            assembler.file_load(host, named)?;
            self.bank += 1;
        }
        Ok(())
    }

    /// Answers the host register one cache slot stands for.
    ///
    /// The table is a fixed array and every slot this cache names is inside
    /// it, so a slot past its end is a refusal, and never a trap.
    fn host(slot: usize) -> Result<u8> {
        HELD.get(slot)
            .copied()
            .ok_or_else(|| error!(StorageFull, "no host register holds {slot}"))
    }

    /// Answers one cache slot for writing.
    fn slot_mut(&mut self, slot: usize) -> Result<&mut Option<Held>> {
        self.slots
            .get_mut(slot)
            .ok_or_else(|| error!(StorageFull, "this cache has no slot {slot}"))
    }

    /// Finds which host register holds a guest register.
    ///
    /// A linear scan over at most [`HELD`]'s length entries, not a map: the
    /// table is six wide, so the scan is shorter than a hash and it runs on
    /// the emission path for every operand of every step.
    ///
    /// The search is bounded by `held` rather than by the array, so slots the
    /// capabilities excluded are never found and therefore never allocated.
    #[inline]
    fn slot_of(&self, guest: u8) -> Option<usize> {
        self.slots
            .get(..self.held)?
            .iter()
            .position(|slot| slot.is_some_and(|held| held.guest == guest))
    }

    /// Finds a slot for a guest register, evicting one if it must.
    ///
    /// A free slot is taken first, because taking one costs no store. Otherwise
    /// the eviction is round-robin from `next` rather than least-recently-used:
    /// a single step touches at most three registers, so recency carries
    /// almost no information here while the counter costs one add.
    ///
    /// `pinned` is a bit set of slots the step in progress is still reading,
    /// and nothing pinned is evicted, evicting an operand would spill the value
    /// the step is about to use. When every slot is pinned at once the
    /// emission fails rather than spilling something live, which is why `FLOOR`
    /// is three.
    ///
    /// The eviction writes back only what [`Self::live`] names, which is the
    /// set of registers the step being emitted still has a reader for. A
    /// register outside it is one this step does not read and nothing after
    /// it reads either, so the file's copy of it is never looked at again and
    /// the store that would refresh it writes for no reader. This is the one
    /// place the *arriving* set is read rather than the leaving one: an
    /// eviction is followed by the step's own reads, and the leaving set
    /// leaves those out.
    fn allocate(
        &mut self,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<usize> {
        let width = self.dynamic();
        if width == 0 {
            bail!(StorageFull, "every held register stands for a record")
        }
        let free = (0..width).find(|slot| {
            self.slots.get(*slot).is_some_and(Option::is_none)
                && pinned & (1 << slot) == 0
        });
        if let Some(slot) = free {
            return Ok(slot);
        }
        for _ in 0..width {
            let slot = self.next % width;
            self.next = self.next.wrapping_add(1) % width;
            if pinned & (1 << slot) != 0 {
                continue;
            }
            let host = Self::host(slot)?;
            let live = self.live;
            let taken = self.slot_mut(slot)?.take();
            if let Some(held) = taken
                && held.dirty
                && Self::reads(live, held.guest)
            {
                assembler.file_store(host, held.guest)?;
            }
            return Ok(slot);
        }
        bail!(StorageFull, "every held register is pinned at once")
    }

    /// Gets a guest register into a host one for reading, loading it if no
    /// host register holds it.
    ///
    /// Answers the pin bit alongside the host register, so the caller can pass
    /// it to the next `read` or `write` of the same step and stop it
    /// evicting what is just loaded. A freshly loaded slot is marked
    /// clean: it matches the file, so a later eviction has nothing to write
    /// back.
    fn read(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<(u8, u32)> {
        if let Some(slot) = self.slot_of(guest) {
            return Ok((Self::host(slot)?, 1 << slot));
        }
        let slot = self.allocate(pinned, assembler)?;
        let host = Self::host(slot)?;
        assembler.file_load(host, guest)?;
        *self.slot_mut(slot)? = Some(Held {
            dirty: false,
            guest,
        });
        Ok((host, 1 << slot))
    }

    /// Gets a host register to write a guest register into.
    ///
    /// No load is emitted even when the slot is fresh, because the step is
    /// about to overwrite the whole register. The slot is marked dirty
    /// either way, which is what makes the eventual spill write it back.
    fn write(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<u8> {
        let slot = match self.slot_of(guest) {
            Some(slot) => slot,
            None => self.allocate(pinned, assembler)?,
        };
        if let Some(bit) = Self::bit(guest) {
            self.narrow &= !bit;
        }
        *self.slot_mut(slot)? = Some(Held { dirty: true, guest });
        Self::host(slot)
    }

    /// Writes every dirty slot back to the register file and empties the cache.
    ///
    /// Called wherever control can arrive from somewhere else, a label, a
    /// branch, a call, a return. Holding a guest register in a host one is only
    /// sound while the emitter knows every path that reaches the next
    /// instruction, and at those points it does not.
    ///
    /// Clean slots are dropped without a store, so a body that only reads a
    /// register pays nothing at the spill.
    fn spill(
        &mut self,
        live: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<()> {
        self.forget_narrow();
        for (slot, host) in HELD.iter().enumerate().take(self.dynamic()) {
            let taken = self.slots.get_mut(slot).and_then(Option::take);
            if let Some(held) = taken
                && held.dirty
                && Self::reads(live, held.guest)
            {
                assembler.file_store(*host, held.guest)?;
            }
        }
        Ok(())
    }

    /// Writes every resident slot the record has written back to the file and
    /// keeps holding it.
    ///
    /// Called where somebody else reads the file: a call, a computed call, a
    /// host operation, a return and a trap. A landing is *not* one of them,
    /// which is the whole point of the bank: the placement is the record's,
    /// so an edge arriving at a landing finds the same host register standing
    /// for the same guest one however it came, and nothing has to be written
    /// for it.
    ///
    /// The slot is left holding and clean, so the value is still read out of
    /// a register afterwards and a second handover with nothing written
    /// between them costs nothing.
    fn hand_over(&mut self, assembler: &mut Assembler<'_>) -> Result<()> {
        self.forget_narrow();
        for slot in self.dynamic()..self.held {
            let Some(host) = HELD.get(slot).copied() else {
                bail!(StorageFull, "no host register holds {slot}")
            };
            let carried = self.slots.get(slot).copied().flatten();
            let Some(held) = carried.filter(|held| held.dirty) else {
                continue;
            };
            assembler.file_store(host, held.guest)?;
            *self.slot_mut(slot)? = Some(Held {
                dirty: false,
                guest: held.guest,
            });
        }
        Ok(())
    }

    /// Reads every resident slot back out of the file.
    ///
    /// Called after the handovers control comes back from, which is every
    /// entry: the callee was handed the file and may have written any of it,
    /// so what a resident slot held before the entry is what the callee
    /// found, and not what it left. A return and a trap come back from
    /// nowhere and read this never.
    fn take_back(&mut self, assembler: &mut Assembler<'_>) -> Result<()> {
        self.forget_narrow();
        for slot in self.dynamic()..self.held {
            let Some(host) = HELD.get(slot).copied() else {
                bail!(StorageFull, "no host register holds {slot}")
            };
            let Some(held) = self.slots.get(slot).copied().flatten() else {
                continue;
            };
            assembler.file_load(host, held.guest)?;
            *self.slot_mut(slot)? = Some(Held {
                dirty: false,
                guest: held.guest,
            });
        }
        Ok(())
    }

    /// Whether a set of live registers names one guest register.
    ///
    /// A register past the width of the set is answered as read. The set is
    /// one bit per register and a file wider than it has registers the set
    /// cannot speak about, so the answer that writes them back is the answer
    /// that keeps their values.
    #[inline]
    fn reads(live: u32, guest: u8) -> bool {
        match u32::from(guest) < u32::BITS {
            true => live & (1_u32 << u32::from(guest)) != 0,
            false => true,
        }
    }

    /// The bit one guest register stands in, and nothing for a register this
    /// set cannot speak about.
    ///
    /// The set is one bit per register and a file wider than it has registers
    /// no bit names. Answering nothing for those is what keeps every reader
    /// of the set on the side that costs an instruction rather than the side
    /// that loses a value.
    #[inline]
    fn bit(guest: u8) -> Option<u32> {
        match u32::from(guest) < u32::BITS {
            true => Some(1_u32 << u32::from(guest)),
            false => None,
        }
    }

    /// Whether this run already counted the upper half of one guest register
    /// and found it zero.
    #[inline]
    fn is_narrow(&self, guest: u8) -> bool {
        Self::bit(guest).is_some_and(|bit| self.narrow & bit != 0)
    }

    /// Records that a zero extension just wrote one guest register.
    #[inline]
    fn made_narrow(&mut self, guest: u8) {
        if let Some(bit) = Self::bit(guest) {
            self.narrow |= bit;
        }
    }

    /// Forgets what every guest register's upper half held.
    ///
    /// Called wherever the file stops being this run's to know: a landing an
    /// edge arrives at carrying its own values, and every handover to
    /// somebody who reads and writes the whole file.
    #[inline]
    fn forget_narrow(&mut self) {
        self.narrow = !EVERY_REGISTER;
    }

    /// Takes the guest registers every edge into a landing agrees this run has
    /// already counted the upper half of.
    ///
    /// A union and not a replacement, because both sides are true and neither
    /// contains the other. What this cache tracked is exact for the run it
    /// walked; what the walk answers is exact for every run that arrives. The
    /// emptying above throws the first away wherever it happens rather than
    /// wherever the value stops holding, so the two together are what is
    /// actually known at the landing.
    ///
    /// The set is over the value and never over the placement. A register
    /// whose upper half is zero is stored into the file with a zero upper half
    /// and loaded back the same way, so a set the edges agree on outlives the
    /// write-back a landing makes and whatever each edge left the slots
    /// holding.
    #[inline]
    fn agreed_narrow(&mut self, registers: u32) {
        self.narrow |= registers;
    }

    /// Writes every dirty slot back to the register file and keeps holding it.
    ///
    /// Called where control leaves on one edge and falls through on the other.
    /// The file is what the leaving edge reads, so it has to be current before
    /// the transfer; the falling edge is reachable from that one transfer
    /// alone, so what a host register holds on it is still the emitter's to
    /// know. Writing back without emptying answers both: the edge that leaves
    /// sees a current file, and the edge that falls through reads a register
    /// instead of the cell the store ahead of it names.
    ///
    /// Every slot is left clean, so the eventual spill at the next landing
    /// stores nothing a second time and an eviction before it costs nothing.
    fn flush(
        &mut self,
        live: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<()> {
        self.forget_narrow();
        for (slot, host) in HELD.iter().enumerate().take(self.dynamic()) {
            let carried = self.slots.get(slot).copied().flatten();
            let Some(held) = carried.filter(|held| held.dirty) else {
                continue;
            };
            match Self::reads(live, held.guest) {
                true => {
                    *self.slot_mut(slot)? = Some(Held {
                        dirty: false,
                        guest: held.guest,
                    });
                    assembler.file_store(*host, held.guest)?;
                }
                false => *self.slot_mut(slot)? = None,
            }
        }
        Ok(())
    }
}

/// One cell of a body's own frame a host register stands for.
///
/// [`Held`] read at the other end. There a host register stands for a slot of
/// the guest register file and is written back wherever control can leave the
/// run; here it stands for a cell of the guest's linear memory and is written
/// back only where control can leave the *body*. The difference is what a
/// walk shows before this is built at all: the file is what an arriving edge
/// reads, so a register standing for one has to be written back at a landing,
/// while nothing outside this body can reach the cell, so a register standing
/// for it does not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Standing {
    /// The guest registers whose address is this cell.
    bases: u32,
    /// The guest register the write-back is recorded against.
    base: u8,
    /// Whether the host register is written since it is loaded.
    dirty: bool,
    /// The displacement every access to the cell carries.
    displacement: i64,
    /// The host register standing for the cell.
    host: u8,
    /// Where the cell sits, measured from the frame this body stands in.
    slot: i32,
    /// The width every access to the cell carries.
    width: Width,
}

impl Standing {
    /// Answers whether one access names this cell.
    ///
    /// Both halves are asked. A base register outside the set addresses
    /// something else, and so does one inside it carrying another
    /// displacement: the walk answered one address, and an access that adds a
    /// different number to the same register reaches a different cell that the
    /// walk already showed this one is disjoint from.
    #[inline]
    fn names(&self, base: u8, displacement: i64) -> bool {
        let named = u32::from(base) < u32::BITS
            && self.bases & (1_u32 << u32::from(base)) != 0;
        named && self.displacement == displacement
    }
}

/// Where one record's emitted code and map sit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The record number this body is given.
    pub record: u32,
    /// Where this body's code begins.
    pub code: u32,
    /// How many bytes this body's code occupies.
    pub code_len: u32,
    /// Where this body's map begins.
    pub map: u32,
    /// How many instructions this body's map names.
    pub map_len: u32,
    /// How many directed steps this body is emitted from.
    pub steps: u32,
    /// Whether this body is emitted standing in a frame.
    pub frame: bool,
}

impl Placed {
    /// The slot a record table holds before anything is placed in it.
    pub const EMPTY: Self = Self {
        record: u32::MAX,
        code: 0,
        code_len: 0,
        map: 0,
        map_len: 0,
        steps: 0,
        frame: false,
    };
}

/// What one call site written before its callee's address is known enters.
///
/// Two, because a body enters exactly two things whose address it cannot see
/// while it is being written. One is a record of this same image, which is not
/// placed yet whenever the walk reaches the caller first. The other is a host
/// operation, whose code is not in this image at all: it stands in whatever
/// process the emitted library is loaded into, so no distance inside the image
/// names it and only a linker can.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Entered {
    /// One host operation, by the registered numeric identity that names it.
    ///
    /// The number and not a decoded identity, because it is what the format
    /// carries and what the symbol the linker binds is spelled from; decoding
    /// it here would put a second spelling of the closed table in this crate.
    Host(u8),
    /// One record of this image, by its number.
    Record(u32),
}

/// One entry whose address is not known when the instruction is written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Which instruction carries the distance.
    pub entry: u32,
    /// What it enters.
    pub entered: Entered,
}

impl Pending {
    /// The slot a pending table holds before anything is pending in it.
    pub const EMPTY: Self = Self {
        entry: u32::MAX,
        entered: Entered::Record(0),
    };
}

/// What one PolyASM step is selected as, before any byte is written.
///
/// A selection names the operation and the operands and nothing about where the
/// instruction lands, because [`Machine::select`] is `&self` and knows only the
/// step it is handed. Everything positional (which host register a guest
/// register is held in, how long the instruction encodes to, and what a
/// transfer reaches) is decided in [`Machine::finish`], which is the one place
/// that sees the whole record.
///
/// That split is what keeps bounded register promotion intact. Promotion is a
/// decision over a run of steps, so it cannot happen in a pure per-step
/// selection; it happens in `finish`, over the selection as a whole, exactly
/// as it happens across a record's directives.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Selected {
    /// The operation this step becomes, as the opcode tag it came from.
    ///
    /// The tag and not a decoded enum, so this crate never owns a second
    /// spelling of the instruction set.
    pub operation: u32,
    /// The guest registers the step's schema named, in schema order.
    pub registers: [u8; SELECTED_REGISTERS],
    /// The signed immediate the step's schema named.
    pub immediate: i64,
    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,
    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index and not an offset, because what an index costs in bytes is
    /// not known until every instruction before it is encoded, which is
    /// `finish`'s work and not this one's.
    pub target: Option<u32>,
    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a trap can name where it happened in the guest's own terms
    /// rather than in this machine's.
    pub pc: u32,
    /// Where this instruction begins, once a region is laid out.
    ///
    /// Zero until [`Machine::region`] assigns it, which is why the field is
    /// here rather than in a table beside the selection. A transfer's distance
    /// is the difference of two of these, and [`Machine::finish`] takes
    /// `&[Self::Emit]`. It cannot write a layout of its own. `region` takes
    /// `&mut [Self::Emit]`, so the one method that may write is the one that
    /// knows every step of the record. That is what the trait leaves room for
    /// by making `region` overridable, and it is why this machine overrides it
    /// instead of taking the sequential default.
    pub offset: u32,
    /// How many bytes this instruction encodes to.
    ///
    /// Assigned with [`Selected::offset`] and by the same pass. It is stored
    /// rather than recomputed because `finish` would otherwise have to encode
    /// every instruction twice (once to learn its width and once to place it),
    /// and the widths are what the offsets are a running sum of.
    pub length: u16,
}

/// A machine that turns directives into the instructions this host runs.
#[derive(Debug)]
pub struct NativeMachine<'a, const REGISTERS: usize> {
    assembler: Assembler<'a>,
    at_cell: bool,
    /// The guest program counter of the step directed last.
    ///
    /// Written by the walk one step at a time and read by nothing this machine
    /// emits. What reads it is whoever holds the machine after a refusal: this
    /// machine refuses out of the middle of an `emit` with a value that names a
    /// category and no site, and the step directed last is the step refused, so
    /// the site is here for a caller to name without any refusal having to
    /// carry one.
    ///
    /// An absence and not a number, because a machine no walk has directed yet
    /// has refused at no step, and a zero would name the first one.
    at_pc: Option<u32>,
    cache: Cache,
    /// Whether the step directed next sits on a chain a loop carries.
    ///
    /// Answered by the walk one step at a time and read where this machine
    /// holds two spellings of an addition. A walk that says nothing leaves it
    /// carried, which is the spelling every addition had before the answer
    /// existed.
    chained: bool,
    capabilities: Capabilities,
    cell: Option<Promoted>,
    frame: bool,
    held: usize,
    holding: Option<Standing>,
    /// Whether the landing directed next is arrived at from more than one
    /// place.
    ///
    /// Answered by the walk one landing at a time and read once, because a
    /// stale answer at the next landing would be an agreement nothing
    /// reached. Every read puts it back to the answer that empties the cache,
    /// so a walk that says nothing about a landing gets the write-back it
    /// would have got before this was here.
    joined: bool,
    /// The guest registers every edge into the landing directed next agrees
    /// are already counted narrow.
    ///
    /// Answered by the walk one landing at a time and read once, for the
    /// reason [`Self::joined`] is: a set carried to the *next* landing would
    /// be an agreement nothing reached. Every read puts it back to the empty
    /// set, so a walk that says nothing about a landing counts nothing across
    /// it, which is what every landing did before this was here.
    counted: u32,
    live: u32,
    /// How many guest registers are live at once at the busiest point of the
    /// record about to be opened.
    ///
    /// An absence and not a number, because a walk that says nothing is not a
    /// walk that answered none: a record opened with nothing said gets this
    /// machine's whole bank, which is what every record got before the answer
    /// existed. Taken at the opening, so an answer cannot outlive the record
    /// it was given for.
    pressure: Option<u32>,
    /// How many host registers the open record may hold guest registers in.
    ///
    /// Read off [`Self::pressure`] at the opening and never after, because
    /// what it decides is emitted there: the saves at the head of the record
    /// and the restores at each of its exits are the same set, and a width
    /// that moved between them would answer a caller with a stack this
    /// machine moved. It never falls below the volatile half of [`HELD`], so
    /// a record that could not fill a wider bank is emitted exactly as it was
    /// before there was one to fill.
    width: usize,
    linear: &'a mut [u8],
    open: Option<(u32, u32, u32)>,
    options: NativeMachineOptions,
    pending: &'a mut [Pending],
    pending_len: usize,
    placed: &'a mut [Placed],
    placed_len: usize,
    registers: [u64; REGISTERS],
    standing: bool,
    steps: u32,
}

impl<'a, const REGISTERS: usize> NativeMachine<'a, REGISTERS> {
    /// Lends this machine every slice it writes into.
    ///
    /// Nothing here is grown, so a caller that has no heap sizes each slice
    /// from what a backend answered it would ask for.
    pub fn new(
        options: NativeMachineOptions,
        capabilities: Capabilities,
        code: &'a mut [u8],
        map: &'a mut [Entry],
        placed: &'a mut [Placed],
        pending: &'a mut [Pending],
        linear: &'a mut [u8],
    ) -> Self {
        let asked = capabilities.held_registers.to_usize();
        let offered = match options.preserved_bank {
            true => HELD.len(),
            false => HELD_VOLATILE.len(),
        };
        let wanted = match asked == 0 {
            true => offered,
            false => asked.min(offered),
        };
        let held = self::saveable(Cache::new(wanted).held);
        Self {
            assembler: Assembler::new(code, map),
            at_cell: false,
            at_pc: None,
            cache: Cache::new(held),
            chained: true,
            capabilities,
            cell: None,
            frame: false,
            held,
            holding: None,
            joined: true,
            counted: !EVERY_REGISTER,
            linear,
            pressure: None,
            width: held,
            live: EVERY_REGISTER,
            open: None,
            options,
            pending,
            pending_len: 0,
            placed,
            placed_len: 0,
            registers: [0; REGISTERS],
            standing: false,
            steps: 0,
        }
    }

    /// Answers the guest program counter of the step directed last.
    ///
    /// Read after a walk refuses, where it is the step the refusal belongs to.
    /// Nothing here decides that it is a refusal: a walk that finished names
    /// its last step just the same, and a caller that only asks after an
    /// error is the one that knows which it holds.
    #[inline]
    pub const fn at_pc(&self) -> Option<u32> {
        self.at_pc
    }

    /// Answers every instruction written to this point.
    #[inline]
    pub fn code(&self) -> &[u8] {
        self.assembler.code()
    }

    /// Answers the map of what is written to this point.
    #[inline]
    pub fn map(&self) -> &[Entry] {
        self.assembler.map()
    }

    /// Answers every record that is emitted.
    #[inline]
    pub fn placed(&self) -> &[Placed] {
        self.placed.get(..self.placed_len).unwrap_or_default()
    }

    /// Answers every call site still waiting for the record it enters.
    ///
    /// [`Self::link`] is one answer to these, write the byte distance into the
    /// instruction, which is what a caller that keeps the whole image in one
    /// buffer wants. A caller that emits an object instead wants the other
    /// answer: turn each of them into a relocation naming the callee's symbol,
    /// so the linker binds what this machine left open and a record nothing
    /// emitted becomes a reference to a refusal, and never a failure. That
    /// caller has to read the table, and this is what it reads.
    #[inline]
    pub fn pending(&self) -> &[Pending] {
        self.pending.get(..self.pending_len).unwrap_or_default()
    }

    /// Answers where one record is placed.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&Placed> {
        self.placed().iter().find(|placed| placed.record == record)
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn instructions(&self, record: u32) -> Option<&[Entry]> {
        let placed = self.record(record)?;
        let first = placed.map.to_usize();
        self.map()
            .get(first..first.checked_add(placed.map_len.to_usize())?)
    }

    /// Answers one record's code.
    #[inline]
    pub fn body(&self, record: u32) -> Option<&[u8]> {
        let placed = self.record(record)?;
        let first = placed.code.to_usize();
        self.code()
            .get(first..first.checked_add(placed.code_len.to_usize())?)
    }

    /// Writes the distance into every entry that is waiting for a record.
    ///
    /// A body may enter one that had not been emitted when it is written, so
    /// this is what a caller runs once every record it wanted is closed.
    ///
    /// A host operation is refused here rather than bound. Its code is not in
    /// this buffer and no distance inside the buffer reaches it, so a caller
    /// that keeps the image in memory has no answer to give; the answer is a
    /// relocation, and that belongs to whoever writes an object.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_link",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn link(&mut self) -> Result<usize> {
        for index in 0..self.pending_len {
            let Some(pending) = self.pending.get(index).copied() else {
                bail!(NotFound, "the pending table has no entry {index}")
            };
            let Entered::Record(record) = pending.entered else {
                bail!(
                    Unsupported,
                    "a body enters a host operation, which stands outside \
                     this image and is reachable only through a linker"
                )
            };
            let Some(placed) =
                self.placed.get(..self.placed_len).and_then(|placed| {
                    placed.iter().find(|placed| placed.record == record)
                })
            else {
                bail!(NotFound, "a body enters a record nothing is emitted for")
            };
            let target = i64::from(placed.code);
            let Some(entry) = usize::try_from(pending.entry)
                .ok()
                .and_then(|entry| self.assembler.map().get(entry).copied())
            else {
                bail!(NotFound, "a body enters through no written instruction")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(target - after) else {
                bail!(InvalidData, "a body reaches further than a call can")
            };
            self.assembler.resolve(pending.entry, distance)?;
        }
        let linked = self.pending_len;
        self.pending_len = 0;
        Ok(linked)
    }

    /// Marks the assembler's next instructions as belonging to the next
    /// directed step.
    ///
    /// The step ordinal is what a jump or a branch names, so the map has to
    /// record which instructions each one produced; a program counter would
    /// not do, because one directive becomes several instructions here.
    #[inline]
    fn step(&mut self) {
        self.assembler.stepping(self.steps);
        self.steps += 1;
    }

    /// Records that the step just written left one guest register's upper half
    /// zero, where the operand size it was written in says so.
    ///
    /// [`wide`] is this machine's own answer to which of the two operand sizes
    /// a step is spelled in, and the narrow one of this host writes the low
    /// half of its destination and clears the high half. So the fact is read
    /// off the very answer that chose the encoding, and never off a second
    /// list of opcodes beside it: a row that changes size changes both at
    /// once, and there is no place for the two to drift apart.
    ///
    /// What the caller has to hold is that the value the destination is left
    /// holding is the one this answer sized. That is the last written
    /// instruction at most sites, and at the two where it is not it is a
    /// whole-width copy or store of a register this answer had just sized,
    /// which moves all sixty-four bits and so carries the cleared half with
    /// it. A step whose destination is written again afterwards at another
    /// size may not call this.
    ///
    /// Four shapes were held out of this while what they leave above their
    /// answer was a claim about this host that nothing here had measured: an
    /// extremum and a select, which end in a conditional move; a shift whose
    /// count rides in one named register; and a division. They are measured
    /// now, in `tests/upper_half.rs`, which writes each of those instructions
    /// on the processor this machine emits for, into a register whose upper
    /// half is all ones, and reads back what is left. All four clear it, the
    /// conditional move included and whether or not it takes its condition, so
    /// all four call this. A host that answers otherwise fails that test
    /// rather than losing a value in an emitted library.
    ///
    /// The widening multiply is the one of the four this machine has nothing
    /// to fill for: the only one it spells is sixty-four bits wide, so the
    /// answer this would be asked about is a whole register and there is no
    /// upper half above it.
    #[inline]
    fn counted_by_width(&mut self, wide: bool, into: u8) {
        if !wide {
            self.cache.made_narrow(into);
        }
    }

    /// Records that the load just written left one guest register's upper half
    /// zero, where the width it was written in says so.
    ///
    /// The sibling of [`Self::counted_by_width`] at the one other place this
    /// machine writes a register in a size the step names rather than the file
    /// does. A load narrower than the file either widens with zeroes or with
    /// the sign, and [`Width`] carries which: an unsigned load of four bytes
    /// or fewer leaves the upper half zero, and every other load leaves
    /// something this cannot speak for. Both facts come off the same `Width`
    /// the encoder chose the instruction by, so there is no second list to
    /// drift.
    #[inline]
    fn counted_by_load(&mut self, width: Width, into: u8) {
        if width.bytes <= WORD_BYTES / 2 && !width.signed {
            self.cache.made_narrow(into);
        }
    }

    /// Takes the right operand out of the register the answer is about to be
    /// written into.
    ///
    /// Two operands and one answer become two registers on this host, so the
    /// answer is written over the left operand. That is exact until the *right*
    /// operand is held in the register the answer goes to, which is what
    /// happens whenever a step writes into the register it reads on the right,
    /// `r = a + r`, and every address a guest forms by adding an offset into
    /// the register that held the offset. The copy of the left operand would
    /// land on the right one first, and the instruction that followed would
    /// combine the left operand with itself: an address of `base + base` where
    /// the guest asked for `base + offset`, which reaches somewhere it never
    /// named.
    ///
    /// The right operand is therefore moved into the scratch register, which is
    /// reserved and holds nothing a guest named, and the caller combines with
    /// that instead. Where the answer is the left operand as well there is
    /// nothing to protect, all three name one register and combining it with
    /// itself is what the step asked for.
    fn protect(
        &mut self,
        destination: u8,
        first: u8,
        second: u8,
        right: u8,
    ) -> Result<u8> {
        if destination != second || destination == first {
            return Ok(second);
        }
        self.assembler.copy(SCRATCH, second, right)?;
        Ok(SCRATCH)
    }

    /// Writes one call whose callee only a later pass can name, and records
    /// what it enters.
    ///
    /// The two kinds of open call site are written by exactly these bytes and
    /// differ in nothing but what the table says they reach, so the recording
    /// is here and neither caller keeps its own copy of it.
    fn open_call(&mut self, entered: Entered) -> Result<()> {
        let entry = self.assembler.call()?;
        let slot = self.pending.get_mut(self.pending_len).ok_or_else(|| {
            error!(StorageFull, "the pending table holds no further entry")
        })?;
        *slot = Pending { entry, entered };
        self.pending_len += 1;
        Ok(())
    }

    /// Emits a division through the fixed register pair the encoding names.
    ///
    /// The cache is spilled first and never refilled, so this reads both
    /// operands out of the register file and writes its answer straight back
    /// into it. That is the whole reason it can use fixed registers at all:
    /// the accumulator, the register above it and the divisor are all free
    /// once nothing is held, and a spill is what makes them free.
    ///
    /// Neither a zero divisor nor the one signed quotient that has no
    /// representation is guarded. The format says a record traps at both, and
    /// this silicon faults instead; guarding needs a conditional transfer
    /// *inside* one directive, and every transfer this machine spells names a
    /// directed step, and no offset within one. The gap is stated
    /// rather than papered over, because a clamp would answer a number the
    /// guest never asked for.
    fn divide(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        remainder: bool,
        signed: bool,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        if signed {
            self.assembler.widen_accumulator(wide)?;
        } else {
            self.assembler.zero(PAIRED_HIGH_HALF, into)?;
        }
        self.assembler.divide(PAIRED_OPERAND, signed, wide, into)?;
        let answer = if remainder { PAIRED_HIGH_HALF } else { SCRATCH };
        self.assembler.file_store(answer, into)?;
        self.counted_by_width(wide, into);
        Ok(())
    }

    /// Emits one floating step whose two operands and answer are all
    /// floating.
    ///
    /// Nothing is spilled, because nothing needs to be: the floating bank is
    /// a region of the same file the integer cache writes back to, and no
    /// slot of one is a slot of the other, so a floating step and a held
    /// integer register never name the same eight bytes.
    fn floating_binary(
        &mut self,
        tail: u8,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        self.assembler.float_arithmetic(
            tail,
            FLOAT_SCRATCH,
            FLOAT_OPERAND,
            wide,
            into,
        )?;
        self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
        Ok(())
    }

    /// Emits one floating comparison, whose answer is an integer register.
    ///
    /// The equality spellings are three instructions rather than one, because
    /// an unordered comparison sets the zero flag exactly as an equal one
    /// does and only the parity flag tells them apart. The scratch register
    /// holds the parity half; it is outside the held bank, so taking it costs
    /// the cache nothing.
    fn floating_compare(
        &mut self,
        order: Ordering,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        match order {
            Ordering::Ordered(condition) => {
                self.assembler.float_compare(
                    FLOAT_OPERAND,
                    FLOAT_SCRATCH,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(destination, condition, into)?;
            }
            Ordering::Equal => {
                self.assembler.float_compare(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(SCRATCH, Condition::NoParity, into)?;
                self.assembler.set(destination, Condition::Zero, into)?;
                self.assembler.bitwise(
                    0x21,
                    destination,
                    SCRATCH,
                    false,
                    into,
                )?;
            }
            Ordering::NotEqual => {
                self.assembler.float_compare(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(SCRATCH, Condition::Parity, into)?;
                self.assembler.set(destination, Condition::NotZero, into)?;
                self.assembler.bitwise(
                    0x09,
                    destination,
                    SCRATCH,
                    false,
                    into,
                )?;
            }
        }
        Ok(())
    }

    /// Emits the sign-carrying step, which reads two banks of neither.
    ///
    /// Three registers of the floating bank rather than two: the mask is a
    /// number no slot of the file holds, so it is materialised through the
    /// integer scratch register and moved across. There is no constant pool
    /// to reach it from, and building one would be an addressing mode this
    /// machine does not form.
    fn floating_copy_sign(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        let mask = if wide {
            DOUBLE_SIGN_MASK
        } else {
            SINGLE_SIGN_MASK
        };
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        self.assembler.constant(SCRATCH, mask.to_signed(), into)?;
        self.assembler
            .float_from_bits(FLOAT_MASK, SCRATCH, true, into)?;
        self.assembler.float_bits(
            0x54,
            FLOAT_OPERAND,
            FLOAT_MASK,
            wide,
            into,
        )?;
        self.assembler.float_bits(
            0x55,
            FLOAT_MASK,
            FLOAT_SCRATCH,
            wide,
            into,
        )?;
        self.assembler.float_bits(
            0x56,
            FLOAT_MASK,
            FLOAT_OPERAND,
            wide,
            into,
        )?;
        self.assembler.float_file_store(FLOAT_MASK, into, wide)?;
        Ok(())
    }

    /// Emits a move from one floating guest register to another.
    ///
    /// Every other floating step is spelled at a precision, because what the
    /// instruction *computes* differs between the two: a single-precision sum
    /// of two doubles is a different number. A move computes nothing. The
    /// bank keeps one slot of [`WORD_BYTES`] per floating register whatever
    /// precision the value in it was written at, so moving the whole slot
    /// carries a single-precision value and a double-precision one alike, and
    /// the step needs no answer to which of the two it holds.
    ///
    /// This is why the opcode carries no precision to read: `Fmov` is one
    /// spelling for both, and a machine that demanded to know which would be
    /// asking a question the format does not answer because the answer does
    /// not change what it emits. The refusal that stood here asked it, and it
    /// was three hundred and ninety-three of the four hundred and thirty-three
    /// records this machine refused of the guest the LLVM lane emits.
    ///
    /// What lands above a single-precision value in the destination slot is
    /// what sat above the source's, and never what the destination held
    /// before. That is the same rule a narrow floating store follows, which
    /// leaves the half above the value as it is found: the bank's upper half
    /// belongs to no reader at a precision the guest wrote, so neither
    /// spelling can be read apart from the other.
    ///
    /// The integer cache is not spilled and not consulted, for the reason
    /// [`Self::floating_binary`] gives: no slot of the floating bank is a slot
    /// of the integer file, so a held integer register and this move never
    /// name the same eight bytes.
    fn floating_move(&mut self, into: u8, from: u8) -> Result<()> {
        self.step();
        self.assembler.float_file_load(FLOAT_SCRATCH, from, true)?;
        self.assembler.float_file_store(FLOAT_SCRATCH, into, true)?;
        Ok(())
    }

    /// Emits a choice between two floating guest registers.
    ///
    /// A select computes nothing either, for the reason
    /// [`Self::floating_move`] gives about a move: it answers one of two
    /// values it was handed and never a third, so the precision the two were
    /// written at cannot change what it answers. That is why both spellings
    /// arrive here and neither is read for a width, and why the whole slot of
    /// [`WORD_BYTES`] is what travels: choosing a single-precision value
    /// carries whatever sat above it exactly as moving it would.
    ///
    /// This host has no conditional move over the floating bank, which is what
    /// the refusal that stood here said. It does not need one. A choice
    /// between two values is a blend against a mask that is every bit or no
    /// bit, and the three bitwise forms this silicon has over the floating
    /// file spell that blend in three instructions: the taken value against
    /// the mask, the other against its complement, and the two ored together.
    /// [`Self::floating_copy_sign`] already builds a mask the same way.
    ///
    /// The mask is made in the integer file, because that is where the
    /// condition is and where a comparison sets flags. A set answers zero or
    /// one and a negate turns that into no bit or every bit, which is the
    /// mask, at all sixty-four bits whichever spelling asked; the condition
    /// itself is compared at thirty-two, which is the format's rule and the
    /// same one [`Self::emit_select`] reads.
    ///
    /// [`SCRATCH`] is what holds the mask on its way across, and no guest
    /// register is ever held there, so the cache is neither spilled nor
    /// consulted for it. The three floating registers this touches are the
    /// emitter's own and name no slot of either bank.
    fn floating_select(
        &mut self,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.step();
        let (test, _pinned) =
            self.cache.read(condition, 0, &mut self.assembler)?;
        self.assembler.compare_constant(test, 0, false)?;
        self.assembler.set(SCRATCH, Condition::NotZero, into)?;
        self.assembler.rewrite(NEGATE_EXTENSION, SCRATCH, true, into)?;
        self.assembler.float_from_bits(FLOAT_MASK, SCRATCH, true, into)?;
        self.assembler
            .float_file_load(FLOAT_SCRATCH, when_true, true)?;
        self.assembler
            .float_file_load(FLOAT_OPERAND, when_false, true)?;
        self.assembler.float_bits(
            0x54,
            FLOAT_SCRATCH,
            FLOAT_MASK,
            true,
            into,
        )?;
        self.assembler.float_bits(
            0x55,
            FLOAT_MASK,
            FLOAT_OPERAND,
            true,
            into,
        )?;
        self.assembler.float_bits(
            0x56,
            FLOAT_MASK,
            FLOAT_SCRATCH,
            true,
            into,
        )?;
        self.assembler.float_file_store(FLOAT_MASK, into, true)?;
        Ok(())
    }

    /// Emits one floating step with a single operand.
    ///
    /// The three conversions that cross banks read or write the integer cache
    /// and the rest never touch it, which is why the bank each operand names
    /// is decided here per operand rather than once per step.
    fn floating_single(
        &mut self,
        single: Single,
        into: u8,
        from: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        match single {
            Single::Masked(tail, mask) => {
                self.assembler.float_file_load(FLOAT_SCRATCH, from, wide)?;
                self.assembler.constant(SCRATCH, mask.to_signed(), into)?;
                self.assembler
                    .float_from_bits(FLOAT_MASK, SCRATCH, true, into)?;
                self.assembler.float_bits(
                    tail,
                    FLOAT_SCRATCH,
                    FLOAT_MASK,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Arithmetic(tail) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_arithmetic(
                    tail,
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Rounded(mode) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_round(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    mode,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Reprecision => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_reprecision(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
                self.assembler
                    .float_file_store(FLOAT_SCRATCH, into, !wide)?;
            }
            Single::FromInteger(source_wide) => {
                let (source, _) =
                    self.cache.read(from, 0, &mut self.assembler)?;
                self.assembler.float_from_integer(
                    FLOAT_SCRATCH,
                    source,
                    source_wide,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::FromNarrowUnsigned => {
                let (source, _pinned) =
                    self.cache.read(from, 0, &mut self.assembler)?;
                self.assembler.extend(SCRATCH, source, into)?;
                self.assembler.float_from_integer(
                    FLOAT_SCRATCH,
                    SCRATCH,
                    true,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::ToInteger(destination_wide) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.integer_from_float(
                    destination,
                    FLOAT_OPERAND,
                    destination_wide,
                    wide,
                    into,
                )?;
            }
            Single::FromBits => {
                let (source, _) =
                    self.cache.read(from, 0, &mut self.assembler)?;
                self.assembler.float_from_bits(
                    FLOAT_SCRATCH,
                    source,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::ToBits => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.bits_from_float(
                    destination,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
            }
        }
        Ok(())
    }

    /// Emits the high half of a doubled-width product.
    ///
    /// Spilled and fixed-register for the same reason a division is, and it
    /// answers out of the same pair: the low half is dropped in the
    /// accumulator and the half this step names is read back from the
    /// register above it.
    fn multiply_high(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        signed: bool,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler
            .multiply_wide(PAIRED_OPERAND, signed, wide, into)?;
        self.assembler.file_store(PAIRED_HIGH_HALF, into)?;
        Ok(())
    }

    /// Emits a shift or a rotation whose count is a register.
    ///
    /// Spilled for the same reason a division is: the count register the
    /// encoding reads is one of the held ones, so nothing can be held when it
    /// is filled. The count is loaded before the value so that loading the
    /// value cannot land on the register the count is just put in.
    fn shift(
        &mut self,
        extension: u8,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(SHIFT_COUNT, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler.shift(extension, SCRATCH, wide, into)?;
        self.assembler.file_store(SCRATCH, into)?;
        self.counted_by_width(wide, into);
        Ok(())
    }

    /// Copies one register into another at the width an atomic names.
    ///
    /// The whole host register is written every time, so what lands above the
    /// named width is the sign repeated or zero and never whatever the
    /// previous step left there. A guest register holds a whole word, so a
    /// one-byte atomic that stored only one byte of its answer would leave the
    /// seven above it holding the operand this step read.
    ///
    /// The three spellings are one instruction each and the widest is a plain
    /// copy, because a whole-word value has nothing above it to fill.
    fn at_width(
        &mut self,
        destination: u8,
        source: u8,
        bytes: u8,
        signed: bool,
        guest: u8,
    ) -> Result<()> {
        match (bytes, signed) {
            (8, _) => {
                self.assembler.copy(destination, source, guest)?;
            }
            (4, false) => {
                self.assembler.extend(destination, source, guest)?;
            }
            _ => {
                self.assembler.widen(
                    destination,
                    source,
                    bytes,
                    signed,
                    guest,
                )?;
            }
        }
        Ok(())
    }

    /// Combines the value one atomic observed with the operand it carries,
    /// leaving the value to offer in [`ATOMIC_FOLD`].
    ///
    /// The observed value is in [`SCRATCH`] and the operand in
    /// [`ATOMIC_OPERAND`], which is where the loop around this leaves them.
    /// Every combination is written at the whole host width: the bitwise ones
    /// answer per bit, so the bytes above the atomic's own width are combined
    /// too and discarded by the exchange that follows; the ordering ones are
    /// given both operands widened to the whole register first, which is what
    /// makes a one-byte signed minimum compare two one-byte signed values and
    /// not the words they were fetched into.
    fn fold(
        &mut self,
        operation: AtomicOperation,
        bytes: u8,
        into: u8,
    ) -> Result<()> {
        let ordering = match operation {
            AtomicOperation::And | AtomicOperation::Nand => {
                self.assembler.copy(ATOMIC_FOLD, SCRATCH, into)?;
                self.assembler.bitwise(
                    0x21,
                    ATOMIC_FOLD,
                    ATOMIC_OPERAND,
                    true,
                    into,
                )?;
                if matches!(operation, AtomicOperation::Nand) {
                    self.assembler.rewrite(
                        NOT_EXTENSION,
                        ATOMIC_FOLD,
                        true,
                        into,
                    )?;
                }
                return Ok(());
            }
            AtomicOperation::Or => {
                self.assembler.copy(ATOMIC_FOLD, SCRATCH, into)?;
                self.assembler.bitwise(
                    0x09,
                    ATOMIC_FOLD,
                    ATOMIC_OPERAND,
                    true,
                    into,
                )?;
                return Ok(());
            }
            AtomicOperation::Xor => {
                self.assembler.copy(ATOMIC_FOLD, SCRATCH, into)?;
                self.assembler.bitwise(
                    0x31,
                    ATOMIC_FOLD,
                    ATOMIC_OPERAND,
                    true,
                    into,
                )?;
                return Ok(());
            }
            AtomicOperation::SignedMin => Condition::Greater,
            AtomicOperation::SignedMax => Condition::Less,
            AtomicOperation::UnsignedMin => Condition::Above,
            AtomicOperation::UnsignedMax => Condition::Below,
            operation => {
                bail!(Unsupported, "this machine folds no atomic {operation:?}")
            }
        };
        let signed = matches!(
            operation,
            AtomicOperation::SignedMin | AtomicOperation::SignedMax
        );
        self.at_width(ATOMIC_FOLD, SCRATCH, bytes, signed, into)?;
        self.assembler.compare(ATOMIC_FOLD, ATOMIC_OPERAND, true)?;
        self.assembler.conditional_move(
            ATOMIC_FOLD,
            ATOMIC_OPERAND,
            ordering,
            true,
            into,
        )?;
        Ok(())
    }

    /// Repeats a compare-and-swap until it takes, which is how every
    /// operation this silicon has no single instruction for is spelled.
    ///
    /// The value observed stays in [`SCRATCH`] because that is the register
    /// the compare-and-swap both reads its expected value from and writes the
    /// value it found into, so a run that loses the race is already holding
    /// what the next attempt has to be built on and reads nothing again.
    ///
    /// The branch is resolved here and not left to [`NativeMachine::close`],
    /// because it reaches a point inside one directive rather than a directed
    /// step, and the step map names steps.
    fn folded(
        &mut self,
        operation: AtomicOperation,
        base: u8,
        displacement: i32,
        bytes: u8,
        into: u8,
        operand: u8,
    ) -> Result<()> {
        let signed = matches!(
            operation,
            AtomicOperation::SignedMin | AtomicOperation::SignedMax
        );
        self.assembler.file_load(ATOMIC_OPERAND, operand)?;
        if !matches!(
            operation,
            AtomicOperation::And
                | AtomicOperation::Nand
                | AtomicOperation::Or
                | AtomicOperation::Xor
        ) {
            self.at_width(
                ATOMIC_OPERAND,
                ATOMIC_OPERAND,
                bytes,
                signed,
                operand,
            )?;
        }
        self.assembler.memory_load(
            SCRATCH,
            base,
            displacement,
            Width {
                bytes,
                signed: false,
            },
            into,
        )?;
        let again = self.assembler.here();
        self.fold(operation, bytes, into)?;
        self.assembler.indivisible(
            Indivisible::CompareExchange,
            ATOMIC_FOLD,
            base,
            displacement,
            bytes,
            into,
        )?;
        let entry = self.assembler.branch(Condition::NotZero)?;
        let here = self.assembler.here();
        let (Ok(back), Ok(after)) = (i32::try_from(again), i32::try_from(here))
        else {
            bail!(InvalidData, "a body outgrew what one distance names")
        };
        let Some(distance) = back.checked_sub(after) else {
            bail!(InvalidData, "a body outgrew what one distance names")
        };
        self.assembler.resolve(entry, distance)?;
        Ok(())
    }

    /// Places one whole-vector constant in a vector host register.
    ///
    /// Two halves through [`SCRATCH`], because this silicon materialises an
    /// immediate into a general register and nowhere else and a body reaches
    /// no constant pool. The entry each instruction leaves names no guest
    /// register: what these write belongs to the instruction that reads it
    /// next and to no register of the file, which is what
    /// [`crate::encode::Assembler::scratch_constant`] says of the same
    /// situation.
    fn vector_constant(&mut self, vector: u8, value: u128) -> Result<()> {
        let [low, high] = [
            u64::try_from(value & u128::from(u64::MAX)),
            u64::try_from(value >> u64::BITS),
        ];
        let (Ok(low), Ok(high)) = (low, high) else {
            bail!(InvalidData, "a whole vector is not two words")
        };
        self.assembler.scratch_constant(low.to_signed())?;
        self.assembler.vector_from_bits(vector, SCRATCH, 0)?;
        self.assembler.scratch_constant(high.to_signed())?;
        self.assembler.vector_high_from_bits(vector, SCRATCH, 0)?;
        Ok(())
    }

    /// Shifts every byte lane of one vector by a count in the integer file.
    ///
    /// This silicon's narrowest packed shift moves sixteen-bit lanes, so the
    /// eight-bit shift the format names is that shift and a correction. What
    /// the correction is differs by direction, and each is exact at every
    /// count rather than only at the counts below a lane's width.
    ///
    /// A left shift carries the low byte of each pair into the high byte, and
    /// the bits carried across are exactly the ones a byte-lane shift leaves
    /// out, so they are cleared: the mask is the low `count` bits of every
    /// byte and the answer is the shifted vector with that mask *removed*,
    /// which is one `pandn`. The mask is built by shifting a vector of ones
    /// right by [`VECTOR_PACKED_SHIFT_BITS`] less the count, which answers
    /// one less than two to the count, and narrowing that to bytes clamps it
    /// at a whole byte, which is what makes a count of eight or more answer
    /// zero.
    ///
    /// A logical right shift carries the high byte of each pair into the low
    /// byte, so the bits to clear are the high `count` of every byte: the
    /// mask is a vector of ones shifted right by the count plus a lane's
    /// width, which is a byte's worth of ones shifted right by the count, and
    /// the answer is the shifted vector *with* that mask.
    ///
    /// An arithmetic right shift cannot be spelled by masking at all, because
    /// what fills in is the lane's own sign and no one mask carries sixteen
    /// different signs. It is spelled by widening each byte to a word that
    /// holds it twice, shifting those words right by the count plus a lane's
    /// width, and narrowing back with saturation: the high half of each
    /// doubled word is the byte's sign repeated, so the arithmetic shift
    /// fills from it, and a count above what the shift takes fills the whole
    /// lane with that sign, which is what the byte shift means as well.
    ///
    /// The count is read out of the *integer* file, because the registry says
    /// the third slot of these three opcodes is an integer register. Reading
    /// it from the vector bank is the failure that naming banks on the opcode
    /// exists to prevent.
    fn shift_lanes(
        &mut self,
        operation: LaneShift,
        into: u8,
        from: u8,
        count: u8,
    ) -> Result<()> {
        self.assembler.vector_file_load(VECTOR_SCRATCH, from)?;
        self.assembler.file_load(SCRATCH, count)?;
        match operation {
            LaneShift::Left => {
                self.assembler
                    .vector_from_bits(VECTOR_COUNT, SCRATCH, into)?;
                self.assembler.rewrite(
                    NEGATE_EXTENSION,
                    SCRATCH,
                    true,
                    into,
                )?;
                self.assembler.add_constant(
                    SCRATCH,
                    VECTOR_PACKED_SHIFT_BITS,
                    into,
                )?;
                self.assembler
                    .vector_from_bits(VECTOR_MASK, SCRATCH, into)?;
                self.assembler.vector_arithmetic(
                    Packed::ShiftLeftWords,
                    VECTOR_SCRATCH,
                    VECTOR_COUNT,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::CompareEqualBytes,
                    VECTOR_OPERAND,
                    VECTOR_OPERAND,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::ShiftRightWords,
                    VECTOR_OPERAND,
                    VECTOR_MASK,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::PackUnsignedBytes,
                    VECTOR_OPERAND,
                    VECTOR_OPERAND,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::AndNot,
                    VECTOR_OPERAND,
                    VECTOR_SCRATCH,
                    into,
                )?;
                self.assembler.vector_file_store(VECTOR_OPERAND, into)?;
            }
            LaneShift::RightUnsigned => {
                self.assembler
                    .vector_from_bits(VECTOR_COUNT, SCRATCH, into)?;
                self.assembler
                    .add_constant(SCRATCH, VECTOR_LANE_BITS, into)?;
                self.assembler
                    .vector_from_bits(VECTOR_MASK, SCRATCH, into)?;
                self.assembler.vector_arithmetic(
                    Packed::ShiftRightWords,
                    VECTOR_SCRATCH,
                    VECTOR_COUNT,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::CompareEqualBytes,
                    VECTOR_OPERAND,
                    VECTOR_OPERAND,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::ShiftRightWords,
                    VECTOR_OPERAND,
                    VECTOR_MASK,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::PackUnsignedBytes,
                    VECTOR_OPERAND,
                    VECTOR_OPERAND,
                    into,
                )?;
                self.assembler.vector_arithmetic(
                    Packed::And,
                    VECTOR_SCRATCH,
                    VECTOR_OPERAND,
                    into,
                )?;
                self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
            }
            LaneShift::RightSigned => {
                self.assembler
                    .add_constant(SCRATCH, VECTOR_LANE_BITS, into)?;
                self.assembler
                    .vector_from_bits(VECTOR_COUNT, SCRATCH, into)?;
                for (half, interleave) in [
                    (VECTOR_OPERAND, Packed::InterleaveLowBytes),
                    (VECTOR_MASK, Packed::InterleaveHighBytes),
                ] {
                    self.assembler.vector_arithmetic(
                        Packed::CopyWhole,
                        half,
                        VECTOR_SCRATCH,
                        into,
                    )?;
                    self.assembler
                        .vector_arithmetic(interleave, half, half, into)?;
                    self.assembler.vector_arithmetic(
                        Packed::ShiftRightSignedWords,
                        half,
                        VECTOR_COUNT,
                        into,
                    )?;
                }
                self.assembler.vector_arithmetic(
                    Packed::PackSignedBytes,
                    VECTOR_OPERAND,
                    VECTOR_MASK,
                    into,
                )?;
                self.assembler.vector_file_store(VECTOR_OPERAND, into)?;
            }
        }
        Ok(())
    }

    /// Reads an access's direction and width out of its opcode tag.
    ///
    /// Both come from the tag rather than from separate parameters, because the
    /// format carries them together, an eight-bit signed load and an
    /// eight-bit unsigned one are the same width and not the same instruction.
    /// Returning the direction lets the caller catch a store tag arriving on
    /// the load directive, which would otherwise emit a read where a write is
    /// meant.
    #[inline]
    fn width_of(&self, operation: u32) -> Result<(Direction, Width, Bank)> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(answer) = tag.and_then(access) else {
            bail!(Unsupported, "this machine spells no such access")
        };
        Ok(answer)
    }

    /// Writes the callee-saved bank `saved` names into the frame, or reads it
    /// back out.
    ///
    /// The slots descend from the frame pointer, eight bytes apart, in bit
    /// order, the layout the legacy lowering's `push_frame_save` uses, so a
    /// body compiled here and one compiled there agree about where a preserved
    /// register lives. `storing` picks the direction; the offsets are computed
    /// identically either way, which is what makes an open and the close that
    /// answers it read the same slots.
    ///
    /// The frame register holds a guest address, so every slot is a guest
    /// address too and the store lands in the guest's own linear memory.
    fn preserve(&mut self, saved: u32, storing: bool) -> Result<()> {
        if saved == SAVES_NOTHING {
            return Ok(());
        }
        let mut slot = 0_i32;
        for bit in 0..SAVED_BANK_WIDTH {
            if saved & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = slot.checked_sub(POINTER_BYTES) else {
                bail!(InvalidData, "a frame saves more than it can hold")
            };
            slot = next;
            let register = SAVED_BANK_FIRST + bit;
            let width = Width {
                bytes: WORD_BYTES,
                signed: false,
            };
            if storing {
                let (value, _) =
                    self.cache.read(register, 0, &mut self.assembler)?;
                self.assembler
                    .memory_store(value, FRAME, slot, width, register)?;
            } else {
                let held =
                    self.cache.write(register, 0, &mut self.assembler)?;
                self.assembler
                    .memory_load(held, FRAME, slot, width, register)?;
            }
        }
        Ok(())
    }

    /// Writes the promoted cell back into the guest's memory and leaves the
    /// host register standing for it.
    ///
    /// Called wherever something other than this body may read the cell: an
    /// entry into another record, an entry into a host operation, a return
    /// and a trap. What it is *not* called at is a landing or a branch, which
    /// is the whole of what makes a loop carry the cell in a register.
    ///
    /// A clean cell writes nothing, so a body whose cell is only read pays
    /// nothing at any of those points, and neither does one that reached one
    /// of them twice.
    fn settle(&mut self) -> Result<()> {
        let Some(standing) = self.holding.filter(|standing| standing.dirty)
        else {
            return Ok(());
        };
        self.assembler.memory_store(
            standing.host,
            FRAME,
            standing.slot,
            standing.width,
            standing.base,
        )?;
        self.holding = Some(Standing {
            dirty: false,
            ..standing
        });
        Ok(())
    }

    /// Writes the resident bank back, and the promoted cell with it.
    ///
    /// The two answer the same question at the same points, so they are asked
    /// together: a call, a computed call, a host operation, an indivisible
    /// access, a return and a trap are where somebody else reads what this
    /// record is holding, and where a held value has to be where that
    /// somebody looks.
    #[inline]
    fn surrender(&mut self) -> Result<()> {
        self.settle()?;
        self.cache.hand_over(&mut self.assembler)
    }

    /// Reads the promoted cell back into the host register standing for it.
    ///
    /// Called after every entry, because the register comes out of the held
    /// bank and this host's convention gives every one of those to the
    /// callee. The walk that named the cell showed no access to it is
    /// reachable from an entry, so what this recovers is read by nothing;
    /// what it stops is the *next* write-back storing whatever the callee
    /// left in the register over a cell that still holds a value.
    fn revive(&mut self) -> Result<()> {
        let Some(standing) = self.holding else {
            return Ok(());
        };
        self.assembler.memory_load(
            standing.host,
            FRAME,
            standing.slot,
            standing.width,
            standing.base,
        )?;
        self.holding = Some(Standing {
            dirty: false,
            ..standing
        });
        Ok(())
    }

    /// Reads the resident bank back, and the promoted cell with it.
    ///
    /// The pair to [`Self::surrender`], at the handovers control comes back
    /// from. Every host register the bank stands in is caller-saved, so a
    /// callee may have left anything at all in it, and the file is where the
    /// value actually is.
    #[inline]
    fn recover(&mut self) -> Result<()> {
        self.cache.take_back(&mut self.assembler)?;
        self.revive()
    }

    /// Answers whether this machine has an instruction for one opcode.
    ///
    /// Read by [`Machine::select`] so the coverage question is asked in one
    /// place. It answers about the *opcode* only: whether a particular
    /// operand fits the encoding is a `finish` question, because that is
    /// where the encoding happens.
    fn spells(&self, opcode: Opcode) -> bool {
        if access(opcode).is_some() || comparison(opcode).is_some() {
            return true;
        }
        matches!(
            opcode,
            Opcode::Nop
                | Opcode::Ret
                | Opcode::Trap
                | Opcode::Jump
                | Opcode::Xmov
                | Opcode::Zext32
                | Opcode::XmovFp
                | Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
                | Opcode::CallIndirect
                | Opcode::CallIndirectHost
                | Opcode::PushFrame
                | Opcode::PopFrame
                | Opcode::PushFrameSave
                | Opcode::PopFrameRestore
                | Opcode::StackAlloc32
                | Opcode::StackFree32
                | Opcode::Xzero
                | Opcode::Xone
                | Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64
                | Opcode::Xadd32
                | Opcode::Xadd64
                | Opcode::Xsub32
                | Opcode::Xsub64
                | Opcode::XBand32
                | Opcode::XBand64
                | Opcode::XBor32
                | Opcode::XBor64
                | Opcode::XBxor32
                | Opcode::XBxor64
                | Opcode::Xadd32U8
                | Opcode::Xadd32U32
                | Opcode::Xadd64U8
                | Opcode::Xadd64U32
                | Opcode::Xsub32U8
                | Opcode::Xsub32U32
                | Opcode::Xsub64U8
                | Opcode::Xsub64U32
                | Opcode::Xband32S8
                | Opcode::Xband32S32
                | Opcode::Xband64S8
                | Opcode::Xband64S32
                | Opcode::Xbor32S8
                | Opcode::Xbor32S32
                | Opcode::Xbor64S8
                | Opcode::Xbor64S32
                | Opcode::Xbxor32S8
                | Opcode::Xbxor32S32
                | Opcode::Xbxor64S8
                | Opcode::Xbxor64S32
        )
    }

    /// Ends a body: spill, set the status, unwind any frame, return.
    ///
    /// The order is forced. Spilling after the epilogue would write through a
    /// frame pointer the epilogue takes down, and setting the status before
    /// the spill would let a spill store clobber the status register.
    ///
    /// The epilogue is emitted for every body that ever pushed, and not for
    /// the ones whose guest frame happens to stand at this point. Whether a
    /// body pushed is a fact about the body; whether its guest frame stands is
    /// a fact about the path, and a body with two exits has two paths.
    /// Deciding the pop by the second answered a body whose `PopFrame` sat on
    /// one exit and whose other exit returned with the pushed register still
    /// on the stack, so that `ret` took the saved register for its return
    /// address and left for wherever the caller is holding.
    fn leave(&mut self, status: u32) -> Result<()> {
        self.surrender()?;
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.status(status)?;
        if self.frame {
            self.assembler.epilogue()?;
        }
        let saved = self::saving(self.width);
        for host in saved.iter().rev() {
            self.assembler.restore(*host)?;
        }
        self.assembler.ret()?;
        Ok(())
    }

    /// Reads the status the entry just written answered, and leaves the body
    /// carrying it where it is anything but the status of a body that ran to
    /// its end.
    ///
    /// Every entry answers a status in the accumulator and every call site
    /// used to drop it. That is one silence and it hid three different
    /// failures: a host operation the process serves no symbol for, a
    /// computed call whose counter no body is emitted for, and an entry into
    /// a record this machine refused to spell. All three answered the trapped
    /// status, all three were dropped, and the guest carried on reading the
    /// answer register the call before them had left behind. What it cost was
    /// not a wrong number but a run that never ended: a guest that asked to
    /// sleep waited on an eDMA identity it had read out of a previous call,
    /// and the host span in its poll loop with an empty queue until something
    /// killed it.
    ///
    /// The status becomes this body's own status, so it reaches the host the
    /// way any other trap does — through the entry point, which reads the
    /// status a role answered and turns anything but the returned one into
    /// `GuestPoll::Trap`. A refusal is therefore a value the host can name,
    /// and not a fault and not a silence.
    ///
    /// The comparison is narrow because a status is a `u32` and the entry
    /// answers it in the low half. The branch is resolved here and not aimed
    /// at a directed step, because what it reaches is inside one step and no
    /// step ordinal names it; `close` leaves a transfer that already carries
    /// a distance alone, which is what makes writing one here legal.
    ///
    /// Nothing is spilled before the exit. Every caller of this spilled the
    /// cache before writing the entry and nothing may be held across one, so
    /// the file is already current on both edges and [`Self::leave`]'s own
    /// spill writes nothing.
    fn answered(&mut self) -> Result<()> {
        let Ok(returned) = i32::try_from(self.options.status_returned) else {
            bail!(InvalidInput, "a returned status no comparison names")
        };
        self.assembler.compare_constant(SCRATCH, returned, false)?;
        let entry = self.assembler.branch(Condition::Zero)?;
        let resumed = self.assembler.here();
        self.leave(self.options.status_trapped)?;
        let landing = self.assembler.here();
        let Ok(distance) = i64::from(landing)
            .checked_sub(i64::from(resumed))
            .ok_or(())
            .and_then(|distance| i32::try_from(distance).map_err(|_| ()))
        else {
            bail!(InvalidData, "a refusal further than a branch reaches")
        };
        self.assembler.resolve(entry, distance)
    }
}

impl<const REGISTERS: usize> Environment for NativeMachine<'_, REGISTERS> {
    /// Answers what the caller declared when the machine is built.
    ///
    /// Not derived from the host, because this machine emits for a host that
    /// may not be the one it is running on; the declaration is the caller's
    /// statement about the target and this code has no better source.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// The memory the caller lent. Present because the trait names one state
    /// and one emission half; an emitting machine still holds the guest's
    /// memory so that a caller can prepare it before running the code.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// The guest register file the emitted code loads from and spills to. It is
    /// real state, not a placeholder: the cache above holds values in host
    /// registers only within a step run, and the file is where they live
    /// between.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run, but only after checking the record is emitted.
    ///
    /// The lookup happens first so that the two failures are distinguishable: a
    /// record that is never emitted is `NotFound`, while one that is is
    /// `Unsupported`. This machine writes machine code and hands it back;
    /// jumping into it needs a mapping this machine does not own.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if self.record(record).is_none() {
            bail!(NotFound, "nothing is emitted for that record")
        }
        bail!(
            Unsupported,
            "this machine emits a body; running one is the caller's to do \
             with the code it is given"
        )
    }

    /// Refuses. The emitted code reaches the host through the dispatch slot the
    /// options name, so a host call is a store and an indirect call in the
    /// body, not something this machine performs on the guest's behalf.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "a host call is reached through the file, not through this"
        )
    }
}

impl<const REGISTERS: usize> Emitter for NativeMachine<'_, REGISTERS> {
    /// One selected step of this host's instruction set.
    ///
    /// [`Selected`] and not `()`, because [`Machine::select`] answers real
    /// operations now. It carries the operation and its operands and nothing
    /// positional: a selection says what to emit, and `finish` says where.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects one step, naming the operation and its operands.
    ///
    /// `&self` and pure: nothing here reads or writes the register cache, so
    /// two identical steps select identically wherever they sit. What a
    /// branch reaches is carried as the step index it named, because the byte
    /// distance is not knowable until every instruction before it is encoded.
    ///
    /// The step is refused here only when this machine has no instruction for
    /// its opcode at all. An operand this machine cannot spell (a displacement
    /// too wide, a constant too wide to fold) is a `finish` refusal, because
    /// whether it fits is a fact about the encoding alone.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        let Some(slot) = into.first_mut() else {
            bail!(InvalidInput, "a step is lent no room to be selected into")
        };
        let operation = u32::from(step.opcode.tag());
        if !self.spells(step.opcode) {
            bail!(
                Unsupported,
                "this machine spells no instruction for {operation}"
            )
        }
        let mut registers = [0_u8; SELECTED_REGISTERS];
        for (slot, named) in registers.iter_mut().zip(step.registers) {
            *slot = named.number();
        }
        *slot = Selected {
            operation,
            registers,
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: step.target,
            pc: step.pc,
            offset: 0,
            length: 0,
        };
        Ok(1)
    }

    /// Begins a body, recording where its code and map start.
    ///
    /// The cache is rebuilt rather than merely spilled: nothing can be held
    /// across a record boundary, and a fresh cache makes that structural
    /// instead of depending on the previous body having ended cleanly.
    /// `held` is carried over because it is the machine's width, not the
    /// body's.
    ///
    /// Refusing a nested open keeps the start marks single-valued; without it a
    /// close would report a length spanning two bodies.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one stands open")
        }
        self.open =
            Some((record, self.assembler.here(), self.assembler.entries()));
        let asked = self.pressure.take();
        let wanted = match asked.map(|peak| peak.to_usize()) {
            Some(peak) => peak.max(HELD_VOLATILE.len()).min(self.held),
            None => self.held,
        };
        self.width = self::saveable(Cache::new(wanted).held);
        self.at_cell = false;
        self.cache = Cache::new(self.width);
        self.cell = None;
        self.chained = true;
        self.frame = false;
        self.holding = None;
        self.joined = true;
        self.standing = false;
        self.steps = 0;
        let saved = self::saving(self.width);
        self.assembler.stepping(self.steps);
        for host in saved {
            self.assembler.save(*host)?;
        }
        Ok(())
    }

    /// Takes the cell a walk showed this body is the only reader of.
    ///
    /// Narrowing the cache is what reserves the register, and it happens here
    /// rather than where the cell is first read because a cache that narrowed
    /// mid-body would drop whatever the slot it gave up was holding. `open`
    /// rebuilds the cache at this machine's own width, so the narrowing lasts
    /// exactly one record however many bodies follow.
    ///
    /// A machine with no register to spare promotes nothing: below the floor
    /// the cache cannot spell a three-operand step, and one taken from a
    /// cache already at it would leave a body unspellable to save a load.
    ///
    /// A cell that lands in the frame's preserved bank is refused here rather
    /// than at the opening, because the refusal has to happen before the cache
    /// narrows: a body that gave up a register and then promoted nothing would
    /// pay the whole price of a promotion for none of it.
    #[inline]
    fn promote(&mut self, cell: Option<Promoted>) {
        let wanted = cell.filter(|cell| {
            self.options.promote_frame_cell
                && self.width > FLOOR
                && matches!(cell.bytes, 4 | 8)
                && self::clears_bank(cell)
        });
        self.cell = wanted;
        if let Some(narrower) = wanted.and(self.width.checked_sub(1)) {
            self.cache = Cache::new(narrower);
        }
    }

    /// Takes the guest registers a walk offers this record to hold throughout.
    ///
    /// The reads are emitted here and not at the first use of each register,
    /// because a landing reached before the read would be a point where the
    /// slot holds nothing and everything below believes it holds a value.
    /// Nothing of this record is written yet, so here *is* the record's
    /// beginning.
    ///
    /// A machine with no register to spare takes nothing, which the cache
    /// answers for itself: the bank is bounded by what is left above the
    /// floor a three-operand step needs.
    #[inline]
    fn resident(&mut self, registers: u32) -> Result<()> {
        if !self.options.resident_bank {
            return Ok(());
        }
        self.assembler.stepping(self.steps);
        self.cache.install(registers, &mut self.assembler)
    }

    /// Takes the walk's answer about the step directed next.
    ///
    /// The pair a machine sees, a base register and a displacement, names the
    /// cell at one point of a record and something else at another, because
    /// the guest re-forms the address of its own local into whichever
    /// register was free. So the pair alone cannot decide, and this is the
    /// half of the decision the walk carries down.
    #[inline]
    fn at_cell(&mut self, reaches: bool) {
        self.at_cell = reaches;
    }

    /// Takes the walk's answer about what waits on the step directed next.
    ///
    /// Read by [`Self::emit_binary`] alone, where an addition whose
    /// destination is not its left operand can be spelled either as a copy and
    /// a two-operand sum or as one three-operand one. The second is one
    /// instruction where the first is two and is longer in latency, so it goes
    /// where nothing waits a turn of a loop for the answer, and the first goes
    /// where a turn does.
    #[inline]
    fn chained(&mut self, carried: bool) {
        self.chained = carried;
    }

    /// Takes the walk's answer about which step is directed next.
    ///
    /// Nothing this machine emits reads it. It is kept so that a refusal out
    /// of any `emit` below leaves the site behind it, because the value a
    /// refusal hands back names a category and no place.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        self.at_pc = Some(pc);
    }

    /// Closes the record and writes every distance still unwritten inside it.
    ///
    /// A transfer names a directed step, and the map says which instruction
    /// each step begins at, so nothing outside this record is needed to
    /// resolve one.
    ///
    /// A transfer that already carries a distance is left alone. One directive
    /// may write a loop of its own (an atomic this silicon has no single
    /// instruction for repeats a compare-and-swap until it takes), and what
    /// that branch reaches is a point *inside* one step rather than the head
    /// of another. The map names steps, so re-resolving it here would send it
    /// to the beginning of the step it already sits in.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some((record, code, map)) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in map..self.assembler.entries() {
            let Some(entry) =
                self.assembler.map().get(index.to_usize()).copied()
            else {
                bail!(NotFound, "a record ends past what is written")
            };
            if !matches!(entry.kind, Kind::Branch | Kind::Jump) {
                continue;
            }
            if entry.transfer.and_then(Transfer::distance).is_some() {
                continue;
            }
            let Some(wanted) = entry.transfer.and_then(Transfer::aim) else {
                bail!(InvalidData, "a transfer that names no step")
            };
            let Some(offset) = self.assembler.step_at(map, wanted) else {
                bail!(InvalidData, "a transfer names a step nothing emitted")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(i64::from(offset) - after) else {
                bail!(InvalidData, "a body reaches further than a branch can")
            };
            self.assembler.resolve(index, distance)?;
        }
        let (Some(code_len), Some(map_len)) = (
            self.assembler.here().checked_sub(code),
            self.assembler.entries().checked_sub(map),
        ) else {
            bail!(InvalidData, "a record ended before it began")
        };
        let slot = self.placed.get_mut(self.placed_len).ok_or_else(|| {
            error!(StorageFull, "the record table holds no further body")
        })?;
        *slot = Placed {
            record,
            code,
            code_len,
            map,
            map_len,
            steps: self.steps,
            frame: self.frame,
        };
        self.placed_len += 1;
        Ok(code_len.to_usize())
    }

    /// Materialises a constant into whatever host register the guest one is
    /// held in.
    ///
    /// Nothing is pinned, because the constant has no operand to protect, the
    /// destination is the only register involved.
    ///
    /// Which file the constant lands in is the registry's answer and not the
    /// value's: a float constant is a bit pattern like any other, and only
    /// the opcode says the register it names belongs to the floating bank. It
    /// travels through the scratch register because this silicon materialises
    /// an immediate into a general register and nowhere else, so a float
    /// constant is placed there and moved across.
    #[inline]
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        self.step();
        let narrow = u64::try_from(value).map_err(|_| {
            error!(Unsupported, "this machine holds no constant that wide")
        })?;
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let floating = tag.is_some_and(|opcode| {
            matches!(opcode.banks().slots().first(), Some(Some(Bank::Float)))
        });
        if floating {
            let wide = tag.is_some_and(|opcode| self::wide(opcode));
            self.assembler.scratch_constant(narrow.to_signed())?;
            self.assembler.float_from_bits(
                FLOAT_SCRATCH,
                SCRATCH,
                wide,
                register,
            )?;
            self.assembler
                .float_file_store(FLOAT_SCRATCH, register, wide)?;
            return Ok(());
        }
        let host = self.cache.write(register, 0, &mut self.assembler)?;
        self.assembler
            .constant(host, narrow.to_signed(), register)?;
        Ok(())
    }

    /// Copies one guest register to another, and emits nothing when one host
    /// register holds both.
    ///
    /// The source's pin is passed into the destination's allocation, so the
    /// copy cannot evict the very value it is about to read.
    fn emit_move(&mut self, _operation: u32, into: u8, from: u8) -> Result<()> {
        self.step();
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        Ok(())
    }

    /// Multiplies two registers and adds a third, all into one register.
    ///
    /// The product is formed in the scratch register and not in the
    /// destination. That is the whole reason this is one directive rather
    /// than the pair a walk hands over for a step that writes some other
    /// register: where the destination is the addend, forming the product
    /// there would destroy the value about to be added to it. The scratch
    /// register sits outside [`HELD`], so it holds nothing a guest named and
    /// taking it evicts nothing.
    ///
    /// All three operands are read before the destination is allocated, and
    /// each read pins what the one before it took, so the allocation cannot
    /// spill a value this step is about to use.
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        self.step();
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let (second, held) =
            self.cache.read(right, pinned, &mut self.assembler)?;
        let (carried, others) =
            self.cache
                .read(addend, pinned | held, &mut self.assembler)?;
        self.assembler.copy(SCRATCH, first, into)?;
        self.assembler.multiply(SCRATCH, second, wide, into)?;
        let destination = self.cache.write(
            into,
            pinned | held | others,
            &mut self.assembler,
        )?;
        if destination != carried {
            self.assembler.copy(destination, carried, into)?;
        }
        self.assembler.add(destination, SCRATCH, wide, into)?;
        Ok(())
    }

    /// Chooses one of two registers with a conditional move.
    ///
    /// The condition is compared at thirty-two bits at both widths. That is
    /// the format's rule and not this host's: a condition whose only set bits
    /// sit above bit thirty-one is false.
    ///
    /// The comparison is written before the destination is allocated, because
    /// allocating one emits at most a copy or a write-back and neither
    /// disturbs the flags, while a destination allocated first can be the very
    /// host register the condition is held in.
    ///
    /// Where the destination holds the value taken when the condition
    /// holds, the choice is spelled the other way around, and the value taken
    /// when it does not is moved in on zero. Copying over the destination
    /// first destroys the operand the move is about to read.
    ///
    /// Nothing of the half above a narrow answer survives: the encoding clears
    /// the top thirty-two bits of a thirty-two bit conditional move's
    /// destination whether the move is taken or not, so both paths leave the
    /// low half alone in the file.
    ///
    /// Only a select whose every named slot is the integer file is spelled
    /// here. The floating pair reads and writes the floating bank, which this
    /// host has no conditional move over; it is answered by
    /// [`Self::floating_select`] instead, which blends against a mask rather
    /// than moving conditionally, and not by this body through the wrong file.
    /// Any other bank is still refused by name.
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        if matches!(opcode, Opcode::FSelect32 | Opcode::FSelect64) {
            return self
                .floating_select(into, condition, when_true, when_false);
        }
        if opcode
            .banks()
            .slots()
            .iter()
            .flatten()
            .any(|bank| !matches!(bank, Bank::Integer))
        {
            bail!(
                Unsupported,
                "this machine moves nothing conditionally outside the integer \
                 file, and {} names another one",
                opcode.tag()
            )
        }
        let wide = self::wide(opcode);
        self.step();
        let (test, pinned) =
            self.cache.read(condition, 0, &mut self.assembler)?;
        let (taken, held) =
            self.cache.read(when_true, pinned, &mut self.assembler)?;
        let (fallen, others) =
            self.cache
                .read(when_false, pinned | held, &mut self.assembler)?;
        self.assembler.compare_constant(test, 0, false)?;
        let destination = self.cache.write(
            into,
            pinned | held | others,
            &mut self.assembler,
        )?;
        if destination == taken {
            self.assembler.conditional_move(
                destination,
                fallen,
                Condition::Zero,
                wide,
                into,
            )?;
            self.counted_by_width(wide, into);
            return Ok(());
        }
        if destination != fallen {
            self.assembler.copy(destination, fallen, into)?;
        }
        self.assembler.conditional_move(
            destination,
            taken,
            Condition::NotZero,
            wide,
            into,
        )?;
        self.counted_by_width(wide, into);
        Ok(())
    }

    /// Emits an arithmetic, logical, or comparison step.
    ///
    /// Both operands are read before the destination is allocated, and each
    /// read pins what the previous one took, so a three-register step
    /// cannot lose an operand to its own destination. That accumulation of
    /// pins is what `FLOOR` is sized for.
    ///
    /// Comparison opcodes take a different shape from arithmetic ones (a
    /// compare and a conditional set rather than one instruction), so the
    /// opcode is classified here rather than passed through to the assembler.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        if let Some((remainder, signed)) = division(opcode) {
            return self.divide(into, left, right, remainder, signed, wide);
        }
        if let Some(signed) = high_multiply(opcode) {
            return self.multiply_high(into, left, right, signed, wide);
        }
        if let Some((tail, precision)) = floating_arithmetic(opcode) {
            return self.floating_binary(tail, into, left, right, precision);
        }
        if let Some((order, precision)) = floating_comparison(opcode) {
            return self.floating_compare(order, into, left, right, precision);
        }
        if matches!(opcode, Opcode::FCopySign32 | Opcode::FCopySign64) {
            let precision = matches!(opcode, Opcode::FCopySign64);
            return self.floating_copy_sign(into, left, right, precision);
        }
        if matches!(
            opcode,
            Opcode::Fminimum32
                | Opcode::Fminimum64
                | Opcode::Fmaximum32
                | Opcode::Fmaximum64
        ) {
            bail!(
                Unsupported,
                "this host's smallest and largest answer a different value \
                 than the format does when an operand is not a number or the \
                 two are zeroes of opposite sign, and correcting either needs \
                 a transfer inside one directive, which every transfer this \
                 machine spells names a directed step instead of"
            )
        }
        if let Some(extension) = variable_shift(opcode) {
            return self.shift(extension, into, left, right, wide);
        }
        self.step();
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let (second, held) =
            self.cache.read(right, pinned, &mut self.assembler)?;
        let compare = match opcode {
            Opcode::Xult64 | Opcode::Xult32 => Some(Condition::Below),
            Opcode::Xulteq64 | Opcode::Xulteq32 => {
                Some(Condition::BelowOrEqual)
            }
            Opcode::Xslt64 | Opcode::Xslt32 => Some(Condition::Less),
            Opcode::Xslteq64 | Opcode::Xslteq32 => Some(Condition::LessOrEqual),
            Opcode::Xeq64 | Opcode::Xeq32 => Some(Condition::Zero),
            Opcode::Xneq64 | Opcode::Xneq32 => Some(Condition::NotZero),
            _ => None,
        };
        if let Some(condition) = compare {
            self.assembler.compare(first, second, wide)?;
            let destination =
                self.cache.write(into, pinned | held, &mut self.assembler)?;
            self.assembler.set(destination, condition, into)?;
            self.cache.made_narrow(into);
            return Ok(());
        }
        let destination =
            self.cache.write(into, pinned | held, &mut self.assembler)?;
        if matches!(opcode, Opcode::Xadd64 | Opcode::Xadd32)
            && destination != first
            && self.options.indexed_add
            && !self.chained
        {
            self.assembler
                .add_indexed(destination, first, second, wide, into)?;
            self.counted_by_width(wide, into);
            return Ok(());
        }
        let second = self.protect(destination, first, second, right)?;
        if destination != first {
            self.assembler.copy(destination, first, into)?;
        }
        if let Some(condition) = extremum(opcode) {
            self.assembler.compare(destination, second, wide)?;
            self.assembler.conditional_move(
                destination,
                second,
                condition,
                wide,
                into,
            )?;
            self.counted_by_width(wide, into);
            return Ok(());
        }
        match opcode {
            Opcode::Xadd64 | Opcode::Xadd32 => {
                self.assembler.add(destination, second, wide, into)?;
            }
            Opcode::Xsub64 | Opcode::Xsub32 => {
                self.assembler.subtract(destination, second, wide, into)?;
            }
            Opcode::XBand64 | Opcode::XBand32 => {
                self.assembler.bitwise(
                    0x21,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XBor64 | Opcode::XBor32 => {
                self.assembler.bitwise(
                    0x09,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XBxor64 | Opcode::XBxor32 => {
                self.assembler.bitwise(
                    0x31,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XMul64 | Opcode::XMul32 => {
                self.assembler.multiply(destination, second, wide, into)?;
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        self.counted_by_width(wide, into);
        Ok(())
    }

    /// Folds the immediate, because this machine spells one in the step.
    ///
    /// Every one of these forms is one instruction here with the constant in
    /// its own field, which is why this machine's capabilities answer that it
    /// folds. A constant wider than that field still folds: it goes into the
    /// scratch register first, which is reserved and holds nothing a guest
    /// named, so it costs an instruction and never a refusal.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        let shift = match opcode {
            Opcode::Xshl32U6 | Opcode::Xshl64U6 => Some(SHIFT_LEFT_EXTENSION),
            Opcode::Xshr32UU6 | Opcode::Xshr64UU6 => {
                Some(SHIFT_RIGHT_LOGICAL_EXTENSION)
            }
            Opcode::Xshr32SU6 | Opcode::Xshr64SU6 => {
                Some(SHIFT_RIGHT_ARITHMETIC_EXTENSION)
            }
            _ => None,
        };
        if let Some(extension) = shift {
            self.step();
            let Ok(amount) = u8::try_from(immediate) else {
                bail!(InvalidData, "a shift names a count no byte holds")
            };
            let (source, pinned) =
                self.cache.read(left, 0, &mut self.assembler)?;
            let destination =
                self.cache.write(into, pinned, &mut self.assembler)?;
            if destination != source {
                self.assembler.copy(destination, source, into)?;
            }
            self.assembler.shift_constant(
                extension,
                destination,
                amount,
                wide,
                into,
            )?;
            self.counted_by_width(wide, into);
            return Ok(());
        }
        if matches!(
            opcode,
            Opcode::Xmul32S8
                | Opcode::Xmul32S32
                | Opcode::Xmul64S8
                | Opcode::Xmul64S32
        ) {
            self.step();
            let Ok(value) = i32::try_from(immediate) else {
                bail!(InvalidData, "a multiply names a wider constant")
            };
            let (source, pinned) =
                self.cache.read(left, 0, &mut self.assembler)?;
            let destination =
                self.cache.write(into, pinned, &mut self.assembler)?;
            self.assembler.multiply_constant(
                destination,
                source,
                value,
                wide,
                into,
            )?;
            self.counted_by_width(wide, into);
            return Ok(());
        }
        let extension = match opcode {
            Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32 => ADD_EXTENSION,
            Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32 => SUBTRACT_EXTENSION,
            Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xband64S8
            | Opcode::Xband64S32 => AND_EXTENSION,
            Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32 => OR_EXTENSION,
            Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32 => XOR_EXTENSION,
            _ => bail!(Unsupported, "this machine spells no such step"),
        };
        self.step();
        let (source, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        match i32::try_from(immediate) {
            Ok(value) => {
                self.assembler.combine_constant(
                    extension,
                    destination,
                    value,
                    wide,
                    into,
                )?;
            }
            Err(_) => {
                self.assembler.constant(SCRATCH, immediate, into)?;
                let opcode = match extension {
                    ADD_EXTENSION => 0x01,
                    OR_EXTENSION => 0x09,
                    AND_EXTENSION => 0x21,
                    SUBTRACT_EXTENSION => 0x29,
                    _ => 0x31,
                };
                self.assembler.bitwise(
                    opcode,
                    destination,
                    SCRATCH,
                    wide,
                    into,
                )?;
            }
        }
        self.counted_by_width(wide, into);
        Ok(())
    }

    /// Emits a load, refusing a store tag that arrived on this directive.
    ///
    /// The direction check is not redundant with the backend: the tag is a
    /// `u32` from the format and nothing in the type system stops a store
    /// tag reaching here. Emitting the wrong direction would produce a body
    /// that reads where it should write, which no later check would catch.
    ///
    /// A displacement wider than `i32` is refused rather than materialised into
    /// a register, because materialising would need a scratch register this
    /// step has not reserved.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (direction, width, bank) = self.width_of(operation)?;
        if !matches!(direction, Direction::Read) {
            bail!(InvalidInput, "a store arrived where a load is directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        if let Some(standing) = self
            .holding
            .filter(|standing| self.at_cell && standing.names(base, offset))
        {
            let destination = self.cache.write(into, 0, &mut self.assembler)?;
            self.assembler.copy(destination, standing.host, into)?;
            return Ok(());
        }
        if matches!(bank, Bank::Float | Bank::Vector) {
            let (address, _) = self.cache.read(base, 0, &mut self.assembler)?;
            if matches!(bank, Bank::Vector) {
                self.assembler.vector_memory_load(
                    VECTOR_SCRATCH,
                    address,
                    displacement,
                    into,
                )?;
                self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
                return Ok(());
            }
            self.assembler.float_memory_load(
                FLOAT_SCRATCH,
                address,
                displacement,
                width.bytes == WORD_BYTES,
                into,
            )?;
            self.assembler.float_file_store(
                FLOAT_SCRATCH,
                into,
                width.bytes == WORD_BYTES,
            )?;
            return Ok(());
        }
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        self.assembler.memory_load(
            destination,
            address,
            displacement,
            width,
            into,
        )?;
        self.counted_by_load(width, into);
        Ok(())
    }

    /// Emits a store, refusing a load tag for the same reason the load refuses
    /// a store tag.
    ///
    /// The value is read after the address so that the address's pin protects
    /// it, and no destination is allocated at all, a store writes memory, not a
    /// register.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (direction, width, bank) = self.width_of(operation)?;
        if matches!(direction, Direction::Read) {
            bail!(InvalidInput, "a load arrived where a store is directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        if let Some(standing) = self
            .holding
            .filter(|standing| self.at_cell && standing.names(base, offset))
        {
            let (value, _) = self.cache.read(from, 0, &mut self.assembler)?;
            match standing.width.bytes == WORD_BYTES {
                true => self.assembler.copy(standing.host, value, from)?,
                false => self.assembler.extend(standing.host, value, from)?,
            };
            self.holding = Some(Standing {
                dirty: true,
                ..standing
            });
            return Ok(());
        }
        if matches!(bank, Bank::Float | Bank::Vector) {
            let (address, _) = self.cache.read(base, 0, &mut self.assembler)?;
            if matches!(bank, Bank::Vector) {
                self.assembler.vector_file_load(VECTOR_SCRATCH, from)?;
                self.assembler.vector_memory_store(
                    VECTOR_SCRATCH,
                    address,
                    displacement,
                    from,
                )?;
                return Ok(());
            }
            let precision = width.bytes == WORD_BYTES;
            self.assembler
                .float_file_load(FLOAT_SCRATCH, from, precision)?;
            self.assembler.float_memory_store(
                FLOAT_SCRATCH,
                address,
                displacement,
                precision,
                from,
            )?;
            return Ok(());
        }
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let (value, _) = self.cache.read(from, pinned, &mut self.assembler)?;
        self.assembler.memory_store(
            value,
            address,
            displacement,
            width,
            from,
        )?;
        Ok(())
    }

    /// Spills before the jump, then aims it at a directed step ordinal.
    ///
    /// The spill is what makes the jump legal: the code at the target has its
    /// own idea of which host registers hold what, and the only state both
    /// sides agree on is the register file itself.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        let entry = self.assembler.jump()?;
        self.assembler.aim(entry, target)
    }

    /// Emits a comparison and a conditional transfer.
    ///
    /// The operands are read before the write-back, not after: reading
    /// afterwards would reload from the file the values that are just written
    /// to it.
    /// The compare itself is emitted after the write-back because the flags it
    /// sets must survive to the branch, and a store would not disturb them.
    ///
    /// Which write-back is used answers to
    /// [`crate::options::NativeMachineOptions::hold_across_branch`]. The taken
    /// edge reads the register file and needs it current either way, while the
    /// edge that falls through is reachable from this branch alone, so
    /// [`Cache::flush`] leaves every held register held across it and the run
    /// that follows reads a host register where [`Cache::spill`] would have it
    /// reload the cell the write-back just filled.
    ///
    /// Three shapes are covered (register against register, register against a
    /// constant, and register against zero), because the tag says which.
    ///
    /// A constant an immediate field cannot hold goes into the scratch
    /// register and the comparison reads two registers. That costs the cache
    /// nothing, because the scratch register sits outside the held bank: an
    /// unsigned branch against a value above two thousand million has no
    /// signed word to ride in, and refusing one turned bodies away over a
    /// field width rather than over anything this machine cannot do.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.step();
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let (Some((condition, pair, constant)), Some(wide)) =
            (tag.and_then(comparison), tag.map(self::wide))
        else {
            bail!(Unsupported, "this machine spells no such branch")
        };
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let second = if pair {
            Some(self.cache.read(right, pinned, &mut self.assembler)?.0)
        } else {
            None
        };
        match self.options.hold_across_branch {
            true => self.cache.flush(self.live, &mut self.assembler)?,
            false => self.cache.spill(self.live, &mut self.assembler)?,
        }
        match (second, constant) {
            (Some(second), _) => {
                self.assembler.compare(first, second, wide)?;
            }
            (None, true) => match i32::try_from(immediate) {
                Ok(value) => {
                    self.assembler.compare_constant(first, value, wide)?;
                }
                Err(_) => {
                    self.assembler.scratch_constant(immediate)?;
                    self.assembler.compare(first, SCRATCH, wide)?;
                }
            },
            (None, false) => {
                self.assembler.test(first)?;
            }
        }
        let entry = self.assembler.branch(condition)?;
        self.assembler.aim(entry, target)
    }

    /// Writes every held register back, because control may arrive here.
    ///
    /// This is the directive that lets this machine hold a guest register in
    /// a host one at all: without it every step would have to write back, and
    /// with it a run holds until something can reach into the middle of it.
    ///
    /// A landing is inside the body, so every reader of what it writes back is
    /// inside the body as well, and the walk that named the set saw all of
    /// them. Every write-back an *entry*, a return or a trap makes hands the
    /// whole file over instead, because those are read by a caller this body
    /// has no plan of. The eviction in the middle of a step narrows too, but
    /// by the arriving set and not this one: it is followed by the step's own
    /// reads, and the set that answers what lives after the step leaves those
    /// out.
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        let joined = self.joined;
        self.joined = true;
        let counted = self.counted;
        self.counted = !EVERY_REGISTER;
        if joined || !self.options.hold_across_landing {
            self.cache.spill(self.live, &mut self.assembler)?;
        }
        self.cache.agreed_narrow(counted);
        Ok(())
    }

    /// Takes whether the landing directed next is arrived at from more than
    /// one place.
    ///
    /// A landing one edge reaches is a landing nothing has to agree with. The
    /// edge is either the one that falls into it, in which case what the
    /// cache holds *is* what arrives, or a transfer, in which case nothing
    /// falls in and the step before it is a jump, a return or a trap, each of
    /// which already emptied the cache. Either way the write-back the landing
    /// would emit is for a reader that is not there, and the emptying costs
    /// every read after it a load.
    #[inline]
    fn joined(&mut self, elsewhere: bool) {
        self.joined = elsewhere;
    }

    /// Takes the guest registers every edge into the landing directed next
    /// agrees are already counted narrow.
    ///
    /// The one question the cache's own set cannot reach. A bit of that set is
    /// cleared at every point the file stops being this run's to know, and a
    /// landing is one of them, so a run that walked no landing yet has counted
    /// nothing and every truncation the guest states is emitted. Measured on
    /// `demo-guest-yield`, that is 35,784 truncations whose operand and answer
    /// are one host register and not one of which names a register the run had
    /// counted. What the walk answers here is the part of the set no arriving
    /// edge disagrees about, which survives the landing because it is a
    /// statement about the values and not about where they sit.
    #[inline]
    fn counted(&mut self, registers: u32) {
        self.counted = registers;
    }

    /// Takes how many guest registers are live at once at the busiest point
    /// of the record about to be opened.
    ///
    /// The widest slots of this machine's bank are bought with a save at a
    /// record's head and a restore at each of its exits, and a record whose
    /// busiest point holds fewer registers than the volatile half already
    /// offers can never fill them. Such a record is given the volatile half
    /// and pays nothing, which is the whole of what it paid before the wider
    /// bank existed.
    ///
    /// The answer is never taken as a reason to go *below* that half. A
    /// liveness count is a count of guest registers, and the slots a step
    /// needs are host ones: the widest step this machine spells writes a
    /// register its own reads do not keep alive, so a bank sized to the
    /// arriving set alone would refuse a step this machine can spell.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        self.pressure = Some(registers);
    }

    /// Takes the registers a later step may still read.
    ///
    /// The answer is gated here rather than where it is read, so every
    /// write-back below reads one field and the option is consulted once per
    /// point instead of once per held register. A machine told nothing writes
    /// every held register back, which is the answer it starts at.
    #[inline]
    fn live(&mut self, registers: u32) {
        self.live = match self.options.live_write_back {
            true => registers,
            false => EVERY_REGISTER,
        };
    }

    /// Takes the registers the step directed next still has a reader for.
    ///
    /// It lands in the cache rather than beside [`Self::live`] because the
    /// one write-back that reads it is the eviction inside the cache, and a
    /// field the evictor already owns costs no argument on every read and
    /// write of every step.
    ///
    /// Gated by the same option [`Self::live`] is: both narrow a write-back
    /// by what a walk proved has no reader, and a run that distrusts one has
    /// no reason to trust the other.
    #[inline]
    fn reaching(&mut self, registers: u32) {
        self.cache.live = match self.options.live_write_back {
            true => registers,
            false => EVERY_REGISTER,
        };
    }

    /// Reads the guest frame pointer into a guest register.
    ///
    /// The value is a guest address, so a body that stores through what this
    /// answers writes the guest's own linear memory. Nothing is pinned, because
    /// the frame pointer is not held in the cache. It is kept in a fixed host
    /// register outside [`HELD`].
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.step();
        let destination = self.cache.write(into, 0, &mut self.assembler)?;
        self.assembler.read_frame(destination, into)?;
        Ok(())
    }

    /// Emits a call whose distance is not yet known, and records it for
    /// linking.
    ///
    /// The spill is before the call because the callee sees the register file
    /// and not this body's cache. The distance is left pending because the
    /// callee may not are emitted yet, which is why records can be
    /// emitted in any order.
    /// The arguments the call carries are placed after the spill and never
    /// before it: the spill is what makes the file current, and a register
    /// written into the file ahead of it would be written over by the slot
    /// the cache was still holding.
    ///
    /// Every source is fetched into a host register before any destination is
    /// stored, which is what makes it the parallel move the format means. The
    /// destinations are the first registers of the file, so a source may be
    /// the destination of an earlier argument: `call2 x24, x0` passes the
    /// value `x0` holds on the way in, and storing as it went would pass the
    /// first argument twice. [`HELD`] is wider than the widest call the
    /// format spells, so the fetches never run out of registers.
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        self.step();
        self.surrender()?;
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        let Some(hosts) = HELD.get(..arguments.len()) else {
            bail!(
                Unsupported,
                "a call carries {} arguments and this machine holds {} \
                 registers to move them through",
                arguments.len(),
                HELD.len()
            )
        };
        for (host, source) in hosts.iter().zip(arguments) {
            self.assembler.file_load(*host, *source)?;
        }
        for (destination, host) in hosts.iter().enumerate() {
            let Ok(register) = u8::try_from(destination) else {
                bail!(InvalidData, "a call names more arguments than one can")
            };
            self.assembler.file_store(*host, register)?;
        }
        self.open_call(Entered::Record(record))?;
        self.answered()?;
        self.recover()
    }

    /// Reads the target register before spilling, then enters it through the
    /// indirect dispatcher.
    ///
    /// The order matters: after the spill the cache is empty, so reading first
    /// is what keeps the target in a host register across the spill instead
    /// of being reloaded from a file the call is about to hand to the
    /// callee.
    ///
    /// What the register holds is a program counter of the guest's own image
    /// and never an address on this host, so calling through it directly
    /// entered whatever happened to live at that number. The shim named by
    /// [`NativeMachineOptions::indirect_dispatch_slot`] is what turns the one
    /// into the other; it is handed the counter in [`INDIRECT_ARGUMENT`] and
    /// enters the body itself, so the body answers this call site directly.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.step();
        let (host, _) = self.cache.read(register, 0, &mut self.assembler)?;
        self.surrender()?;
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.copy(INDIRECT_ARGUMENT, host, register)?;
        self.assembler
            .scratch_load(self.options.indirect_dispatch_slot)?;
        self.assembler.call_through(SCRATCH, register)?;
        self.answered()?;
        self.recover()
    }

    /// Enters the one host operation this step names, by its own symbol.
    ///
    /// One symbol per operation and not one dispatcher for all of them. What
    /// the ordinal bought when they shared an address was the ability to tell
    /// them apart, and it was paid for three times over: the ordinal had to be
    /// materialised into a register at every call site, the address had to be
    /// fetched out of the file, and the host had to turn the number back into
    /// an operation before it could serve one. Named apart, the call site is an
    /// ordinary direct call, the operation is decided when the body is written,
    /// and whether the number names an operation at all is settled once, by the
    /// loader, rather than on every call the guest makes.
    ///
    /// The number is checked against the closed table here, because an
    /// unregistered one would otherwise become a relocation naming a symbol
    /// nothing defines, and the failure would arrive at load time as a name
    /// with no operation behind it rather than here as a body this machine
    /// refuses to spell.
    ///
    /// The registers a body is entered with are the ones the operation is
    /// entered with, so nothing is placed: the file is already in the first
    /// argument register and the base of guest memory in the second, which is
    /// exactly this host's C convention for a call taking the two.
    ///
    /// Handing them over is not the same as getting them back. The operation
    /// is an ordinary function of this host's C convention, and that
    /// convention says the first two argument registers belong to the callee:
    /// it may leave anything at all in [`FILE`] and [`MEMORY`], and what it
    /// left there was a host stack address every time. Every guest register a
    /// body reads afterwards is read through the first, and every guest
    /// address it forms is formed from the second, so a body that went on
    /// without them read the host's own stack as if it were the guest's file
    /// and wrote the host's own stack as if it were the guest's memory. The
    /// two are therefore put on this host's stack across the entry and taken
    /// back off it after, which is two bytes each and leaves the stack
    /// alignment the entry is made under exactly as it was, because a pair of
    /// words is a whole alignment unit.
    ///
    /// An entry into another *record* needs none of this: a body written by
    /// this machine reads both registers and writes neither, so it answers its
    /// caller holding what it was entered with. This is the one entry whose
    /// callee this machine did not write.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.step();
        self.surrender()?;
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        let Ok(names) = u8::try_from(ordinal) else {
            bail!(InvalidInput, "no host call is spelled {ordinal}")
        };
        if ::polyasm_format::syscall::arity(names).is_none() {
            bail!(InvalidInput, "no host call is spelled {ordinal}")
        }
        self.assembler.preserve(FILE)?;
        self.assembler.preserve(MEMORY)?;
        self.open_call(Entered::Host(names))?;
        self.assembler.recover(MEMORY)?;
        self.assembler.recover(FILE)?;
        self.answered()?;
        self.recover()
    }

    /// Stands the guest frame up, then moves the guest stack pointer down.
    ///
    /// PolyASM's frame is a window in the guest's own linear memory and its
    /// stack pointer is [`GUEST_STACK_POINTER`] of the guest file, so this
    /// moves that register and never the host's. The host prologue is reduced
    /// to preserving the one host register a body clobbers (the one the guest
    /// frame pointer is kept in), and that push is also what carries a caller's
    /// frame across a call it makes.
    ///
    /// The frame is read before the stack pointer moves, because PolyASM's
    /// `PushFrame` sets the frame to the stack pointer it found and the
    /// allocation that follows is what puts the locals below it.
    ///
    /// The prologue is emitted lazily, well after `open`, so a body that
    /// never opens a frame pays no prologue at all, which is most bodies. It is
    /// emitted once and never again: the push is what pairs with the pop at
    /// each of the body's exits, and a second push would leave a word of the
    /// host stack behind on every path that reached only one of them.
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.step();
        if !self.frame {
            self.assembler.prologue()?;
            self.frame = true;
        }
        self.standing = true;
        let (stack, pinned) =
            self.cache
                .read(GUEST_STACK_POINTER, 0, &mut self.assembler)?;
        self.assembler.stand_frame(stack)?;
        if bytes != 0 {
            let Ok(amount) = i32::try_from(bytes) else {
                bail!(InvalidData, "a frame is wider than one displacement")
            };
            let moved = self.cache.write(
                GUEST_STACK_POINTER,
                pinned,
                &mut self.assembler,
            )?;
            self.assembler.combine_constant(
                SUBTRACT_EXTENSION,
                moved,
                amount,
                true,
                GUEST_STACK_POINTER,
            )?;
        }
        self.preserve(saved, true)?;
        let Some(cell) = self.cell.take() else {
            return Ok(());
        };
        let (Ok(above), Ok(window), Some(host)) = (
            i32::try_from(cell.offset),
            i32::try_from(bytes),
            self.width
                .checked_sub(1)
                .and_then(|slot| Cache::host(slot).ok()),
        ) else {
            return Ok(());
        };
        let Some(slot) = above.checked_sub(window) else {
            return Ok(());
        };
        let Some(base) = (0..u32::BITS)
            .find(|named| cell.bases & (1_u32 << named) != 0)
            .and_then(|named| u8::try_from(named).ok())
        else {
            return Ok(());
        };
        let width = Width {
            bytes: cell.bytes,
            signed: false,
        };
        self.assembler.memory_load(host, FRAME, slot, width, base)?;
        self.holding = Some(Standing {
            bases: cell.bases,
            base,
            dirty: false,
            displacement: cell.displacement,
            host,
            slot,
            width,
        });
        Ok(())
    }

    /// Gives the bytes back to the guest stack and takes the frame down.
    ///
    /// The guest stack pointer rises before the host register holding the
    /// frame is popped, because the frame the caller gets back is the one the
    /// push preserved and restoring it first would leave this body's own
    /// arithmetic reading a frame that belongs to the caller.
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.step();
        self.settle()?;
        self.preserve(saved, false)?;
        if bytes != 0 {
            let Ok(amount) = i32::try_from(bytes) else {
                bail!(InvalidData, "a frame is wider than one displacement")
            };
            let (_stack, pinned) =
                self.cache
                    .read(GUEST_STACK_POINTER, 0, &mut self.assembler)?;
            let moved = self.cache.write(
                GUEST_STACK_POINTER,
                pinned,
                &mut self.assembler,
            )?;
            self.assembler.combine_constant(
                ADD_EXTENSION,
                moved,
                amount,
                true,
                GUEST_STACK_POINTER,
            )?;
        }
        self.standing = false;
        Ok(())
    }

    /// Emits the one-operand shapes this machine spells.
    ///
    /// A move whose source and destination land in the same host register emits
    /// nothing, which is the common case after the cache places both. Any
    /// other tag is refused: a
    /// truncation emitted as a copy would be wrong in exactly the bits that
    /// matter.
    ///
    /// A bit count is three or six instructions rather than one, because the
    /// scan this host has answers nothing at all for a zero operand and sets
    /// the zero flag instead. The conditional move after each scan is what
    /// turns that into the count the format names, and the leading-zero form
    /// needs a subtraction on top because the scan answers the position of
    /// the highest set bit rather than how many bits sit above it.
    ///
    /// The thirty-two-bit forms are emitted in the narrow operand size rather
    /// than the wide one, because that size clears the upper half of the
    /// register it writes, which is the whole of what a thirty-two-bit PolyASM
    /// step means when the file it writes into is sixty-four bits wide.
    ///
    /// Two rows cross the files here rather than staying inside one. The
    /// bitmask reads a vector and writes an integer; the byte splat reads an
    /// integer and writes a vector. Both are answered ahead of the cache,
    /// because the cache places integer registers and the slot each of them
    /// leaves in the vector file belongs to no host register it holds.
    ///
    /// A splat is three instructions and no constant. The word carrying the
    /// byte is moved into a vector register's low lane, a second vector
    /// register is emptied by taking the conjunction of its own complement
    /// with itself, and the byte shuffle then reads every one of its lanes as
    /// naming lane zero: an all-zero shuffle mask is exactly "every lane takes
    /// the lowest byte", which is what the format's splat is. Building the
    /// zero as a materialised constant would be four instructions to reach the
    /// same vector, and this silicon has no broadcast of a byte to reach it in
    /// one.
    ///
    /// The wider two splats are refused by name. This machine holds one vector
    /// width and a wider row emitted into it would answer the low sixteen
    /// lanes and leave the rest as it found them, which is a wrong answer
    /// rather than a refused one.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        if let Some((single, precision)) = tag.and_then(floating_single) {
            return self.floating_single(single, into, from, precision);
        }
        if matches!(tag, Some(Opcode::Fmov)) {
            return self.floating_move(into, from);
        }
        if matches!(
            tag,
            Some(Opcode::VectorSplat8X256 | Opcode::VectorSplat8X512)
        ) {
            bail!(
                Unsupported,
                "this machine holds one vector width and {operation} names a \
                 wider one"
            )
        }
        if matches!(tag, Some(Opcode::VectorSplat8X128)) {
            self.step();
            let (source, _pinned) =
                self.cache.read(from, 0, &mut self.assembler)?;
            self.assembler.vector_from_bits(VECTOR_SCRATCH, source, into)?;
            self.assembler.vector_arithmetic(
                Packed::AndNot,
                VECTOR_OPERAND,
                VECTOR_OPERAND,
                into,
            )?;
            self.assembler.vector_arithmetic(
                Packed::SwizzleBytes,
                VECTOR_SCRATCH,
                VECTOR_OPERAND,
                into,
            )?;
            self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
            return Ok(());
        }
        if matches!(tag, Some(Opcode::VectorBitmask8X128)) {
            self.step();
            self.assembler.vector_file_load(VECTOR_SCRATCH, from)?;
            let destination = self.cache.write(into, 0, &mut self.assembler)?;
            self.assembler
                .vector_bitmask(destination, VECTOR_SCRATCH, into)?;
            return Ok(());
        }
        self.step();
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let counted = self.cache.is_narrow(from);
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        match tag {
            Some(Opcode::Zext32) => {
                let told = self.options.counted_extension
                    && counted
                    && destination == source;
                if !told {
                    self.assembler.extend(destination, source, into)?;
                }
                self.cache.made_narrow(into);
            }
            Some(Opcode::Zext8) => {
                self.assembler.widen(destination, source, 1, false, into)?;
                self.cache.made_narrow(into);
            }
            Some(Opcode::Zext16) => {
                self.assembler.widen(destination, source, 2, false, into)?;
                self.cache.made_narrow(into);
            }
            Some(Opcode::Sext8) => {
                self.assembler.widen(destination, source, 1, true, into)?;
            }
            Some(Opcode::Sext16) => {
                self.assembler.widen(destination, source, 2, true, into)?;
            }
            Some(Opcode::Sext32) => {
                self.assembler.widen(destination, source, 4, true, into)?;
            }
            Some(Opcode::Xmov) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
            }
            Some(
                held @ (Opcode::XBnot32
                | Opcode::XBnot64
                | Opcode::Xneg32
                | Opcode::Xneg64),
            ) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                let extension = match held {
                    Opcode::XBnot32 | Opcode::XBnot64 => NOT_EXTENSION,
                    _ => NEGATE_EXTENSION,
                };
                let wide = matches!(held, Opcode::XBnot64 | Opcode::Xneg64);
                self.assembler.rewrite(extension, destination, wide, into)?;
                self.counted_by_width(wide, into);
            }
            Some(held @ (Opcode::Bswap32 | Opcode::Bswap64)) => {
                let wide = matches!(held, Opcode::Bswap64);
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                self.assembler.reverse_bytes(destination, wide, into)?;
                self.counted_by_width(wide, into);
            }
            Some(held @ (Opcode::XAbs32 | Opcode::XAbs64)) => {
                let wide = self::wide(held);
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                self.assembler.rewrite(
                    NEGATE_EXTENSION,
                    destination,
                    wide,
                    into,
                )?;
                self.assembler.conditional_move(
                    destination,
                    source,
                    Condition::Sign,
                    wide,
                    into,
                )?;
                self.counted_by_width(wide, into);
            }
            Some(held @ (Opcode::Xpopcnt32 | Opcode::Xpopcnt64)) => {
                let wide = self::wide(held);
                self.assembler
                    .count_ones(destination, source, wide, into)?;
                self.counted_by_width(wide, into);
            }
            Some(held @ (Opcode::Xctz32 | Opcode::Xctz64)) => {
                let Some(bits) = counted_bits(held) else {
                    bail!(Unsupported, "this machine spells no such step")
                };
                let wide = self::wide(held);
                self.assembler.constant(SCRATCH, bits, into)?;
                self.assembler.scan(destination, source, true, wide, into)?;
                self.assembler.conditional_move(
                    destination,
                    SCRATCH,
                    Condition::Zero,
                    wide,
                    into,
                )?;
                self.counted_by_width(wide, into);
            }
            Some(held @ (Opcode::Xclz32 | Opcode::Xclz64)) => {
                let Some(bits) = counted_bits(held) else {
                    bail!(Unsupported, "this machine spells no such step")
                };
                let wide = self::wide(held);
                self.assembler
                    .constant(SCRATCH, SCAN_ANSWER_FOR_ZERO, into)?;
                self.assembler
                    .scan(destination, source, false, wide, into)?;
                self.assembler.conditional_move(
                    destination,
                    SCRATCH,
                    Condition::Zero,
                    wide,
                    into,
                )?;
                self.assembler.constant(SCRATCH, bits - 1, into)?;
                self.assembler.subtract(SCRATCH, destination, wide, into)?;
                self.assembler.copy(destination, SCRATCH, into)?;
                self.counted_by_width(wide, into);
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        Ok(())
    }

    /// Refuses.
    ///
    /// There is no bulk step in the instruction set this emits and no host
    /// routine reachable from a body that spills its cache.
    /// Refusing tells the backend to lower the copy itself; expanding it
    /// here would be a loop this machine has no register budget to hold.
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine has no bulk memory step and no host routine to \
             reach for one"
        )
    }

    /// Declines every constant copy, because there is nothing to expand into.
    ///
    /// A machine that expanded one would emit the loop itself; this one has
    /// no ceiling to expand under until it does, and saying so is what stops
    /// a backend from believing the copy is taken.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Combines two whole vectors out of the vector bank into a third.
    ///
    /// The bank is read and written every step, exactly as the floating one
    /// is, so nothing is held in a vector host register across a directive
    /// and the integer cache never learns that vectors exist.
    ///
    /// A shift of byte lanes is not one of those steps and is answered apart,
    /// by [`Self::shift_lanes`]: its third operand is a count in the integer
    /// file and not a vector, which the registry says and this reads rather
    /// than assumes.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        if let Some(shift) = lane_shift(opcode) {
            self.step();
            return self.shift_lanes(shift, into, left, right);
        }
        let packed = match opcode {
            Opcode::VectorCompareEq8X128 => Packed::CompareEqualBytes,
            Opcode::VectorAndX128 => Packed::And,
            Opcode::VectorOrX128 => Packed::Or,
            Opcode::VectorSwizzle8X128 => Packed::SwizzleBytes,
            _ => bail!(
                Unsupported,
                "this machine spells no vector step for {}",
                opcode.tag()
            ),
        };
        self.step();
        self.assembler.vector_file_load(VECTOR_SCRATCH, left)?;
        self.assembler.vector_file_load(VECTOR_OPERAND, right)?;
        self.assembler.vector_arithmetic(
            packed,
            VECTOR_SCRATCH,
            VECTOR_OPERAND,
            into,
        )?;
        self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
        Ok(())
    }

    /// Combines two whole vectors lane by lane, as a constant names.
    ///
    /// This silicon has one byte shuffle and it reads one source, so the
    /// format's shuffle over two is spelled as one shuffle of each and their
    /// union. Two masks are what makes the union exact: each names the lanes
    /// its own source supplies and zeroes the rest, so no output lane is
    /// written twice and none is left unwritten.
    ///
    /// A third vector register holds each mask in turn. The two the step
    /// names hold its two sources, and nothing above this can lend a third:
    /// a walk allocates guest registers and the mask belongs to no guest
    /// register at all. [`VECTOR_MASK`] is that third, and it is the same
    /// physical register a scalar float step builds a sign mask in, which
    /// costs nothing because nothing is held in a vector host register across
    /// a step.
    fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        if !matches!(tag, Some(Opcode::VectorShuffle8X128)) {
            bail!(
                Unsupported,
                "this machine spells no byte shuffle for {operation}"
            )
        }
        let (first, second) = shuffle_masks(mask)?;
        self.step();
        self.assembler.vector_file_load(VECTOR_SCRATCH, left)?;
        self.vector_constant(VECTOR_MASK, first)?;
        self.assembler.vector_arithmetic(
            Packed::SwizzleBytes,
            VECTOR_SCRATCH,
            VECTOR_MASK,
            into,
        )?;
        self.assembler.vector_file_load(VECTOR_OPERAND, right)?;
        self.vector_constant(VECTOR_MASK, second)?;
        self.assembler.vector_arithmetic(
            Packed::SwizzleBytes,
            VECTOR_OPERAND,
            VECTOR_MASK,
            into,
        )?;
        self.assembler.vector_arithmetic(
            Packed::Or,
            VECTOR_SCRATCH,
            VECTOR_OPERAND,
            into,
        )?;
        self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
        Ok(())
    }

    /// Spells one indivisible access of the guest's memory.
    ///
    /// A fence reaches no memory of its own, so it is answered first and none
    /// of the registers the directive carries is read for it.
    ///
    /// Every other atomic addresses memory at `base` plus `offset`, and both
    /// halves arrive here. While the directive carried the base alone, every
    /// one of them was refused: emitting from the base is reaching the guest's
    /// memory wherever the base happens to point, which under concurrency is a
    /// wrong answer no run reports.
    ///
    /// Five of them are one instruction. A load is an ordinary `mov`, which is
    /// already acquire on this silicon; a store and an exchange are `xchg`,
    /// which is the release the architecture asserts a lock for whether or not
    /// the prefix is written; an addition is `lock xadd` and a subtraction is
    /// that with the operand negated first, which answers the same value
    /// because a two's-complement negation is exact at every width the format
    /// names; a compare-and-swap is `lock cmpxchg`, which reads its expected
    /// value out of the very register the format answers the observed one in.
    ///
    /// The rest have no single instruction and become a compare-and-swap
    /// repeated until it takes. That is not a weaker answer: what another
    /// thread observes is one exchange that either happened whole or did not
    /// happen, which is what the interpreter beside this one spells the same
    /// operations as.
    ///
    /// The cache is spilled first, which is what makes the three host
    /// registers an atomic takes free, and it is why the accumulator can be
    /// spent on the one operand `cmpxchg` will let nothing else hold.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        self.settle()?;
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        if matches!(opcode, Opcode::AtomicFence) {
            self.step();
            self.assembler.fence()?;
            return Ok(());
        }
        let Some((atomic, bytes)) = atomic(opcode) else {
            bail!(
                Unsupported,
                "this machine spells no atomic step for {}",
                opcode.tag()
            )
        };
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an atomic reaches further than one offset")
        };
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(ATOMIC_ADDRESS, base)?;
        match atomic {
            AtomicOperation::Load => {
                self.assembler.memory_load(
                    SCRATCH,
                    ATOMIC_ADDRESS,
                    displacement,
                    Width {
                        bytes,
                        signed: false,
                    },
                    into,
                )?;
                self.assembler.file_store(SCRATCH, into)?;
                return Ok(());
            }
            AtomicOperation::Store => {
                self.assembler.file_load(SCRATCH, operand)?;
                self.assembler.indivisible(
                    Indivisible::Exchange,
                    SCRATCH,
                    ATOMIC_ADDRESS,
                    displacement,
                    bytes,
                    operand,
                )?;
                return Ok(());
            }
            AtomicOperation::Add | AtomicOperation::Sub => {
                self.assembler.file_load(SCRATCH, operand)?;
                if matches!(atomic, AtomicOperation::Sub) {
                    self.assembler.rewrite(
                        NEGATE_EXTENSION,
                        SCRATCH,
                        true,
                        into,
                    )?;
                }
                self.assembler.indivisible(
                    Indivisible::ExchangeAdd,
                    SCRATCH,
                    ATOMIC_ADDRESS,
                    displacement,
                    bytes,
                    into,
                )?;
            }
            AtomicOperation::Exchange => {
                self.assembler.file_load(SCRATCH, operand)?;
                self.assembler.indivisible(
                    Indivisible::Exchange,
                    SCRATCH,
                    ATOMIC_ADDRESS,
                    displacement,
                    bytes,
                    into,
                )?;
            }
            AtomicOperation::CompareAndSwap => {
                self.assembler.file_load(SCRATCH, into)?;
                self.assembler.file_load(ATOMIC_OPERAND, operand)?;
                self.assembler.indivisible(
                    Indivisible::CompareExchange,
                    ATOMIC_OPERAND,
                    ATOMIC_ADDRESS,
                    displacement,
                    bytes,
                    into,
                )?;
            }
            folded => self.folded(
                folded,
                ATOMIC_ADDRESS,
                displacement,
                bytes,
                into,
                operand,
            )?,
        }
        self.at_width(SCRATCH, SCRATCH, bytes, false, into)?;
        self.assembler.file_store(SCRATCH, into)?;
        Ok(())
    }

    /// Multiplies two registers into a product that fills two.
    ///
    /// The same fixed pair the divide and the high multiply use, and for the
    /// same reason: the encoding names neither operand nor answer, reading
    /// the accumulator and writing the accumulator and the register above it.
    /// The cache is spilled first, which is what makes those three registers
    /// free to take.
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let signed = match tag {
            Some(Opcode::Xwidemul64S) => true,
            Some(Opcode::Xwidemul64U) => false,
            _ => bail!(
                Unsupported,
                "this machine spells no widening multiply for {operation}"
            ),
        };
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler
            .multiply_wide(PAIRED_OPERAND, signed, true, low)?;
        self.assembler.file_store(SCRATCH, low)?;
        self.assembler.file_store(PAIRED_HIGH_HALF, high)?;
        Ok(())
    }

    /// Adds or subtracts two values twice as wide as a register.
    ///
    /// Four fetches, then the low half, then the high half, then two stores.
    /// The order is the whole of it: the carry out of the low sum is a flag,
    /// and every instruction that reads a register would clear it, so nothing
    /// is fetched between the two halves. A move writes no flag on this
    /// silicon, which is what lets both answers be stored after the high half
    /// rather than one before it.
    ///
    /// Fetching all four first is also what makes the step safe where an
    /// answer names an operand: a low answer that is the same guest register
    /// as the high operand is read before anything is written over it.
    ///
    /// The cache is spilled first, for the reason the widening multiply
    /// spills it: this takes four host registers at once and holds each
    /// across the flag, so none of them may be standing in for a guest
    /// register.
    fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let adding = match tag {
            Some(Opcode::Xadd128) => true,
            Some(Opcode::Xsub128) => false,
            _ => bail!(
                Unsupported,
                "this machine spells no doubled-width sum for {operation}"
            ),
        };
        self.step();
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.file_load(SCRATCH, left_low)?;
        self.assembler.file_load(PAIRED_OPERAND, right_low)?;
        self.assembler.file_load(PAIRED_HIGH_HALF, left_high)?;
        self.assembler.file_load(WIDE_HIGH_OPERAND, right_high)?;
        if adding {
            self.assembler.add(SCRATCH, PAIRED_OPERAND, true, low)?;
            self.assembler.add_carrying(
                PAIRED_HIGH_HALF,
                WIDE_HIGH_OPERAND,
                true,
                high,
            )?;
        } else {
            self.assembler
                .subtract(SCRATCH, PAIRED_OPERAND, true, low)?;
            self.assembler.subtract_borrowing(
                PAIRED_HIGH_HALF,
                WIDE_HIGH_OPERAND,
                true,
                high,
            )?;
        }
        self.assembler.file_store(SCRATCH, low)?;
        self.assembler.file_store(PAIRED_HIGH_HALF, high)?;
        Ok(())
    }

    /// Ends the body with the trapped status.
    ///
    /// The spill happens even though the body is about to stop, so that the
    /// register file a caller inspects afterwards reflects what the guest had
    /// reached. The kind and the program counter are dropped: this status word
    /// is all the emitted code has room to answer with.
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.step();
        self.surrender()?;
        self.cache.spill(EVERY_REGISTER, &mut self.assembler)?;
        self.assembler.status(self.options.status_trapped)?;
        if self.frame {
            self.assembler.epilogue()?;
        }
        self.assembler.trap()?;
        Ok(())
    }

    /// Ends the body with the returned status, through the same
    /// `leave` sequence the trap uses, so a returning and a trapping body
    /// unwind identically and differ only in the status word.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.step();
        self.leave(self.options.status_returned)
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize> Machine<P>
    for NativeMachine<'_, REGISTERS>
{
    /// One selection per step, and one more for every step that needs a
    /// constant placed before it.
    ///
    /// A step selects to exactly one [`Selected`] here, except an immediate
    /// this machine cannot fold into the instruction, which places the constant
    /// first and then combines, two. Sizing at twice the step count is
    /// therefore an upper bound and not a guess, and it is stated as a
    /// multiplier so that a selection which learns a third form has one number
    /// to raise.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize() * SELECTIONS_PER_STEP
    }
}
