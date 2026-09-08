//! What a body becomes when something emits it for a data-path unit.
//!
//! One record becomes one AArch64 procedure, its guest registers become the
//! low nineteen general registers, and every directive becomes one to three
//! instructions. A table of every emitted record is written afterwards, which
//! is what an indirect call reads: a register holding a record ordinal is not
//! an address, and this is the machine that can make it one.
//!
//! Nothing here decides what an operand looks like; the shape of every step
//! is read off the tag the registry published.

use num_enum::{IntoPrimitive, TryFromPrimitive};
use polyasm_format::{
    access::{AddressFamily, Direction, Value},
    executable::{
        AtomicOperation, ByteOrder, Opcode, OperandLayout, STACK_SLOT_BYTES,
    },
    saved,
    width::{Extension, extension},
};
use polytime_core::Result;
use wasm_direct_core::{
    error::{bail, error},
    primitive::SignedPrimitive,
};

use crate::{
    consts::{
        ADDRESSED_BYTES, BASE, BODY, FLOAT_SLOTS, FRAME_POINTER,
        IMMEDIATE_CEILING, REGISTERS, SCRATCH, SECOND,
    },
    float,
    options::DpuMachineOptions,
    sink::Sink,
};

/// Answers the opcode one tag names.
///
/// Public because every road into this machine has to ask it before it can
/// ask anything else: whether a step names a float file, whether it touches
/// memory and what it does there are all the opcode's answers, and a crate
/// that decoded the tag twice would have two ways to disagree about it.
pub fn named(operation: u32) -> Result<Opcode> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}

/// Refuses a register this convention has no room for.
pub fn admits(registers: u32, register: u8) -> Result<()> {
    if u32::from(register) >= registers {
        bail!(
            InvalidInput,
            "x{register} is past the {registers} registers this body holds"
        )
    }
    if register >= REGISTERS {
        bail!(
            InvalidInput,
            "x{register} is spoken for by the window, the scratch pair or \
             the frame pointer"
        )
    }
    Ok(())
}

/// The register spelling one step reads and writes.
///
/// AArch64 names the low thirty-two bits of a register and the whole of it
/// with two different letters, and which one an instruction takes is part of
/// what the instruction means. A `bool` said this on an arithmetic step, a
/// second one said it on a comparison and a third is computed from an access
/// width, and nothing tied the three to the writer that spells the letter.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    /// The low thirty-two bits, spelled `w`.
    Narrow,

    /// The whole sixty-four bits, spelled `x`.
    Wide,
}

/// The condition one comparison is read on.
///
/// The discriminants are AArch64's own four-bit condition field, so the name
/// and the value the encoding carries stand in one place and nothing that
/// encodes an instruction needs a second table beside this one. That is what
/// `#[repr(u8)]` names here, and `num_enum` lays the two paths across it so
/// they grow with the variants instead of behind them.
///
/// A `&'static str` said this before. Ten spellings reached the writer with
/// nothing naming the set, and the conditions an arithmetic comparison draws
/// from and the conditions a branch draws from could come to differ without a
/// word being said about it.
#[repr(u8)]
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive,
)]
pub enum Condition {
    /// The operands are equal.
    Equal = 0b0000,

    /// The operands differ.
    NotEqual = 0b0001,

    /// The left operand is at or above the right one, unsigned.
    AboveOrEqual = 0b0010,

    /// The left operand is below the right one, unsigned.
    Below = 0b0011,

    /// The left operand is above the right one, unsigned.
    Above = 0b1000,

    /// The left operand is at or below the right one, unsigned.
    BelowOrEqual = 0b1001,

    /// The left operand is at or above the right one, signed.
    GreaterOrEqual = 0b1010,

    /// The left operand is below the right one, signed.
    Less = 0b1011,

    /// The left operand is above the right one, signed.
    Greater = 0b1100,

    /// The left operand is at or below the right one, signed.
    LessOrEqual = 0b1101,
}

impl Condition {
    /// The suffix AArch64 spells this condition with.
    #[inline]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::NotEqual => "ne",
            Self::AboveOrEqual => "hs",
            Self::Below => "lo",
            Self::Above => "hi",
            Self::BelowOrEqual => "ls",
            Self::GreaterOrEqual => "ge",
            Self::Less => "lt",
            Self::Greater => "gt",
            Self::LessOrEqual => "le",
        }
    }
}

/// The AArch64 instruction one arithmetic opcode is spelled with.
///
/// Naming the instruction rather than carrying its spelling is what lets
/// [`Arithmetic::folds_immediate`] be asked of it. That question is a
/// comparison against the two string literals `"add"` and `"sub"`, which is a
/// second statement of this set that no compiler read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Arithmetic {
    /// `add`.
    Add,

    /// `sub`.
    Subtract,

    /// `mul`.
    Multiply,

    /// `and`.
    And,

    /// `orr`.
    Or,

    /// `eor`.
    ExclusiveOr,

    /// `sdiv`.
    SignedDivide,

    /// `udiv`.
    UnsignedDivide,

    /// `lsl`.
    ShiftLeft,

    /// `lsr`.
    ShiftRightLogical,

    /// `asr`.
    ShiftRightArithmetic,
}

impl Arithmetic {
    /// The AArch64 mnemonic.
    #[inline]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Subtract => "sub",
            Self::Multiply => "mul",
            Self::And => "and",
            Self::Or => "orr",
            Self::ExclusiveOr => "eor",
            Self::SignedDivide => "sdiv",
            Self::UnsignedDivide => "udiv",
            Self::ShiftLeft => "lsl",
            Self::ShiftRightLogical => "lsr",
            Self::ShiftRightArithmetic => "asr",
        }
    }

    /// Whether this instruction carries its right operand as an immediate.
    ///
    /// Only `add` and `sub` do, with twelve unsigned bits. Everything else
    /// takes two registers and a constant reaches it through
    /// [`crate::consts::SCRATCH`].
    #[inline]
    pub const fn folds_immediate(self) -> bool {
        matches!(self, Self::Add | Self::Subtract)
    }
}

/// The divide one remainder is spelled from.
///
/// A remainder is a divide and a multiply-subtract, and the only thing that
/// separates the signed remainder from the unsigned one is which divide the
/// first of the two is. Naming that rather than reusing [`Arithmetic`] is what
/// keeps a remainder of a shift from being expressible.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Divide {
    /// `sdiv`.
    Signed,

    /// `udiv`.
    Unsigned,
}

impl Divide {
    /// The arithmetic step this divide is, so its mnemonic is stated once.
    #[inline]
    pub const fn arithmetic(self) -> Arithmetic {
        match self {
            Self::Signed => Arithmetic::SignedDivide,
            Self::Unsigned => Arithmetic::UnsignedDivide,
        }
    }
}

/// What one arithmetic opcode becomes, apart from its width.
///
/// Three shapes, and they are an `Option` and a `bool` beside a mnemonic:
/// four states for three meanings, with a comparison carrying a mnemonic it
/// never wrote and a remainder carrying a condition it never had.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// A comparison, whose answer is set into the destination register.
    Compare(Condition),

    /// One instruction over the operands as they stand.
    Plain(Arithmetic),

    /// A divide and a multiply-subtract, which is what a remainder is.
    Remainder(Divide),
}

/// What one arithmetic or comparison opcode becomes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    /// What the step is spelled as.
    pub form: Form,

    /// The width the step reads and writes.
    pub width: Width,
}

/// Answers what one arithmetic or comparison opcode becomes.
pub fn operation(operation: u32) -> Result<Operation> {
    let plain = |arithmetic, width| Operation {
        form: Form::Plain(arithmetic),
        width,
    };
    let rest = |divide, width| Operation {
        form: Form::Remainder(divide),
        width,
    };
    let compare = |condition, width| Operation {
        form: Form::Compare(condition),
        width,
    };
    let answer = match named(operation)? {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            plain(Arithmetic::Add, Width::Narrow)
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            plain(Arithmetic::Add, Width::Wide)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            plain(Arithmetic::Subtract, Width::Narrow)
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            plain(Arithmetic::Subtract, Width::Wide)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            plain(Arithmetic::Multiply, Width::Narrow)
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            plain(Arithmetic::Multiply, Width::Wide)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            plain(Arithmetic::And, Width::Narrow)
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            plain(Arithmetic::And, Width::Wide)
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            plain(Arithmetic::Or, Width::Narrow)
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
            plain(Arithmetic::Or, Width::Wide)
        }
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            plain(Arithmetic::ExclusiveOr, Width::Narrow)
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            plain(Arithmetic::ExclusiveOr, Width::Wide)
        }
        Opcode::XDiv32S => plain(Arithmetic::SignedDivide, Width::Narrow),
        Opcode::XDiv32U => plain(Arithmetic::UnsignedDivide, Width::Narrow),
        Opcode::XDiv64S => plain(Arithmetic::SignedDivide, Width::Wide),
        Opcode::XDiv64U => plain(Arithmetic::UnsignedDivide, Width::Wide),
        Opcode::XRem32S => rest(Divide::Signed, Width::Narrow),
        Opcode::XRem32U => rest(Divide::Unsigned, Width::Narrow),
        Opcode::XRem64S => rest(Divide::Signed, Width::Wide),
        Opcode::XRem64U => rest(Divide::Unsigned, Width::Wide),
        Opcode::Xshl32 | Opcode::Xshl32U6 => {
            plain(Arithmetic::ShiftLeft, Width::Narrow)
        }
        Opcode::Xshl64 | Opcode::Xshl64U6 => {
            plain(Arithmetic::ShiftLeft, Width::Wide)
        }
        Opcode::Xshr32S | Opcode::Xshr32SU6 => {
            plain(Arithmetic::ShiftRightArithmetic, Width::Narrow)
        }
        Opcode::Xshr32U | Opcode::Xshr32UU6 => {
            plain(Arithmetic::ShiftRightLogical, Width::Narrow)
        }
        Opcode::Xshr64S | Opcode::Xshr64SU6 => {
            plain(Arithmetic::ShiftRightArithmetic, Width::Wide)
        }
        Opcode::Xshr64U | Opcode::Xshr64UU6 => {
            plain(Arithmetic::ShiftRightLogical, Width::Wide)
        }
        Opcode::Xeq32 => compare(Condition::Equal, Width::Narrow),
        Opcode::Xeq64 => compare(Condition::Equal, Width::Wide),
        Opcode::Xneq32 => compare(Condition::NotEqual, Width::Narrow),
        Opcode::Xneq64 => compare(Condition::NotEqual, Width::Wide),
        Opcode::Xslt32 => compare(Condition::Less, Width::Narrow),
        Opcode::Xslt64 => compare(Condition::Less, Width::Wide),
        Opcode::Xslteq32 => compare(Condition::LessOrEqual, Width::Narrow),
        Opcode::Xslteq64 => compare(Condition::LessOrEqual, Width::Wide),
        Opcode::Xult32 => compare(Condition::Below, Width::Narrow),
        Opcode::Xult64 => compare(Condition::Below, Width::Wide),
        Opcode::Xulteq32 => compare(Condition::BelowOrEqual, Width::Narrow),
        Opcode::Xulteq64 => compare(Condition::BelowOrEqual, Width::Wide),
        opcode => bail!(Unsupported, "this unit spells no {opcode:?}"),
    };
    Ok(answer)
}

/// What one branch compares its left operand against.
///
/// Two `bool`s said this, which is four states for three meanings, and the
/// state where both are set had no reading at all: the writer took the
/// second register and the immediate is dropped without a word. The same
/// pair of `bool`s over the same three meanings is found in the synthesised
/// design's machine, where the two readers of it had already come to disagree.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Right {
    /// The step's own immediate.
    Immediate,

    /// A second register the step names.
    Second,

    /// Zero, which is what a branch on a register's own truth compares
    /// against.
    Zero,
}

/// The comparison one branch tag carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// The condition the branch is taken on.
    pub condition: Condition,

    /// What the left operand is compared against.
    pub right: Right,

    /// The width the comparison reads.
    pub width: Width,
}

/// Answers the comparison one branch tag carries.
pub fn comparison(operation: u32) -> Result<Comparison> {
    let one = |condition, width| Comparison {
        condition,
        right: Right::Zero,
        width,
    };
    let two = |condition, width| Comparison {
        condition,
        right: Right::Second,
        width,
    };
    let with = |condition, width| Comparison {
        condition,
        right: Right::Immediate,
        width,
    };
    let answer = match named(operation)? {
        Opcode::BrIf => one(Condition::NotEqual, Width::Wide),
        Opcode::BrIfNot => one(Condition::Equal, Width::Wide),
        Opcode::BrIfXeq32 => two(Condition::Equal, Width::Narrow),
        Opcode::BrIfXneq32 => two(Condition::NotEqual, Width::Narrow),
        Opcode::BrIfXslt32 => two(Condition::Less, Width::Narrow),
        Opcode::BrIfXslteq32 => two(Condition::LessOrEqual, Width::Narrow),
        Opcode::BrIfXult32 => two(Condition::Below, Width::Narrow),
        Opcode::BrIfXulteq32 => two(Condition::BelowOrEqual, Width::Narrow),
        Opcode::BrIfXeq64 => two(Condition::Equal, Width::Wide),
        Opcode::BrIfXneq64 => two(Condition::NotEqual, Width::Wide),
        Opcode::BrIfXslt64 => two(Condition::Less, Width::Wide),
        Opcode::BrIfXslteq64 => two(Condition::LessOrEqual, Width::Wide),
        Opcode::BrIfXult64 => two(Condition::Below, Width::Wide),
        Opcode::BrIfXulteq64 => two(Condition::BelowOrEqual, Width::Wide),
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => {
            with(Condition::Equal, Width::Narrow)
        }
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => {
            with(Condition::NotEqual, Width::Narrow)
        }
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => {
            with(Condition::Less, Width::Narrow)
        }
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => {
            with(Condition::Greater, Width::Narrow)
        }
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => {
            with(Condition::LessOrEqual, Width::Narrow)
        }
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => {
            with(Condition::GreaterOrEqual, Width::Narrow)
        }
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => {
            with(Condition::Below, Width::Narrow)
        }
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => {
            with(Condition::Above, Width::Narrow)
        }
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => {
            with(Condition::BelowOrEqual, Width::Narrow)
        }
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => {
            with(Condition::AboveOrEqual, Width::Narrow)
        }
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => {
            with(Condition::Equal, Width::Wide)
        }
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => {
            with(Condition::NotEqual, Width::Wide)
        }
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => {
            with(Condition::Less, Width::Wide)
        }
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => {
            with(Condition::Greater, Width::Wide)
        }
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => {
            with(Condition::LessOrEqual, Width::Wide)
        }
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => {
            with(Condition::GreaterOrEqual, Width::Wide)
        }
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => {
            with(Condition::Below, Width::Wide)
        }
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => {
            with(Condition::Above, Width::Wide)
        }
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => {
            with(Condition::BelowOrEqual, Width::Wide)
        }
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => {
            with(Condition::AboveOrEqual, Width::Wide)
        }
        opcode => {
            bail!(Unsupported, "{opcode:?} is not a transfer this unit takes")
        }
    };
    Ok(answer)
}

/// The AArch64 transfer one memory opcode becomes.
///
/// One variant per instruction this convention writes, because the register
/// spelling an instruction takes is the instruction's and not a width the
/// writer may recompute. A mnemonic string beside a `narrow` flag said this
/// before, and the writer decided the letter from the two by comparing the
/// mnemonic against the literal `"ldr"`: every other narrow load is handed an
/// `x` register, which is what `ldrb` and `ldrh` do not have and what an
/// AArch64 assembler refuses outright.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// `ldrsb`, one byte, sign extended.
    LoadSignedByte,

    /// `ldrsh`, two bytes, sign extended.
    LoadSignedHalf,

    /// `ldrsw`, four bytes, sign extended.
    LoadSignedWord,

    /// `ldrb`, one byte, zero extended.
    LoadByte,

    /// `ldrh`, two bytes, zero extended.
    LoadHalf,

    /// `ldr`, four bytes, zero extended.
    LoadWord,

    /// `ldr`, eight bytes.
    LoadDouble,

    /// `strb`, one byte.
    StoreByte,

    /// `strh`, two bytes.
    StoreHalf,

    /// `str`, four bytes.
    StoreWord,

    /// `str`, eight bytes.
    StoreDouble,
}

impl Transfer {
    /// The AArch64 mnemonic, sign and width included.
    #[inline]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::LoadSignedByte => "ldrsb",
            Self::LoadSignedHalf => "ldrsh",
            Self::LoadSignedWord => "ldrsw",
            Self::LoadByte => "ldrb",
            Self::LoadHalf => "ldrh",
            Self::LoadWord | Self::LoadDouble => "ldr",
            Self::StoreByte => "strb",
            Self::StoreHalf => "strh",
            Self::StoreWord | Self::StoreDouble => "str",
        }
    }

    /// Whether the transfer reads memory rather than writing it.
    #[inline]
    pub const fn loads(self) -> bool {
        matches!(
            self,
            Self::LoadSignedByte
                | Self::LoadSignedHalf
                | Self::LoadSignedWord
                | Self::LoadByte
                | Self::LoadHalf
                | Self::LoadWord
                | Self::LoadDouble
        )
    }

    /// How many bytes the transfer moves.
    #[inline]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::LoadSignedByte | Self::LoadByte | Self::StoreByte => 1,
            Self::LoadSignedHalf | Self::LoadHalf | Self::StoreHalf => 2,
            Self::LoadSignedWord | Self::LoadWord | Self::StoreWord => 4,
            Self::LoadDouble | Self::StoreDouble => 8,
        }
    }

    /// The register spelling this transfer's value operand takes.
    ///
    /// `ldrb`, `ldrh`, `strb` and `strh` name a `w` register and nothing
    /// else. The byte and the halfword are zero extended to the whole
    /// register by the instruction itself, so an `x` operand is not a wider
    /// form of them: it is text the assembler refuses. The signed loads are
    /// the opposite case and have both spellings, and the `x` one is what
    /// carries the sign into the whole register.
    #[inline]
    pub const fn register(self) -> Width {
        match self {
            Self::LoadSignedByte
            | Self::LoadSignedHalf
            | Self::LoadSignedWord
            | Self::LoadDouble
            | Self::StoreDouble => Width::Wide,
            Self::LoadByte
            | Self::LoadHalf
            | Self::LoadWord
            | Self::StoreByte
            | Self::StoreHalf
            | Self::StoreWord => Width::Narrow,
        }
    }
}

/// The scaled register an indexed address adds to its base.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScaledIndex {
    /// The guest register that supplies the index.
    pub register: u8,

    /// How far its low word is shifted before it is added.
    pub shift: u8,
}

/// The complete address one memory step carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Which address family supplied the operands.
    pub family: AddressFamily,

    /// The guest register that supplies the base.
    pub base: u8,

    /// The scaled index, present only for an indexed family.
    pub index: Option<ScaledIndex>,

    /// The signed displacement added in the guest's address width.
    pub displacement: i64,
}

impl Address {
    /// Builds one address from a selected instruction's flat operands.
    #[inline]
    pub fn selected(
        family: AddressFamily,
        base: u8,
        index: u8,
        scale: u32,
        displacement: i64,
    ) -> Result<Self> {
        let index = match family {
            AddressFamily::Indexed => {
                let Ok(shift) = u8::try_from(scale) else {
                    bail!(
                        InvalidData,
                        "an indexed address carries a scale wider than one byte"
                    )
                };
                if shift >= 32 {
                    bail!(
                        Unsupported,
                        "a 32-bit indexed address cannot shift by {shift}"
                    )
                }
                Some(ScaledIndex {
                    register: index,
                    shift,
                })
            }
            AddressFamily::Offset | AddressFamily::Zero => None,
            AddressFamily::Guarded => bail!(
                Unsupported,
                "a guarded address carries a bound this convention checks nowhere"
            ),
        };
        let Ok(displacement) = i32::try_from(displacement) else {
            bail!(
                InvalidData,
                "an address displacement does not fit its signed word"
            )
        };
        Ok(Self {
            family,
            base,
            index,
            displacement: i64::from(displacement),
        })
    }
}

/// Answers the access one load or store tag names.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it
/// rather than derived here from the tag's position in the registry's run.
/// Deriving it is a second statement of that layout, and it would have gone
/// quietly wrong the first time the run grew, which it since has.
///
/// The mnemonic is this crate's own, because only the emitted text needs it,
/// and it follows from the direction, the width and the sign.
pub fn access(operation: u32) -> Result<Transfer> {
    let opcode = named(operation)?;
    let Some(shape) =
        ::polyasm_format::access::access(opcode).filter(|shape| {
            shape.atomic.is_none()
                && shape.address_bytes == ADDRESSED_BYTES
                && !matches!(shape.family, AddressFamily::Guarded)
                && matches!(shape.value, Value::Integer { .. })
                && !matches!(shape.order, Some(ByteOrder::Big))
        })
    else {
        bail!(
            Unsupported,
            "{opcode:?} is not an access this unit addresses: a guarded one \
             carries a bound this convention checks nowhere, and an \
             eight-byte address is not the one it forms"
        )
    };
    let reads = matches!(shape.direction, Direction::Read);
    let signed = matches!(shape.value, Value::Integer { signed: true });
    let answer = match (reads, signed, shape.width.bytes()) {
        (true, true, 1) => Transfer::LoadSignedByte,
        (true, true, 2) => Transfer::LoadSignedHalf,
        (true, true, 4) => Transfer::LoadSignedWord,
        (true, false, 1) => Transfer::LoadByte,
        (true, false, 2) => Transfer::LoadHalf,
        (true, false, 4) => Transfer::LoadWord,
        (true, false, 8) => Transfer::LoadDouble,
        (false, _, 1) => Transfer::StoreByte,
        (false, _, 2) => Transfer::StoreHalf,
        (false, _, 4) => Transfer::StoreWord,
        (false, _, 8) => Transfer::StoreDouble,
        (_, _, width) => bail!(
            Unsupported,
            "{opcode:?} moves {width} bytes at that sign, which this \
             convention has no transfer for"
        ),
    };
    Ok(answer)
}

/// The float access one memory opcode names.
///
/// Two fields and not three: what a float access moves is the view's own
/// answer, because a float is not extended and the bit pattern that crosses
/// is the value. That is the whole difference from [`Transfer`], and the
/// reason this is a type of its own rather than four more variants of it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloatAccess {
    /// Whether the step reads memory rather than writing it.
    pub load: bool,

    /// The view of the floating file the value crosses through.
    pub width: float::Width,
}

/// Answers the float access one load or store tag names.
///
/// The same questions [`access`] asks, minus the one about the value's kind:
/// this is only reached where the registry already answered that the value is
/// a float. A guarded access is refused for the reason it is refused there,
/// and a big-endian one because no AArch64 transfer reverses while it moves.
pub fn float_accessed(operation: u32) -> Result<FloatAccess> {
    let opcode = named(operation)?;
    let Some(width) = float::accessed(opcode) else {
        bail!(Unsupported, "{opcode:?} moves no float this machine names")
    };
    let Some(shape) =
        ::polyasm_format::access::access(opcode).filter(|shape| {
            shape.atomic.is_none()
                && shape.address_bytes == ADDRESSED_BYTES
                && !matches!(shape.family, AddressFamily::Guarded)
                && !matches!(shape.order, Some(ByteOrder::Big))
        })
    else {
        bail!(
            Unsupported,
            "{opcode:?} is not a float access this unit addresses: a guarded \
             one carries a bound this convention checks nowhere, a \
             big-endian one reverses bytes no transfer reverses, and an \
             eight-byte address is not the one it forms"
        )
    };
    Ok(FloatAccess {
        load: matches!(shape.direction, Direction::Read),
        width,
    })
}

/// Writes one float access, address and all.
pub fn float_transfer(
    sink: &mut Sink<'_>,
    shape: FloatAccess,
    register: u8,
    addressed: Address,
) -> Result<()> {
    address(sink, addressed)?;
    float::transfer(sink, shape.width, shape.load, register, SCRATCH, 0)
}

/// Writes one floating-point step that touches no memory.
pub fn floating(
    sink: &mut Sink<'_>,
    shape: float::Shape,
    registers: [u8; FLOAT_SLOTS],
    constant: Option<u64>,
) -> Result<()> {
    float::lower(sink, shape, registers, constant)
}

/// Writes the head of the emitted image.
pub fn header(sink: &mut Sink<'_>) -> Result<()> {
    sink.text(".text\n.balign 4\n\n")
}

/// Writes the head of one record's procedure.
pub fn open(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(".globl ")?;
    name(sink, options, record)?;
    sink.newline()?;
    sink.text(".type ")?;
    name(sink, options, record)?;
    sink.text(", %function")?;
    sink.newline()?;
    name(sink, options, record)?;
    sink.text(":")?;
    sink.newline()?;
    sink.text("    stp x29, x30, [sp, #-32]!\n    str x28, [sp, #16]\n    mov x29, sp\n    sub sp, sp, #2048\n    mov x28, sp\n    mov x20, #128\n    mov x21, x28\n1:\n    str xzr, [x21, #8]\n    add x21, x21, #16\n    subs x20, x20, #1\n    b.ne 1b\n")
}

/// Writes everything after the last instruction of one record's procedure.
pub fn close(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(".size ")?;
    name(sink, options, record)?;
    sink.text(", . - ")?;
    name(sink, options, record)?;
    sink.newline()?;
    sink.newline()
}

/// Writes one whole instruction, indented and ended.
fn instruction(sink: &mut Sink<'_>, text: &str) -> Result<()> {
    sink.indent(BODY)?;
    sink.text(text)?;
    sink.newline()
}

/// Writes one constant into a register, in as many halfwords as it takes.
pub fn constant(sink: &mut Sink<'_>, into: u8, value: u64) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("movz ")?;
    sink.wide(into)?;
    sink.text(", #")?;
    sink.decimal(value & 0xffff)?;
    sink.newline()?;
    for half in 1..4 {
        let part = (value >> (half * 16)) & 0xffff;
        if part == 0 {
            continue;
        }
        sink.indent(BODY)?;
        sink.text("movk ")?;
        sink.wide(into)?;
        sink.text(", #")?;
        sink.decimal(part)?;
        sink.text(", lsl #")?;
        sink.decimal(half * 16)?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one register-to-register move.
pub fn moved(sink: &mut Sink<'_>, into: u8, from: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov ")?;
    sink.wide(into)?;
    sink.text(", ")?;
    sink.wide(from)?;
    sink.newline()
}

/// Writes one register in the spelling the step reads it at.
fn operand(sink: &mut Sink<'_>, register: u8, width: Width) -> Result<()> {
    match width {
        Width::Narrow => sink.narrow(register),
        Width::Wide => sink.wide(register),
    }
}

/// Writes one arithmetic or comparison step over two registers.
pub fn binary(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    if matches!(
        shape.form,
        Form::Plain(Arithmetic::SignedDivide | Arithmetic::UnsignedDivide)
            | Form::Remainder(_)
    ) {
        sink.indent(BODY)?;
        sink.text("cbnz ")?;
        operand(sink, right, shape.width)?;
        sink.text(", 1f")?;
        sink.newline()?;
        trap(sink, crate::consts::REFUSED_STATUS)?;
        sink.text("1:")?;
        sink.newline()?;
    }
    let arithmetic = match shape.form {
        Form::Compare(condition) => {
            sink.indent(BODY)?;
            sink.text("cmp ")?;
            operand(sink, left, shape.width)?;
            sink.text(", ")?;
            operand(sink, right, shape.width)?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("cset ")?;
            sink.wide(into)?;
            sink.text(", ")?;
            sink.text(condition.mnemonic())?;
            return sink.newline();
        }
        Form::Remainder(divide) => {
            let arithmetic = divide.arithmetic();
            sink.indent(BODY)?;
            sink.text(arithmetic.mnemonic())?;
            sink.text(" ")?;
            operand(sink, SCRATCH, shape.width)?;
            sink.text(", ")?;
            operand(sink, left, shape.width)?;
            sink.text(", ")?;
            operand(sink, right, shape.width)?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("msub ")?;
            operand(sink, into, shape.width)?;
            sink.text(", ")?;
            operand(sink, SCRATCH, shape.width)?;
            sink.text(", ")?;
            operand(sink, right, shape.width)?;
            sink.text(", ")?;
            operand(sink, left, shape.width)?;
            return sink.newline();
        }
        Form::Plain(arithmetic) => arithmetic,
    };
    sink.indent(BODY)?;
    sink.text(arithmetic.mnemonic())?;
    sink.text(" ")?;
    operand(sink, into, shape.width)?;
    sink.text(", ")?;
    operand(sink, left, shape.width)?;
    sink.text(", ")?;
    operand(sink, right, shape.width)?;
    sink.newline()
}

/// Writes one arithmetic step whose right operand is a constant.
///
/// An `add` or a `sub` carries twelve unsigned bits and everything else
/// carries none at all, so a constant that does not fit the instruction is
/// materialised into the scratch register and the step is written over two
/// registers. That is an instruction and never a refusal, which is why this
/// machine answers that it folds.
pub fn binary_constant(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    immediate: i64,
) -> Result<()> {
    let folded = match shape.form {
        Form::Compare(_) => bail!(
            Unsupported,
            "a comparison carries no folded constant in this convention"
        ),
        Form::Remainder(_) => None,
        Form::Plain(arithmetic) => Some(arithmetic)
            .filter(|arithmetic| arithmetic.folds_immediate())
            .filter(|_| (0..=IMMEDIATE_CEILING).contains(&immediate)),
    };
    let Some(arithmetic) = folded else {
        constant(sink, SCRATCH, immediate.to_unsigned())?;
        return binary(sink, shape, into, left, SCRATCH);
    };
    sink.indent(BODY)?;
    sink.text(arithmetic.mnemonic())?;
    sink.text(" ")?;
    operand(sink, into, shape.width)?;
    sink.text(", ")?;
    operand(sink, left, shape.width)?;
    sink.text(", #")?;
    sink.decimal(immediate.to_unsigned())?;
    sink.newline()
}

/// Writes the address one access is driven with.
fn address(sink: &mut Sink<'_>, addressed: Address) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov ")?;
    sink.narrow(SCRATCH)?;
    sink.text(", ")?;
    sink.narrow(addressed.base)?;
    sink.newline()?;
    if matches!(addressed.family, AddressFamily::Zero) {
        sink.indent(BODY)?;
        sink.text("cbnz ")?;
        sink.narrow(SCRATCH)?;
        sink.text(", 1f")?;
        sink.newline()?;
        trap(sink, crate::consts::REFUSED_STATUS)?;
        sink.text("1:")?;
        sink.newline()?;
    }
    if let Some(index) = addressed.index {
        sink.indent(BODY)?;
        sink.text("add ")?;
        sink.narrow(SCRATCH)?;
        sink.text(", ")?;
        sink.narrow(SCRATCH)?;
        sink.text(", ")?;
        sink.narrow(index.register)?;
        if index.shift != 0 {
            sink.text(", lsl #")?;
            sink.decimal(u64::from(index.shift))?;
        }
        sink.newline()?;
    }
    if addressed.displacement != 0 {
        constant(sink, SECOND, addressed.displacement.to_unsigned())?;
        sink.indent(BODY)?;
        sink.text("add ")?;
        sink.narrow(SCRATCH)?;
        sink.text(", ")?;
        sink.narrow(SCRATCH)?;
        sink.text(", ")?;
        sink.narrow(SECOND)?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text("add ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(BASE)?;
    sink.text(", ")?;
    sink.wide(SCRATCH)?;
    sink.newline()
}

/// Writes one access of the window this unit is handed.
pub fn memory(
    sink: &mut Sink<'_>,
    shape: Transfer,
    register: u8,
    addressed: Address,
) -> Result<()> {
    address(sink, addressed)?;
    sink.indent(BODY)?;
    sink.text(shape.mnemonic())?;
    sink.text(" ")?;
    operand(sink, register, shape.register())?;
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    sink.text("]")?;
    sink.newline()
}

/// Writes one indivisible load or store.
///
/// PolyASM carries ordering as a separate fence row. Naturally aligned
/// AArch64 transfers of these widths are single-copy atomic, so this spelling
/// adds no ordering the row did not ask for.
#[inline]
pub fn atomic_transfer(
    sink: &mut Sink<'_>,
    operation: u32,
    register: u8,
    addressed: Address,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = ::polyasm_format::access::access(opcode) else {
        bail!(Unsupported, "{opcode:?} names no atomic transfer")
    };
    let Some(atomic) = shape.atomic else {
        bail!(Unsupported, "{opcode:?} is not an atomic transfer")
    };
    if !matches!(atomic, AtomicOperation::Load | AtomicOperation::Store) {
        bail!(Unsupported, "{opcode:?} is not an atomic load or store")
    }
    if matches!(shape.order, Some(ByteOrder::Big)) {
        bail!(
            Unsupported,
            "this little-endian unit spells no big-endian atomic {opcode:?}"
        )
    }
    let transfer = match (atomic, shape.width.bytes()) {
        (AtomicOperation::Load, 1) => Transfer::LoadByte,
        (AtomicOperation::Load, 2) => Transfer::LoadHalf,
        (AtomicOperation::Load, 4) => Transfer::LoadWord,
        (AtomicOperation::Load, 8) => Transfer::LoadDouble,
        (AtomicOperation::Store, 1) => Transfer::StoreByte,
        (AtomicOperation::Store, 2) => Transfer::StoreHalf,
        (AtomicOperation::Store, 4) => Transfer::StoreWord,
        (AtomicOperation::Store, 8) => Transfer::StoreDouble,
        (_, bytes) => {
            bail!(Unsupported, "this unit spells no {bytes}-byte atomic")
        }
    };
    memory(sink, transfer, register, addressed)
}

/// Writes one ordering fence for the unit's shareable window.
#[inline]
pub fn atomic_fence(sink: &mut Sink<'_>) -> Result<()> {
    instruction(sink, "dmb ish")
}

/// Writes one unconditional transfer.
pub fn jump(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    target: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("b ")?;
    sink.label(&options.module_prefix, target)?;
    sink.newline()
}

/// Writes one conditional transfer, comparator and all.
pub fn branch(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    shape: Comparison,
    left: u8,
    right: u8,
    immediate: i64,
    target: u32,
) -> Result<()> {
    if matches!(shape.right, Right::Immediate)
        && !(0..=IMMEDIATE_CEILING).contains(&immediate)
    {
        constant(sink, SECOND, immediate.to_unsigned())?;
        sink.indent(BODY)?;
        sink.text("cmp ")?;
        operand(sink, left, shape.width)?;
        sink.text(", ")?;
        operand(sink, SECOND, shape.width)?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("b.")?;
        sink.text(shape.condition.mnemonic())?;
        sink.text(" ")?;
        sink.label(&options.module_prefix, target)?;
        return sink.newline();
    }
    sink.indent(BODY)?;
    sink.text("cmp ")?;
    operand(sink, left, shape.width)?;
    sink.text(", ")?;
    match shape.right {
        Right::Second => operand(sink, right, shape.width)?,
        Right::Immediate => {
            sink.text("#")?;
            sink.decimal(immediate.to_unsigned())?;
        }
        Right::Zero => sink.text("#0")?,
    }
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("b.")?;
    sink.text(shape.condition.mnemonic())?;
    sink.text(" ")?;
    sink.label(&options.module_prefix, target)?;
    sink.newline()
}

/// Writes the landing a transfer names.
pub fn landing(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    step: u32,
) -> Result<()> {
    sink.label(&options.module_prefix, step)?;
    sink.text(":")?;
    sink.newline()
}

/// Writes one read of the frame pointer.
pub fn frame_pointer(sink: &mut Sink<'_>, into: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov ")?;
    sink.wide(into)?;
    sink.text(", ")?;
    sink.wide(FRAME_POINTER)?;
    sink.newline()
}

/// Writes one move of the stack pointer.
pub fn frame(sink: &mut Sink<'_>, bytes: u32, opening: bool) -> Result<()> {
    if u64::from(bytes) > IMMEDIATE_CEILING.to_unsigned() {
        constant(sink, SCRATCH, u64::from(bytes))?;
        sink.indent(BODY)?;
        sink.text(if opening {
            "sub sp, sp, "
        } else {
            "add sp, sp, "
        })?;
        sink.wide(SCRATCH)?;
        return sink.newline();
    }
    sink.indent(BODY)?;
    sink.text(if opening {
        "sub sp, sp, #"
    } else {
        "add sp, sp, #"
    })?;
    sink.decimal(u64::from(bytes))?;
    sink.newline()
}

/// The named operands of one frame save or restore.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameSave {
    /// How many guest registers this emitted file exposes.
    pub registers: u32,

    /// The extent reserved for the frame and its saved-register slots.
    pub bytes: u32,

    /// The mask naming the callee-saved guest registers.
    pub preserved: u32,
}

/// Writes the callee-saved bank and then opens its frame.
pub fn push_frame_save(sink: &mut Sink<'_>, saving: FrameSave) -> Result<()> {
    let FrameSave {
        registers,
        bytes,
        preserved,
    } = saving;
    if saved::banked(preserved).is_none() {
        bail!(
            InvalidInput,
            "a frame promises a register mask of {preserved:#x}, which names \
             no preservable bank"
        )
    }
    let Some(saved_bytes) = saved::counted(preserved)
        .checked_mul(u32::try_from(STACK_SLOT_BYTES).unwrap_or(u32::MAX))
    else {
        bail!(InvalidInput, "the saved-register bank exceeds its frame")
    };
    if saved_bytes > bytes {
        bail!(
            InvalidInput,
            "a {bytes} byte frame cannot hold its {saved_bytes} byte saved bank"
        )
    }
    let mut ordinal = 0_u32;
    for bit in 0..u32::BITS {
        if preserved & (1_u32 << bit) == 0 {
            continue;
        }
        let Some(register) = saved::named(bit) else {
            bail!(
                InvalidInput,
                "a frame promises bit {bit}, which names no preservable register"
            )
        };
        admits(registers, register.number())?;
        let Some(displacement) = saved::slot(ordinal) else {
            bail!(Unsupported, "a saved-register slot is not addressable")
        };
        sink.indent(BODY)?;
        sink.text("stur ")?;
        sink.wide(register.number())?;
        sink.text(", [sp, #")?;
        sink.signed(displacement)?;
        sink.text("]")?;
        sink.newline()?;
        ordinal = ordinal.wrapping_add(1);
    }
    frame(sink, bytes, true)
}

/// Closes a frame and restores the callee-saved bank it names.
pub fn pop_frame_restore(
    sink: &mut Sink<'_>,
    restoring: FrameSave,
) -> Result<()> {
    let FrameSave {
        registers,
        bytes,
        preserved,
    } = restoring;
    if saved::banked(preserved).is_none() {
        bail!(
            InvalidInput,
            "a frame restores a register mask of {preserved:#x}, which names \
             no preservable bank"
        )
    }
    let Some(saved_bytes) = saved::counted(preserved)
        .checked_mul(u32::try_from(STACK_SLOT_BYTES).unwrap_or(u32::MAX))
    else {
        bail!(InvalidInput, "the restored-register bank exceeds its frame")
    };
    if saved_bytes > bytes {
        bail!(
            InvalidInput,
            "a {bytes} byte frame cannot hold its {saved_bytes} byte restored bank"
        )
    }
    frame(sink, bytes, false)?;
    let mut ordinal = 0_u32;
    for bit in 0..u32::BITS {
        if preserved & (1_u32 << bit) == 0 {
            continue;
        }
        let Some(register) = saved::named(bit) else {
            bail!(
                InvalidInput,
                "a frame restores bit {bit}, which names no preservable register"
            )
        };
        admits(registers, register.number())?;
        let Some(displacement) = saved::slot(ordinal) else {
            bail!(Unsupported, "a restored-register slot is not addressable")
        };
        sink.indent(BODY)?;
        sink.text("ldur ")?;
        sink.wide(register.number())?;
        sink.text(", [sp, #")?;
        sink.signed(displacement)?;
        sink.text("]")?;
        sink.newline()?;
        ordinal = ordinal.wrapping_add(1);
    }
    Ok(())
}

/// Writes one call of another record.
pub fn call(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("bl ")?;
    name(sink, options, record)?;
    sink.newline()
}

/// Writes one call of whatever record a register names.
///
/// A register holds an ordinal and a branch needs an address, so the ordinal
/// indexes the table this crate writes after the last record. It is the one
/// thing this machine can do that neither the kernel program nor the design
/// can, and it is here because this address space is a real one, with no
/// verifier over it.
pub fn call_indirect(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    register: u8,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("adrp ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("add ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(SCRATCH)?;
    sink.text(", :lo12:")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("ldr ")?;
    sink.wide(SECOND)?;
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(register)?;
    sink.text(", lsl #3]")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("blr ")?;
    sink.wide(SECOND)?;
    sink.newline()
}

/// Writes one atomic read-modify-write.
/// Answers the architecture extension the atomic instructions this machine
/// writes stand behind.
///
/// A call and never a constant, because it is a fact about
/// [`atomic`]'s mnemonic table and belongs beside it: `ldaddal`, `ldclral`,
/// `ldsetal`, `ldeoral`, `swpal` and `casal` are all ARMv8.1-A large-system
/// extension instructions, and an assembler pointed at the base architecture
/// answers `instruction requires: lse` for every one of them.
///
/// Whoever assembles this machine's text has to name it. A judge that names
/// only the triple accepts every body holding no atomic and would refuse
/// every body holding one, which is a judge that reports nothing as long as
/// nothing puts an atomic to it.
#[inline]
pub fn atomic_extension() -> &'static str {
    "lse"
}

pub fn atomic(
    sink: &mut Sink<'_>,
    operation: u32,
    into: u8,
    addressed: Address,
    input: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    if opcode == Opcode::AtomicFence {
        return atomic_fence(sink);
    }
    if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
        bail!(Unsupported, "{opcode:?} is not an atomic step")
    }
    let Some(access) = ::polyasm_format::access::access(opcode) else {
        bail!(Unsupported, "{opcode:?} names no atomic access")
    };
    let Some(atomic) = access.atomic else {
        bail!(Unsupported, "{opcode:?} names no atomic operation")
    };
    if matches!(access.order, Some(ByteOrder::Big)) {
        bail!(
            Unsupported,
            "this little-endian unit spells no big-endian atomic {opcode:?}"
        )
    }
    let (width, suffix) = match access.width.bytes() {
        1 => (Width::Narrow, "b"),
        2 => (Width::Narrow, "h"),
        4 => (Width::Narrow, ""),
        8 => (Width::Wide, ""),
        bytes => bail!(Unsupported, "this unit spells no {bytes}-byte atomic"),
    };
    let mnemonic = match atomic {
        AtomicOperation::Add | AtomicOperation::Sub => "ldaddal",
        AtomicOperation::And => "ldclral",
        AtomicOperation::CompareAndSwap => "casal",
        AtomicOperation::Exchange => "swpal",
        AtomicOperation::Or => "ldsetal",
        AtomicOperation::SignedMax => "ldsmaxal",
        AtomicOperation::SignedMin => "ldsminal",
        AtomicOperation::UnsignedMax => "ldumaxal",
        AtomicOperation::UnsignedMin => "lduminal",
        AtomicOperation::Xor => "ldeoral",
        atomic => bail!(Unsupported, "this unit spells no atomic {atomic:?}"),
    };
    address(sink, addressed)?;
    let atomic_operand = if matches!(atomic, AtomicOperation::Sub) {
        sink.indent(BODY)?;
        sink.text("neg ")?;
        operand(sink, SECOND, width)?;
        sink.text(", ")?;
        operand(sink, input, width)?;
        sink.newline()?;
        SECOND
    } else if matches!(atomic, AtomicOperation::And) {
        sink.indent(BODY)?;
        sink.text("mvn ")?;
        operand(sink, SECOND, width)?;
        sink.text(", ")?;
        operand(sink, input, width)?;
        sink.newline()?;
        SECOND
    } else {
        input
    };
    sink.indent(BODY)?;
    sink.text(mnemonic)?;
    sink.text(suffix)?;
    sink.text(" ")?;
    if matches!(atomic, AtomicOperation::CompareAndSwap) {
        operand(sink, into, width)?;
        sink.text(", ")?;
        operand(sink, input, width)?;
    } else {
        operand(sink, atomic_operand, width)?;
        sink.text(", ")?;
        operand(sink, into, width)?;
    }
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    sink.text("]")?;
    sink.newline()
}

/// Writes one refusal.
pub fn trap(sink: &mut Sink<'_>, kind: u32) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("brk #")?;
    sink.decimal(u64::from(kind & 0xffff))?;
    sink.newline()
}

/// Writes one unary step.
pub fn unary(
    sink: &mut Sink<'_>,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    if let Some(reads) = extension(opcode) {
        return extended(sink, reads, into, from);
    }
    let (mnemonic, width) = match opcode {
        Opcode::Xneg32 => ("neg", Width::Narrow),
        Opcode::Xneg64 => ("neg", Width::Wide),
        Opcode::XBnot32 => ("mvn", Width::Narrow),
        Opcode::XBnot64 => ("mvn", Width::Wide),
        Opcode::Xclz32 => ("clz", Width::Narrow),
        Opcode::Xclz64 => ("clz", Width::Wide),
        opcode => bail!(Unsupported, "this unit spells no {opcode:?}"),
    };
    sink.indent(BODY)?;
    sink.text(mnemonic)?;
    sink.text(" ")?;
    operand(sink, into, width)?;
    sink.text(", ")?;
    operand(sink, from, width)?;
    sink.newline()
}

/// Writes one extension as this unit spells it.
///
/// **How many low bits are read, and whether their highest fills the register
/// above them, are the registry's answers.** This file wrote `sxtb`, `sxth`
/// and `sxtw` beside `u8::MAX`, `u16::MAX` and `u32::MAX`, all six read off
/// the opcode's spelling, the way five other machines in this tree did.
///
/// A signed extension names its source as a narrow register, because the
/// instruction reads a byte, a half word or a word out of it and the
/// assembler picks which by the mnemonic; an unsigned one is an `and` over
/// the whole register against [`Extension::mask`]. The mnemonic is chosen by
/// the byte count the registry states rather than by the row's name, so a row
/// whose stated width changes changes the instruction with it.
fn extended(
    sink: &mut Sink<'_>,
    reads: Extension,
    into: u8,
    from: u8,
) -> Result<()> {
    sink.indent(BODY)?;
    if !reads.is_signed() {
        sink.text("and ")?;
        operand(sink, into, Width::Wide)?;
        sink.text(", ")?;
        operand(sink, from, Width::Wide)?;
        sink.text(", #")?;
        sink.decimal(reads.mask())?;
        return sink.newline();
    }
    let mnemonic = match reads.bytes() {
        1 => "sxtb",
        2 => "sxth",
        4 => "sxtw",
        bytes => bail!(
            Unsupported,
            "this unit sign extends no {bytes} byte operand"
        ),
    };
    sink.text(mnemonic)?;
    sink.text(" ")?;
    operand(sink, into, Width::Wide)?;
    sink.text(", ")?;
    sink.narrow(from)?;
    sink.newline()
}

/// Writes one answer out of a record's procedure.
pub fn ret(sink: &mut Sink<'_>) -> Result<()> {
    instruction(sink, "mov sp, x29")?;
    instruction(sink, "ldr x28, [sp, #16]")?;
    instruction(sink, "ldp x29, x30, [sp], #32")?;
    instruction(sink, "ret")
}

/// Writes the name one record's procedure carries.
fn name(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the table an indirect call reads, once every record is closed.
pub fn table(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    records: &[u32],
) -> Result<()> {
    if records.is_empty() {
        bail!(InvalidInput, "no record is emitted")
    }
    sink.text(".section .rodata\n.balign 8\n.globl ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records\n")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records:\n")?;
    for record in records {
        sink.indent(BODY)?;
        sink.text(".quad ")?;
        name(sink, options, *record)?;
        sink.newline()?;
    }
    sink.text(".text\n")
}
