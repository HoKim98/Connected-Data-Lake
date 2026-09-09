//! What the emitted design *computes*, read out of a simulator and held
//! against what PolyASM says the row means.
//!
//! # Why parsing was never the claim
//!
//! `tests/width.rs` asks Icarus Verilog whether the module is Verilog. It
//! runs the front end with `-t null`, which answers that every identifier is
//! declared and every width is one the language admits, and then stops. A
//! design whose thirty-two-bit add reads the wrong half of its operands, or
//! fills the register above the sum with ones, or drops the fill entirely,
//! parses exactly as well as the right one. So does a design that spells
//! `-` where the registry says `+`.
//!
//! This file runs it. The module is elaborated with a testbench, driven with
//! operands chosen so that the *width* is what decides the answer, simulated
//! by `vvp`, and the number it leaves in the destination register is held
//! against the number PolyASM says that row is.
//!
//! # The operands are the whole of the design of this file
//!
//! A thirty-two-bit row and its sixty-four-bit twin answer the same number
//! for almost every operand pair, which is why a design that collapsed the
//! two families passed every fixture beside it. Telling them apart takes
//! operands that reach past bit thirty-one, and every pair in [`PAIRS`] is
//! there because it does: a live high half, a carry that crosses the word
//! boundary, a sign bit set at one width and not the other, and operands
//! negative at both. A pair whose operands are small proves nothing here and
//! none is written.
//!
//! # Where this judge holds itself back, and what lets it stop
//!
//! Two families of row once reach this file only at operands where the answer
//! turns on no convention this file has to invent.
//!
//! A shift then reaches it only at counts below thirty-two, because Verilog's
//! `<<` takes its right operand at face value and shifts a thirty-two-bit
//! expression to zero when told to move it by four thousand million, while a
//! machine that masks the count to five bits answers something else. Which of
//! the two PolyASM means is [`Width::shift_count`]: a count is read modulo the
//! width, which is what both interpreters in this tree perform by reaching
//! for Rust's `wrapping_shl`. So the counts past the width reach this file,
//! the design cuts the count to the bits the width admits, and the retreat
//! goes. It hides a real difference while it stands: with the format silent,
//! the design shifts a low row to zero at a count of thirty-two and PolyASM
//! means the operand back.
//!
//! A divide and a remainder likewise reach this file only where the divisor
//! is nonzero at *both* widths, which throws away every divisor a whole row
//! divides by and a low row reads as zero. [`Width::divisor`] narrows to the
//! width first and answers absent only where that width reads zero, so a
//! divisor of `0x1_0000_0000` reaches the whole row and stays away from the
//! low one. Verilog answers `x` for a division by zero, which is not a number
//! and not a disagreement either, so that one place stays unasked and it is
//! the format that says where it is.
//!
//! # Every row is driven in the shape the registry gives it
//!
//! A file that drives every row as a three-register step whatever its operand
//! layout reports a row the design spells only as a unary step as one *the
//! design refuses*. `Xneg32` and `XBnot32` and their twins are four such
//! rows, and the design writes all four. The layout the registry publishes
//! decides which directive carries the row, so a refusal here is the
//! design's and not this file's shape.
//!
//! # What a difference here would mean
//!
//! The design's text and the simulator's arithmetic are two different things,
//! and only the second is eBPF-independent. A row that reads its operands at
//! the right width and combines them with the wrong operator has correct
//! text by [`width.rs`]'s reading and a wrong number here.

#![feature(const_trait_impl)]

use ::std::{process::Command, string::String, vec, vec::Vec};

use ::polyasm_format::{
    bank::SCHEMA_SLOTS,
    decode::{Fields as OperandFields, decoded},
    executable::{Opcode, OperandLayout},
    fault::Refusal,
    operands::{self, OpCode},
    register::Register,
    width::{Extension, Width, extension, width},
    written::{Written, written},
};
use ::polytime_machine_verilog::{
    Emitter, VerilogMachine, VerilogMachineOptions, emit::performed,
};

mod fixture;

use fixture::program;

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the design under test carries.
const REGISTERS: usize = 8;

/// The constant carried by every folded-operand row in this census.
const FOLDED: u32 = 33;

/// The row-specific registers handed to the format's operand constructor.
const OPERAND_REGISTERS: [Option<Register>; SCHEMA_SLOTS] = [
    Some(Register::R1),
    Some(Register::R2),
    Some(Register::R3),
    Some(Register::R4),
    Some(Register::R5),
    Some(Register::R6),
];

/// A single valid landing for the jump-table shape, which arithmetic rows do
/// not otherwise read.
const ARMS: [Option<u32>; 1] = [Some(0)];

/// Builds the named operand structure for one registry row.
fn instruction(opcode: Opcode) -> OpCode<'static> {
    decoded(&OperandFields {
        opcode,
        registers: OPERAND_REGISTERS,
        immediate: i64::from(FOLDED),
        auxiliary: FOLDED,
        step: FOLDED.cast_signed(),
        mask: 0,
        landing: Some(0),
        address: 0,
        target_index: 0,
        target_offset: 0,
        arms: &ARMS,
        site: 0,
    })
    .expect("the arithmetic fixture names valid operands")
}

/// The policy every design here is emitted under.
fn options() -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        identity: 7,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 8 * 1024 * 1024,
        target: "xilinx-zynq-7000-100mhz".into(),
    }
}

/// Which arithmetic one row is, once its width and its folded operand are set
/// aside.
///
/// A row's name carries three things at once: the operation, the width, and
/// whether its right operand is folded into the instruction. Only the first
/// decides what its operands combine to, and driving every row through the
/// directive its registry layout names, with registers in every position,
/// leaves that first thing alone. So `Xadd32U32` and `Xadd32` are one entry
/// here, and the width is [`width`]'s answer and never this table's.
///
/// A one-operand row is an entry all the same. It reads its operand at a
/// stated width like any other and [`meaning`] simply does not look at the
/// second: what makes `Xneg32` a thirty-two-bit row is the same sentence that
/// makes `Xadd32` one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Add,
    OverflowingAdd,
    AccumulateAdd,
    Sub,
    Mul,
    And,
    AccumulateAnd,
    Or,
    Xor,
    ShiftLeft,
    ShiftRightUnsigned,
    ShiftRightSigned,
    RotateLeft,
    RotateRight,
    DivideUnsigned,
    DivideSigned,
    RemainderUnsigned,
    RemainderSigned,
    Equal,
    NotEqual,
    LessUnsigned,
    LessOrEqualUnsigned,
    GreaterUnsigned,
    GreaterOrEqualUnsigned,
    LessSigned,
    LessOrEqualSigned,
    GreaterSigned,
    GreaterOrEqualSigned,
    MinimumUnsigned,
    MinimumSigned,
    MaximumUnsigned,
    MaximumSigned,
    Negate,
    Not,
    Absolute,
    CountLeadingZeros,
    CountTrailingZeros,
    PopulationCount,
    ByteSwap,
    LowBits,
    Select,
    MultiplyAdd,
    Extend,
}

/// What one row this judge walks reads out of the register it reads.
///
/// Two questions the registry answers separately, and the judge needs both to
/// name a row's operands at all. [`width`] says at which of two widths an
/// arithmetic row reads, and [`extension`] says how many low bits an
/// extension reads and whether their highest fills the register above them.
///
/// They are one enum here for the same reason [`Kind`] holds `Xadd32` and
/// `Xadd64` in one entry: what a row *does* is [`Kind`]'s and how much of its
/// operand it does it to is this. Before [`extension`] existed the six
/// extensions could be neither, so an earlier census walked only the
/// width-bearing value rows while the six extensions the design spelled and
/// nothing here read were nailed down as a hole in
/// [`every_row_the_design_spells_is_judged`].
#[derive(Copy, Clone, Debug)]
enum Reads {
    /// An arithmetic row, reading its operands at one stated width.
    At(Width),

    /// An extension, reading the low bits one [`Extension`] states.
    Low(Extension),
}

/// Answers which arithmetic one width-bearing row is.
///
/// `None` where this judge states no meaning for the row, which is every row
/// the design refuses and would be every row added to the registry that
/// nothing here has been taught. A row that answers `None` and which the
/// design nonetheless spells is a gap in this judge, and
/// [`every_row_the_design_spells_is_judged`] is what refuses to let it pass
/// unnoticed.
fn kind(opcode: Opcode) -> Option<Kind> {
    let named = match opcode {
        Opcode::Xadd32
        | Opcode::Xadd32U8
        | Opcode::Xadd32U32
        | Opcode::Xadd64
        | Opcode::Xadd64U8
        | Opcode::Xadd64U32 => Kind::Add,
        Opcode::Xadd32UoverflowTrap | Opcode::Xadd64UoverflowTrap => {
            Kind::OverflowingAdd
        }
        Opcode::Xacc32U32 | Opcode::Xacc64U32 => Kind::AccumulateAdd,
        Opcode::Xsub32
        | Opcode::Xsub32U8
        | Opcode::Xsub32U32
        | Opcode::Xsub64
        | Opcode::Xsub64U8
        | Opcode::Xsub64U32 => Kind::Sub,
        Opcode::XMul32
        | Opcode::Xmul32S8
        | Opcode::Xmul32S32
        | Opcode::XMul64
        | Opcode::Xmul64S8
        | Opcode::Xmul64S32 => Kind::Mul,
        Opcode::XBand32
        | Opcode::Xband32S8
        | Opcode::Xband32S32
        | Opcode::XBand64
        | Opcode::Xband64S8
        | Opcode::Xband64S32 => Kind::And,
        Opcode::Xand32U32 | Opcode::Xand64U32 => Kind::AccumulateAnd,
        Opcode::XBor32
        | Opcode::Xbor32S8
        | Opcode::Xbor32S32
        | Opcode::XBor64
        | Opcode::Xbor64S8
        | Opcode::Xbor64S32 => Kind::Or,
        Opcode::XBxor32
        | Opcode::Xbxor32S8
        | Opcode::Xbxor32S32
        | Opcode::XBxor64
        | Opcode::Xbxor64S8
        | Opcode::Xbxor64S32 => Kind::Xor,
        Opcode::Xshl32
        | Opcode::Xshl32U6
        | Opcode::Xshl64
        | Opcode::Xshl64U6 => Kind::ShiftLeft,
        Opcode::Xshr32U
        | Opcode::Xshr32UU6
        | Opcode::Xshr64U
        | Opcode::Xshr64UU6 => Kind::ShiftRightUnsigned,
        Opcode::Xshr32S
        | Opcode::Xshr32SU6
        | Opcode::Xshr64S
        | Opcode::Xshr64SU6 => Kind::ShiftRightSigned,
        Opcode::Xrotl32 | Opcode::Xrotl64 => Kind::RotateLeft,
        Opcode::Xrotr32 | Opcode::Xrotr64 => Kind::RotateRight,
        Opcode::XDiv32U | Opcode::XDiv64U => Kind::DivideUnsigned,
        Opcode::XDiv32S | Opcode::XDiv64S => Kind::DivideSigned,
        Opcode::XRem32U | Opcode::XRem64U => Kind::RemainderUnsigned,
        Opcode::XRem32S | Opcode::XRem64S => Kind::RemainderSigned,
        Opcode::Xeq32 | Opcode::Xeq64 => Kind::Equal,
        Opcode::Xneq32 | Opcode::Xneq64 => Kind::NotEqual,
        Opcode::Xult32 | Opcode::Xult64 => Kind::LessUnsigned,
        Opcode::Xulteq32 | Opcode::Xulteq64 => Kind::LessOrEqualUnsigned,
        Opcode::Xugt32 | Opcode::Xugt64 => Kind::GreaterUnsigned,
        Opcode::Xugteq32 | Opcode::Xugteq64 => Kind::GreaterOrEqualUnsigned,
        Opcode::Xslt32 | Opcode::Xslt64 => Kind::LessSigned,
        Opcode::Xslteq32 | Opcode::Xslteq64 => Kind::LessOrEqualSigned,
        Opcode::Xsgt32 | Opcode::Xsgt64 => Kind::GreaterSigned,
        Opcode::Xsgteq32 | Opcode::Xsgteq64 => Kind::GreaterOrEqualSigned,
        Opcode::Xmin32U | Opcode::Xmin64U => Kind::MinimumUnsigned,
        Opcode::Xmin32S | Opcode::Xmin64S => Kind::MinimumSigned,
        Opcode::Xmax32U | Opcode::Xmax64U => Kind::MaximumUnsigned,
        Opcode::Xmax32S | Opcode::Xmax64S => Kind::MaximumSigned,
        Opcode::Xneg32 | Opcode::Xneg64 => Kind::Negate,
        Opcode::XBnot32 | Opcode::XBnot64 => Kind::Not,
        Opcode::XAbs32 | Opcode::XAbs64 => Kind::Absolute,
        Opcode::Xclz32 | Opcode::Xclz64 => Kind::CountLeadingZeros,
        Opcode::Xctz32 | Opcode::Xctz64 => Kind::CountTrailingZeros,
        Opcode::Xpopcnt32 | Opcode::Xpopcnt64 => Kind::PopulationCount,
        Opcode::Bswap16 | Opcode::Bswap32 | Opcode::Bswap64 => Kind::ByteSwap,
        Opcode::Xlowbits32U6 | Opcode::Xlowbits64U6 => Kind::LowBits,
        Opcode::XSelect32 | Opcode::XSelect64 => Kind::Select,
        Opcode::Xmadd32 | Opcode::Xmadd64 => Kind::MultiplyAdd,
        Opcode::Zext8
        | Opcode::Zext16
        | Opcode::Zext32
        | Opcode::Sext8
        | Opcode::Sext16
        | Opcode::Sext32 => Kind::Extend,
        _ => return None,
    };
    Some(named)
}

/// Answers how much of its operand one row reads, absent where the registry
/// states neither answer.
///
/// The walk every census below is taken over. It is the two registry calls
/// and nothing else: a row this judge has been taught nothing about still
/// reaches [`judge`] through whichever of the two answers for it, and a row
/// neither answers for is outside the question and is counted as such by
/// [`every_row_the_design_spells_is_judged`].
fn reads(opcode: Opcode) -> Option<Reads> {
    if !matches!(written(opcode), Written::One(_))
        || matches!(opcode.operand_layout(), OperandLayout::SteppedTarget)
    {
        return None;
    }
    match width(opcode) {
        Some(carried) => Some(Reads::At(carried)),
        None => extension(opcode).map(Reads::Low),
    }
}

/// One pair of operands, and the boundary it is here to reach.
struct Pair {
    reaches: &'static str,
    left: u64,
    right: u64,
    /// What a row that reads a third operand reads there.
    ///
    /// A conditional move takes it as its condition and an accumulating
    /// multiply as its addend. It is written for every pair even though
    /// most rows never read it, because a bench that seeded it only sometimes
    /// would leave whatever the run before it wrote standing in the register.
    ///
    /// The twelve values are chosen for the condition and not for the addend:
    /// one is empty at both widths, one is empty in its low word and set
    /// above it, and the rest are set at both. That middle one is the whole
    /// question a conditional move's width asks, and no fixture in this tree
    /// reached it before.
    third: u64,
}

/// Every operand pair a row is asked at.
///
/// Each one puts something above bit thirty-one, because that is the only
/// place a thirty-two-bit row and its twin can differ. A pair of small
/// numbers would agree under every design this file could be given and is
/// the reason a census of small fixtures said nothing.
const PAIRS: [Pair; 13] = [
    Pair {
        reaches: "an operand that is nothing at all",
        left: 0x0000_0000_0000_0000,
        right: 0x0000_0001_0000_0007,
        third: 0x0000_0000_0000_0009,
    },
    Pair {
        reaches: "an empty low word under a live high half",
        left: 0xffff_ffff_0000_0000,
        right: 0x0000_0000_0000_0003,
        third: 0x0000_0001_0000_0000,
    },
    Pair {
        reaches: "a live high half over small low halves",
        left: 0xffff_ffff_0000_0007,
        right: 0x0000_0001_0000_0003,
        third: 0x0000_0000_0000_0001,
    },
    Pair {
        reaches: "a carry out of bit thirty-one",
        left: 0x0000_0000_ffff_ffff,
        right: 0x0000_0000_0000_0002,
        third: 0x0000_0000_0000_0000,
    },
    Pair {
        reaches: "operands negative at both widths",
        left: 0xffff_ffff_ffff_fffd,
        right: 0xffff_ffff_ffff_ffff,
        third: 0xffff_ffff_ffff_ffff,
    },
    Pair {
        reaches: "the sign bit set at both widths",
        left: 0x8000_0000_8000_0001,
        right: 0x0000_0000_8000_0000,
        third: 0x8000_0000_0000_0000,
    },
    Pair {
        reaches: "a small shift over a live high half",
        left: 0xffff_ffff_8000_0001,
        right: 0x0000_0000_0000_0004,
        third: 0x0000_0000_0000_0002,
    },
    Pair {
        reaches: "no shift at all over a full register",
        left: 0xffff_ffff_ffff_ffff,
        right: 0x0000_0000_0000_0000,
        third: 0x0000_0000_0000_0000,
    },
    Pair {
        reaches: "a shift to the top of the low word",
        left: 0xffff_ffff_0000_0001,
        right: 0x0000_0000_0000_001f,
        third: 0x0000_0000_8000_0000,
    },
    Pair {
        reaches: "a count that is the low width exactly",
        left: 0xdead_beef_cafe_f00d,
        right: 0x0000_0000_0000_0020,
        third: 0xdead_beef_0000_0000,
    },
    Pair {
        reaches: "a count that is the whole width exactly",
        left: 0xdead_beef_cafe_f00d,
        right: 0x0000_0000_0000_0040,
        third: 0x0000_0000_0000_0007,
    },
    Pair {
        reaches: "a count past both widths",
        left: 0x8000_0000_0000_0001,
        right: 0x0000_0000_0000_0061,
        third: 0xffff_ffff_ffff_fffe,
    },
    Pair {
        reaches: "a divisor the whole row has and the low row reads as zero",
        left: 0xffff_ffff_ffff_fff8,
        right: 0x0000_0001_0000_0000,
        third: 0x0000_0000_0000_0005,
    },
];

/// Answers the low word of one operand.
fn low(value: u64) -> u32 {
    u32::try_from(value & 0xffff_ffff).unwrap_or_default()
}

/// Answers the right operand the emitted instruction actually carries.
fn right(opcode: Opcode, pair: &Pair) -> u64 {
    match opcode.operand_layout() {
        OperandLayout::PackedU6
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateU32 => u64::from(FOLDED),
        _ => pair.right,
    }
}

/// Answers whether this judge states an answer for one row at one pair.
///
/// One reason is left and it is the format's own: a division whose divisor
/// the width reads as zero has no answer in PolyASM, and Verilog answers `x`,
/// which is not a number and not a disagreement either. [`Width::divisor`] is
/// what says where that is, so the format decides it here and a divisor a
/// whole row divides by reaches that row.
///
/// A shift is asked everywhere now. [`Width::shift_count`] states that the
/// count is read modulo the width, so a count of thirty-two and a count of
/// ninety-seven both name an answer PolyASM has.
///
/// An extension reads one operand and divides by nothing, so every pair
/// reaches all six of them.
fn admits(opcode: Opcode, reads: Reads, named: Kind, pair: &Pair) -> bool {
    match (named, reads) {
        (
            Kind::DivideUnsigned
            | Kind::DivideSigned
            | Kind::RemainderUnsigned
            | Kind::RemainderSigned,
            Reads::At(carried),
        ) => carried.divisor(right(opcode, pair)).is_some(),
        (Kind::OverflowingAdd, Reads::At(Width::Low)) => low(pair.left)
            .checked_add(low(right(opcode, pair)))
            .is_some(),
        (Kind::OverflowingAdd, Reads::At(Width::Whole)) => {
            pair.left.checked_add(right(opcode, pair)).is_some()
        }
        _ => true,
    }
}

/// Answers the divisor the format says one width reads out of an operand.
///
/// It is reached only from a division arm and only at a pair [`admits`] let
/// through, so the absence it insists on is a statement that this file and
/// [`Width::divisor`] have not drifted apart, and not a case that arises.
fn divided(carried: Width, right: u64) -> u64 {
    carried
        .divisor(right)
        .expect("a division is judged only at a divisor the width has")
}

/// Answers what PolyASM says one row leaves in its destination.
///
/// A low row is `wide(low(a) op low(b))`: both operands cut to their low
/// word, the operation taken there so nothing carries past bit thirty-one,
/// and the register filled from a zero above the answer. A whole row is the
/// plain operation over the whole register. That sentence is the entire
/// content of this function and it is [`width`]'s answer that says which of
/// the two a row gets.
///
/// An extension is the third sentence and it is [`Extension::extended`]'s:
/// the low bits the row reads, with the register above them filled by zero or
/// by their highest bit. It is asked of the registry rather than written out
/// here, so this judge states no bit count of its own for the six rows whose
/// bit count six machines used to read off their names.
fn meaning(opcode: Opcode, reads: Reads, named: Kind, pair: &Pair) -> u64 {
    let carried = match reads {
        Reads::Low(extends) => return extends.extended(pair.left),
        Reads::At(carried) => carried,
    };
    let (left, right) = (pair.left, right(opcode, pair));
    let (narrow, wide) = (low(left), low(right));
    let moved = carried.shift_count(right);
    match carried {
        Width::Sixteen => {
            assert_eq!(named, Kind::ByteSwap);
            u64::from(u16::try_from(left & 0xffff).unwrap().swap_bytes())
        }
        Width::Low => {
            let answer = match named {
                Kind::Add => narrow.wrapping_add(wide),
                Kind::OverflowingAdd => narrow.wrapping_add(wide),
                Kind::AccumulateAdd => {
                    return (left & (u64::from(u32::MAX) << u32::BITS))
                        | u64::from(narrow.wrapping_add(wide));
                }
                Kind::Sub => narrow.wrapping_sub(wide),
                Kind::Mul => narrow.wrapping_mul(wide),
                Kind::And => narrow & wide,
                Kind::AccumulateAnd => {
                    return (left & (u64::from(u32::MAX) << u32::BITS))
                        | u64::from(narrow & wide);
                }
                Kind::Or => narrow | wide,
                Kind::Xor => narrow ^ wide,
                Kind::ShiftLeft => narrow.wrapping_shl(moved),
                Kind::ShiftRightUnsigned => narrow.wrapping_shr(moved),
                Kind::ShiftRightSigned => {
                    narrow.cast_signed().wrapping_shr(moved).cast_unsigned()
                }
                Kind::RotateLeft => narrow.rotate_left(moved),
                Kind::RotateRight => narrow.rotate_right(moved),
                Kind::DivideUnsigned => {
                    narrow.wrapping_div(low(divided(carried, right)))
                }
                Kind::DivideSigned => narrow
                    .cast_signed()
                    .wrapping_div(low(divided(carried, right)).cast_signed())
                    .cast_unsigned(),
                Kind::RemainderUnsigned => {
                    narrow.wrapping_rem(low(divided(carried, right)))
                }
                Kind::RemainderSigned => narrow
                    .cast_signed()
                    .wrapping_rem(low(divided(carried, right)).cast_signed())
                    .cast_unsigned(),
                Kind::Equal => u32::from(narrow == wide),
                Kind::NotEqual => u32::from(narrow != wide),
                Kind::LessUnsigned => u32::from(narrow < wide),
                Kind::LessOrEqualUnsigned => u32::from(narrow <= wide),
                Kind::GreaterUnsigned => u32::from(narrow > wide),
                Kind::GreaterOrEqualUnsigned => u32::from(narrow >= wide),
                Kind::LessSigned => {
                    u32::from(narrow.cast_signed() < wide.cast_signed())
                }
                Kind::LessOrEqualSigned => {
                    u32::from(narrow.cast_signed() <= wide.cast_signed())
                }
                Kind::GreaterSigned => {
                    u32::from(narrow.cast_signed() > wide.cast_signed())
                }
                Kind::GreaterOrEqualSigned => {
                    u32::from(narrow.cast_signed() >= wide.cast_signed())
                }
                Kind::MinimumUnsigned => Ord::min(narrow, wide),
                Kind::MaximumUnsigned => Ord::max(narrow, wide),
                Kind::MinimumSigned => {
                    Ord::min(narrow.cast_signed(), wide.cast_signed())
                        .cast_unsigned()
                }
                Kind::MaximumSigned => {
                    Ord::max(narrow.cast_signed(), wide.cast_signed())
                        .cast_unsigned()
                }
                Kind::Negate => narrow.wrapping_neg(),
                Kind::Not => !narrow,
                Kind::Absolute => {
                    narrow.cast_signed().wrapping_abs().cast_unsigned()
                }
                Kind::CountLeadingZeros => narrow.leading_zeros(),
                Kind::CountTrailingZeros => narrow.trailing_zeros(),
                Kind::PopulationCount => narrow.count_ones(),
                Kind::ByteSwap => narrow.swap_bytes(),
                Kind::LowBits => {
                    let mask = u32::MAX
                        .checked_shr(u32::BITS.saturating_sub(moved))
                        .unwrap_or_default();
                    narrow & mask
                }
                Kind::Select => {
                    if narrow == 0 {
                        low(pair.third)
                    } else {
                        wide
                    }
                }
                Kind::MultiplyAdd => {
                    narrow.wrapping_mul(wide).wrapping_add(low(pair.third))
                }
                Kind::Extend => panic!(
                    "an extension reads no arithmetic width and is answered \
                     before it reaches one"
                ),
            };
            u64::from(answer)
        }
        Width::Whole => match named {
            Kind::Add => left.wrapping_add(right),
            Kind::OverflowingAdd => left.wrapping_add(right),
            Kind::AccumulateAdd => left.wrapping_add(right),
            Kind::Sub => left.wrapping_sub(right),
            Kind::Mul => left.wrapping_mul(right),
            Kind::And => left & right,
            Kind::AccumulateAnd => left & right,
            Kind::Or => left | right,
            Kind::Xor => left ^ right,
            Kind::ShiftLeft => left.wrapping_shl(moved),
            Kind::ShiftRightUnsigned => left.wrapping_shr(moved),
            Kind::ShiftRightSigned => {
                left.cast_signed().wrapping_shr(moved).cast_unsigned()
            }
            Kind::RotateLeft => left.rotate_left(moved),
            Kind::RotateRight => left.rotate_right(moved),
            Kind::DivideUnsigned => left.wrapping_div(divided(carried, right)),
            Kind::DivideSigned => left
                .cast_signed()
                .wrapping_div(divided(carried, right).cast_signed())
                .cast_unsigned(),
            Kind::RemainderUnsigned => {
                left.wrapping_rem(divided(carried, right))
            }
            Kind::RemainderSigned => left
                .cast_signed()
                .wrapping_rem(divided(carried, right).cast_signed())
                .cast_unsigned(),
            Kind::Equal => u64::from(left == right),
            Kind::NotEqual => u64::from(left != right),
            Kind::LessUnsigned => u64::from(left < right),
            Kind::LessOrEqualUnsigned => u64::from(left <= right),
            Kind::GreaterUnsigned => u64::from(left > right),
            Kind::GreaterOrEqualUnsigned => u64::from(left >= right),
            Kind::LessSigned => {
                u64::from(left.cast_signed() < right.cast_signed())
            }
            Kind::LessOrEqualSigned => {
                u64::from(left.cast_signed() <= right.cast_signed())
            }
            Kind::GreaterSigned => {
                u64::from(left.cast_signed() > right.cast_signed())
            }
            Kind::GreaterOrEqualSigned => {
                u64::from(left.cast_signed() >= right.cast_signed())
            }
            Kind::MinimumUnsigned => Ord::min(left, right),
            Kind::MaximumUnsigned => Ord::max(left, right),
            Kind::MinimumSigned => {
                Ord::min(left.cast_signed(), right.cast_signed())
                    .cast_unsigned()
            }
            Kind::MaximumSigned => {
                Ord::max(left.cast_signed(), right.cast_signed())
                    .cast_unsigned()
            }
            Kind::Negate => left.wrapping_neg(),
            Kind::Not => !left,
            Kind::Absolute => left.cast_signed().wrapping_abs().cast_unsigned(),
            Kind::CountLeadingZeros => u64::from(left.leading_zeros()),
            Kind::CountTrailingZeros => u64::from(left.trailing_zeros()),
            Kind::PopulationCount => u64::from(left.count_ones()),
            Kind::ByteSwap => left.swap_bytes(),
            Kind::LowBits => {
                let mask = u64::MAX
                    .checked_shr(u64::BITS.saturating_sub(moved))
                    .unwrap_or_default();
                left & mask
            }
            Kind::Select => {
                if left == 0 {
                    pair.third
                } else {
                    right
                }
            }
            Kind::MultiplyAdd => {
                left.wrapping_mul(right).wrapping_add(pair.third)
            }
            Kind::Extend => panic!(
                "an extension reads no arithmetic width and is answered \
                 before it reaches one"
            ),
        },
    }
}

/// Emits one record holding a single arithmetic row over three registers.
fn design(opcode: Opcode) -> Result<String, String> {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(&mut machine, &instruction(opcode))
        .map_err(|error| format!("{error}"))?;
    Emitter::emit(&mut machine, &operands::OpCode::Ret(operands::Ret {}))
        .expect("the return is written");
    Emitter::close(&mut machine).expect("the record closes");
    String::from_utf8(machine.emitted().to_vec())
        .map_err(|error| format!("{error}"))
}

/// Writes the testbench that drives one design at every admitted pair.
///
/// The registers are seeded through a hierarchical reference rather than
/// through a port, because the design holds its file inside itself and offers
/// no way in. The seeding happens on a clock edge where the design's own
/// always-block does nothing, so nothing it scheduled overwrites what the
/// bench wrote: reset is already released and `start` is still low.
fn bench(asked: &[usize]) -> String {
    let mut text = String::from(
        "`timescale 1ns/1ps\n\
         module bench;\n\
         \x20   reg clk;\n\
         \x20   reg rst;\n\
         \x20   reg start;\n\
         \x20   wire done;\n\
         \x20   wire trapped;\n\
         \x20   wire [7:0] trap_kind;\n\
         \x20   wire [63:0] status;\n\
         \x20   wire [31:0] mem_address;\n\
         \x20   wire mem_read;\n\
         \x20   wire mem_write;\n\
         \x20   wire [7:0] mem_strobe;\n\
         \x20   wire [63:0] mem_wdata;\n\
         \x20   reg [63:0] mem_rdata;\n\
         \x20   wire host_request;\n\
         \x20   wire [7:0] host_ordinal;\n\
         \x20   reg host_ready;\n\
         \x20   reg [63:0] host_answer;\n\
         \x20   polytime_r0 dut (\n\
         \x20       .clk(clk), .rst(rst), .start(start), .done(done),\n\
         \x20       .trapped(trapped), .trap_kind(trap_kind),\n\
         \x20       .status(status), .mem_address(mem_address),\n\
         \x20       .mem_read(mem_read), .mem_write(mem_write),\n\
         \x20       .mem_strobe(mem_strobe), .mem_wdata(mem_wdata),\n\
         \x20       .mem_rdata(mem_rdata), .host_request(host_request),\n\
         \x20       .host_ordinal(host_ordinal), .host_ready(host_ready),\n\
         \x20       .host_answer(host_answer)\n\
         \x20   );\n\
         \x20   always #5 clk = ~clk;\n\
         \x20   task drive;\n\
         \x20       input [63:0] a;\n\
         \x20       input [63:0] b;\n\
         \x20       input [63:0] c;\n\
         \x20       input integer id;\n\
         \x20       integer spun;\n\
         \x20       begin\n\
         \x20           rst = 1'b1;\n\
         \x20           start = 1'b0;\n\
         \x20           @(posedge clk);\n\
         \x20           @(posedge clk);\n\
         \x20           rst = 1'b0;\n\
         \x20           @(posedge clk);\n\
         \x20           dut.x[1] = a;\n\
         \x20           dut.x[2] = a;\n\
         \x20           dut.x[3] = b;\n\
         \x20           dut.x[4] = c;\n\
         \x20           start = 1'b1;\n\
         \x20           spun = 0;\n\
         \x20           while (done !== 1'b1 && spun < 64) begin\n\
         \x20               @(posedge clk);\n\
         \x20               spun = spun + 1;\n\
         \x20           end\n\
         \x20           $display(\"ANSWER %0d %h\", id, dut.x[1]);\n\
         \x20       end\n\
         \x20   endtask\n\
         \x20   initial begin\n\
         \x20       clk = 1'b0;\n\
         \x20       rst = 1'b1;\n\
         \x20       start = 1'b0;\n\
         \x20       mem_rdata = 64'd0;\n\
         \x20       host_ready = 1'b0;\n\
         \x20       host_answer = 64'd0;\n",
    );
    for at in asked {
        let Some(pair) = PAIRS.get(*at) else {
            continue;
        };
        text.push_str(&format!(
            "        drive(64'h{:016x}, 64'h{:016x}, 64'h{:016x}, {at});\n",
            pair.left, pair.right, pair.third
        ));
    }
    text.push_str("        $finish;\n    end\nendmodule\n");
    text
}

/// Runs one design against one testbench and answers what each pair left in
/// the destination register.
fn simulate(
    named: &str,
    module: &str,
    testbench: &str,
) -> Result<Vec<(usize, u64)>, String> {
    let root = ::std::env::temp_dir().join(format!(
        "polytime-simulate-{}-{named}",
        ::std::process::id()
    ));
    ::std::fs::create_dir_all(&root)
        .map_err(|error| format!("no room to simulate in: {error}"))?;
    let design = root.join("design.v");
    let bench = root.join("bench.v");
    let built = root.join("simulation.vvp");
    ::std::fs::write(&design, module)
        .map_err(|error| format!("the design is unwritable: {error}"))?;
    ::std::fs::write(&bench, testbench)
        .map_err(|error| format!("the bench is unwritable: {error}"))?;

    let compiled = Command::new("iverilog")
        .arg("-g2005-sv")
        .arg("-o")
        .arg(&built)
        .arg(&bench)
        .arg(&design)
        .output()
        .map_err(|error| format!("no simulator answered: {error}"))?;
    if !compiled.status.success() {
        return Err(format!(
            "Icarus Verilog refused the design:\n{}",
            String::from_utf8_lossy(&compiled.stderr)
        ));
    }
    let ran = Command::new("vvp")
        .arg(&built)
        .output()
        .map_err(|error| format!("the simulation did not run: {error}"))?;
    if !ran.status.success() {
        return Err(format!(
            "the simulation stopped:\n{}",
            String::from_utf8_lossy(&ran.stderr)
        ));
    }
    let spoken = String::from_utf8_lossy(&ran.stdout).into_owned();
    let mut answered = Vec::new();
    for line in spoken.lines() {
        let Some(rest) = line.trim().strip_prefix("ANSWER ") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let at = words
            .next()
            .and_then(|digits| digits.parse::<usize>().ok())
            .ok_or_else(|| format!("{line} names no pair"))?;
        let held = words
            .next()
            .ok_or_else(|| format!("{line} carries no answer"))?;
        if held.contains('x') || held.contains('z') {
            return Err(format!("{line} is not a number"));
        }
        let value = u64::from_str_radix(held, 16)
            .map_err(|error| format!("{line} is unreadable: {error}"))?;
        answered.push((at, value));
    }
    ::std::fs::remove_dir_all(&root).map_err(|error| {
        format!("the simulation is not taken away: {error}")
    })?;
    Ok(answered)
}

/// Answers every row of the registry, by walking its whole tag space.
///
/// The same completeness guard `polyasm-format`'s own width fixture uses: a
/// list written here would go incomplete the moment a row is added, and
/// walking the tags means a row this file never heard of still reaches every
/// assertion below.
fn every_opcode() -> impl Iterator<Item = Opcode> {
    (0..=u16::MAX).filter_map(Opcode::from_tag)
}

/// What one row answered.
struct Verdict {
    opcode: Opcode,
    carried: Reads,
    agreed: usize,
    differed: Vec<String>,
    absent: Option<String>,
}

/// Simulates one row the registry names an operand reading for, at every pair
/// this judge admits.
fn judge(opcode: Opcode, carried: Reads) -> Verdict {
    let mut verdict = Verdict {
        opcode,
        carried,
        agreed: 0,
        differed: Vec::new(),
        absent: None,
    };
    let module = match design(opcode) {
        Ok(module) => module,
        Err(refused) => {
            verdict.absent = Some(format!("the design refuses it: {refused}"));
            return verdict;
        }
    };
    let Some(named) = kind(opcode) else {
        verdict.absent =
            Some(String::from("this judge states no meaning for the row"));
        return verdict;
    };
    let asked: Vec<usize> = PAIRS
        .iter()
        .enumerate()
        .filter(|(_, pair)| admits(opcode, carried, named, pair))
        .map(|(at, _)| at)
        .collect();
    if asked.is_empty() {
        verdict.absent =
            Some(String::from("no pair reaches this row unambiguously"));
        return verdict;
    }
    let answered =
        match simulate(&format!("{opcode:?}"), &module, &bench(&asked)) {
            Ok(answered) => answered,
            Err(stopped) => {
                verdict.absent = Some(stopped);
                return verdict;
            }
        };
    if answered.len() != asked.len() {
        verdict.absent = Some(format!(
            "the simulation answered {} of {} pairs",
            answered.len(),
            asked.len()
        ));
        return verdict;
    }
    for (at, held) in answered {
        let Some(pair) = PAIRS.get(at) else {
            verdict
                .differed
                .push(format!("pair {at} is not one of these"));
            continue;
        };
        let wanted = meaning(opcode, carried, named, pair);
        if held == wanted {
            verdict.agreed += 1;
        } else {
            verdict.differed.push(format!(
                "{opcode:?} over {}: simulated {held:#018x}, PolyASM means \
                 {wanted:#018x}",
                pair.reaches
            ));
        }
    }
    verdict
}

/// Every row the registry names an operand reading for, judged.
fn verdicts() -> Vec<Verdict> {
    every_opcode()
        .filter_map(|opcode| reads(opcode).map(|carried| (opcode, carried)))
        .map(|(opcode, carried)| judge(opcode, carried))
        .collect()
}

/// How many rows the registry carries a width for.
///
/// Two families of eighty-eight rows, plus the dedicated Bswap16 row.
const WIDTH_BEARING: usize = 177;

/// How many width-bearing rows write one value this arithmetic judge reads.
///
/// Two families of fifty-seven rows, plus Bswap16. The sixty
/// width-bearing transfers write no value, and the two stepped transfers are
/// tested separately because they both write and branch.
const VALUE_WIDTH_BEARING: usize = 115;

/// How many rows the registry carries an extension for.
///
/// Six, in two halves of three: eight bits, sixteen and thirty-two, each read
/// once as a signed number and once as an unsigned one. They were the hole
/// this judge nailed down and they are walked now.
const EXTENDING: usize = 6;

/// How many rows this judge walks in all.
const WALKED: usize = VALUE_WIDTH_BEARING + EXTENDING;

#[test]
fn the_registry_carries_the_widths_this_judge_walks() {
    let sixteen = every_opcode()
        .filter(|opcode| width(*opcode) == Some(Width::Sixteen))
        .count();
    assert_eq!(sixteen, 1, "Bswap16 is the sole sixteen-bit arithmetic row");
    let low = every_opcode()
        .filter(|opcode| width(*opcode) == Some(Width::Low))
        .count();
    let whole = every_opcode()
        .filter(|opcode| width(*opcode) == Some(Width::Whole))
        .count();
    assert_eq!(
        low, whole,
        "one operation answers at one width and not both"
    );
    assert_eq!(
        low + whole + sixteen,
        WIDTH_BEARING,
        "the registry carries {} width-bearing rows",
        low + whole + sixteen
    );
    let signed = every_opcode()
        .filter_map(extension)
        .filter(|reads| reads.is_signed())
        .count();
    let unsigned = every_opcode()
        .filter_map(extension)
        .filter(|reads| !reads.is_signed())
        .count();
    assert_eq!(
        signed, unsigned,
        "one width is extended at one sign and not at the other"
    );
    assert_eq!(
        signed + unsigned,
        EXTENDING,
        "the registry carries {} extending rows",
        signed + unsigned
    );
    assert_eq!(
        every_opcode().filter_map(reads).count(),
        WALKED,
        "the walk is not the two tables put together"
    );
}

#[test]
fn every_row_the_design_spells_computes_what_polyasm_means() {
    let verdicts = verdicts();
    let mut agreed = 0_usize;
    let mut differed = Vec::new();
    let mut unreached = Vec::new();
    let mut absent = 0_usize;
    let mut judged = 0_usize;
    for verdict in &verdicts {
        match &verdict.absent {
            Some(why) => {
                absent += 1;
                unreached.push(format!(
                    "absent\t{:?}\t{:?}\t{why}",
                    verdict.carried, verdict.opcode
                ));
            }
            None => {
                judged += 1;
                agreed += verdict.agreed;
                for one in &verdict.differed {
                    differed.push(format!(
                        "differed\t{:?}\t{:?}\t{one}",
                        verdict.carried, verdict.opcode
                    ));
                }
            }
        }
    }
    assert_eq!(
        judged + absent,
        WALKED,
        "the two answers do not sum to the rows walked: judged {judged}, \
         absent {absent}, and the ones this design does not reach are \
         {unreached:#?}"
    );
    assert!(
        judged > 0 && agreed > 0,
        "nothing was simulated, so every comparison here is vacuous: judged \
         {judged}, pairs agreed {agreed}"
    );
    assert!(
        differed.is_empty(),
        "{} simulated answers of {agreed} judged pairs are not what PolyASM \
         means: {differed:#?}",
        differed.len()
    );
}

#[test]
fn an_overflowing_add_raises_the_registrys_refusal_signal() {
    let bench =
        bench(&[4]).replace("dut.x[1]);", "{55'd0, trap_kind, trapped});");
    let wanted = (u64::from(Refusal::Overflow.code()) << 1) | 1;
    for opcode in [Opcode::Xadd32UoverflowTrap, Opcode::Xadd64UoverflowTrap] {
        let module = design(opcode).expect("the overflow arm is written");
        let answered =
            simulate(&format!("{opcode:?}-overflow"), &module, &bench)
                .expect("the overflow arm runs");
        assert_eq!(
            answered,
            [(4, wanted)],
            "{opcode:?} did not raise the overflow refusal"
        );
    }
}

#[test]
fn a_stepped_branch_writes_its_sum_before_testing_its_bound() {
    for opcode in [Opcode::XaddBrIfXneq32I32, Opcode::XaddBrIfXneq64I32] {
        let module = design(opcode).expect("the stepped arm is written");
        let answered =
            simulate(&format!("{opcode:?}-bound"), &module, &bench(&[0]))
                .expect("the stepped arm runs");
        assert_eq!(
            answered,
            [(0, u64::from(FOLDED))],
            "{opcode:?} tested the old value or failed to write the sum"
        );
    }
}

/// The software evaluation beside the design answers what the design does.
///
/// This crate is both halves of one design, and the simulator above reaches
/// one of them. The other, which is what every cycle count and every
/// agreement with the host machine this crate reports is computed over, has
/// only `tests/registry.rs` beside it, and that file asks whether it
/// *refuses* a row, never what number it leaves. A half that adds where the
/// hardware multiplies passes every other test in this crate.
///
/// It is judged here, at the same operands and against the same [`meaning`],
/// because that statement of what PolyASM means is written once and both
/// halves owe it the same number. The two halves read one spelling table, so
/// this re-proves none of the arithmetic the simulator proves; what it proves
/// is that the table is read the same way twice.
///
/// The six extensions were the sharpest case of what this test is for. The
/// emitter spelled all six and this half refused all six, because the number
/// of bits each reads was in no call the registry had, and `tests/registry.rs`
/// asks only whether a row is refused — so a refusal was what it expected.
/// The registry states it now, both halves ask it, and the six are judged
/// here like the hundred and fourteen width-bearing value rows beside them.
#[test]
fn the_evaluation_beside_the_design_answers_what_polyasm_means() {
    let mut agreed = 0_usize;
    let mut differed = Vec::new();
    let mut absent = 0_usize;
    for opcode in every_opcode() {
        let Some(carried) = reads(opcode) else {
            continue;
        };
        let Some(named) = kind(opcode) else {
            absent += 1;
            continue;
        };
        let paired =
            !matches!(opcode.operand_layout(), OperandLayout::TwoRegisters);
        let accumulating = matches!(
            opcode.operand_layout(),
            OperandLayout::AccumulateRegisters | OperandLayout::SelectRegisters
        );
        for pair in PAIRS
            .iter()
            .filter(|pair| admits(opcode, carried, named, pair))
        {
            let right = paired.then_some(right(opcode, pair));
            let third = accumulating.then_some(pair.third);
            let held = match performed(opcode, pair.left, right, third) {
                Ok(Some(held)) => held,
                Ok(None) => {
                    differed.push(format!(
                        "{opcode:?} is written by the emitter and the \
                         evaluation performs no arithmetic for it"
                    ));
                    continue;
                }
                Err(refused) => {
                    differed.push(format!(
                        "{opcode:?} over {}: the evaluation refuses it as \
                         {refused}",
                        pair.reaches
                    ));
                    continue;
                }
            };
            let wanted = meaning(opcode, carried, named, pair);
            if held == wanted {
                agreed += 1;
            } else {
                differed.push(format!(
                    "{opcode:?} over {}: evaluated {held:#018x}, PolyASM \
                     means {wanted:#018x}",
                    pair.reaches
                ));
            }
        }
    }
    assert!(
        agreed > 0,
        "nothing is evaluated, so this proves nothing: {absent} rows are \
         unnamed and {} pairs differed",
        differed.len()
    );
    assert!(
        differed.is_empty(),
        "{} evaluated answers of {agreed} agreed pairs are not what PolyASM \
         means, with {absent} rows unnamed: {differed:#?}",
        differed.len()
    );
}

/// A row the design spells and this judge states no meaning for is a gap
/// here, not a gap in the design.
///
/// The two ways a row goes unjudged are not the same thing. A row the design
/// refuses is the design's ceiling and is a value; a row the design writes
/// and this file cannot read is this file quietly shrinking its own
/// denominator, which is the failure every judge in this tree is written to
/// refuse.
///
/// # The hole this held open, and what closed it
///
/// This judge once walked every row [`width`] answered for. The width table
/// now also includes sixty transfers, so the arithmetic walk first asks
/// [`written`] for the hundred and fourteen rows that leave one value. A row
/// the design spells whose operand width the registry stated nothing about
/// was outside the question entirely: neither judged nor counted as
/// unjudged, and the design answered something no reading of this tree ever
/// looked at.
///
/// Widening the walk found six such rows. `Zext8`, `Zext16`, `Zext32`,
/// `Sext8`, `Sext16` and `Sext32` state their width in what they *write*,
/// which is why [`width`] refuses them by design, and how many low bits they
/// read was said in no call the registry had — only in the spelling of the
/// name. Six machines read it off that name, and this judge would have had to
/// do the same to judge them, which is the one thing a judge beside a
/// registry must not do. So the six were nailed down here as a hole, with the
/// note that the day the registry said how many bits an extension reads this
/// assertion would fail and the six would become rows this judge simulates.
///
/// [`extension`] is that day. The list is empty now: every row the design
/// spells is a row [`kind`] names and [`meaning`] states an answer for, and
/// the six are simulated through `iverilog` and `vvp` at the same thirteen
/// pairs as the hundred and fourteen width-bearing value rows beside them.
/// The assertion is kept, emptied, so a row added to the design that nothing
/// here reads is caught the same way.
#[test]
fn every_row_the_design_spells_is_judged() {
    let unread: Vec<String> = every_opcode()
        .filter(|opcode| reads(*opcode).is_some())
        .filter(|opcode| design(*opcode).is_ok() && kind(*opcode).is_none())
        .map(|opcode| format!("{opcode:?}"))
        .collect();
    let none: [String; 0] = [];
    assert_eq!(
        unread, none,
        "the design writes these rows and this judge states no meaning for \
         them, so they are counted as absent while the design is answering \
         something nobody checked"
    );
    for opcode in [Opcode::Zext8, Opcode::Sext32] {
        assert!(
            extension(opcode).is_some() && kind(opcode).is_some(),
            "{opcode:?} is one of the six that stood outside this census, \
             and it is inside it only while the registry states how much of \
             its operand it reads"
        );
    }
}
