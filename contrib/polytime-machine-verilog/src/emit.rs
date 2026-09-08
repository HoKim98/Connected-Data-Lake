//! What a lowering directive becomes in Verilog.
//!
//! A record is one module: a register file, a program counter, a stack
//! pointer and one sequential always-block whose `case (pc)` carries one arm
//! per directive. The position of a directive in the record it is opened
//! for is its state, so a transfer names a position and the case selector is
//! the whole of the control flow.
//!
//! Nothing here walks PolyASM (a backend does that and directs each step), and
//! nothing here allocates: every arm is written straight into the buffer the
//! machine is lent, in one pass, which is why the memory port is registered
//! and read a cycle later rather than decoded by a second block that a single
//! pass could not reach back into.

use ::polyasm_format::{
    board::{AtomicImplementation, InstructionClass},
    executable::{AtomicOperation, ByteOrder, Opcode, OperandLayout},
    fault::{Fault, fault},
    register::Register,
    width::{Extension, Width, extension, width},
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{ARM, PORTS},
    decode::{Relation, Right, access, comparison},
    options::VerilogMachineOptions,
    sink::Sink,
};

/// Refuses a register the emitted file has not.
fn admits(registers: u32, register: Register) -> Result<()> {
    if u32::from(register.number()) >= registers {
        bail!(
            InvalidInput,
            "{register:?} is past the {registers} registers this design has"
        )
    }
    Ok(())
}

/// One Verilog operator, named by what it computes.
///
/// The characters live here and nowhere else. Every shape below names an
/// operator by identity and asks this for the text, which is what keeps the
/// half of this design that writes the module and the half that evaluates it
/// beside it reading one statement. They did not: the evaluation matched the
/// emitter's *display string* against literals, so the meaning of a row was
/// read out of its spelling. A row respelled -- a space moved, `>>>` written
/// `>>> ` -- would still emit correct Verilog and leave the evaluation with
/// no arm, and the row would answer "this design performs no arithmetic
/// here", which every census in this crate reads as a row the design has not
/// got. Spelling is what a name is written as; it is never where a name
/// comes from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Operator {
    Add,
    Subtract,
    Multiply,
    And,
    Or,
    Xor,
    Divide,
    Remainder,
    ShiftLeft,
    ShiftRight,
    ShiftRightArithmetic,
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

impl Operator {
    /// Returns the characters Verilog spells this operator with.
    const fn text(self) -> &'static str {
        match self {
            Self::Add => " + ",
            Self::Subtract => " - ",
            Self::Multiply => " * ",
            Self::And => " & ",
            Self::Or => " | ",
            Self::Xor => " ^ ",
            Self::Divide => " / ",
            Self::Remainder => " % ",
            Self::ShiftLeft => " << ",
            Self::ShiftRight => " >> ",
            Self::ShiftRightArithmetic => " >>> ",
            Self::Equal => " == ",
            Self::NotEqual => " != ",
            Self::Less => " < ",
            Self::LessOrEqual => " <= ",
            Self::Greater => " > ",
            Self::GreaterOrEqual => " >= ",
        }
    }
}

/// The rows a plain infix expression at the row's width answers.
///
/// Each shape below carries only the operators that shape admits, so a
/// combination this design has no arithmetic for is one the type cannot hold
/// and not one a wildcard answers for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Infix {
    Add,
    Subtract,
    Multiply,
    And,
    Or,
    Xor,
    Divide,
    Remainder,
}

impl Infix {
    /// Returns the operator this row is written with.
    const fn operator(self) -> Operator {
        match self {
            Self::Add => Operator::Add,
            Self::Subtract => Operator::Subtract,
            Self::Multiply => Operator::Multiply,
            Self::And => Operator::And,
            Self::Or => Operator::Or,
            Self::Xor => Operator::Xor,
            Self::Divide => Operator::Divide,
            Self::Remainder => Operator::Remainder,
        }
    }
}

/// Which half of a division a row keeps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ratio {
    Quotient,
    Residue,
}

impl Ratio {
    /// Returns the operator this row is written with.
    const fn operator(self) -> Operator {
        match self {
            Self::Quotient => Operator::Divide,
            Self::Residue => Operator::Remainder,
        }
    }
}

/// Which way a shift or a rotation moves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Direction {
    Left,
    Right,
}

impl Direction {
    /// Returns the shift operator this direction is written with.
    const fn operator(self) -> Operator {
        match self {
            Self::Left => Operator::ShiftLeft,
            Self::Right => Operator::ShiftRight,
        }
    }

    /// Returns the way back, which is the second shift a rotation is.
    const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// The six unsigned comparisons this design writes a relation for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Comparison {
    Equal,
    Greater,
    GreaterOrEqual,
    NotEqual,
    Less,
    LessOrEqual,
}

impl Comparison {
    /// Returns the operator this comparison is written with.
    const fn operator(self) -> Operator {
        match self {
            Self::Equal => Operator::Equal,
            Self::Greater => Operator::Greater,
            Self::GreaterOrEqual => Operator::GreaterOrEqual,
            Self::NotEqual => Operator::NotEqual,
            Self::Less => Operator::Less,
            Self::LessOrEqual => Operator::LessOrEqual,
        }
    }
}

/// The two orderings a signed relation asks.
///
/// Equality reads no sign, so the signed family has two rows where the
/// unsigned one has four. The type says so, rather than an arm answering the
/// other two with something.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Order {
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

impl Order {
    /// Returns the operator this ordering is written with.
    const fn operator(self) -> Operator {
        match self {
            Self::Greater => Operator::Greater,
            Self::GreaterOrEqual => Operator::GreaterOrEqual,
            Self::Less => Operator::Less,
            Self::LessOrEqual => Operator::LessOrEqual,
        }
    }
}

/// Which of two operands a choice keeps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Extreme {
    Minimum,
    Maximum,
}

impl Extreme {
    /// Returns the comparison this choice is decided by.
    const fn operator(self) -> Operator {
        match self {
            Self::Minimum => Operator::Less,
            Self::Maximum => Operator::Greater,
        }
    }
}

/// The six shapes that read one operand and no second.
///
/// Which spellings these are is stated once, by [`Spelling::unary`]. Both the
/// directive that writes them and the evaluation that performs them ask that
/// call and then match this closed set, so neither reaches a wildcard and
/// neither can answer a two-operand row as though it were one of these.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Unary {
    /// `-left`, at the row's width, filled above.
    Negate,

    /// `~left`, at the row's width, filled above.
    Not,

    /// `($signed(left) < 0) ? -left : left`.
    Absolute,

    /// A priority chain over the operand's bits, `true` from the top down.
    Scan(bool),

    /// The sum of the operand's bits, which is a population count.
    Population,

    /// The operand's bytes in reverse order.
    ByteSwap,
}

/// What shape of Verilog expression one arithmetic row is written as.
///
/// Signedness is not part of a Verilog operator: it belongs to the operands,
/// so a signed row differs from its unsigned twin in how the operands are
/// written and not in the character between them. Three shapes beyond a plain
/// infix are needed because Verilog answers them directly and nothing else
/// does: a shift whose count PolyASM reads modulo the width, a choice between
/// the two operands, and a rotation, which is two shifts and an or.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Spelling {
    /// `left op right`, at the row's width, filled above.
    Plain(Infix),

    /// `$signed(left) op $signed(right)`, at the row's width, filled above.
    Signed(Ratio),

    /// `left op count`, the count cut to the bits the width admits.
    Shift(Direction),

    /// `$signed(left) >>> count`, which is what makes the shift arithmetic.
    ///
    /// It carries no direction: an arithmetic shift only moves right, because
    /// moving left fills from the bottom and the sign is at the top.
    SignedShift,

    /// `(left op right) ? 1 : 0`, over unsigned operands.
    Relation(Comparison),

    /// `($signed(left) op $signed(right)) ? 1 : 0`.
    SignedRelation(Order),

    /// `(left op right) ? left : right`, over unsigned operands.
    ///
    /// The comparison is what a minimum and a maximum differ in, and the two
    /// arms are always the operands in that order, so which of the two the
    /// row is says which comparison is written.
    Choice(Extreme),

    /// `($signed(left) op $signed(right)) ? left : right`.
    ///
    /// The arms stay unsigned: it is which operand is chosen that the sign
    /// decides, and not what the chosen bits are.
    SignedChoice(Extreme),

    /// `(left way count) | (left back (bits - count))`.
    ///
    /// A rotation left is a shift left over a shift right and a rotation
    /// right is the mirror, so one direction states both shifts and the
    /// second is [`Direction::opposite`] rather than a second thing written
    /// down. A count of zero makes that second shift move by the whole width,
    /// which empties it, and the first shift then answers the operand back,
    /// which is what a rotation by nothing means.
    Rotate(Direction),

    /// `-left`, at the row's width, filled above.
    Negate,

    /// `~left`, at the row's width, filled above.
    Not,

    /// `($signed(left) < 0) ? -left : left`.
    Absolute,

    /// A priority chain over the operand's bits, answering the index of the
    /// first set one and the width where none is.
    ///
    /// `true` walks from the top bit down, which is a count of leading
    /// zeroes; `false` walks from the bottom up, which is a count of trailing
    /// ones' absence. Verilog has no operator for either, and the chain is
    /// what synthesis turns into a priority encoder, so the design states it
    /// rather than reaching for a system function a synthesiser need not have.
    Scan(bool),

    /// `(condition != 0) ? when_true : when_false`, every operand read at the
    /// row's width.
    ///
    /// It reads three operands and is neither the one-operand shape nor the
    /// two-operand one, which is why the directive that carries it is its own
    /// and the two that carry the others refuse it by name.
    Conditional,

    /// `left * right + addend`, at the row's width.
    Accumulate,

    /// The sum of the operand's bits, which is a population count.
    ///
    /// Written as an addition of one-bit selects rather than `$countones`,
    /// which is a SystemVerilog system function and not something every
    /// simulator or synthesiser answers. The sum sits in an assignment whose
    /// left side is the register file's own width, so every term is widened
    /// to that width before it is added and the total cannot wrap.
    Population,

    /// The operand's bytes in reverse order.
    ByteSwap,

    /// The named number of low bits, with every bit above them cleared.
    LowBits,
}

impl Spelling {
    /// Answers the one-operand shape this spelling is, where it is one.
    ///
    /// Which spellings read a single operand is the whole of what separates a
    /// one-operand directive from a two-operand one here, and it is stated
    /// only in this call. A caller that asks gets the shape itself rather
    /// than a yes, so what it matches next is a closed set of six and not
    /// the whole spelling table with a wildcard under it.
    const fn unary(self) -> Option<Unary> {
        match self {
            Self::Negate => Some(Unary::Negate),
            Self::Not => Some(Unary::Not),
            Self::Absolute => Some(Unary::Absolute),
            Self::Scan(leading) => Some(Unary::Scan(leading)),
            Self::Population => Some(Unary::Population),
            Self::ByteSwap => Some(Unary::ByteSwap),
            Self::Plain(_)
            | Self::Signed(_)
            | Self::Shift(_)
            | Self::SignedShift
            | Self::Relation(_)
            | Self::SignedRelation(_)
            | Self::Choice(_)
            | Self::SignedChoice(_)
            | Self::Rotate(_)
            | Self::Conditional
            | Self::Accumulate
            | Self::LowBits => None,
        }
    }
}

/// Answers the Verilog expression one PolyASM step is spelled with.
///
/// The tag is read through the format that published it, so this names a
/// spelling for an opcode and never an opcode of its own.
fn spelling(opcode: Opcode) -> Result<Spelling> {
    Ok(match opcode {
        Opcode::Xadd32 | Opcode::Xadd64 => Spelling::Plain(Infix::Add),
        Opcode::Xsub32 | Opcode::Xsub64 => Spelling::Plain(Infix::Subtract),
        Opcode::XMul32 | Opcode::XMul64 => Spelling::Plain(Infix::Multiply),
        Opcode::XBand32 | Opcode::XBand64 => Spelling::Plain(Infix::And),
        Opcode::XBor32 | Opcode::XBor64 => Spelling::Plain(Infix::Or),
        Opcode::XBxor32 | Opcode::XBxor64 => Spelling::Plain(Infix::Xor),
        Opcode::Xshl32
        | Opcode::Xshl64
        | Opcode::Xshl32U6
        | Opcode::Xshl64U6 => Spelling::Shift(Direction::Left),
        Opcode::Xshr32U
        | Opcode::Xshr64U
        | Opcode::Xshr32UU6
        | Opcode::Xshr64UU6 => Spelling::Shift(Direction::Right),
        Opcode::Xshr32S
        | Opcode::Xshr64S
        | Opcode::Xshr32SU6
        | Opcode::Xshr64SU6 => Spelling::SignedShift,
        Opcode::Xrotl32 | Opcode::Xrotl64 => Spelling::Rotate(Direction::Left),
        Opcode::Xrotr32 | Opcode::Xrotr64 => Spelling::Rotate(Direction::Right),
        Opcode::XDiv32U | Opcode::XDiv64U => Spelling::Plain(Infix::Divide),
        Opcode::XRem32U | Opcode::XRem64U => Spelling::Plain(Infix::Remainder),
        Opcode::XDiv32S | Opcode::XDiv64S => Spelling::Signed(Ratio::Quotient),
        Opcode::XRem32S | Opcode::XRem64S => Spelling::Signed(Ratio::Residue),
        Opcode::Xeq32 | Opcode::Xeq64 => Spelling::Relation(Comparison::Equal),
        Opcode::Xneq32 | Opcode::Xneq64 => {
            Spelling::Relation(Comparison::NotEqual)
        }
        Opcode::Xult32 | Opcode::Xult64 => Spelling::Relation(Comparison::Less),
        Opcode::Xulteq32 | Opcode::Xulteq64 => {
            Spelling::Relation(Comparison::LessOrEqual)
        }
        Opcode::Xugt32 | Opcode::Xugt64 => {
            Spelling::Relation(Comparison::Greater)
        }
        Opcode::Xugteq32 | Opcode::Xugteq64 => {
            Spelling::Relation(Comparison::GreaterOrEqual)
        }
        Opcode::Xslt32 | Opcode::Xslt64 => {
            Spelling::SignedRelation(Order::Less)
        }
        Opcode::Xslteq32 | Opcode::Xslteq64 => {
            Spelling::SignedRelation(Order::LessOrEqual)
        }
        Opcode::Xsgt32 | Opcode::Xsgt64 => {
            Spelling::SignedRelation(Order::Greater)
        }
        Opcode::Xsgteq32 | Opcode::Xsgteq64 => {
            Spelling::SignedRelation(Order::GreaterOrEqual)
        }
        Opcode::Xmin32U | Opcode::Xmin64U => Spelling::Choice(Extreme::Minimum),
        Opcode::Xmax32U | Opcode::Xmax64U => Spelling::Choice(Extreme::Maximum),
        Opcode::Xmin32S | Opcode::Xmin64S => {
            Spelling::SignedChoice(Extreme::Minimum)
        }
        Opcode::Xmax32S | Opcode::Xmax64S => {
            Spelling::SignedChoice(Extreme::Maximum)
        }
        Opcode::Xneg32 | Opcode::Xneg64 => Spelling::Negate,
        Opcode::XBnot32 | Opcode::XBnot64 => Spelling::Not,
        Opcode::XAbs32 | Opcode::XAbs64 => Spelling::Absolute,
        Opcode::Xclz32 | Opcode::Xclz64 => Spelling::Scan(true),
        Opcode::Xctz32 | Opcode::Xctz64 => Spelling::Scan(false),
        Opcode::Xpopcnt32 | Opcode::Xpopcnt64 => Spelling::Population,
        Opcode::Bswap16 | Opcode::Bswap32 | Opcode::Bswap64 => {
            Spelling::ByteSwap
        }
        Opcode::Xlowbits32U6 | Opcode::Xlowbits64U6 => Spelling::LowBits,
        Opcode::XSelect32 | Opcode::XSelect64 => Spelling::Conditional,
        Opcode::Xmadd32 | Opcode::Xmadd64 => Spelling::Accumulate,
        Opcode::Xadd32U8
        | Opcode::Xadd32U32
        | Opcode::Xadd64U8
        | Opcode::Xadd64U32 => Spelling::Plain(Infix::Add),
        Opcode::Xsub32U8
        | Opcode::Xsub32U32
        | Opcode::Xsub64U8
        | Opcode::Xsub64U32 => Spelling::Plain(Infix::Subtract),
        Opcode::Xmul32S8
        | Opcode::Xmul32S32
        | Opcode::Xmul64S8
        | Opcode::Xmul64S32 => Spelling::Plain(Infix::Multiply),
        Opcode::Xband32S8
        | Opcode::Xband32S32
        | Opcode::Xband64S8
        | Opcode::Xband64S32 => Spelling::Plain(Infix::And),
        Opcode::Xbor32S8
        | Opcode::Xbor32S32
        | Opcode::Xbor64S8
        | Opcode::Xbor64S32 => Spelling::Plain(Infix::Or),
        Opcode::Xbxor32S8
        | Opcode::Xbxor32S32
        | Opcode::Xbxor64S8
        | Opcode::Xbxor64S32 => Spelling::Plain(Infix::Xor),
        opcode => bail!(Unsupported, "this design cannot spell {opcode:?}"),
    })
}

/// Answers the Verilog operator one relation is spelled with.
///
/// Signedness is not part of the operator in Verilog: it is a property of
/// the operands, so the comparator wraps them in `$signed` instead and the
/// operator stays the same either way.
const fn relational(relation: Relation) -> Operator {
    match relation {
        Relation::Equal | Relation::Zero => Operator::Equal,
        Relation::Greater => Operator::Greater,
        Relation::GreaterOrEqual => Operator::GreaterOrEqual,
        Relation::Less => Operator::Less,
        Relation::LessOrEqual => Operator::LessOrEqual,
        Relation::NotEqual | Relation::NotZero => Operator::NotEqual,
    }
}

/// Writes `pc <= <position>;`.
fn transfer(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    depth: u32,
    position: u32,
) -> Result<()> {
    sink.indent(depth)?;
    sink.text("pc <= ")?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(";")?;
    sink.newline()
}

/// Opens one case arm.
fn arm(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    sink.indent(ARM)?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(": begin")?;
    sink.newline()
}

/// Closes one case arm.
fn arm_end(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(ARM)?;
    sink.text("end")?;
    sink.newline()
}

/// Answers the opcode one tag names.
///
/// Reached from [`crate::machine`] as well, because the directive road
/// carries an operation tag and has to name the row before it can ask
/// [`crate::select::banked`] which register file the row is in.
pub(crate) fn named(operation: u32) -> Result<Opcode> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}

/// Answers what one arithmetic row leaves in its destination register.
///
/// This is the design's *other* half. The text written above is what the
/// hardware computes and this is what the evaluation beside it computes on
/// one clock edge. Two separate readings of the instruction set leave a row
/// the emitter names an operator for and the evaluation has no arm for, which
/// reaches the hardware as an arm nothing beside it runs. Both read
/// [`spelling`] here, so a row spelled is a row performed, and the census
/// that counts the difference has nothing left to count for the rows in that
/// table.
///
/// That the two share a table does not make the arithmetic self-confirming.
/// What the emitted text computes is settled by a simulator, in
/// `tests/simulate.rs`, against a statement of PolyASM's meaning written
/// there and nowhere near here.
///
/// The six extensions are read the same way and from the same place. They
/// carry no [`Spelling`] because they are not arithmetic, and until the
/// registry stated how many low bits each one reads this half had no way to
/// perform them that was not a second reading of the opcode's name: the
/// design spelled all six and the evaluation beside it refused all six, so
/// what the hardware answered for them was checked by nothing. Both halves
/// ask [`extension`] now.
///
/// `right` is absent for the three one-operand rows and required by every
/// other, so a two-operand row reached without one answers absent rather than
/// reading a number nothing supplied.
///
/// The three answers are three different things and each has its own place. A
/// row this design writes no arithmetic for answers `Ok(None)`, and the
/// caller is what names it. A row whose *operands* have no answer, which is
/// every division by a divisor the width reads as zero, answers `Err`, and
/// the kind is not `Unsupported`, because a refusal spelled that way is read
/// everywhere in this tree as a target lacking the row. It does not lack it.
pub fn performed(
    opcode: Opcode,
    left: u64,
    right: Option<u64>,
    addend: Option<u64>,
) -> Result<Option<u64>> {
    if let Some(reads) = extension(opcode) {
        return Ok(Some(reads.extended(left)));
    }
    let Some(at) = width(opcode) else {
        return Ok(None);
    };
    let first = at.narrowed(left);
    let signed = at.signed(left);
    if fault(opcode) == Some(Fault::Overflow) {
        let Some(whole) = right else {
            return Ok(None);
        };
        let second = at.narrowed(whole);
        let (answer, overflowed) = match at {
            Width::Sixteen => return Ok(None),
            Width::Low => {
                let first = u32::try_from(first).unwrap_or_default();
                let second = u32::try_from(second).unwrap_or_default();
                let (answer, overflowed) = first.overflowing_add(second);
                (u64::from(answer), overflowed)
            }
            Width::Whole => first.overflowing_add(second),
        };
        if overflowed {
            bail!(Interrupted, "{opcode:?} overflowed")
        }
        return Ok(Some(answer));
    }
    if matches!(opcode, Opcode::Xacc32U32 | Opcode::Xacc64U32) {
        let Some(whole) = right else {
            return Ok(None);
        };
        return Ok(Some(match at {
            Width::Sixteen => return Ok(None),
            Width::Low => {
                let answer = u32::try_from(first)
                    .unwrap_or_default()
                    .wrapping_add(u32::try_from(whole).unwrap_or_default());
                (left & (u64::from(u32::MAX) << u32::BITS)) | u64::from(answer)
            }
            Width::Whole => left.wrapping_add(whole),
        }));
    }
    if matches!(opcode, Opcode::Xand32U32 | Opcode::Xand64U32) {
        let Some(whole) = right else {
            return Ok(None);
        };
        return Ok(Some(match at {
            Width::Sixteen => return Ok(None),
            Width::Low => {
                (left & (u64::from(u32::MAX) << u32::BITS))
                    | (first
                        & u64::from(u32::try_from(whole).unwrap_or_default()))
            }
            Width::Whole => left & whole,
        }));
    }
    let Ok(named) = spelling(opcode) else {
        return Ok(None);
    };
    if let Some(one) = named.unary() {
        return Ok(Some(match one {
            Unary::Not => at.narrowed(!first),
            Unary::Negate => at.narrowed(first.wrapping_neg()),
            Unary::Absolute if signed < 0 => at.narrowed(first.wrapping_neg()),
            Unary::Absolute => first,
            Unary::Scan(true) => u64::from(
                first
                    .leading_zeros()
                    .saturating_sub(u64::BITS.saturating_sub(at.bits())),
            ),
            Unary::Scan(false) => {
                u64::from(Ord::min(first.trailing_zeros(), at.bits()))
            }
            Unary::Population => u64::from(first.count_ones()),
            Unary::ByteSwap => match at {
                Width::Sixteen => u64::from(
                    u16::try_from(first).unwrap_or_default().swap_bytes(),
                ),
                Width::Low => u64::from(
                    u32::try_from(first).unwrap_or_default().swap_bytes(),
                ),
                Width::Whole => first.swap_bytes(),
            },
        }));
    }
    let Some(whole) = right else {
        return Ok(None);
    };
    let second = at.narrowed(whole);
    let other = at.signed(whole);
    let moved = at.shift_count(whole);
    let held = |taken: bool| u64::from(taken);
    Ok(Some(match named {
        Spelling::Negate
        | Spelling::Not
        | Spelling::Absolute
        | Spelling::Scan(_)
        | Spelling::Population
        | Spelling::ByteSwap => {
            return Ok(None);
        }
        Spelling::Conditional => {
            let Some(carried) = addend else {
                return Ok(None);
            };
            if at.truth(left) {
                second
            } else {
                at.narrowed(carried)
            }
        }
        Spelling::Accumulate => {
            let Some(carried) = addend else {
                return Ok(None);
            };
            at.narrowed(
                first
                    .wrapping_mul(second)
                    .wrapping_add(at.narrowed(carried)),
            )
        }
        Spelling::Plain(Infix::Add) => at.narrowed(first.wrapping_add(second)),
        Spelling::Plain(Infix::Subtract) => {
            at.narrowed(first.wrapping_sub(second))
        }
        Spelling::Plain(Infix::Multiply) => {
            at.narrowed(first.wrapping_mul(second))
        }
        Spelling::Plain(Infix::And) => first & second,
        Spelling::Plain(Infix::Or) => first | second,
        Spelling::Plain(Infix::Xor) => first ^ second,
        Spelling::Plain(Infix::Divide) => {
            first.wrapping_div(divisor(at, whole)?)
        }
        Spelling::Plain(Infix::Remainder) => {
            first.wrapping_rem(divisor(at, whole)?)
        }
        Spelling::Signed(Ratio::Quotient) => at.narrowed(
            signed
                .wrapping_div(at.signed(divisor(at, whole)?))
                .cast_unsigned(),
        ),
        Spelling::Signed(Ratio::Residue) => at.narrowed(
            signed
                .wrapping_rem(at.signed(divisor(at, whole)?))
                .cast_unsigned(),
        ),
        Spelling::Shift(Direction::Left) => {
            at.narrowed(first.wrapping_shl(moved))
        }
        Spelling::Shift(Direction::Right) => first.wrapping_shr(moved),
        Spelling::SignedShift => {
            at.narrowed(signed.wrapping_shr(moved).cast_unsigned())
        }
        Spelling::Rotate(Direction::Left) => at.narrowed(
            first.wrapping_shl(moved)
                | first.wrapping_shr(at.bits().wrapping_sub(moved)),
        ),
        Spelling::Rotate(Direction::Right) => at.narrowed(
            first.wrapping_shr(moved)
                | first.wrapping_shl(at.bits().wrapping_sub(moved)),
        ),
        Spelling::Relation(Comparison::Equal) => held(first == second),
        Spelling::Relation(Comparison::Greater) => held(first > second),
        Spelling::Relation(Comparison::GreaterOrEqual) => held(first >= second),
        Spelling::Relation(Comparison::NotEqual) => held(first != second),
        Spelling::Relation(Comparison::Less) => held(first < second),
        Spelling::Relation(Comparison::LessOrEqual) => held(first <= second),
        Spelling::SignedRelation(Order::Greater) => held(signed > other),
        Spelling::SignedRelation(Order::GreaterOrEqual) => {
            held(signed >= other)
        }
        Spelling::SignedRelation(Order::Less) => held(signed < other),
        Spelling::SignedRelation(Order::LessOrEqual) => held(signed <= other),
        Spelling::LowBits => {
            let kept = at.shift_count(whole);
            let mask = u64::MAX
                .checked_shr(u64::BITS.saturating_sub(kept))
                .unwrap_or_default();
            first & mask
        }
        Spelling::Choice(Extreme::Minimum) => Ord::min(first, second),
        Spelling::Choice(Extreme::Maximum) => Ord::max(first, second),
        Spelling::SignedChoice(Extreme::Minimum) => {
            if signed < other {
                first
            } else {
                second
            }
        }
        Spelling::SignedChoice(Extreme::Maximum) => {
            if signed > other {
                first
            } else {
                second
            }
        }
    }))
}

/// Answers the divisor a division of one width names, or refuses.
///
/// [`Width::divisor`] is the format's statement that a division by zero has
/// no answer in PolyASM. The refusal is spelled here once so the four
/// division rows cannot disagree about it, and it names the divisor rather
/// than the row, because the row is not the thing that is wrong.
fn divisor(at: Width, named: u64) -> Result<u64> {
    at.divisor(named).ok_or_else(|| {
        error!(
            InvalidData,
            "a division names a divisor the width it reads at makes zero"
        )
    })
}

/// Writes one comparison operand, narrowed and signed the way its tag asks.
///
/// A thirty-two-bit comparison reads the low half of a wider file, and a
/// signed one reads both operands through `$signed`, which is where
/// signedness lives in Verilog: the operator is the same either way.
fn compared(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    register: Register,
    bits: u32,
    signed: bool,
) -> Result<()> {
    let width = bits.min(options.register_bits);
    if signed {
        sink.text("$signed(")?;
    }
    sink.register(register)?;
    if width < options.register_bits {
        sink.text("[")?;
        sink.decimal(u64::from(width) - 1)?;
        sink.text(":0]")?;
    }
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Writes one comparison's constant operand, masked to the width compared.
fn compared_constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    value: i64,
    bits: u32,
    signed: bool,
) -> Result<()> {
    let width = bits.min(options.register_bits);
    if signed {
        sink.text("$signed(")?;
    }
    sink.sized_hexadecimal(width, masked(value.cast_unsigned(), width))?;
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Answers a constant with every bit above `width` dropped.
const fn masked(value: u64, width: u32) -> u64 {
    if width >= u64::BITS {
        value
    } else {
        value & ((1 << width) - 1)
    }
}

/// Writes one narrow value widened into the whole register file word.
fn widened(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    source: &str,
    bits: u32,
    signed: bool,
) -> Result<()> {
    if bits >= options.register_bits {
        return sink.text(source);
    }
    sink.text("{{(XLEN-")?;
    sink.decimal(u64::from(bits))?;
    sink.text("){")?;
    if signed {
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits) - 1)?;
        sink.text("]")?;
    } else {
        sink.text("1'b0")?;
    }
    sink.text("}}, ")?;
    sink.text(source)?;
    sink.text("[")?;
    sink.decimal(u64::from(bits) - 1)?;
    sink.text(":0]}")
}

/// Answers the byte enables one access of `width` bytes asserts.
fn strobe(width: u32) -> Result<u64> {
    match width {
        1 | 2 | 4 | 8 => Ok((1_u64 << width) - 1),
        width => bail!(Unsupported, "this design has no {width}-byte access"),
    }
}

/// Writes the header of one record's module, up to its first arm.
pub(crate) struct ModuleOpening<'a> {
    pub options: &'a VerilogMachineOptions,
    pub record: Option<u32>,
    pub registers: u32,
    pub stack_top: u64,
}

pub(crate) fn module_open(
    sink: &mut Sink<'_>,
    opening: ModuleOpening<'_>,
) -> Result<()> {
    let ModuleOpening {
        options,
        record,
        registers,
        stack_top,
    } = opening;
    sink.text("module ")?;
    match record {
        Some(record) => name(sink, options, record)?,
        None => {
            sink.text(&options.module_prefix)?;
            sink.text("_top")?;
        }
    }
    parameters(sink, options, registers, stack_top)?;
    if record.is_none() {
        sink.text("    input wire [ALEN-1:0] record,\n")?;
        sink.text("    input wire [REGISTERS*XLEN-1:0] arguments,\n")?;
    }
    for port in PORTS {
        sink.indent(1)?;
        sink.text(port)?;
        sink.newline()?;
    }
    sink.text(");\n")?;
    for declaration in [
        "integer index;",
        "reg [XLEN-1:0] x [0:REGISTERS-1];",
        "reg [ALEN-1:0] pc;",
        "reg [ALEN-1:0] sp;",
        "reg [ALEN-1:0] frame_ceiling;",
        "reg [ALEN-1:0] current_record;",
        "integer call_depth;",
        "reg [ALEN-1:0] return_record [0:CALL_DEPTH-1];",
        "reg [ALEN-1:0] return_pc [0:CALL_DEPTH-1];",
        "reg [ALEN-1:0] return_sp [0:CALL_DEPTH-1];",
        "reg [ALEN-1:0] return_ceiling [0:CALL_DEPTH-1];",
        "reg [31:0] phase;",
        "reg host_answered;",
    ] {
        sink.indent(1)?;
        sink.text(declaration)?;
        sink.newline()?;
    }
    match options.board()?.atomic() {
        AtomicImplementation::Serialized => sink.indent(1)?,
        AtomicImplementation::InferredDualPort => {
            sink.indent(1)?;
            sink.text("(* ram_style = \"block\" *) ")?;
        }
        AtomicImplementation::InferredM20k => {
            sink.indent(1)?;
            sink.text("(* ramstyle = \"M20K\" *) ")?;
        }
    }
    sink.text("reg [XLEN-1:0] atomic_result;")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("reg [XLEN-1:0] atomic_write;")?;
    sink.newline()?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("always @(posedge clk) begin")?;
    sink.newline()?;
    sink.indent(2)?;
    sink.text(if options.reset_active_high {
        "if (rst) begin"
    } else {
        "if (!rst) begin"
    })?;
    sink.newline()?;
    for statement in [
        "done <= 1'b0;",
        "trapped <= 1'b0;",
        "trap_kind <= 8'h00;",
        "mem_lock <= 1'b0;",
        "mem_read <= 1'b0;",
        "mem_write <= 1'b0;",
        "mem_strobe <= 8'h00;",
        "mem_address <= {ALEN{1'b0}};",
        "mem_wdata <= {XLEN{1'b0}};",
        "host_request <= 1'b0;",
        "host_ordinal <= 8'h00;",
        "host_answered <= 1'b0;",
        "phase <= 32'd0;",
        "atomic_result <= {XLEN{1'b0}};",
        "pc <= {ALEN{1'b0}};",
        "sp <= STACK_TOP;",
        "frame_ceiling <= STACK_TOP;",
        "call_depth <= 0;",
        "status <= {XLEN{1'b0}};",
        "private_valid <= {((CALL_DEPTH+1)*PRIVATE_SLOTS){1'b0}};",
        "for (index = 0; index < REGISTERS; index = index + 1) begin",
    ] {
        sink.indent(3)?;
        sink.text(statement)?;
        sink.newline()?;
    }
    sink.indent(4)?;
    sink.text(match record {
        Some(_) => "x[index] <= {XLEN{1'b0}};",
        None => "x[index] <= arguments[index*XLEN +: XLEN];",
    })?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("current_record <= ")?;
    match record {
        Some(record) => {
            sink.sized_decimal(options.address_bits, u64::from(record))?
        }
        None => sink.text("record")?,
    }
    sink.text(";\n")?;
    sink.indent(2)?;
    sink.text("end else if (start && !done) begin")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text(match record {
        Some(_) => "case (pc)",
        None => "case (current_record)",
    })?;
    sink.newline()
}

/// Writes everything after the last arm of one record's module.
pub(crate) fn module_close(
    sink: &mut Sink<'_>,
    slots: &alloc::collections::BTreeSet<::polyasm_format::spill::Slot>,
) -> Result<()> {
    sink.indent(ARM)?;
    sink.text("default: begin")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("endcase")?;
    sink.newline()?;
    sink.indent(2)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("end")?;
    sink.newline()?;
    sink.text("localparam integer PRIVATE_SLOTS = ")?;
    sink.decimal(u64::try_from(slots.len().max(1)).map_err(|_| {
        error!(InvalidInput, "private storage exceeds the design")
    })?)?;
    sink.text(";\nreg [63:0] private_values [0:(CALL_DEPTH+1)*PRIVATE_SLOTS-1];\nreg [(CALL_DEPTH+1)*PRIVATE_SLOTS-1:0] private_valid;\n")?;
    for (position, slot) in slots.iter().enumerate() {
        sink.text("localparam integer PRIVATE_SLOT_")?;
        sink.decimal(u64::from(slot.index))?;
        sink.text(" = ")?;
        sink.decimal(u64::try_from(position).map_err(|_| {
            error!(InvalidInput, "private storage exceeds the design")
        })?)?;
        sink.text(";\n")?;
    }
    sink.text("endmodule\n\n")
}

/// Writes the arm one constant becomes.
pub fn constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    register: Register,
    value: u64,
) -> Result<()> {
    admits(registers, register)?;
    let width = options.register_bits;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(register)?;
    sink.text(" <= ")?;
    sink.sized_hexadecimal(width, masked(value, width))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one register-to-register move becomes.
pub fn moved(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    into: Register,
    from: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, from)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    sink.register(from)?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one arithmetic or logical step becomes.
pub fn binary(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    left: Register,
    right: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    admits(registers, right)?;
    let opcode = named(operation)?;
    let spelling = spelling(opcode)?;
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    match spelling {
        Spelling::Negate
        | Spelling::Not
        | Spelling::Absolute
        | Spelling::Scan(_)
        | Spelling::Population
        | Spelling::ByteSwap => bail!(
            Unsupported,
            "{opcode:?} reads one operand and this directive names two"
        ),
        Spelling::Conditional | Spelling::Accumulate | Spelling::LowBits => {
            bail!(
                Unsupported,
                "{opcode:?} does not read two register operands"
            )
        }
        Spelling::Plain(row) => {
            fill(sink, at)?;
            operand(sink, left, at, false)?;
            sink.text(row.operator().text())?;
            operand(sink, right, at, false)?;
            fill_end(sink, at)?;
        }
        Spelling::Signed(half) => {
            fill(sink, at)?;
            operand(sink, left, at, true)?;
            sink.text(half.operator().text())?;
            operand(sink, right, at, true)?;
            fill_end(sink, at)?;
        }
        Spelling::Shift(way) => {
            fill(sink, at)?;
            operand(sink, left, at, false)?;
            sink.text(way.operator().text())?;
            count(sink, right, at)?;
            fill_end(sink, at)?;
        }
        Spelling::SignedShift => {
            fill(sink, at)?;
            operand(sink, left, at, true)?;
            sink.text(Operator::ShiftRightArithmetic.text())?;
            count(sink, right, at)?;
            fill_end(sink, at)?;
        }
        Spelling::Relation(comparison) => {
            sink.text("(")?;
            operand(sink, left, at, false)?;
            sink.text(comparison.operator().text())?;
            operand(sink, right, at, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
        Spelling::SignedRelation(order) => {
            sink.text("(")?;
            operand(sink, left, at, true)?;
            sink.text(order.operator().text())?;
            operand(sink, right, at, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
        Spelling::Choice(extreme) => {
            fill(sink, at)?;
            chosen(sink, left, right, at, extreme, false)?;
            fill_end(sink, at)?;
        }
        Spelling::SignedChoice(extreme) => {
            fill(sink, at)?;
            chosen(sink, left, right, at, extreme, true)?;
            fill_end(sink, at)?;
        }
        Spelling::Rotate(way) => {
            fill(sink, at)?;
            rotated(sink, left, right, at, way)?;
            fill_end(sink, at)?;
        }
    }
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the ternary a minimum or a maximum is.
///
/// The comparison decides and the arms are the operands themselves, never
/// their signed readings: `$signed` states how to *compare* two words and
/// what is written back is the word.
fn chosen(
    sink: &mut Sink<'_>,
    left: Register,
    right: Register,
    at: Width,
    extreme: Extreme,
    signed: bool,
) -> Result<()> {
    sink.text("(")?;
    operand(sink, left, at, signed)?;
    sink.text(extreme.operator().text())?;
    operand(sink, right, at, signed)?;
    sink.text(") ? ")?;
    operand(sink, left, at, false)?;
    sink.text(" : ")?;
    operand(sink, right, at, false)
}

/// Writes the pair of shifts a rotation is.
///
/// The second shift moves by the width less the count, so a count of zero
/// moves it off the end of the operand and leaves the first shift, which
/// moved by nothing, holding the whole answer. The width is the format's and
/// not a number written here, which is what keeps the two families apart.
fn rotated(
    sink: &mut Sink<'_>,
    left: Register,
    right: Register,
    at: Width,
    way: Direction,
) -> Result<()> {
    sink.text("(")?;
    operand(sink, left, at, false)?;
    sink.text(way.operator().text())?;
    count(sink, right, at)?;
    sink.text(") | (")?;
    operand(sink, left, at, false)?;
    sink.text(way.opposite().operator().text())?;
    sink.text("(")?;
    sink.decimal(u64::from(at.bits()))?;
    sink.text(" - ")?;
    count(sink, right, at)?;
    sink.text("))")
}

/// Writes the arm one unary step becomes.
pub fn unary(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    from: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, from)?;
    let opcode = named(operation)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    match extension(opcode) {
        Some(reads) => extended(sink, from, reads)?,
        None => {
            let at = operand_width(opcode)?;
            match spelling(opcode)?.unary() {
                Some(Unary::Negate) => {
                    fill(sink, at)?;
                    sink.text("-")?;
                    operand(sink, from, at, false)?;
                    fill_end(sink, at)?;
                }
                Some(Unary::Not) => {
                    fill(sink, at)?;
                    sink.text("~")?;
                    operand(sink, from, at, false)?;
                    fill_end(sink, at)?;
                }
                Some(Unary::Absolute) => {
                    fill(sink, at)?;
                    sink.text("(")?;
                    operand(sink, from, at, true)?;
                    sink.text(" < 0) ? -")?;
                    operand(sink, from, at, false)?;
                    sink.text(" : ")?;
                    operand(sink, from, at, false)?;
                    fill_end(sink, at)?;
                }
                Some(Unary::Scan(leading)) => {
                    scanned(sink, from, at, leading)?;
                }
                Some(Unary::Population) => population(sink, from, at)?,
                Some(Unary::ByteSwap) => swapped(sink, from, at)?,
                None => bail!(
                    Unsupported,
                    "{opcode:?} reads two operands and this directive names \
                     one"
                ),
            }
        }
    }
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the one arm a conditional move is.
///
/// `x[into] <= (condition != 0) ? when_true : when_false`, every operand read
/// at the row's width and the answer filled above at a narrow one.
///
/// **The condition is read at the row's width**, which
/// [`Width::truth`] states: `XSelect32` asks its low word and `XSelect64` the
/// whole register. Three machines each answered that for themselves and no
/// two agreed, so this one reads it from the format and states nothing of its
/// own.
pub fn conditional_move(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    condition: Register,
    when_true: Register,
    when_false: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, condition)?;
    admits(registers, when_true)?;
    admits(registers, when_false)?;
    let opcode = named(operation)?;
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    fill(sink, at)?;
    sink.text("(")?;
    operand(sink, condition, at, false)?;
    sink.text(" != 0) ? ")?;
    operand(sink, when_true, at, false)?;
    sink.text(" : ")?;
    operand(sink, when_false, at, false)?;
    fill_end(sink, at)?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the one arm a fused multiply-add is.
///
/// `x[into] <= left * right + addend`, at the row's width and filled above at
/// a narrow one. The product and the sum are inside one fill, so a
/// thirty-two-bit row loses whatever leaves its low word at the multiply and
/// again at the add, which is what taking the operation at the width means
/// everywhere else in this design.
pub fn multiply_add(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    left: Register,
    right: Register,
    addend: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    admits(registers, right)?;
    admits(registers, addend)?;
    let opcode = named(operation)?;
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    fill(sink, at)?;
    operand(sink, left, at, false)?;
    sink.text(" * ")?;
    operand(sink, right, at, false)?;
    sink.text(" + ")?;
    operand(sink, addend, at, false)?;
    fill_end(sink, at)?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the priority chain one bit scan is spelled with.
///
/// `x[2][0] ? 0 : x[2][1] ? 1 : ... : <bits>` counts trailing zeroes, and the
/// same chain walked from the top bit down counts leading ones. The tail is
/// the width itself, which is what a scan of a register with no bit set
/// answers, and it is the one answer a chain built by walking the bits cannot
/// reach any other way.
///
/// The chain stops at the bits the row's width admits, so a thirty-two-bit
/// scan never looks at bit thirty-two and answers thirty-two where its low
/// word is empty, whatever the half above it holds. The answer is a count and
/// not a value at the row's width: it fits in a register at either width and
/// no fill is opened around it.
fn scanned(
    sink: &mut Sink<'_>,
    from: Register,
    at: Width,
    leading: bool,
) -> Result<()> {
    let bits = at.bits();
    sink.text("(")?;
    for step in 0..bits {
        let bit = if leading {
            bits.saturating_sub(step).saturating_sub(1)
        } else {
            step
        };
        sink.register(from)?;
        sink.text("[")?;
        sink.decimal(u64::from(bit))?;
        sink.text("] ? ")?;
        sink.decimal(u64::from(step))?;
        sink.text(" : ")?;
    }
    sink.decimal(u64::from(bits))?;
    sink.text(")")
}

/// Writes the sum of one operand's bits, which is its population count.
///
/// Every term is a one-bit select and the sum is context-determined by the
/// assignment it sits in, so the addition happens at the file's width and a
/// count of sixty-four cannot wrap the way it would in a six-bit sum.
fn population(sink: &mut Sink<'_>, from: Register, at: Width) -> Result<()> {
    sink.text("(")?;
    for bit in 0..at.bits() {
        if bit != 0 {
            sink.text(" + ")?;
        }
        sink.register(from)?;
        sink.text("[")?;
        sink.decimal(u64::from(bit))?;
        sink.text("]")?;
    }
    sink.text(")")
}

/// Writes one operand with its bytes in reverse order.
fn swapped(sink: &mut Sink<'_>, from: Register, at: Width) -> Result<()> {
    fill(sink, at)?;
    sink.text("{")?;
    for byte in 0..(at.bits() / u8::BITS) {
        if byte != 0 {
            sink.text(", ")?;
        }
        let low = byte * u8::BITS;
        sink.register(from)?;
        sink.text("[")?;
        sink.decimal(u64::from(low + u8::BITS - 1))?;
        sink.text(":")?;
        sink.decimal(u64::from(low))?;
        sink.text("]")?;
    }
    sink.text("}")?;
    fill_end(sink, at)
}

/// Answers at what width one row reads its operands, or refuses.
///
/// The registry owns the answer. A row this design writes arithmetic for and
/// the format states no width about is a row nothing here can spell without
/// guessing one, and a guess is what wrote every thirty-two-bit family at the
/// file's width.
fn operand_width(opcode: Opcode) -> Result<Width> {
    let Some(answer) = width(opcode) else {
        bail!(
            Unsupported,
            "the format states no operand width for {opcode:?}, and this \
             design will not choose one"
        )
    };
    Ok(answer)
}

/// Writes one operand, cut to the width the row reads it at.
///
/// A row at the file's width is the register and nothing more. A narrower one
/// is its low bits, and the count comes from the format rather than from a
/// number written here.
///
/// `signed` wraps the operand in `$signed`, which is the only place
/// signedness lives in Verilog: a signed divide and an unsigned one are the
/// same `/` over differently read operands, and a design that wrote the
/// operator twice would be stating the difference in the wrong place.
fn operand(
    sink: &mut Sink<'_>,
    register: Register,
    at: Width,
    signed: bool,
) -> Result<()> {
    if signed {
        sink.text("$signed(")?;
    }
    sink.register(register)?;
    if at.is_narrowed() {
        sink.text("[")?;
        sink.decimal(u64::from(at.bits()) - 1)?;
        sink.text(":0]")?;
    }
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Writes one shift count, cut to the bits the row's width admits.
///
/// [`Width::shift_count`] is the format's answer that a count is read modulo
/// the width, and a slice of the low bits is that same mask spelled as
/// hardware: a thirty-two-bit row keeps five bits and a whole one keeps six,
/// which is what [`Width::bits`] being a power of two says. Without it
/// Verilog would take the count at face value and shift the operand to zero
/// wherever PolyASM says the row moves by nothing at all.
fn count(sink: &mut Sink<'_>, register: Register, at: Width) -> Result<()> {
    sink.register(register)?;
    sink.text("[")?;
    sink.decimal(u64::from(at.bits().trailing_zeros()) - 1)?;
    sink.text(":0]")
}

/// Writes the shift distance one folded shift moves by.
///
/// [`count`] cuts a register down to the bits the width admits by slicing it.
/// A literal cannot be sliced, so the cut is performed instead of spelled,
/// and [`Width::shift_count`] is what performs it: the format's own statement
/// that a distance is taken modulo the width, which the interpreter and
/// pulley were already doing and nothing had written down. Cutting it here
/// rather than masking the number by hand is what keeps this design and the
/// software beside it answering one thing for a shift by the width itself.
fn counted_constant(sink: &mut Sink<'_>, at: Width, count: i64) -> Result<()> {
    sink.sized_decimal(
        at.bits().trailing_zeros(),
        u64::from(at.shift_count(count.cast_unsigned())),
    )
}

/// Opens the fill a narrowed result is written into.
///
/// The operation inside is self-determined at the width the concatenation
/// gives it, which is what makes a carry out of the top of a narrowed row
/// disappear the way PolyASM says it does. Writing the operation at the
/// file's width instead would keep that carry and answer a different number.
fn fill(sink: &mut Sink<'_>, at: Width) -> Result<()> {
    if !at.is_narrowed() {
        return Ok(());
    }
    sink.text("{{(XLEN-")?;
    sink.decimal(u64::from(at.bits()))?;
    sink.text("){1'b0}}, (")
}

/// Closes the fill [`fill`] opened.
///
/// A row at the file's width opens no fill and closes none, so it carries no
/// parentheses at all. A design that wrote a pair around every whole-width
/// row states the narrowing in the one place it does not apply.
fn fill_end(sink: &mut Sink<'_>, at: Width) -> Result<()> {
    if !at.is_narrowed() {
        return Ok(());
    }
    sink.text(")}")
}

/// Writes one extension of the low bits of a register.
///
/// How many bits those are and whether the highest of them fills the register
/// above itself are both [`Extension`]'s, and this design states neither. It
/// carried a private `kept` that read the count off the opcode's spelling,
/// the way five other machines in this tree did, and a spelling is not a
/// statement: the registry says it now and every one of the six asks it.
fn extended(
    sink: &mut Sink<'_>,
    from: Register,
    reads: Extension,
) -> Result<()> {
    let bits = u64::from(reads.bits());
    sink.text("{{(XLEN-")?;
    sink.decimal(bits)?;
    sink.text("){")?;
    if reads.is_signed() {
        sink.register(from)?;
        sink.text("[")?;
        sink.decimal(bits.saturating_sub(1))?;
        sink.text("]")?;
    } else {
        sink.text("1'b0")?;
    }
    sink.text("}}, ")?;
    sink.register(from)?;
    sink.text("[")?;
    sink.decimal(bits.saturating_sub(1))?;
    sink.text(":0]}")
}

/// Writes the address the memory port is driven with.
fn address(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    base: Register,
    offset: i64,
) -> Result<()> {
    sink.indent(ARM + 2)?;
    sink.text("mem_address <= ")?;
    sink.register(base)?;
    sink.text("[ALEN-1:0]")?;
    if offset < 0 {
        sink.text(" - ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    } else {
        sink.text(" + ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    }
    sink.text(";")?;
    sink.newline()
}

/// Writes the low `bits` of one memory-port word in the byte order an opcode
/// names.
fn ordered(
    sink: &mut Sink<'_>,
    source: &str,
    bits: u32,
    order: ByteOrder,
) -> Result<()> {
    if matches!(order, ByteOrder::Little) || bits == u8::BITS {
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits - 1))?;
        sink.text(":0]")?;
        return Ok(());
    }
    sink.text("{")?;
    let bytes = bits / u8::BITS;
    for byte in 0..bytes {
        if byte != 0 {
            sink.text(", ")?;
        }
        let low = byte * u8::BITS;
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(low + u8::BITS - 1))?;
        sink.text(":")?;
        sink.decimal(u64::from(low))?;
        sink.text("]")?;
    }
    sink.text("}")
}

/// Writes one ordered memory value zero-extended to the design word.
fn ordered_wide(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    source: &str,
    bits: u32,
    order: ByteOrder,
) -> Result<()> {
    if bits < options.register_bits {
        sink.text("{{(XLEN-")?;
        sink.decimal(u64::from(bits))?;
        sink.text("){1'b0}}, ")?;
        ordered(sink, source, bits, order)?;
        sink.text("}")
    } else {
        ordered(sink, source, bits, order)
    }
}

/// Writes the arm one load becomes.
///
/// The tag names the width and the signedness together, so a signed narrow
/// load is one arm here, with no widening step after it.
/// The port is registered, so the address is driven in the first phase and
/// the answer is taken in the second. That is one arm and two clocks, which
/// is what a block RAM costs.
pub fn load(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    base: Register,
    offset: i64,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = access(opcode).filter(|shape| shape.load) else {
        bail!(Unsupported, "{opcode:?} is not a load this design drives")
    };
    admits(registers, into)?;
    admits(registers, base)?;
    if shape.width * u8::BITS > options.register_bits {
        bail!(
            Unsupported,
            "a {}-bit design cannot carry a {}-bit {opcode:?}",
            options.register_bits,
            shape.width * u8::BITS
        )
    }
    let enables = strobe(shape.width)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase == 32'd0) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase + 32'd1 >= MEMORY_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    widened(sink, options, "mem_rdata", shape.width * 8, shape.signed)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one store becomes.
///
/// The width comes off the tag the same way a load's does, and a tag that
/// names a load is refused here rather than driven onto the write port.
pub fn store(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    from: Register,
    base: Register,
    offset: i64,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = access(opcode).filter(|shape| !shape.load) else {
        bail!(Unsupported, "{opcode:?} is not a store this design drives")
    };
    admits(registers, from)?;
    admits(registers, base)?;
    if shape.width * u8::BITS > options.register_bits {
        bail!(
            Unsupported,
            "a {}-bit design cannot carry a {}-bit {opcode:?}",
            options.register_bits,
            shape.width * u8::BITS
        )
    }
    let enables = strobe(shape.width)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase == 32'd0) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_wdata <= ")?;
    sink.register(from)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase + 32'd1 >= MEMORY_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes one indivisible load through the board's serialized atomic lane.
pub fn atomic_load(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    base: Register,
    offset: i64,
) -> Result<()> {
    let opcode = named(operation)?;
    if !matches!(opcode.operand_layout(), OperandLayout::AtomicLoad) {
        bail!(Unsupported, "{opcode:?} is not an atomic load")
    }
    let shape = ::polyasm_format::access::access(opcode)
        .filter(|shape| matches!(shape.atomic, Some(AtomicOperation::Load)))
        .ok_or_else(|| {
            error!(InvalidData, "{opcode:?} names no atomic load")
        })?;
    let bits = shape.width.bits();
    if bits > options.register_bits {
        bail!(
            Unsupported,
            "a {}-bit design cannot carry a {bits}-bit {opcode:?}",
            options.register_bits
        )
    }
    admits(registers, into)?;
    admits(registers, base)?;
    let enables = strobe(u32::from(shape.width.bytes()))?;
    let order = shape.order.unwrap_or(ByteOrder::Little);

    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase == 32'd0) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase == 32'd1) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_result <= ")?;
    ordered_wide(sink, options, "mem_rdata", bits, order)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd2;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(into)?;
    sink.text(" <= atomic_result;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes one indivisible store through the board's serialized atomic lane.
pub fn atomic_store(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    base: Register,
    offset: i64,
    operand: Register,
) -> Result<()> {
    let opcode = named(operation)?;
    if !matches!(opcode.operand_layout(), OperandLayout::AtomicStore) {
        bail!(Unsupported, "{opcode:?} is not an atomic store")
    }
    let shape = ::polyasm_format::access::access(opcode)
        .filter(|shape| matches!(shape.atomic, Some(AtomicOperation::Store)))
        .ok_or_else(|| {
            error!(InvalidData, "{opcode:?} names no atomic store")
        })?;
    let bits = shape.width.bits();
    if bits > options.register_bits {
        bail!(
            Unsupported,
            "a {}-bit design cannot carry a {bits}-bit {opcode:?}",
            options.register_bits
        )
    }
    admits(registers, base)?;
    admits(registers, operand)?;
    let enables = strobe(u32::from(shape.width.bytes()))?;
    let order = shape.order.unwrap_or(ByteOrder::Little);

    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase == 32'd0) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_write = ")?;
    sink.register(operand)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_wdata <= ")?;
    ordered_wide(sink, options, "atomic_write", bits, order)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase == 32'd1) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd2;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes one indivisible read-modify-write through the board's atomic lane.
pub fn atomic(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    base: Register,
    offset: i64,
    operand: Register,
) -> Result<()> {
    let opcode = named(operation)?;
    if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
        bail!(Unsupported, "{opcode:?} is not an atomic update")
    }
    let shape = ::polyasm_format::access::access(opcode)
        .filter(|shape| shape.atomic.is_some())
        .ok_or_else(|| {
            error!(InvalidData, "{opcode:?} names no atomic update")
        })?;
    let operation = shape.atomic.ok_or_else(|| {
        error!(InvalidData, "{opcode:?} names no atomic operation")
    })?;
    if matches!(operation, AtomicOperation::Load | AtomicOperation::Store) {
        bail!(InvalidData, "{opcode:?} has no read-modify-write operation")
    }
    let bits = shape.width.bits();
    if bits > options.register_bits {
        bail!(
            Unsupported,
            "a {}-bit design cannot carry a {bits}-bit {opcode:?}",
            options.register_bits
        )
    }
    admits(registers, into)?;
    admits(registers, base)?;
    admits(registers, operand)?;
    let enables = strobe(u32::from(shape.width.bytes()))?;
    let order = shape.order.unwrap_or(ByteOrder::Little);

    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase == 32'd0) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase == 32'd1) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_write = ")?;
    ordered_wide(sink, options, "mem_rdata", bits, order)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_result <= atomic_write;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_write[")?;
    sink.decimal(u64::from(bits - 1))?;
    sink.text(":0] = ")?;
    match operation {
        AtomicOperation::CompareAndSwap => {
            sink.text("(atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] == ")?;
            sink.register(into)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]) ? ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] : atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Add => {
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] + ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Sub => {
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] - ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::And => {
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] & ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Or => {
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] | ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Xor => {
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] ^ ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Nand => {
            sink.text("~(atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] & ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0])")?;
        }
        AtomicOperation::Exchange => {
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::SignedMin
        | AtomicOperation::SignedMax
        | AtomicOperation::UnsignedMin
        | AtomicOperation::UnsignedMax => {
            let signed = matches!(
                operation,
                AtomicOperation::SignedMin | AtomicOperation::SignedMax
            );
            let minimum = matches!(
                operation,
                AtomicOperation::SignedMin | AtomicOperation::UnsignedMin
            );
            sink.text("(")?;
            if signed {
                sink.text("$signed(")?;
            }
            sink.text("atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
            if signed {
                sink.text(")")?;
            }
            sink.text(if minimum { " < " } else { " > " })?;
            if signed {
                sink.text("$signed(")?;
            }
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
            if signed {
                sink.text(")")?;
            }
            sink.text(") ? atomic_write[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0] : ")?;
            sink.register(operand)?;
            sink.text("[")?;
            sink.decimal(u64::from(bits - 1))?;
            sink.text(":0]")?;
        }
        AtomicOperation::Load | AtomicOperation::Store => {
            bail!(InvalidData, "{opcode:?} has the wrong atomic operation")
        }
    }
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_wdata <= ")?;
    ordered_wide(sink, options, "atomic_write", bits, order)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd2;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(into)?;
    sink.text(" <= atomic_result;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_lock <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes one ordering barrier for the board's single issued atomic lane.
pub fn atomic_fence(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (phase + 32'd1 >= ATOMIC_CYCLES) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one unconditional transfer becomes.
pub fn jump(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    target: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    transfer(sink, options, ARM + 1, target)?;
    arm_end(sink)
}

/// Writes the arm one conditional transfer becomes.
///
/// The comparator is part of the arm rather than something the design is
/// handed: silicon has no predicate register to consume, and a materialised
/// one would cost an arm to set it and another to test it. So the tag is
/// read for its relation, its width and its signedness, and what is written
/// is one `case` arm whose next program counter is a ternary over the
/// comparison itself.
pub fn branch(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    left: Register,
    right: Register,
    immediate: i64,
    target: u32,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = comparison(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} is not a transfer this design takes"
        )
    };
    admits(registers, left)?;
    if matches!(shape.right, Right::Second) {
        admits(registers, right)?;
    }
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("pc <= (")?;
    compared(sink, options, left, shape.bits, shape.signed)?;
    sink.text(relational(shape.relation).text())?;
    match shape.right {
        Right::Second => {
            compared(sink, options, right, shape.bits, shape.signed)?;
        }
        Right::Immediate => {
            compared_constant(
                sink,
                options,
                immediate,
                shape.bits,
                shape.signed,
            )?;
        }
        Right::Zero => {
            compared_constant(sink, options, 0, shape.bits, shape.signed)?;
        }
    }
    sink.text(") ? ")?;
    sink.sized_decimal(options.address_bits, u64::from(target))?;
    sink.text(" : ")?;
    sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
    sink.text(";")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes an unsigned add whose carry traps the record.
pub fn overflowing_add(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    left: Register,
    right: Register,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    admits(registers, right)?;
    let opcode = named(operation)?;
    if fault(opcode) != Some(Fault::Overflow) {
        bail!(InvalidData, "{opcode:?} is not an overflow-trapping add")
    }
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (({1'b0, ")?;
    operand(sink, left, at, false)?;
    sink.text("} + {1'b0, ")?;
    operand(sink, right, at, false)?;
    sink.text("}) > ")?;
    sink.sized_hexadecimal(at.bits() + 1, masked(u64::MAX, at.bits()))?;
    sink.text(") begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("trapped <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("trap_kind <= ")?;
    sink.sized_decimal(8, u64::from(Fault::Overflow.refusal().code()))?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("status <= {XLEN{1'b1}};")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("done <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    fill(sink, at)?;
    operand(sink, left, at, false)?;
    sink.text(Operator::Add.text())?;
    operand(sink, right, at, false)?;
    fill_end(sink, at)?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes an in-place add followed by a comparison against its bound.
pub fn stepped_add(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    register: Register,
    by: i64,
    bound: u32,
    target: u32,
) -> Result<()> {
    admits(registers, register)?;
    let opcode = named(operation)?;
    if !matches!(
        opcode,
        Opcode::XaddBrIfXneq32I32 | Opcode::XaddBrIfXneq64I32
    ) {
        bail!(InvalidData, "{opcode:?} is not a stepped branch")
    }
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(register)?;
    sink.text(" <= ")?;
    fill(sink, at)?;
    operand(sink, register, at, false)?;
    sink.text(Operator::Add.text())?;
    sink.sized_hexadecimal(at.bits(), masked(by.cast_unsigned(), at.bits()))?;
    fill_end(sink, at)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("pc <= ((")?;
    operand(sink, register, at, false)?;
    sink.text(Operator::Add.text())?;
    sink.sized_hexadecimal(at.bits(), masked(by.cast_unsigned(), at.bits()))?;
    sink.text(") != ")?;
    sink.sized_hexadecimal(at.bits(), u64::from(bound))?;
    sink.text(") ? ")?;
    sink.sized_decimal(options.address_bits, u64::from(target))?;
    sink.text(" : ")?;
    sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
    sink.text(";")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes an unsigned constant into an in-place addition.
pub fn accumulate_add(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    register: Register,
    constant: u32,
) -> Result<()> {
    admits(registers, register)?;
    let opcode = named(operation)?;
    if !matches!(opcode, Opcode::Xacc32U32 | Opcode::Xacc64U32) {
        bail!(InvalidData, "{opcode:?} is not an in-place add")
    }
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(register)?;
    if at.is_narrowed() {
        sink.text("[31:0]")?;
    }
    sink.text(" <= ")?;
    operand(sink, register, at, false)?;
    sink.text(Operator::Add.text())?;
    sink.sized_hexadecimal(at.bits(), u64::from(constant))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes an unsigned constant into an in-place conjunction.
pub fn accumulate_and(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    register: Register,
    constant: u32,
) -> Result<()> {
    admits(registers, register)?;
    let opcode = named(operation)?;
    if !matches!(opcode, Opcode::Xand32U32 | Opcode::Xand64U32) {
        bail!(InvalidData, "{opcode:?} is not an in-place conjunction")
    }
    let at = operand_width(opcode)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(register)?;
    if at.is_narrowed() {
        sink.text("[31:0]")?;
    }
    sink.text(" <= ")?;
    operand(sink, register, at, false)?;
    sink.text(Operator::And.text())?;
    sink.sized_hexadecimal(at.bits(), u64::from(constant))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one arithmetic step with a folded constant becomes.
///
/// A constant is a literal in the expression the arm assigns, so folding costs
/// this design nothing at all, which is why its capabilities answer that it
/// folds and this is not declinable.
pub fn binary_constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: Register,
    left: Register,
    immediate: i64,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    let opcode = named(operation)?;
    let at = operand_width(opcode)?;
    let bits = if at.is_narrowed() {
        at.bits()
    } else {
        options.register_bits
    };
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    match spelling(opcode)? {
        Spelling::Plain(row) => {
            fill(sink, at)?;
            operand(sink, left, at, false)?;
            sink.text(row.operator().text())?;
            sink.sized_hexadecimal(
                bits,
                masked(immediate.cast_unsigned(), bits),
            )?;
            fill_end(sink, at)?;
        }
        Spelling::Shift(way) => {
            fill(sink, at)?;
            operand(sink, left, at, false)?;
            sink.text(way.operator().text())?;
            counted_constant(sink, at, immediate)?;
            fill_end(sink, at)?;
        }
        Spelling::SignedShift => {
            fill(sink, at)?;
            operand(sink, left, at, true)?;
            sink.text(Operator::ShiftRightArithmetic.text())?;
            counted_constant(sink, at, immediate)?;
            fill_end(sink, at)?;
        }
        Spelling::LowBits => {
            fill(sink, at)?;
            operand(sink, left, at, false)?;
            sink.text(" & ({")?;
            sink.decimal(u64::from(at.bits()))?;
            sink.text("{1'b1}} >> (")?;
            sink.decimal(u64::from(at.bits()))?;
            sink.text(" - ")?;
            counted_constant(sink, at, immediate)?;
            sink.text("))")?;
            fill_end(sink, at)?;
        }
        Spelling::Signed(_)
        | Spelling::Relation(_)
        | Spelling::SignedRelation(_)
        | Spelling::Choice(_)
        | Spelling::SignedChoice(_)
        | Spelling::Rotate(_)
        | Spelling::Negate
        | Spelling::Not
        | Spelling::Absolute
        | Spelling::Scan(_)
        | Spelling::Population
        | Spelling::ByteSwap
        | Spelling::Conditional
        | Spelling::Accumulate => bail!(
            Unsupported,
            "{opcode:?} folds no constant in this design: a plain infix row \
             and a shift read their right operand as a literal, and a \
             comparison, a choice and a rotation each read it as something \
             else"
        ),
    }
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one read of the frame pointer becomes.
///
/// The stack pointer is a register of the module rather than one of the
/// guest file, so a guest that takes the address of one of its own locals
/// reads it through here and nowhere else.
pub fn frame_pointer(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    into: Register,
) -> Result<()> {
    admits(registers, into)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= sp;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one host call becomes.
pub fn host_call(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    ordinal: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("host_request <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("host_ordinal <= ")?;
    sink.sized_decimal(8, u64::from(ordinal))?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("if (host_ready) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("atomic_result <= host_answer;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("host_answered <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text(
        "if ((host_ready || host_answered) && \
         phase + 32'd1 >= CALL_CYCLES) begin",
    )?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(Register::R0)?;
    sink.text(" <= host_ready ? host_answer : atomic_result;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("host_request <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("host_answered <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 32'd0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= phase + 32'd1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one frame step becomes.
pub fn frame(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    bytes: u32,
    opening: bool,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text(if opening {
        "if ((sp < "
    } else {
        "if ((frame_ceiling < sp) || (frame_ceiling - sp < "
    })?;
    sink.sized_decimal(options.address_bits, u64::from(bytes))?;
    if opening {
        sink.text(") || (sp - ")?;
        sink.sized_decimal(options.address_bits, u64::from(bytes))?;
        sink.text(" < STACK_FLOOR)) begin\n")?;
    } else {
        sink.text(")) begin\n")?;
    }
    sink.text(
        "trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;\nend else begin\n",
    )?;
    sink.indent(ARM + 1)?;
    sink.text("sp <= sp")?;
    sink.text(if opening { " - " } else { " + " })?;
    sink.sized_decimal(options.address_bits, u64::from(bytes))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    sink.text("end\n")?;
    arm_end(sink)
}

/// Writes the arm one refusal becomes.
///
/// A guard is a signal here: the design raises `trapped` beside the kind
/// that decided it, and stops, with no transfer to a fault block.
pub fn trap(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    kind: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("trapped <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("trap_kind <= ")?;
    sink.sized_decimal(8, u64::from(kind))?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("status <= {XLEN{1'b1}};")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("done <= 1'b1;")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one step that does nothing becomes.
///
/// An arm that only advances the program counter. The directive family names no
/// such directive (a backend walking PolyASM drops a `Nop` before it reaches a
/// machine), but a selection is one emit per step and the arm numbers are those
/// step indices, so a step written as nothing at all would leave a hole in the
/// `case` and every transfer past it would land on the default arm.
pub fn nop(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one return becomes.
pub fn ret(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.text("                if (call_depth == 0) begin\n                    status <= x[0];\n                    done <= 1'b1;\n                end else begin\n                    private_valid[call_depth*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                    call_depth <= call_depth - 1;\n                    current_record <= return_record[call_depth - 1];\n                    pc <= return_pc[call_depth - 1];\n                    sp <= return_sp[call_depth - 1];\n                    frame_ceiling <= return_ceiling[call_depth - 1];\n                end\n            end\n")?;
    Ok(())
}

/// Writes the name one record's module carries.
fn name(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the parameter list every emitted module carries.
fn parameters(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    registers: u32,
    stack_top: u64,
) -> Result<()> {
    let board = options.board()?;
    sink.text(" #(\n")?;
    for (name, value) in [
        ("REGISTERS", u64::from(registers)),
        ("XLEN", u64::from(options.register_bits)),
        ("ALEN", u64::from(options.address_bits)),
        (
            "CALL_DEPTH",
            u64::try_from(crate::consts::CALL_DEPTH).map_err(|_| {
                error!(InvalidInput, "the call depth does not fit Verilog")
            })?,
        ),
        ("STACK_FLOOR", stack_top.saturating_sub(options.stack_bytes)),
        ("CLOCK_HZ", board.clock_hz()),
        (
            "CONSTANT_CYCLES",
            u64::from(board.cycles(InstructionClass::Constant)),
        ),
        (
            "INTEGER_CYCLES",
            u64::from(board.cycles(InstructionClass::Integer)),
        ),
        (
            "FLOAT_CYCLES",
            u64::from(board.cycles(InstructionClass::Float)),
        ),
        (
            "COMPARE_CYCLES",
            u64::from(board.cycles(InstructionClass::Compare)),
        ),
        (
            "MEMORY_CYCLES",
            u64::from(board.cycles(InstructionClass::Memory)),
        ),
        (
            "ATOMIC_CYCLES",
            u64::from(board.cycles(InstructionClass::Atomic)),
        ),
        (
            "CONTROL_CYCLES",
            u64::from(board.cycles(InstructionClass::Control)),
        ),
        (
            "CALL_CYCLES",
            u64::from(board.cycles(InstructionClass::Call)),
        ),
    ] {
        sink.indent(1)?;
        sink.text("parameter integer ")?;
        sink.text(name)?;
        sink.text(" = ")?;
        sink.decimal(value)?;
        sink.text(",\n")?;
    }
    sink.indent(1)?;
    sink.text("parameter [ALEN-1:0] STACK_TOP = ")?;
    sink.sized_decimal(options.address_bits, stack_top)?;
    sink.text("\n) (\n")
}
