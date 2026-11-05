//! Module structure and software evaluation of the Verilog design.
//!
//! Typed methods in `crate::machine` and structural macros in `crate::rtl`
//! emit instruction RTL. The opcode classification here is used only by
//! software evaluation, apart from the lowering of emitted instructions.

use ::polyasm_format::{
    board::{AtomicImplementation, InstructionClass},
    executable::Opcode,
    fault::{Fault, fault},
    width::{Width, extension, width},
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{ARM, PORTS},
    options::VerilogMachineOptions,
    sink::Sink,
};

/// The rows a plain infix expression at the row's width answers.
///
/// Each shape below carries only the operators that shape admits, so a
/// combination this design has no arithmetic for lies outside the type rather
/// than under a wildcard.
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

/// Which half of a division a row keeps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ratio {
    Quotient,
    Residue,
}

/// Which way a shift or a rotation moves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Direction {
    Left,
    Right,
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

/// Which of two operands a choice keeps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Extreme {
    Minimum,
    Maximum,
}

/// The six shapes that read one operand and no second.
///
/// Software evaluation classifies these through [`Spelling::unary`].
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
/// Signedness lies outside a Verilog operator: it belongs to the operands,
/// so a signed row differs from its unsigned twin in how the operands are
/// written rather than in the character between them. Three shapes beyond a
/// plain infix are needed because Verilog answers them directly and nothing
/// else does: a shift whose count PolyASM reads modulo the width, a choice
/// between the two operands, and a rotation, which is two shifts and an or.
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
    /// decides, rather than what the chosen bits are.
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
    /// rather than reaching for a system function some synthesisers lack.
    Scan(bool),

    /// `(condition != 0) ? when_true : when_false`, every operand read at the
    /// row's width.
    ///
    /// It reads three operands and is neither the one-operand shape nor the
    /// two-operand one, which is why the directive that carries it is its own
    /// and the two that carry the others name it in an error.
    Conditional,

    /// `left * right + addend`, at the row's width.
    Accumulate,

    /// The sum of the operand's bits, which is a population count.
    ///
    /// Written as an addition of one-bit selects rather than `$countones`,
    /// which is a SystemVerilog system function some simulators and
    /// synthesisers lack. The sum sits in an assignment whose
    /// left side is the register file's own width, so every term is widened
    /// to that width before it is added and the total stays unwrapped.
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
    /// than a yes, so what it matches next is a closed set of six rather than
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
/// spelling for an opcode rather than an opcode of its own.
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
        opcode => bail!(
            Unsupported,
            "{opcode:?} lies outside this design's spellings"
        ),
    })
}

/// Evaluate one arithmetic row for the software machine.
/// Independent Icarus runs compare emitted RTL with PolyASM semantics.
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

/// Answers the divisor a division of one width names, or an error.
///
/// [`Width::divisor`] is the format's statement that a division by zero has
/// no answer in PolyASM. The error is spelled here once so the four
/// division rows agree about it, and it names the divisor rather than the
/// row, because the divisor is the thing that is wrong.
fn divisor(at: Width, named: u64) -> Result<u64> {
    at.divisor(named).ok_or_else(|| {
        error!(
            InvalidData,
            "a division names a divisor the width it reads at makes zero"
        )
    })
}

/// Writes the header of one record's module, up to its first arm.
pub(crate) struct ModuleOpening<'a> {
    pub options: &'a VerilogMachineOptions<'a>,
    pub record: Option<u32>,
    pub registers: u32,
    pub stack_top: u64,
    pub call_depth: usize,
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
        call_depth,
    } = opening;
    sink.text("module ")?;
    match record {
        Some(record) => name(sink, options, record)?,
        None => {
            sink.text(options.module_prefix)?;
            sink.text("_top")?;
        }
    }
    parameters(sink, options, registers, stack_top, call_depth)?;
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
        "reg [XLEN-1:0] bulk_from, bulk_to, bulk_left;",
        "reg [3:0] bulk_width;",
        "reg [ALEN-1:0] pc;",
        "reg [XLEN-1:0] sp;",
        "reg [ALEN-1:0] frame_ceiling;",
        "reg [ALEN-1:0] current_record;",
        "integer call_depth;",
        "reg [ALEN-1:0] return_record [0:CALL_DEPTH-1];",
        "reg [ALEN-1:0] return_pc [0:CALL_DEPTH-1];",
        "reg [XLEN-1:0] return_sp [0:CALL_DEPTH-1];",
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
        "bulk_from <= 0; bulk_to <= 0; bulk_left <= 0;",
        "bulk_width <= 0;",
        "atomic_result <= {XLEN{1'b0}};",
        "pc <= {ALEN{1'b0}};",
        "sp <= XLEN'(STACK_TOP);",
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

/// Writes the name one record's module carries.
fn name(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the parameter list every emitted module carries.
fn parameters(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    registers: u32,
    stack_top: u64,
    call_depth: usize,
) -> Result<()> {
    let board = options.board()?;
    sink.text(" #(\n")?;
    for (name, value) in [
        ("REGISTERS", u64::from(registers)),
        ("XLEN", u64::from(options.register_bits)),
        ("ALEN", u64::from(options.address_bits)),
        (
            "CALL_DEPTH",
            u64::try_from(call_depth).map_err(|_| {
                error!(
                    InvalidInput,
                    "the call depth exceeds what Verilog holds"
                )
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
