//! What one PolyASM step is selected as, and how a selection becomes Verilog.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no offset, no length, no arm number. It does not need
//! one: a record here becomes a `case (pc)` whose arm numbers *are* the step
//! indices, so the position of an emit in the selection is the state it is
//! written as, and a transfer naming step `n` is written as `pc <= n`
//! directly. There is nothing to measure and no map buffer to keep.
//!
//! The lowering lives in [`crate::emit`] and both roads into this machine run
//! it. A directive writes into the machine's own object buffer and a
//! selection writes into the caller's bytes, and both are the same
//! [`crate::sink::Sink`] over somebody's slice, so a spelling this design
//! chose is chosen once. [`lower`] is the dispatch a directive stream does
//! above this machine, done here instead, because a selection is one step and
//! not one directive.
//!
//! Nothing here owns a second classification of the instruction set. Which
//! register file a slot names is [`Opcode::banks`], what an opcode does to
//! memory is [`::polyasm_format::access::access`], and whether it transfers is
//! [`::polyasm_format::transfer`]. This design holds one integer file and no
//! other, so [`banked`] is where a floating-point or vector step is refused,
//! and refusing it there is the difference between a design that cannot spell
//! those steps and one that spells them as integer steps and says nothing.

use ::polyasm_format::{
    access::{Direction, access},
    bank::Bank,
    executable::{Opcode, OperandLayout},
    immediate::Immediate,
    ir::STEP_REGISTERS,
    transfer::{branches, calls},
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::REFUSED_KIND, emit, options::VerilogMachineOptions, sink::Sink,
};

/// One arm this design has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this arm performs, as the opcode tag it came from.
    ///
    /// The tag and not a decoded enum, so this crate never owns a second
    /// spelling of the instruction set: an opcode added to `polyasm-format`
    /// needs no change here.
    pub operation: u32,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`STEP_REGISTERS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own banks say which of them are live.
    pub registers: [u8; STEP_REGISTERS],

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection, which is exactly the arm number the
    /// emitted `case` uses, so a transfer is written as `pc <= target` with
    /// no arithmetic in between. That is the whole reason this machine needs
    /// no second walk over the selection.
    pub target: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this design's numbering.
    pub pc: u32,
}

impl Selected {
    /// Answers the opcode this arm is selected as.
    ///
    /// A `Result` and not an `Option`, because a tag that names no opcode is
    /// a selection this design cannot have made and the caller has to hear
    /// which one it is.
    #[inline]
    pub fn opcode(&self) -> Result<Opcode> {
        let Some(tag) = u16::try_from_usize(self.operation.to_usize()) else {
            bail!(
                InvalidData,
                "{} is wider than a PolyASM opcode tag",
                self.operation
            )
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(InvalidData, "{tag} names no PolyASM opcode")
        };
        Ok(opcode)
    }
}

/// Refuses a step whose operands name a register file this design has none of.
///
/// The one refusal that has to be made from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. What
/// this design synthesises is one integer file of `REGISTERS` words and
/// nothing else. Read off [`Opcode::banks`], which is where the registry
/// declares it: a design reading the file off the opcode's *name* is reading a
/// name and not a declaration, and one that skipped the question would write
/// `FConst32` as an integer assignment and answer that it had emitted the
/// step.
///
/// # Why the two other files are absent, and it is not that gates cannot
///
/// This is the machine where "the hardware has no such unit" is never the
/// answer, because the hardware is whatever the design says. Both absences
/// are the same fact about the *parameters* instead.
///
/// The module is generated at one data width,
/// [`crate::options::VerilogMachineOptions::register_bits`], and every
/// declaration in it is `XLEN` wide: the file, the memory port's read and
/// write data, the status word. A packed step is a second width, and a
/// hundred-and-twenty-eight-bit lane layout driven onto a thirty-two-bit port
/// is not a narrower vector, it is four accesses and a shift network the
/// options do not describe. A floating step is a third: an adder that rounds
/// is a unit whose area and latency have no parameter here at all, and
/// [`crate::machine::VerilogMachine::cycles`] would charge it the scalar cost
/// and be wrong by an order of magnitude.
///
/// So each absence is a width the design is not parameterised over, and
/// adding either means adding the parameter first, not adding a case here.
/// Until then a record naming those files is refused rather than
/// synthesised at a width the timing does not describe.
pub fn banked(opcode: Opcode) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => bail!(
                Unsupported,
                "{opcode:?} names the floating-point file. A design can hold \
                 one, but this module is generated at one data width and a \
                 rounding adder has no parameter here for its area or its \
                 latency, so the cycle counter would charge it the scalar \
                 cost and be wrong"
            ),
            Bank::Integer => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file. Every declaration in this \
                 module is `XLEN` wide, and a packed lane layout driven onto \
                 that port is four accesses and a shift network the options \
                 do not describe, not a narrower vector"
            ),
        }
    }
    Ok(())
}

/// Refuses a step this design reaches through something it does not have.
///
/// A record is a module of its own and a module has no return stack, so every
/// call but the one to the host is refused; the host call is a handshake on
/// the design's own port and is written. And the transfer that names a
/// register as its landing is refused because an arm number is a constant in
/// the emitted `case` and not a value.
pub fn reached(opcode: Opcode) -> Result<()> {
    if opcode == Opcode::CallIndirectHost {
        return Ok(());
    }
    if calls(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} enters another record, and a record here is a module \
             of its own with no call stack to return through"
        )
    }
    if opcode == Opcode::XJump {
        bail!(
            Unsupported,
            "{opcode:?} transfers to whatever a register holds, and an arm \
             number is a constant of the emitted case"
        )
    }
    Ok(())
}

/// Answers the value one constant-placing step names.
///
/// `Xzero` and `Xone` carry theirs in the opcode and nowhere else (their schema
/// is one register and no immediate), so reading the immediate field answers
/// zero for both and turns every `Xone` into an `Xzero`.
#[inline]
fn constant_of(selected: &Selected, opcode: Opcode) -> u64 {
    match opcode {
        Opcode::Xzero => 0,
        Opcode::Xone => 1,
        _ => selected.immediate.to_unsigned(),
    }
}

/// Answers the constant one immediate-carrying step combines.
///
/// Read off the schema the way `polytime-machine-polyasm` writes it, so a
/// record this design lowers and the same record encoded back into `.poly`
/// read the same field: a byte-wide signed operand is the step's `immediate`,
/// and every word-wide schema is its `auxiliary`.
///
/// How the word-wide field reaches sixty-four bits is the opcode's own
/// answer. `Xadd64U32` and `Xband64S32` are one schema, one field width and
/// two readings, and the registry declares which reading each row takes, so
/// this widens by the declaration and refuses nothing.
fn folded(selected: &Selected, opcode: Opcode) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::TwoRegistersI8 => selected.immediate,
        OperandLayout::TwoRegistersU8 => i64::from(selected.auxiliary),
        OperandLayout::TwoRegistersU32 => match opcode.immediate() {
            Some(Immediate::Signed) => {
                i64::from(selected.auxiliary.cast_signed())
            }
            Some(Immediate::Unsigned) => i64::from(selected.auxiliary),
            None => bail!(
                InvalidData,
                "{opcode:?} folds a constant its row declares none of"
            ),
        },
        layout => bail!(
            InvalidData,
            "{opcode:?} carries a {layout:?} operand and folds no constant"
        ),
    };
    Ok(answer)
}

/// Answers the constant one branch compares against.
///
/// A branch whose schema carries no constant compares against none, which is
/// an ordinary zero and not an absence: the comparison against a register
/// reads no immediate at all.
#[inline]
fn compared(selected: &Selected, opcode: Opcode) -> i64 {
    match opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => selected.immediate,
        _ => 0,
    }
}

/// The frame width one frame step reserves or releases.
///
/// `PushFrameSave` and `PopFrameRestore` pack their one word operand as two
/// halves, the width below and the callee-saved bank above; every other frame
/// opcode carries its width where the schema says. This design preserves no
/// bank (the register file is a module register array that nothing else
/// touches), so only the width is read.
fn framed(selected: &Selected, opcode: Opcode) -> u32 {
    match opcode {
        Opcode::PushFrame | Opcode::PopFrame => 0,
        Opcode::PushFrameSave | Opcode::PopFrameRestore => {
            let [low, high, ..] = selected.auxiliary.to_le_bytes();
            u32::from(u16::from_le_bytes([low, high]))
        }
        _ => selected.auxiliary,
    }
}

/// Writes the arm one selected step becomes.
///
/// The dispatch a directive stream does above this machine, done here instead,
/// because a selection is one step and not one directive: what kind of step an
/// opcode is is read off `polyasm-format`'s own registry (its bank table, its
/// access table, its transfer table and its operand schema), and never off a
/// second classification this crate would have to keep agreeing with it.
///
/// `position` is the arm this step is written as, which is its index in the
/// selection. A parameter, because the caller is what walks the selection
/// and keeps the count.
pub(crate) fn lower(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    selected: &Selected,
) -> Result<()> {
    let opcode = selected.opcode()?;
    let operation = selected.operation;
    banked(opcode)?;
    reached(opcode)?;
    let held = selected.registers;
    let (Some(first), Some(second), Some(third)) =
        (held.first(), held.get(1), held.get(2))
    else {
        bail!(
            InvalidData,
            "a selection carries fewer registers than a step names"
        )
    };
    if let Some(shape) = access(opcode) {
        return match shape.direction {
            Direction::Read => emit::load(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
            ),
            Direction::Write => emit::store(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
            ),
            Direction::ReadModifyWrite => bail!(
                Unsupported,
                "{opcode:?} is indivisible, and this design drives one memory \
                 port with no way to hold it across two cycles"
            ),
        };
    }
    if branches(opcode) {
        let Some(target) = selected.target else {
            bail!(
                InvalidData,
                "a branch at pc {} names no step to reach",
                selected.pc
            )
        };
        return emit::branch(
            sink,
            options,
            position,
            registers,
            operation,
            *first,
            *second,
            compared(selected, opcode),
            target,
        );
    }
    if opcode == Opcode::CallIndirectHost {
        return emit::host_call(sink, options, position, selected.auxiliary);
    }
    match opcode {
        Opcode::Nop => emit::nop(sink, options, position),
        Opcode::Jump => {
            let Some(target) = selected.target else {
                bail!(
                    InvalidData,
                    "a jump at pc {} names no step to reach",
                    selected.pc
                )
            };
            emit::jump(sink, options, position, target)
        }
        Opcode::Ret => emit::ret(sink, options, position),
        Opcode::Trap => emit::trap(sink, options, position, REFUSED_KIND),
        Opcode::XmovFp => {
            emit::frame_pointer(sink, options, position, registers, *first)
        }
        Opcode::Xmov => {
            emit::moved(sink, options, position, registers, *first, *second)
        }
        Opcode::PushFrame | Opcode::PushFrameSave | Opcode::StackAlloc32 => {
            emit::frame(sink, options, position, framed(selected, opcode), true)
        }
        Opcode::PopFrame | Opcode::PopFrameRestore | Opcode::StackFree32 => {
            emit::frame(
                sink,
                options,
                position,
                framed(selected, opcode),
                false,
            )
        }
        Opcode::Xzero
        | Opcode::Xone
        | Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => emit::constant(
            sink,
            options,
            position,
            registers,
            *first,
            constant_of(selected, opcode),
        ),
        Opcode::Zext8
        | Opcode::Zext16
        | Opcode::Zext32
        | Opcode::Sext8
        | Opcode::Sext16
        | Opcode::Sext32
        | Opcode::Xneg32
        | Opcode::Xneg64
        | Opcode::XBnot32
        | Opcode::XBnot64 => emit::unary(
            sink, options, position, registers, operation, *first, *second,
        ),
        _ => match opcode.operand_layout() {
            OperandLayout::PackedRegisters | OperandLayout::ThreeRegisters => {
                emit::binary(
                    sink, options, position, registers, operation, *first,
                    *second, *third,
                )
            }
            OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersU32 => emit::binary_constant(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                folded(selected, opcode)?,
            ),
            layout => bail!(
                Unsupported,
                "{opcode:?} carries a {layout:?} operand, which this design \
                 does not spell yet"
            ),
        },
    }
}
