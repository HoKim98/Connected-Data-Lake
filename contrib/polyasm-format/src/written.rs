//! Which operand field of one registry row is the one it writes.
//!
//! # The destination
//!
//! [`crate::executable::Opcode`] states five things about a row: its wire
//! tag, the operand schema a decoder advances by, which register file each
//! operand slot names, how its immediate reaches the width it is used at, and
//! what it does to the guest's linear memory. **Which of its operands is the
//! destination** is this module's answer, and every lowering, every liveness
//! walk and every register allocator reads it before it places a single
//! value.
//!
//! # Neighbouring answers
//!
//! [`crate::compose::reading`] answers *where* a row's operands are read —
//! the **site**, once a consumer has folded a comparison into a branch.
//!
//! [`crate::width::seated`] answers what a row leaves above its result.
//!
//! [`crate::signature`] names the fields: `AddressOffsetLoad` and
//! `AddressOffsetStore` both call their register slot zero `value`, the
//! destination in the first and the source in the second, and this module
//! says which.
//!
//! # The rows that punish a reading off the shape
//!
//! Seventy-seven rows carry `TwoRegisters`. Seventy-five of them write the
//! register in slot zero. **`MemoryCopy8` and `MemoryCopy64` write neither
//! register**: both slots hold addresses and what the rows write is the
//! guest's memory. The only thing in the registry that parts them from the
//! other seventy-five is the memory column, which is why this reads it.
//!
//! # Why the answer is a field and not a slot
//!
//! A slot number is a fact about the wire and this is a fact about the
//! instruction. [`crate::wire`] already owns the first and answers it better
//! than a number here could. A consumer handed `2` has to go back to the
//! schema to learn what sits there; a consumer handed [`Field::Value`] has
//! the name its own generated method already binds, because
//! [`crate::operand_signature`] gave it that name.
//!
//! # Why it is total and closed
//!
//! [`crate::compose::reading`]'s reason. An `Option` here would answer
//! `None` for a branch, for a store, for a call and for a frame directive
//! alike — four different facts about what a machine has to emit — and a
//! consumer that ignored the `None` would carry on placing a definition at
//! slot zero, which is right for four hundred and thirty-two rows and wrong
//! for the rest. Every row answers here, so a consumer places each definition
//! where the row puts it.
//!
//! # Where the two halves that are not fields go
//!
//! Two answers name no field because the rows name no operand for what they
//! write, and both hand off to a call that already exists rather than
//! restating it. [`Written::Called`] is the register set a call lets a callee
//! destroy, which [`crate::transfer::calls`] already names the rows of.
//! [`Written::Unnamed`] is the frame directives: the cell is
//! [`crate::frame::frames_cell`]'s answer and the bank, where the row carries
//! one, is [`crate::saved::banked`]'s. That hand-off is not new ground — it
//! is exactly what `banked` was written to answer, for exactly two rows, and
//! the shape of the question was accepted into this format then.

use crate::executable::{Opcode, OperandLayout};

/// The operand field one row writes, named as [`crate::signature`] names it.
///
/// A closed set of six, and every one of them is a name that module already
/// binds in the method it generates. A consumer holding this reaches for the
/// parameter of that name; it never converts back to a slot number, which is
/// the reading [`crate::wire`] owns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// `answer`, the register a counted comparison leaves its verdict in.
    ///
    /// One row, `MemoryCompare`. It reads two runs of the guest's memory and
    /// writes no byte of it, so it is a memory row that writes a register and
    /// the only one.
    Answer,

    /// `into`, the destination every ordinary row names first.
    ///
    /// The arithmetic, the moves, the constants, the packed lanes, the
    /// selects, the address materialisations and the atomics that answer a
    /// value.
    Into,

    /// `into_high`, the upper half of a result two registers hold.
    IntoHigh,

    /// `into_low`, the lower half of a result two registers hold.
    IntoLow,

    /// `lhs`, the one cell a row reads and writes in place.
    ///
    /// `AccumulateU32` says so in the registry's own words — its slot is both
    /// an operand and the destination — and `SteppedTarget` is the same shape
    /// with a branch fused on: the row steps `lhs` and then tests it.
    Lhs,

    /// `value`, the destination of a load.
    ///
    /// The field whose direction the signature cannot carry: a store names
    /// its slot zero `value` too, and there it is the source.
    Value,
}

/// What one registry row writes.
///
/// Total over the registry and closed, so a consumer that places definitions
/// states what it does with each case and the compiler names it if it leaves
/// one out.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Written {
    /// The row writes no register of any file and no byte of guest memory.
    ///
    /// The branches, the fused compare-and-branches, the jump and its table,
    /// the trap, the fence, `Nop` and `Ret`.
    Nothing,

    /// The row writes guest memory and no register of any file.
    ///
    /// Every store, every counted copy and fill, and the two fixed-extent
    /// memory copies that carry a two-register schema.
    Memory,

    /// The row writes only an invocation-private integer slot.
    Spill,

    /// The row writes the one register the named field holds.
    One(Field),

    /// The row writes the two registers the named halves hold.
    ///
    /// Four rows: `Xwidemul64S`, `Xwidemul64U`, `Xadd128` and `Xsub128`. They
    /// are the reason this is not one field and an arity — a consumer that
    /// answered "slot zero" for them would leave the upper half of every
    /// wide result standing as whatever was there before.
    Halves {
        /// The field holding the upper half.
        high: Field,
        /// The field holding the lower half.
        low: Field,
    },

    /// The row writes registers no operand of it names.
    ///
    /// The six frame directives. The cell is
    /// [`crate::frame::frames_cell`]'s answer, and where the row carries a
    /// preserved mask the bank it restores is [`crate::saved::banked`]'s.
    /// Neither is restated here, because both already answer.
    Unnamed,

    /// The row enters another body, which writes whatever the convention
    /// lets a callee destroy.
    ///
    /// The seven rows [`crate::transfer::calls`] names. What is destroyed is
    /// a property of the calling convention and of the callee, and this
    /// format states neither, so answering a field would be inventing one.
    Called,
}

/// Answers what one row writes.
///
/// Read off the row's own schema and its memory column, which are two things
/// the registry declares, so a row added under a schema is answered by the
/// fact of carrying it rather than by being listed again. The one reading
/// that is neither is the frame directives, whose schemas they share with
/// nothing and whose `None` schema they share with `Nop`, `Ret` and
/// `AtomicFence`: [`crate::frame::frames_cell`] parts those, and it parts
/// them by the row's own frame declaration.
///
/// The seven call rows are answered by their schemas alone, and the test
/// beside this holds that reading against [`crate::transfer::calls`] so the
/// two cannot come apart.
#[inline]
#[must_use]
pub const fn written(opcode: Opcode) -> Written {
    if crate::frame::frames_cell(opcode).is_some() {
        return Written::Unnamed;
    }
    match opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::RuntimeWorkAbort
        | OperandLayout::RuntimeWorkWake
        | OperandLayout::RuntimeWorkWakeCurrent => Written::Nothing,

        OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::RegisterIndirect
        | OperandLayout::SyscallId => Written::Called,

        OperandLayout::U32 | OperandLayout::TwoU16 => Written::Unnamed,

        OperandLayout::IntegerSpill => Written::Spill,
        OperandLayout::IntegerRestore => Written::One(Field::Answer),

        OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedStore
        | OperandLayout::AtomicStore
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill => Written::Memory,

        OperandLayout::TwoRegisters => match opcode.run() {
            Some(_) => Written::Memory,
            None => Written::One(Field::Into),
        },

        OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressIndexedLoad => Written::One(Field::Value),

        OperandLayout::AccumulateU32 | OperandLayout::SteppedTarget => {
            Written::One(Field::Lhs)
        }

        OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketRange
        | OperandLayout::PacketBoundary
        | OperandLayout::CountedCompare
        | OperandLayout::EpipeRunHost
        | OperandLayout::RuntimeWorkRead => Written::One(Field::Answer),

        OperandLayout::WideMultiply | OperandLayout::SixRegisters => {
            Written::Halves {
                high: Field::IntoHigh,
                low: Field::IntoLow,
            }
        }

        OperandLayout::Register
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::Atomic => Written::One(Field::Into),
    }
}

/// Answers whether one row writes any register of the guest's file.
///
/// The one-bit reading of [`written`], for a consumer that only asks whether
/// a definition stands here. It is derived and never a second table, so it
/// cannot answer differently from the value it reads.
///
/// [`Written::Called`] answers `true`: a call destroys registers, and a walk
/// that read it as `false` would carry a value across one.
#[inline]
#[must_use]
pub const fn writes_a_register(opcode: Opcode) -> bool {
    match self::written(opcode) {
        Written::Nothing | Written::Memory | Written::Spill => false,
        Written::One(_)
        | Written::Halves { .. }
        | Written::Unnamed
        | Written::Called => true,
    }
}
