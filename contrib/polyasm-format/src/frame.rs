//! Which opcodes move the frame, which way they move it, and what a body
//! holds after one of them.
//!
//! Six rows reserve or release the bytes a record's frame is, and every
//! machine that lowers PolyASM has to tell them from everything else and from
//! each other. A machine writes each as one adjustment of whatever it keeps a
//! stack pointer in, and reads zero operands to decide the direction, which is
//! exactly why the direction gets asked of whatever table the lowering
//! consults next instead of being asked here.
//!
//! # What a release standing on an empty frame means
//!
//! A release names bytes the body reserved. A body that releases more than it
//! holds is more than a body with a small mistake in it: it is a stack pointer
//! left above where the frame began, so every byte the caller's frame holds is
//! inside what the callee will next write. Every stage downstream passes it,
//! because the adjustment a machine writes for a release is well formed
//! whatever number it carries.
//!
//! [`released`] is that answer, and it is a question about the body rather
//! than about the row: the same `StackFree32` is a body's own release after a
//! matching `StackAlloc32` and is a fault standing alone. So the row is asked
//! [`frame`] and the body is asked [`released`], and a machine asks both to
//! find the place to stop.
//!
//! Two machines each hold a count of the frame their record has open and each
//! read this to decide what a release leaves. The answer belongs here rather
//! than once per machine, because the rows are the same rows and the format is
//! the same format: a machine keeping its own arithmetic is a second statement
//! of this one, and a machine keeping zero writes the adjustment for any
//! release at all.
//!
//! # Two readings, and the rows they part on
//!
//! [`frame`] names its rows and [`frames_by_schema`] reads the operand schema
//! each row declares, the way [`crate::place`] asks its question twice. The
//! two part on `PushFrame` and `PopFrame`, which carry zero fields: the
//! extent each names is in the opcode and is zero, so a machine writes them
//! as an adjustment by zero. The other four carry a byte count where the
//! schema says, and `U32` is the schema of those four alone in
//! the registry.

use crate::{
    executable::{Opcode, OperandLayout},
    register::Register,
};

/// Which way one row moves the frame a record holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// Takes frame bytes beyond what the body held.
    Reserve,

    /// Gives back frame bytes the body holds, and names how many.
    Release,
}

/// Answers which way one row moves the frame, and an absent direction for a
/// row that leaves the frame still.
///
/// The named reading. A machine writes one adjustment for every row here and
/// reads zero operands of the step to decide the direction, so the set and the
/// direction are facts about the instruction registry and belong beside it.
///
/// `PushFrameSave` and `PopFrameRestore` are here for the frame half of what
/// they do. The bank of callee-saved registers each also names is a register
/// file question and is answered by [`crate::bank`] rather than by this.
#[inline]
pub const fn frame(opcode: Opcode) -> Option<Frame> {
    match opcode {
        Opcode::PushFrame | Opcode::PushFrameSave | Opcode::StackAlloc32 => {
            Some(Frame::Reserve)
        }
        Opcode::PopFrame | Opcode::PopFrameRestore | Opcode::StackFree32 => {
            Some(Frame::Release)
        }
        _ => None,
    }
}

/// Answers the cell one frame row writes, and an absent cell for a row that
/// writes zero frame cells.
///
/// **The statement the six frame rows left unmade.** Each of them names zero
/// register operands — three carry zero operands, two carry a halved word
/// and one a whole extent — so a walk that seeds itself from what a step
/// names put zero seeds down for them. Nine and a half thousand living
/// frame rows moved the cell every one of them writes and the walk saw a
/// step that wrote zero cells.
///
/// The cell is the stack pointer, and this crate has always known which
/// register that is. It kept it private, exactly as it kept the same fact
/// from [`crate::cell::Cell::reaching`]: a consumer that wanted it had to
/// spell `R30` itself, which is a frontend convention written into a walk
/// that holds zero business with one.
///
/// Answered as a [`Register`] rather than as a `bool`, because a walk seeding
/// itself needs the name and a `bool` would send it back to spelling the
/// number. Derived from [`frame`] rather than listing the six again, so a row
/// added to that set is answered here by the fact of being a frame row.
#[inline]
#[must_use]
pub const fn frames_cell(opcode: Opcode) -> Option<Register> {
    match self::frame(opcode) {
        Some(_) => Some(crate::consts::STACK_POINTER),
        None => None,
    }
}

/// Answers whether one row's operand schema is a frame extent's.
///
/// The second reading, off [`Opcode::operand_layout`] alone, sharing zero
/// statements with the one above: this knows zero opcode names and that one
/// knows zero schemas.
///
/// Two schemas name a word and zero registers beside it, and the four rows that
/// carry them are the four frame rows that name an extent. They are two
/// because the word reads differently in each: `U32` is a whole
/// extent and `TwoU16` is an extent with a bank of callee-saved registers
/// packed above it, which [`crate::saved::extent`] and
/// [`crate::saved::preserved`] read apart. Every row under either schema is a
/// frame directive, so the two readings agree.
#[inline]
pub const fn frames_by_schema(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        OperandLayout::U32 | OperandLayout::TwoU16
    )
}

/// One row's move on a body's frame, before the move is made.
///
/// The two figures are both counts of frame bytes and were two adjacent
/// parameters, which is a signature that accepts them in each other's places
/// in silence: `released(bytes, held)` compiles and answers a body's
/// remaining frame as the extent of one row. Named, the compiler reads the
/// order for every caller.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Move {
    /// The frame bytes the row reserves or releases.
    pub bytes: u32,

    /// The frame bytes the body held before the row.
    pub held: u32,
}

/// Answers how many frame bytes a body holds after releasing
/// [`Move::bytes`] of the [`Move::held`] it had, and an absent count for a
/// release beyond the body's frame.
///
/// The absent answer is a body releasing frame bytes it left unreserved, which
/// this module's own doc states the consequence of. It is an [`Option`]
/// because the release is a thing outside the body's reach rather than a
/// number with a special meaning: every count is a real count.
///
/// A release of zero bytes is a release even a body of an empty frame makes, so
/// a move of zero bytes off zero bytes answers `Some(0)`. That is what makes
/// `PopFrame`, whose extent is zero, a row every body carries and `StackFree32`
/// a row only a body holding bytes carries.
#[inline]
pub const fn released(frame: Move) -> Option<u32> {
    frame.held.checked_sub(frame.bytes)
}

/// Answers how many frame bytes a body holds after reserving [`Move::bytes`]
/// on top of the [`Move::held`] it had, and an absent count for a reservation
/// that leaves the count unable to be spelled.
///
/// The other half, so a machine holding a count reads both ends of it from
/// here. A reservation that overflows the count answers `None` instead of
/// wrapping, because a wrapped count reads as a small frame and would let
/// through the release this module exists to stop.
#[inline]
pub const fn reserved(frame: Move) -> Option<u32> {
    frame.held.checked_add(frame.bytes)
}
