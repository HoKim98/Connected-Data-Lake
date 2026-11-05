//! Answering, of one decoded step, whether the step states anything.
//!
//! # The question this answers
//!
//! Twelve of the fifteen cases running behind belong to one allocator, and
//! the six single-shot ones are behind by one even factor — 1.12 to 1.36 —
//! whatever size is asked for. An even factor over an allocate-and-release
//! pair is a fixed cost of the pair, and a fixed cost is a fixed number of
//! steps. So the question is past which row is slow. It is **which steps the
//! four bodies spend that state zero facts**, and that question has an
//! answer in this crate's own words: a step is a row and its operands, and
//! both are here.
//!
//! Every reading of those bodies so far counted a mnemonic. A mnemonic count
//! falls short of this exactly: `Xmov` standing forty-one times says
//! zero facts about whether any of the forty-one carries a value from one name
//! to a different one. **The discriminator is the operands rather than the
//! frequency**, and this module is the operands read.
//!
//! # The three shapes, and why they are three rather than one
//!
//! [`Idle::Restated`] and [`Idle::Empty`] are settled by this crate alone: a
//! move between one register and itself carries zero values whatever the
//! program around it does, and a frame row reserving zero bytes and preserving
//! zero registers opens zero frames whatever stands before it.
//!
//! [`Idle::Reseated`] rests on the program, and it is a separate variant for
//! that reason. `Zext32 x, x` clears the bits above the value's own, and
//! whether those bits were already clear is a fact about the step that wrote
//! `x` — a program, which lies outside this crate. It is answered so a reader
//! counts it, and it always differs from the other two, so a reader
//! that summed the three would be summing a claim with a question, so the
//! numbers travel separately.
//!
//! # Why every reading here skips a row's name
//!
//! [`crate::place::moves`] names the three rows that carry bits between two
//! registers of one file, and [`crate::width::seating_row`] answers a row
//! with itself exactly where that row *is* a seating. The frame rows stay
//! unnamed: `TwoU16` and `U32` are schemas the registry gives to those
//! four rows alone, so a fifth frame row joins through its schema
//! alone.

use crate::{
    decode::Fields,
    executable::OperandLayout,
    place::moves,
    saved::{extent, preserved},
    width::seating_row,
};

/// What one step states, where it states zero facts.
///
/// Three separate answers rather than one `bool`, because the three are found
/// by three different readings and only two of them are this crate's to settle.
/// A `bool` here would let a reader count a question as a claim, which is the
/// shape [`crate::width::zero_filled`] went wrong in.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Idle {
    /// The step opens or closes a frame of zero bytes and preserves zero
    /// registers.
    ///
    /// The absence of a frame, spelled as a zero. Every value after this
    /// step stood before it, on any machine, under any program:
    /// the stack pointer moves by the extent and the extent is zero, and the
    /// registers written are the ones the mask names and the mask names zero.
    Empty,

    /// The step carries a register's bits into that same register.
    ///
    /// [`crate::place::moves`] is the reading of the row — three rows carry
    /// bits between two registers of one file and leave unread both the width
    /// and the precision — and the two slots naming one register is the
    /// reading of the operands. The bits arrive where they already were.
    Restated,

    /// The step seats a register against itself.
    ///
    /// **A claim short of the step being idle.** A seating states the bits
    /// above the value as well as the value, and whether those bits already
    /// stood that way is a fact about whatever wrote the register — a
    /// program, and this crate holds zero programs. What is settled here is
    /// the operands: one name is read and the same name is written, so the
    /// step's whole effect is the fill, and a reader holding the program
    /// decides it.
    Reseated,
}

/// Answers what one decoded step states, where it states zero facts.
///
/// The frame reading comes first because it is the only one that consults zero
/// register, then the move, then the seating; a row belongs to at most one of
/// the three.
#[inline]
#[must_use]
pub fn idle(step: &Fields<'_>) -> Option<Idle> {
    if let OperandLayout::TwoU16 = step.opcode.operand_layout() {
        return halved(step.auxiliary);
    }
    if let OperandLayout::U32 = step.opcode.operand_layout() {
        return whole(step.auxiliary);
    }
    if moves(step.opcode) {
        return paired(step).then_some(Idle::Restated);
    }
    if seating_row(step.opcode) == Some(step.opcode) {
        return paired(step).then_some(Idle::Reseated);
    }
    None
}

/// Answers a frame row whose word carries both halves, where both are zero.
///
/// The halving is [`crate::saved`]'s own, asked twice rather than performed
/// here, which is what that module documents as the difference between a
/// reader and a second statement of the packing.
#[inline]
fn halved(word: u32) -> Option<Idle> {
    (extent(word) == 0 && preserved(word) == 0).then_some(Idle::Empty)
}

/// Answers a frame row whose word is the whole extent, where the extent is
/// zero.
///
/// Zero halving, because the schema that brought the caller here says the word
/// is whole. That is the whole reason the two readings are two calls.
#[inline]
fn whole(word: u32) -> Option<Idle> {
    (word == 0).then_some(Idle::Empty)
}

/// Answers whether a step's first two register slots name one register.
///
/// Both slots have to be filled: a slot the wire left empty is the absence of
/// a register, and an absence equal to an absence differs from one name
/// standing twice.
#[inline]
fn paired(step: &Fields<'_>) -> bool {
    let [Some(lhs), Some(rhs), ..] = step.registers else {
        return false;
    };
    lhs == rhs
}
