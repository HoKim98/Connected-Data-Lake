//! Answering, of one decoded step, whether the step states anything.
//!
//! # The question this answers
//!
//! Twelve of the fifteen cases running behind belong to one allocator, and
//! the six single-shot ones are behind by one even factor — 1.12 to 1.36 —
//! whatever size is asked for. An even factor over an allocate-and-release
//! pair is a fixed cost of the pair, and a fixed cost is a fixed number of
//! steps. So the question is not which row is slow. It is **which steps the
//! four bodies spend that state nothing at all**, and that question has an
//! answer in this crate's own words: a step is a row and its operands, and
//! both are here.
//!
//! Every reading of those bodies so far counted a mnemonic. A mnemonic count
//! is exactly what cannot answer this: `Xmov` standing forty-one times says
//! nothing about whether any of the forty-one carries a value from one name
//! to a different one. **The discriminator is the operands, not the
//! frequency**, and this module is the operands read.
//!
//! # The three shapes, and why they are three and not one
//!
//! [`Idle::Restated`] and [`Idle::Empty`] are settled by this crate alone: a
//! move between one register and itself carries nothing whatever the program
//! around it does, and a frame row reserving no bytes and preserving no
//! register opens no frame whatever stands before it.
//!
//! [`Idle::Reseated`] is not, and it is a separate variant for that reason.
//! `Zext32 x, x` clears the bits above the value's own, and whether those
//! bits were already clear is a fact about the step that wrote `x` — a
//! program, which this crate does not know. It is answered so a reader can
//! count it, and it is never the same answer as the other two, so a reader
//! that summed the three would be summing a claim with a question. The
//! numbers travel separately for the same reason [`crate::census::Counts`]
//! carries two sides and never their subtraction.
//!
//! # Why nothing here reads a row's name
//!
//! [`crate::place::moves`] names the three rows that carry bits between two
//! registers of one file, and [`crate::width::seating_row`] answers a row
//! with itself exactly where that row *is* a seating. The frame rows are not
//! named at all: `TwoU16` and `U32` are schemas the registry gives to those
//! four rows and to no others, and the judge below holds that over the whole
//! tag space. A list of four names written here would be short by the fifth
//! the day somebody adds it, and the schema cannot be.

use crate::{
    decode::Fields,
    executable::OperandLayout,
    place::moves,
    saved::{extent, preserved},
    width::seating_row,
};

/// What one step states, where it states nothing.
///
/// Three separate answers and not one `bool`, because the three are found by
/// three different readings and only two of them are this crate's to settle.
/// A `bool` here would let a reader count a question as a claim, which is the
/// shape [`crate::width::zero_filled`] went wrong in.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Idle {
    /// The step opens or closes a frame of no bytes and preserves no
    /// register.
    ///
    /// The absence of a frame, spelled as a zero. Nothing stands after this
    /// step that did not stand before it, on any machine, under any program:
    /// the stack pointer moves by the extent and the extent is none, and the
    /// registers written are the ones the mask names and the mask names none.
    Empty,

    /// The step carries a register's bits into that same register.
    ///
    /// [`crate::place::moves`] is the reading of the row — three rows carry
    /// bits between two registers of one file and read neither the width nor
    /// the precision — and the two slots naming one register is the reading
    /// of the operands. The bits arrive where they already were.
    Restated,

    /// The step seats a register against itself.
    ///
    /// **Not a claim that the step is idle.** A seating states the bits above
    /// the value as well as the value, and whether those bits already stood
    /// that way is a fact about whatever wrote the register — a program, and
    /// this crate holds no program. What is settled here is the operands: one
    /// name is read and the same name is written, so the step's whole effect
    /// is the fill, and a reader holding the program can decide it.
    Reseated,
}

/// Answers what one decoded step states, where it states nothing.
///
/// The frame reading comes first because it is the only one that consults no
/// register, then the move, then the seating; a row belongs to at most one of
/// the three, and the judges below walk the whole tag space to hold that.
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

/// Answers a frame row whose word carries both halves, where both are none.
///
/// The halving is [`crate::saved`]'s own, asked twice rather than performed
/// here, which is what that module documents as the difference between a
/// reader and a second statement of the packing.
#[inline]
fn halved(word: u32) -> Option<Idle> {
    (extent(word) == 0 && preserved(word) == 0).then_some(Idle::Empty)
}

/// Answers a frame row whose word is the whole extent, where the extent is
/// none.
///
/// No halving, because the schema that brought the caller here says the word
/// is not halved. That is the whole reason the two readings are two calls.
#[inline]
fn whole(word: u32) -> Option<Idle> {
    (word == 0).then_some(Idle::Empty)
}

/// Answers whether a step's first two register slots name one register.
///
/// Both slots have to be filled: a slot the wire left empty is the absence of
/// a register, and an absence equal to an absence is not one name standing
/// twice.
#[inline]
fn paired(step: &Fields<'_>) -> bool {
    let [Some(lhs), Some(rhs), ..] = step.registers else {
        return false;
    };
    lhs == rhs
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{executable::Opcode, register::Register};

    /// Every opcode the registry names, walked over the whole tag space.
    ///
    /// A list written here would be short by the rows added since somebody
    /// last looked, which is the denominator defect this whole module exists
    /// under.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// One step, spelled from a row and two registers and one word.
    ///
    /// Every other field is what a row that carries none of them holds, so a
    /// judge below changes exactly the thing it is asking about.
    fn step(
        opcode: Opcode,
        registers: [Option<Register>; 2],
        word: u32,
    ) -> Fields<'static> {
        let [lhs, rhs] = registers;
        Fields {
            opcode,
            registers: [lhs, rhs, None, None, None, None],
            immediate: 0,
            auxiliary: word,
            step: 0,
            mask: 0,
            landing: None,
            address: 0,
            target_index: 0,
            target_offset: 0,
            arms: &[],
            site: 0,
        }
    }

    /// A move naming one register twice states nothing, and a move naming two
    /// states something.
    ///
    /// The positive and the negative of one claim. A reading that had started
    /// answering `Restated` for every move passes the first and fails the
    /// second, which is exactly the way a count of mnemonics goes wrong.
    #[test]
    fn a_move_is_idle_where_and_only_where_its_two_names_are_one() {
        let one = Register::R0;
        let other = Register::R1;
        assert_eq!(
            idle(&step(Opcode::Xmov, [Some(one), Some(one)], 0)),
            Some(Idle::Restated),
        );
        assert_eq!(
            idle(&step(Opcode::Xmov, [Some(one), Some(other)], 0)),
            None,
        );
    }

    /// A frame row of no bytes and no mask states nothing, and one carrying
    /// either states something.
    ///
    /// Three negatives beside the positive, because the word has two halves
    /// and a reading short by one of them answers idle for a row that
    /// preserves eight registers.
    #[test]
    fn a_frame_row_is_idle_where_and_only_where_both_halves_are_none() {
        let packed = |save| {
            crate::saved::carried(save)
                .unwrap_or_else(|| unreachable!("the halves pack"))
        };
        let none = packed(crate::saved::FrameSave {
            extent_bytes: 0,
            preserved_mask: 0,
        });
        let sized = packed(crate::saved::FrameSave {
            extent_bytes: u32::try_from(crate::consts::STACK_SLOT_BYTES)
                .unwrap_or_else(|_| unreachable!("a slot fits a word")),
            preserved_mask: 0,
        });
        let masked = packed(crate::saved::FrameSave {
            extent_bytes: 0,
            preserved_mask: crate::saved::every(),
        });
        assert_eq!(
            idle(&step(Opcode::PushFrameSave, [None, None], none)),
            Some(Idle::Empty),
        );
        assert_eq!(
            idle(&step(Opcode::PopFrameRestore, [None, None], none)),
            Some(Idle::Empty),
        );
        assert_eq!(
            idle(&step(Opcode::PushFrameSave, [None, None], sized)),
            None,
        );
        assert_eq!(
            idle(&step(Opcode::PushFrameSave, [None, None], masked)),
            None,
        );
    }

    /// A whole-extent frame row reads its word unhalved.
    ///
    /// The negative that separates the two readings: a word of `0x0001_0000`
    /// is no extent to [`extent`] and sixty-five thousand bytes to a row
    /// whose schema says the word is whole. A single reading would answer
    /// idle for one of the two and be wrong there.
    #[test]
    fn a_whole_extent_row_is_not_halved() {
        let word = 1_u32
            .checked_shl(u32::BITS.wrapping_div(2))
            .unwrap_or_else(|| unreachable!("the half is in range"));
        assert_eq!(
            idle(&step(Opcode::StackAlloc32, [None, None], 0)),
            Some(Idle::Empty),
        );
        assert_eq!(idle(&step(Opcode::StackAlloc32, [None, None], word)), None);
        assert_eq!(
            idle(&step(Opcode::PushFrameSave, [None, None], word)),
            None,
        );
    }

    /// A seating naming one register twice answers its own variant, and never
    /// the settled one.
    ///
    /// The negative is the whole point of the variant being separate: a
    /// reader that summed `Reseated` into an idle count would be claiming a
    /// program fact this crate does not hold.
    #[test]
    fn a_seating_of_one_name_is_answered_apart_from_the_settled_two() {
        let one = Register::R0;
        let other = Register::R1;
        assert_eq!(
            idle(&step(Opcode::Zext32, [Some(one), Some(one)], 0)),
            Some(Idle::Reseated),
        );
        assert_eq!(
            idle(&step(Opcode::Sext32, [Some(one), Some(one)], 0)),
            Some(Idle::Reseated),
        );
        assert_eq!(
            idle(&step(Opcode::Zext32, [Some(one), Some(other)], 0)),
            None
        );
    }

    /// A row that seats a narrow value and is not itself a seating answers
    /// nothing, whatever its registers are.
    ///
    /// `XLoad8U32O32` leaves eight defined bits in a register, so
    /// [`crate::width::seated`] answers for it; it is not an extension row,
    /// so it must not answer here. The two questions parting is what
    /// [`crate::width::seating_row`] is for and this holds it.
    #[test]
    fn a_narrow_row_that_is_not_a_seating_answers_nothing() {
        let one = Register::R0;
        assert_eq!(
            idle(&step(Opcode::XLoad8U32O32, [Some(one), Some(one)], 0)),
            None,
        );
    }

    /// The rows this module can answer for are the ten the registry holds.
    ///
    /// The denominator. Four frame rows, three moves and six seatings, less
    /// the overlap between them, which is none — and a row that joined two of
    /// the three families would fail the exclusivity below rather than being
    /// answered by whichever reading stands first.
    #[test]
    fn the_rows_that_can_answer_are_counted_against_the_whole_registry() {
        let mut framed = 0;
        let mut moved = 0;
        let mut seated = 0;
        for opcode in registry() {
            let frame = matches!(
                opcode.operand_layout(),
                OperandLayout::TwoU16 | OperandLayout::U32
            );
            let move_row = moves(opcode);
            let seating = seating_row(opcode) == Some(opcode);
            framed += usize::from(frame);
            moved += usize::from(move_row);
            seated += usize::from(seating);
            assert!(
                usize::from(frame)
                    + usize::from(move_row)
                    + usize::from(seating)
                    <= 1,
                "{opcode:?} belongs to more than one of the three readings",
            );
        }
        assert_eq!(framed, 4, "the frame-sized rows are not four");
        assert_eq!(
            moved, 3,
            "the rows that carry bits between names are not three"
        );
        assert_eq!(
            seated, 6,
            "the rows that are their own seating are not six"
        );
    }

    /// Every row outside those ten answers nothing, whatever it is handed.
    ///
    /// The negative canary over the whole registry: a reading that widened by
    /// a schema would start answering for a family nobody looked at, and the
    /// only thing that catches it is asking all five hundred and fifty.
    #[test]
    fn every_other_row_answers_nothing() {
        let one = Register::R0;
        let mut walked = 0;
        for opcode in registry() {
            if matches!(
                opcode.operand_layout(),
                OperandLayout::TwoU16 | OperandLayout::U32
            ) || moves(opcode)
                || seating_row(opcode) == Some(opcode)
            {
                continue;
            }
            walked += 1;
            assert_eq!(
                idle(&step(opcode, [Some(one), Some(one)], 0)),
                None,
                "{opcode:?} answers idle and is none of the three readings",
            );
        }
        assert!(walked > 500, "the walk covered only {walked} rows");
    }
}
