//! Which opcodes move the frame, which way they move it, and what a body
//! holds after one of them.
//!
//! Six rows reserve or release the bytes a record's frame is, and every
//! machine that lowers PolyASM has to tell them from everything else and from
//! each other. A machine writes each as one adjustment of whatever it keeps a
//! stack pointer in, and reads no operand to decide the direction, which is
//! exactly why the direction gets asked of whatever table the lowering
//! consults next instead of being asked here.
//!
//! # What a release standing on nothing means
//!
//! A release names bytes the body reserved. A body that releases more than it
//! holds is not a body with a small mistake in it: it is a stack pointer left
//! above where the frame began, so every byte the caller's frame holds is
//! inside what the callee will next write. Nothing downstream catches it,
//! because the adjustment a machine writes for a release is well formed
//! whatever number it carries.
//!
//! [`released`] is that answer, and it is a question about the body and not
//! about the row: the same `StackFree32` is a body's own release after a
//! matching `StackAlloc32` and is a fault standing alone. So the row is asked
//! [`frame`] and the body is asked [`released`], and a machine that asks only
//! the first has no place to refuse.
//!
//! Two machines each hold a count of the frame their record has open and each
//! read this to decide what a release leaves. The answer belongs here and not
//! once per machine, because the rows are the same rows and the format is the
//! same format: a machine keeping its own arithmetic is a second statement of
//! this one, and a machine keeping none writes the adjustment for any release
//! at all.
//!
//! # Two readings, and the rows they part on
//!
//! [`frame`] names its rows and [`frames_by_schema`] reads the operand schema
//! each row declares, the way [`crate::place`] asks its question twice. The
//! two part on `PushFrame` and `PopFrame`, which carry no field at all: the
//! extent each names is in the opcode and is nothing, so a machine writes them
//! as an adjustment by zero. The other four carry a byte count where the
//! schema says, and `U32` is the schema of those four and of no other row in
//! the registry.

use crate::executable::{Opcode, OperandLayout};

/// Which way one row moves the frame a record holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// Takes frame bytes the body did not hold.
    Reserve,

    /// Gives back frame bytes the body holds, and names how many.
    Release,
}

/// Answers which way one row moves the frame, and nothing for a row that
/// moves it neither way.
///
/// The named reading. A machine writes one adjustment for every row here and
/// reads no operand of the step to decide the direction, so the set and the
/// direction are facts about the instruction registry and belong beside it.
///
/// `PushFrameSave` and `PopFrameRestore` are here for the frame half of what
/// they do. The bank of callee-saved registers each also names is a register
/// file question and is answered by [`crate::bank`], not by this.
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

/// Answers whether one row's operand schema is a frame extent's.
///
/// The second reading, off [`Opcode::operand_layout`] alone, sharing no
/// statement with the one above: this knows no opcode name and that one knows
/// no schema.
///
/// One schema names a bare word and no register beside it, and the four rows
/// that carry it are the four frame rows that name an extent. A row added to
/// the registry under that schema which is not a frame directive parts the
/// two readings and is heard in the test beside this rather than in the
/// machine that adjusted a stack pointer by it.
#[inline]
pub const fn frames_by_schema(opcode: Opcode) -> bool {
    matches!(opcode.operand_layout(), OperandLayout::U32)
}

/// Answers how many frame bytes a body holds after releasing `bytes` of the
/// `held` it had, and nothing for a release the body cannot make.
///
/// The absent answer is a body releasing frame bytes it never reserved, which
/// this module's own doc states the consequence of. It is an [`Option`]
/// because the release is a thing the body cannot do and not a number with a
/// special meaning: there is no count that stands for the fault.
///
/// A release of nothing is a release a body of no frame can make, so
/// `released(0, 0)` answers `Some(0)`. That is what makes `PopFrame`, whose
/// extent is nothing, a row every body may carry and `StackFree32` a row only
/// a body holding bytes may.
#[inline]
pub const fn released(held: u32, bytes: u32) -> Option<u32> {
    held.checked_sub(bytes)
}

/// Answers how many frame bytes a body holds after reserving `bytes` on top
/// of the `held` it had, and nothing for a reservation that leaves the count
/// unable to be spelled.
///
/// The other half, so a machine holding a count reads both ends of it from
/// here. A reservation that overflows the count is refused rather than
/// wrapped, because a wrapped count reads as a small frame and would let the
/// release this module exists to refuse pass.
#[inline]
pub const fn reserved(held: u32, bytes: u32) -> Option<u32> {
    held.checked_add(bytes)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::bank::nothing;

    /// Answers every opcode the registry holds, in wire order.
    ///
    /// Walked over the whole tag space rather than read from a list, because
    /// a list is a second statement of the registry and is short by exactly
    /// the rows added since anybody last looked.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The rows the named reading and the schema reading part on.
    ///
    /// Two, and both of them the same way round: a row the names hold and the
    /// schema does not. `PushFrame` and `PopFrame` carry their extent in the
    /// opcode and it is nothing, so there is no field for a schema to read.
    ///
    /// Nothing parts the other way. A row carrying the extent schema that the
    /// names do not hold would be a row some machine adjusts a stack pointer
    /// by without the registry calling it a frame directive, and this is
    /// where that is heard.
    #[test]
    fn the_two_readings_part_on_the_rows_carrying_no_extent() {
        let named_only: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| frame(*opcode).is_some())
            .filter(|opcode| !frames_by_schema(*opcode))
            .collect();
        let schema_only: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| frames_by_schema(*opcode))
            .filter(|opcode| frame(*opcode).is_none())
            .collect();

        assert_eq!(
            named_only,
            [Opcode::PushFrame, Opcode::PopFrame],
            "the frame rows carrying no extent field are not the two written \
             down as carrying it in the opcode",
        );
        assert_eq!(
            schema_only,
            [],
            "a row carries the frame extent schema and the registry does not \
             call it a frame directive: {schema_only:?}",
        );
    }

    /// Every row that moves the frame names no register.
    ///
    /// A frame directive adjusts the one site a machine keeps its frame in
    /// and reads nothing of the guest's register file, which is why
    /// [`crate::bank`] answers nothing for all six. A frame row that named a
    /// register would be a row a machine has to allocate for, and the
    /// selection roads do not.
    #[test]
    fn every_frame_row_names_no_register() {
        let named: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| frame(*opcode).is_some())
            .collect();

        assert_eq!(named.len(), 6, "the frame rows are not six: {named:?}");
        for opcode in named {
            assert_eq!(
                opcode.banks(),
                nothing(),
                "{opcode:?} moves the frame and names a register file",
            );
        }
    }

    /// The frame rows pair, three each way.
    ///
    /// Held so a reservation added without a release, or a release without a
    /// reservation, is heard here. A machine holding a count reads both ends
    /// of the pair, and an unpaired end is a count that only ever grows or
    /// only ever shrinks.
    #[test]
    fn the_frame_rows_pair_three_each_way() {
        let reserve = registry()
            .into_iter()
            .filter(|opcode| frame(*opcode) == Some(Frame::Reserve))
            .count();
        let release = registry()
            .into_iter()
            .filter(|opcode| frame(*opcode) == Some(Frame::Release))
            .count();

        assert_eq!(
            (reserve, release),
            (3, 3),
            "the rows that reserve and the rows that release are not the \
             three and three the registry carries",
        );
    }

    /// A body releases what it holds and no more.
    ///
    /// The statement every machine binds to. A release standing on a body
    /// that reserved nothing has no answer, and a release of nothing has one
    /// on any body at all.
    #[test]
    fn a_body_releases_what_it_holds_and_no_more() {
        assert_eq!(released(0, 0), Some(0));
        assert_eq!(released(0, 1), None);
        assert_eq!(released(16, 16), Some(0));
        assert_eq!(released(16, 17), None);
        assert_eq!(released(16, 8), Some(8));
        assert_eq!(released(u32::MAX, u32::MAX), Some(0));
    }

    /// A body reserves what it can spell and no more.
    #[test]
    fn a_body_reserves_what_it_can_spell_and_no_more() {
        assert_eq!(reserved(0, 0), Some(0));
        assert_eq!(reserved(0, 16), Some(16));
        assert_eq!(reserved(u32::MAX, 0), Some(u32::MAX));
        assert_eq!(reserved(u32::MAX, 1), None);
    }

    /// What one reserves the matching release gives back.
    ///
    /// The two calls are one statement read from both ends, and this holds
    /// them to it: a body that reserves an extent and releases the same
    /// extent holds what it started with.
    #[test]
    fn what_one_reserves_the_matching_release_gives_back() {
        for extent in [0_u32, 1, 8, 16, 4096, u32::MAX] {
            let held = reserved(0, extent);
            assert_eq!(held, Some(extent));
            assert_eq!(held.and_then(|held| released(held, extent)), Some(0));
        }
    }
}
