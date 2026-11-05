//! What one packed step names beyond what its schema and its banks say.
//!
//! One question is left over once [`Opcode::operand_layout`] has said how
//! many bytes an instruction's operands take and [`Opcode::banks`] has said
//! which register file each slot indexes, and it decides the answer rather
//! than decorate it.
//!
//! **Which lane an immediate names, and how wide that lane is.** `VInsertX8`
//! and `VInsertX64` carry one operand schema and one bank list between them,
//! and they write a different number of bytes into a different number of
//! lanes. A machine reading only the schema learns that a byte of immediate
//! arrived and zero facts about what counts as too large a lane index; a
//! machine reading the opcode's *name* is reading a name.
//!
//! **Whether a lane narrower than the register it crosses into keeps its
//! sign.** `i8x16.extract_lane_s` and `i8x16.extract_lane_u` are two
//! instructions and `XExtractV8x16` is one row. Which of the two a machine
//! writes is the difference between minus one and two hundred and fifty-five,
//! and this declaration states it, so every machine writes the extract family
//! from the registry. The narrow rows are the ones that answer: a lane as wide
//! as the register it lands in keeps its width, so it answers `None`.
//!
//! It lives on the opcode, in `opcode.rs`, beside the tag, the schema, the
//! banks, the immediate and the access, for the reason every one of those is
//! declared there: a table standing beside the registry goes incomplete with
//! zero notice, and every module here names one it replaced. A row that
//! declares an empty column here answers `None`, which is the ordinary answer
//! for every scalar step and for every packed step that indexes zero lanes.
//!
//! # One column
//!
//! The lane is the one fact this column carries. A mask slot is a register
//! slot the bank column states, the way [`crate::bank::Banks`] tells
//! `Vselect`'s condition from its values.
//!
//! [`Opcode::operand_layout`]: crate::executable::Opcode::operand_layout
//! [`Opcode::banks`]: crate::executable::Opcode::banks

use crate::executable::Opcode;

/// The lane one immediate of a packed step indexes.
///
/// The count and the width are separate numbers, each stated in its own
/// right, because the register a lane sits in stays unstated here:
/// this crate holds zero vector widths, and a row that declared "sixteen lanes"
/// alone would leave a machine multiplying by a width it had to assume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    /// How many bytes one lane occupies.
    pub bytes: u8,

    /// How many lanes the register holds.
    ///
    /// What bounds the index the immediate carries. An index at or past this
    /// names zero lanes, and a machine that wrote it anyway would emit an
    /// instruction its own target stops on.
    pub lanes: u8,

    /// Whether a lane narrower than the register it crosses into arrives
    /// carrying the sign it held.
    ///
    /// `None` where every width holds, which is every insert (the lane is
    /// written rather than read) and both extracts whose lane fills the
    /// register it lands in. A `bool` falls short of that: answering `false`
    /// for a step that extends zero bits is the same shape of lie a `bool`
    /// direction told about a read-modify-write, and a machine reading it
    /// would pick the unsigned spelling of an instruction that has only
    /// one.
    pub signed: Option<bool>,
}

/// Answers the lane one opcode's immediate indexes, or `None` where it
/// indexes zero lanes.
///
/// A delegation, because the answer is declared on the opcode itself. It
/// stands here so a consumer reaches for this the way it reaches for
/// [`crate::access::access`], [`crate::bank::banks`] and
/// [`crate::immediate::immediate`].
#[inline]
pub const fn packed(opcode: Opcode) -> Option<Lane> {
    opcode.packed()
}
