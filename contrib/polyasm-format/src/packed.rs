//! What one packed step names that neither its schema nor its banks can say.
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
//! arrived and nothing about what counts as too large a lane index; a machine
//! reading the opcode's *name* is reading a name.
//!
//! **Whether a lane narrower than the register it crosses into keeps its
//! sign.** `i8x16.extract_lane_s` and `i8x16.extract_lane_u` are two
//! instructions and `XExtractV8x16` is one row. Which of the two a machine
//! writes is the difference between minus one and two hundred and fifty-five,
//! and until this declaration exists the registry says nothing either way, so
//! the wasm machine refused the whole extract family rather than guess. The
//! narrow rows are the only ones that can be asked: a lane as wide as the
//! register it lands in widens nothing, so it answers `None` and no reader
//! has to invent a sign for it.
//!
//! It lives on the opcode, in `opcode.rs`, beside the tag, the schema, the
//! banks, the immediate and the access, for the reason every one of those is
//! declared there: a table standing beside the registry goes incomplete with
//! nothing saying so, and every module here names one it replaced. A row that
//! declares nothing here answers `None`, which is the ordinary answer for
//! every scalar step and for every packed step that indexes no lane.
//!
//! # The mask slot this column used to carry
//!
//! A second field stood beside the lane and named which register slot of a
//! step is a mask. It was written for `VBitselect128`, whose four slots all
//! name the vector file, so [`crate::bank::Banks`] could not tell its mask
//! from its two values the way it tells `Vselect`'s condition from its.
//!
//! Neither row is in the registry any more, and no row that is declared the
//! field: the column had **zero** live fillers and answered `None` for all
//! five hundred and twenty-nine rows, while three crates still read it and
//! branched on the absence. A column no row fills is a question the format
//! pretends to answer, so it is gone rather than kept against a row that
//! might return — a returning row declares what it needs then, in the shape
//! it needs, and nothing here has to have guessed it.
//!
//! [`Opcode::operand_layout`]: crate::executable::Opcode::operand_layout
//! [`Opcode::banks`]: crate::executable::Opcode::banks

use crate::executable::Opcode;

/// The lane one immediate of a packed step indexes.
///
/// The count and the width are separate numbers and not one of them derived
/// from the other, because the register a lane sits in is not stated here:
/// this crate holds no vector width, and a row that declared "sixteen lanes"
/// alone would leave a machine multiplying by a width it had to assume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    /// How many bytes one lane occupies.
    pub bytes: u8,

    /// How many lanes the register holds.
    ///
    /// What bounds the index the immediate carries. An index at or past this
    /// names no lane, and a machine that wrote it anyway would emit an
    /// instruction its own target refuses.
    pub lanes: u8,

    /// Whether a lane narrower than the register it crosses into arrives
    /// carrying the sign it held.
    ///
    /// `None` where nothing widens, which is every insert (the lane is
    /// written, not read) and both extracts whose lane fills the register it
    /// lands in. A `bool` cannot say that: answering `false` for a step that
    /// extends nothing is the same shape of lie a `bool` direction told about
    /// a read-modify-write, and a machine reading it would pick the unsigned
    /// spelling of an instruction that has only one.
    pub signed: Option<bool>,
}

// A `lane(lanes, bytes, signed)` constructor stood here and the registry
// called it as `lane(4, 4, None)`. Two adjacent `u8` of different meaning,
// and the only judge over them multiplied the pair and held the product to
// sixteen — which is the same number for a swap. Four rows spelled
// `lane(4, 4, ..)`, where a swap is not even a different call.
//
// A row writes `Lane { lanes: 4, bytes: 4, signed: None }` now. The field
// names are the whole of what the call left to memory.

/// Answers the lane one opcode's immediate indexes, or `None` where it
/// indexes none.
///
/// A delegation, because the answer is declared on the opcode itself. It
/// stands here so a consumer reaches for this the way it reaches for
/// [`crate::access::access`], [`crate::bank::banks`] and
/// [`crate::immediate::immediate`].
#[inline]
pub const fn packed(opcode: Opcode) -> Option<Lane> {
    opcode.packed()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{executable::OperandLayout, immediate::Immediate};

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Exactly the rows that index a lane declare one, and they are these.
    ///
    /// Written as the whole set and not as a sample, because the defect this
    /// declaration exists to prevent is a row nobody thought of: a thirteenth
    /// lane-indexing opcode added without a declaration lands here and not in
    /// a machine that quietly writes lane zero.
    #[test]
    fn the_rows_that_index_a_lane_are_these_twelve() {
        let indexing: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| packed(*opcode).is_some())
            .collect();

        assert_eq!(
            indexing,
            [
                Opcode::XExtractV8x16,
                Opcode::XExtractV16x8,
                Opcode::XExtractV32x4,
                Opcode::XExtractV64x2,
                Opcode::FExtractV32x4,
                Opcode::FExtractV64x2,
                Opcode::VInsertX8,
                Opcode::VInsertX16,
                Opcode::VInsertX32,
                Opcode::VInsertX64,
                Opcode::VInsertF32,
                Opcode::VInsertF64,
            ]
        );
    }

    /// Every lane declaration covers sixteen bytes.
    ///
    /// The one arithmetic statement this module can make without holding a
    /// vector width of its own: the count and the width are declared
    /// separately, and a row that declared eight lanes of four bytes would be
    /// describing a register no other row names.
    #[test]
    fn every_lane_declaration_spans_one_whole_vector() {
        for opcode in every_opcode() {
            let Some(shape) = packed(opcode) else {
                continue;
            };

            assert_eq!(
                u32::from(shape.bytes) * u32::from(shape.lanes),
                16,
                "{opcode:?} names lanes that do not fill one vector"
            );
        }
    }

    /// Only a lane narrower than the register it lands in names a sign.
    ///
    /// The two narrow extracts are the whole of it. An insert writes its lane
    /// and widens nothing, and the wide extracts fill the register they land
    /// in, so a sign on any of those ten would be an answer to a question the
    /// instruction does not ask.
    #[test]
    fn the_sign_is_declared_exactly_where_a_lane_widens() {
        let signed: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                packed(*opcode).is_some_and(|lane| lane.signed.is_some())
            })
            .collect();

        assert_eq!(signed, [Opcode::XExtractV8x16, Opcode::XExtractV16x8]);
        for opcode in signed {
            let lane =
                packed(opcode).expect("a narrow extract declares its lane");

            assert_eq!(lane.signed, Some(false));
        }
    }

    /// A row indexing a lane carries an unsigned immediate to index it with.
    ///
    /// Two declarations that have to agree: a lane index is a count, so the
    /// bits above the field are zero, and a row that declared a signed
    /// immediate would let a machine reach lane minus one.
    #[test]
    fn every_lane_index_is_carried_by_an_unsigned_immediate_slot() {
        for opcode in every_opcode() {
            if packed(opcode).is_none() {
                continue;
            }

            assert_eq!(
                opcode.immediate(),
                Some(Immediate::Unsigned),
                "{opcode:?} indexes a lane and declares no unsigned immediate"
            );
            assert!(
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::TwoRegistersU8
                        | OperandLayout::ThreeRegistersU8
                ),
                "{opcode:?} indexes a lane through a schema that carries no \
                 byte of immediate"
            );
        }
    }

    /// The tail of the narrow byte-vector span is the four order
    /// comparisons, in the order the scalar half spells them.
    ///
    /// The scalar half of the registry says four order comparisons at each
    /// width — `Xslt`, `Xslteq`, `Xult`, `Xulteq` — and says `>` and `>=` by
    /// swapping the operands of those same rows. The byte-vector half now
    /// says the same four and no more. A `VectorCompareSgt8X128` added beside
    /// them would be the row the scalar half deliberately does not carry, and
    /// it lands here.
    ///
    /// Walked over the span rather than written as a list of five names,
    /// because the failure worth catching is a row arriving *between* the
    /// shuffle and the next width's splat: the tags either side of this run
    /// are the family's own, so a row numbered into the run without being
    /// named here is a row two machines would disagree about with nothing
    /// failing.
    ///
    /// Every one of the four is held against the family's equality row and
    /// not against a shape written out here. All five read three registers of
    /// the vector file, carry no immediate, touch no memory and declare
    /// neither a lane nor a mask; the shift rows of the same family read a
    /// count out of the integer file, which is the copy-paste this catches.
    #[test]
    fn the_narrow_spans_tail_is_the_four_order_comparisons() {
        let tail: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                opcode.tag() > Opcode::VectorShuffle8X128.tag()
                    && opcode.tag() < Opcode::VectorSplat8X256.tag()
            })
            .collect();

        assert_eq!(
            tail,
            [
                Opcode::VectorCompareSlt8X128,
                Opcode::VectorCompareSlteq8X128,
                Opcode::VectorCompareUlt8X128,
                Opcode::VectorCompareUlteq8X128,
            ]
        );
        for opcode in tail {
            assert_eq!(
                opcode.banks(),
                Opcode::VectorCompareEq8X128.banks(),
                "{opcode:?} reads operands the family's equality does not"
            );
            assert_eq!(opcode.immediate(), None, "{opcode:?}");
            assert_eq!(opcode.access(), None, "{opcode:?}");
            assert_eq!(packed(opcode), None, "{opcode:?}");
        }
    }

    /// The row that overflowed the narrow span answers as its siblings do.
    ///
    /// `VectorXorX128` is numbered away from the rest of its family, because
    /// the span its siblings sit in is full. Nothing about what it *is*
    /// changes with the tag, so it is held against the two bitwise rows it
    /// stands beside in every machine that writes it: a third whole-vector
    /// combination reading and writing the vector file, and no more.
    #[test]
    fn the_overflowed_bitwise_row_answers_as_the_two_beside_it() {
        for beside in [Opcode::VectorAndX128, Opcode::VectorOrX128] {
            assert_eq!(
                Opcode::VectorXorX128.banks(),
                beside.banks(),
                "the xor reads operands {beside:?} does not"
            );
            assert_eq!(
                Opcode::VectorXorX128.operand_layout(),
                beside.operand_layout(),
                "the xor is decoded by a schema {beside:?} is not"
            );
        }
        assert_eq!(Opcode::VectorXorX128.immediate(), None);
        assert_eq!(Opcode::VectorXorX128.access(), None);
        assert_eq!(packed(Opcode::VectorXorX128), None);
    }

    /// A scalar step declares neither.
    #[test]
    fn a_step_that_names_no_lane_and_no_mask_declares_nothing() {
        for opcode in [Opcode::Nop, Opcode::Xadd32, Opcode::VectorAndX128] {
            assert_eq!(packed(opcode), None);
        }
    }

    /// The delegation answers what the opcode answers.
    #[test]
    fn the_free_accessor_answers_the_opcode() {
        for opcode in every_opcode() {
            assert_eq!(packed(opcode), opcode.packed());
        }
    }
}
