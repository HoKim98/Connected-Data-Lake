//! What one packed step names that neither its schema nor its banks can say.
//!
//! Two questions are left over once [`Opcode::operand_layout`] has said how
//! many bytes an instruction's operands take and [`Opcode::banks`] has said
//! which register file each slot indexes, and both of them decide the answer
//! rather than decorate it.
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
//! **Which of several slots of one file is a mask.** [`Banks`] separates
//! `Vselect`'s condition from its two values because the condition names the
//! integer file and the values name the vector file, and that is the whole of
//! how a machine tells them apart. `VBitselect128` names the vector file in
//! all four of its slots, so the same question has no answer there at all:
//! bitselect's mask and its two values are three registers of one file, and
//! writing them in the wrong order produces a module every validator accepts
//! and every engine runs to the opposite result. This is where the row says
//! which slot it is.
//!
//! Both live on the opcode, in `opcode.rs`, beside the tag, the schema, the
//! banks, the immediate and the access, for the reason every one of those is
//! declared there: a table standing beside the registry goes incomplete with
//! nothing saying so, and this tree has paid for that seven times. A row that
//! declares nothing here answers `None`, which is the ordinary answer for
//! every scalar step and for every packed step that indexes no lane.
//!
//! [`Opcode::operand_layout`]: crate::executable::Opcode::operand_layout
//! [`Opcode::banks`]: crate::executable::Opcode::banks
//! [`Banks`]: crate::bank::Banks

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

/// What one packed step declares beyond its schema and its banks.
///
/// One type and not two accessors, because a row states at most one of the
/// two and a reader asking either question asks the registry once. A row
/// naming neither declares nothing at all and never a `Packed` whose fields
/// are both absent: the absence is the `Option` this module's accessor
/// answers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Packed {
    /// The lane one of this step's immediates indexes, absent where it
    /// indexes none.
    pub lane: Option<Lane>,

    /// Which register slot of this step carries a mask, absent where no slot
    /// does.
    ///
    /// A slot number and not a register: which register the slot holds is the
    /// step's, and which slot is the mask is the instruction's.
    pub mask: Option<usize>,
}

/// Declares one lane-indexing step, for a row of the opcode registry.
#[inline]
pub const fn lane(lanes: u8, bytes: u8, signed: Option<bool>) -> Packed {
    Packed {
        lane: Some(Lane {
            bytes,
            lanes,
            signed,
        }),
        mask: None,
    }
}

/// Declares which slot of one step is a mask, for a row of the opcode
/// registry.
#[inline]
pub const fn mask(slot: usize) -> Packed {
    Packed {
        lane: None,
        mask: Some(slot),
    }
}

/// Answers what one opcode declares about its lanes and its mask slot, or
/// `None` where it declares neither.
///
/// A delegation, because the answer is declared on the opcode itself. It
/// stands here so a consumer reaches for this the way it reaches for
/// [`crate::access::access`], [`crate::bank::banks`] and
/// [`crate::immediate::immediate`].
#[inline]
pub const fn packed(opcode: Opcode) -> Option<Packed> {
    opcode.packed()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{
        bank::Bank,
        executable::OperandLayout,
        immediate::Immediate,
    };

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
            .filter(|opcode| {
                packed(*opcode).is_some_and(|shape| shape.lane.is_some())
            })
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
            let Some(shape) = packed(opcode).and_then(|shape| shape.lane)
            else {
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
                packed(*opcode).is_some_and(|shape| {
                    shape.lane.is_some_and(|lane| lane.signed.is_some())
                })
            })
            .collect();

        assert_eq!(signed, [Opcode::XExtractV8x16, Opcode::XExtractV16x8]);
        for opcode in signed {
            let lane = packed(opcode)
                .and_then(|shape| shape.lane)
                .expect("a narrow extract declares its lane");

            assert_eq!(lane.signed, Some(false));
        }
    }

    /// One row names a mask slot, and the slot it names holds a register.
    ///
    /// The slot number is held against the banks, which are the independent
    /// statement of which slots name registers at all: a mask declared at a
    /// slot naming nothing would be a mask no step carries.
    #[test]
    fn the_one_masked_row_names_a_slot_its_banks_fill() {
        let masked: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                packed(*opcode).is_some_and(|shape| shape.mask.is_some())
            })
            .collect();

        assert_eq!(masked, [Opcode::VBitselect128]);
        let slot = packed(Opcode::VBitselect128)
            .and_then(|shape| shape.mask)
            .expect("the bitselect declares its mask slot");

        assert_eq!(
            Opcode::VBitselect128.banks().slots().get(slot),
            Some(&Some(Bank::Vector))
        );
        assert_eq!(
            slot,
            Opcode::Vselect
                .banks()
                .slots()
                .iter()
                .position(|bank| *bank == Some(Bank::Integer))
                .expect("the select names its condition by its bank"),
            "the bitselect's mask and the select's condition are read out of \
             the same slot"
        );
    }

    /// A row indexing a lane carries an unsigned immediate to index it with.
    ///
    /// Two declarations that have to agree: a lane index is a count, so the
    /// bits above the field are zero, and a row that declared a signed
    /// immediate would let a machine reach lane minus one.
    #[test]
    fn every_lane_index_is_carried_by_an_unsigned_immediate_slot() {
        for opcode in every_opcode() {
            if packed(opcode).is_none_or(|shape| shape.lane.is_none()) {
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

    /// A scalar step declares neither.
    #[test]
    fn a_step_that_names_no_lane_and_no_mask_declares_nothing() {
        for opcode in [Opcode::Nop, Opcode::Xadd32, Opcode::VAddI8x16] {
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
