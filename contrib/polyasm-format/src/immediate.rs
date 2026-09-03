//! How wide a constant one instruction carries reaches its register.
//!
//! A PolyASM schema states how many bytes an immediate occupies and stops
//! there. `Xadd64U32` and `Xband64S32` are both `TwoRegistersU32`, both put
//! four bytes in the same unsigned field, and the thirty-two bits mean a
//! count up to four thousand million in one and a mask that reaches below
//! zero in the other. Only the opcode separates them, and the opcode
//! separates them by its **name**, which is a thing a reader spells out and
//! a compiler checks nothing about.
//!
//! So consumers wrote the separation down again. `polytime-machine-ebpf`
//! carried a six-opcode list of the signed spellings and it is short by two:
//! `Xmul32S32` and `Xmul64S32` fold a signed constant through the same
//! schema, and an eBPF body multiplying by minus one folded four thousand
//! million. That is the seventh table beside this registry to be quietly
//! incomplete, and the answer is the one the access and the banks
//! reach: **the row answers, every row answers, and a row that says nothing
//! fails to compile.**
//!
//! Six schemas carry more than one answer, which is the whole of why the
//! schema is unable to serve: `Atomic` (a fence carries no displacement while
//! every other atomic carries a signed one), `RegisterI64` (`Xconst64` holds
//! a signed number and `FConst64` holds the bits of a double), the two
//! branch-immediate schemas (a signed relation and an unsigned one share
//! them), `TwoRegistersU32`, and the schemas this format leaves unsettled.

use crate::executable::Opcode;

/// How one instruction's immediate field reaches the width it is used at.
///
/// The question a consumer asks is what to do with the bytes above the
/// field, so that is what this names. A `bool` said it in three separate
/// consumers and a `bool` invites the reading "is this a number with a
/// sign", which a floating-point constant answers with neither yes nor no
/// while still having one correct extension.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Immediate {
    /// The field's top bit fills the width above it.
    ///
    /// Every displacement, every signed comparison operand and every mask
    /// that reaches below zero. A consumer that zero extends one of these
    /// turns a small negative number into a large positive one, which is a
    /// value the guest would reach only through arithmetic it did write.
    Signed,

    /// Zero fills the width above the field.
    ///
    /// Counts, lane indices, shift amounts, guarded displacements and the
    /// bit patterns of floating-point constants. A pattern belongs here
    /// because zero filling is what carries its bits unchanged, and the
    /// answer stays about the bits above the field and never about whether
    /// the value below is a number.
    Unsigned,
}

/// Answers how one opcode's immediate reaches its width, or `None` where the
/// opcode carries none.
///
/// A delegation, because the answer is declared on the opcode itself. It
/// stands here so a consumer reaches for this the way it reaches for
/// [`crate::access::access`] and [`crate::bank::banks`].
#[inline]
pub const fn immediate(opcode: Opcode) -> Option<Immediate> {
    opcode.immediate()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::executable::OperandLayout;

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The one answer a schema forces, where a schema forces one.
    ///
    /// A second statement of the registry's schemas, written so the two can
    /// be held against each other. The match is exhaustive, so a schema added
    /// to [`OperandLayout`] stops the build here and has to be decided.
    ///
    /// Six schemas answer `None` because six carry more than one reading, and
    /// those six are the whole reason this declaration lives on the row.
    fn schema_immediate(layout: OperandLayout) -> Option<Option<Immediate>> {
        Some(match layout {
            OperandLayout::None
            | OperandLayout::Target
            | OperandLayout::Register
            | OperandLayout::RegisterTarget
            | OperandLayout::RegistersTarget(_)
            | OperandLayout::TwoRegisters
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::ThreeRegisters
            | OperandLayout::FourRegisters
            | OperandLayout::SixRegisters
            | OperandLayout::PackedRegisters => None,
            OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::TwoRegistersI8
            | OperandLayout::AddressOffset => Some(Immediate::Signed),
            OperandLayout::TwoRegistersU8
            | OperandLayout::PackedU6
            | OperandLayout::AddressGuarded
            | OperandLayout::U32
            | OperandLayout::Byte
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterU128
            | OperandLayout::U32Register
            | OperandLayout::ThreeRegistersU8
            | OperandLayout::ThreeRegistersU128
            | OperandLayout::JumpTable => Some(Immediate::Unsigned),
            OperandLayout::Atomic
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::TwoRegistersU32
            | OperandLayout::Unsupported => return None,
        })
    }

    /// Every row agrees with its schema wherever the schema forces an answer.
    ///
    /// The two are independent statements, so a row that reads its own field
    /// the wrong way fails here. The covered count is asserted so a schema
    /// leaving the undecided six shows up as a change and never as coverage
    /// arriving unremarked.
    #[test]
    fn every_row_agrees_with_the_schema_that_forces_one_answer() {
        let mut covered = 0;
        for opcode in every_opcode() {
            let Some(forced) = schema_immediate(opcode.operand_layout()) else {
                continue;
            };
            covered += 1;

            assert_eq!(
                opcode.immediate(),
                forced,
                "{opcode:?} reads its immediate against its schema"
            );
        }

        assert_eq!(covered, 359);
        assert_eq!(685 - covered, 326);
    }

    /// The six schemas one answer is unable to cover, named one by one.
    ///
    /// Each pair below shares a schema and a field width and splits on the
    /// opcode alone. `Xadd64U32` counts up to four thousand million where
    /// `Xband64S32` masks below zero; `Xconst64` holds a number where
    /// `FConst64` holds the bits of a double; a fence carries no displacement
    /// where every other atomic carries a signed one.
    #[test]
    fn the_schemas_that_carry_two_readings_split_here() {
        for (opcode, expected) in [
            (Opcode::Xadd32U32, Some(Immediate::Unsigned)),
            (Opcode::Xadd64U32, Some(Immediate::Unsigned)),
            (Opcode::Xsub64U32, Some(Immediate::Unsigned)),
            (Opcode::Xband64S32, Some(Immediate::Signed)),
            (Opcode::Xbor32S32, Some(Immediate::Signed)),
            (Opcode::Xbxor64S32, Some(Immediate::Signed)),
            (Opcode::Xmul32S32, Some(Immediate::Signed)),
            (Opcode::Xmul64S32, Some(Immediate::Signed)),
            (Opcode::Xconst64, Some(Immediate::Signed)),
            (Opcode::FConst64, Some(Immediate::Unsigned)),
            (Opcode::AtomicFence, None),
            (Opcode::AtomicAddI64Big, Some(Immediate::Signed)),
            (Opcode::BrIfXslt32I8, Some(Immediate::Signed)),
            (Opcode::BrIfXult32U8, Some(Immediate::Unsigned)),
            (Opcode::BrIfXsgteq64I32, Some(Immediate::Signed)),
            (Opcode::BrIfXugteq64U32, Some(Immediate::Unsigned)),
            (Opcode::Vconst128, Some(Immediate::Unsigned)),
            (Opcode::VLoad8x8SZ, Some(Immediate::Signed)),
            (Opcode::VAddI8x16, None),
        ] {
            assert_eq!(opcode.immediate(), expected, "{opcode:?}");
        }
    }

    /// Every signed spelling the eBPF lowering's own list held short.
    ///
    /// Eight opcodes fold a signed thirty-two-bit constant through
    /// `TwoRegistersU32`. A list beside the registry held six of them, and
    /// the two multiplies it left out folded a constant below zero as a
    /// number above four thousand million. The registry answers all eight.
    #[test]
    fn all_eight_signed_folds_answer_and_the_four_unsigned_ones_do_too() {
        let folded: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::TwoRegistersU32
                )
            })
            .collect();
        let signed: Vec<Opcode> = folded
            .iter()
            .copied()
            .filter(|opcode| opcode.immediate() == Some(Immediate::Signed))
            .collect();

        assert_eq!(folded.len(), 12);
        assert_eq!(
            signed,
            [
                Opcode::Xmul32S32,
                Opcode::Xmul64S32,
                Opcode::Xband32S32,
                Opcode::Xband64S32,
                Opcode::Xbor32S32,
                Opcode::Xbor64S32,
                Opcode::Xbxor32S32,
                Opcode::Xbxor64S32,
            ]
        );
    }

    /// The whole registry, counted by what each row answers.
    ///
    /// A row that changes its reading changes one of these three, so the
    /// counts pin the table the way the cross-bank count pins the banks.
    #[test]
    fn the_registry_answers_this_many_of_each() {
        let mut signed = 0;
        let mut unsigned = 0;
        let mut absent = 0;
        for opcode in every_opcode() {
            match opcode.immediate() {
                Some(Immediate::Signed) => signed += 1,
                Some(Immediate::Unsigned) => unsigned += 1,
                None => absent += 1,
            }
        }

        assert_eq!(signed, 207);
        assert_eq!(unsigned, 91);
        assert_eq!(absent, 387);
        assert_eq!(signed + unsigned + absent, 685);
    }

    /// The delegation answers what the opcode answers.
    #[test]
    fn the_free_accessor_answers_the_opcode() {
        for opcode in every_opcode() {
            assert_eq!(immediate(opcode), opcode.immediate());
        }
    }
}
