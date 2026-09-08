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
//! million. That is one more table beside this registry to be quietly
//! incomplete, and the answer is the one the access and the banks
//! reach: **the row answers, every row answers, and a row that says nothing
//! fails to compile.**
//!
//! Four schemas carry more than one answer, which is the whole of why the
//! schema is unable to serve: `Atomic` (a fence carries no displacement while
//! every other atomic carries a signed one), the two branch-immediate
//! schemas, and `TwoRegistersU32` — in each of those three a signed relation
//! and an unsigned one are written in one schema.
//!
//! `RegisterI64` was a fifth and is not one any more. `Xconst64` held a
//! signed number and `FConst64` held the bits of a double, and the schema
//! stayed silent between them; `FConst64` carries `RegisterF64` now and the
//! two schemas each force one answer. The three that remain are the three
//! where the split is a **sign** and nothing else, which is the shape a
//! machine still branches on: it reads this column to decide whether the
//! field it holds counts up or masks below zero.

use crate::executable::{Opcode, RelocationKind};

/// How one instruction's immediate field reaches the width it is used at.
///
/// The question a consumer asks is what to do with the bytes above the
/// field, so that is what this names. A `bool` said it in three separate
/// consumers and a `bool` invites the reading "is this a number with a
/// sign", which a floating-point constant answers with neither yes nor no
/// while still having one correct extension.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

/// Answers how the bytes one relocation writes are read above their width.
///
/// The same question as [`immediate`] asked of the linker's end of the field
/// rather than the row's, and the two have to agree: a relocation writes a
/// number into an operand and the row says how that operand's top is filled,
/// so a linker writing an address into a field the row calls signed hands the
/// guest a different number from the one it placed.
///
/// Three of the four are addresses and are unsigned. A guest address has no
/// sign: an image placed in the upper half of a thirty-two-bit space carries
/// a top bit that is part of the address and not a sign, and the register it
/// lands in is wider than the field. [`RelocationKind::PcRelative32`] is the
/// one displacement here and reaches backwards as readily as forwards, so it
/// is the one signed answer.
///
/// # Where this and the registry disagree
///
/// `the_registry_holds_no_unsigned_four_byte_integer_constant` states it and
/// holds it: `RelocationKind::Absolute32` is unsigned, every four-byte
/// integer constant in the registry reads its field as signed, and a producer
/// landing that relocation on one of them has placed an address the machine
/// sign extends. Two ways out of it are open and neither is this module's to
/// take. A producer may place the address in `Xconst64`, which is correct and
/// spends four more bytes of immediate; or the registry may gain an unsigned
/// four-byte integer constant, which is a row three lowering lanes would have
/// to spell.
///
/// Clearing the top afterwards, which is what the LLVM lane does, is correct
/// in what the register ends up holding, and it is spent only where the
/// linker can place an address the field cannot hold. An ordinary data object
/// sits below the end of the initialized data and its address has no top bit
/// to clear; the heap boundaries are the host's answer about a mapping it
/// lent and are the addresses that can carry one, so the lane masks those and
/// nothing else. `benchmarks/progressing/agent-mach-unsigned-pointer-cost.sh`
/// counts what that costs in the standing image: 225 masked addresses, a
/// constant and an `and` each, against 2645944 instructions, which is 0.017
/// percent of the image. Neither way out above buys that back, and the row
/// stays where it is until something else makes the case.
#[inline]
pub const fn relocated(kind: RelocationKind) -> Immediate {
    match kind {
        RelocationKind::Absolute32
        | RelocationKind::Absolute64
        | RelocationKind::HostCall8 => Immediate::Unsigned,
        RelocationKind::PcRelative32 => Immediate::Signed,
    }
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
    /// Four schemas answer `None` because four carry more than one reading,
    /// and those four are the whole reason this declaration lives on the row.
    fn schema_immediate(layout: OperandLayout) -> Option<Option<Immediate>> {
        Some(match layout {
            OperandLayout::PacketBoundary
            | OperandLayout::PacketIndirect
            | OperandLayout::None
            | OperandLayout::Site
            | OperandLayout::Target
            | OperandLayout::Record
            | OperandLayout::Register
            | OperandLayout::RegisterIndirect
            | OperandLayout::RegisterTarget
            | OperandLayout::RegisterDisplacement
            | OperandLayout::RegisterRelocation
            | OperandLayout::OneRegisterRecord
            | OperandLayout::TwoRegistersRecord
            | OperandLayout::ThreeRegistersRecord
            | OperandLayout::FourRegistersRecord
            | OperandLayout::TwoRegisters
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::ThreeRegisters
            | OperandLayout::AccumulateRegisters
            | OperandLayout::SelectRegisters
            | OperandLayout::WideMultiply
            | OperandLayout::CountedCopy
            | OperandLayout::CountedFill
            | OperandLayout::CountedCompare
            | OperandLayout::SixRegisters
            | OperandLayout::PackedRegisters
            | OperandLayout::EpipeRunHost
            | OperandLayout::RuntimeWorkRead
            | OperandLayout::RuntimeWorkAbort
            | OperandLayout::RuntimeWorkWake
            | OperandLayout::RuntimeWorkWakeCurrent
            | OperandLayout::IntegerSpill
            | OperandLayout::IntegerRestore => None,
            OperandLayout::PacketAbsolute
            | OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::TwoRegistersI8
            | OperandLayout::AddressOffsetLoad
            | OperandLayout::AddressOffsetStore
            | OperandLayout::AddressIndexedLoad
            | OperandLayout::AddressIndexedStore
            | OperandLayout::AtomicLoad
            | OperandLayout::AtomicStore
            | OperandLayout::SteppedTarget
            | OperandLayout::Atomic => Some(Immediate::Signed),
            OperandLayout::PacketRange
            | OperandLayout::TwoRegistersU8
            | OperandLayout::PackedU6
            | OperandLayout::AddressGuardedLoad
            | OperandLayout::AddressGuardedStore
            | OperandLayout::U32
            | OperandLayout::TwoU16
            | OperandLayout::SyscallId
            | OperandLayout::AccumulateU32
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterF64
            | OperandLayout::RegisterU128
            | OperandLayout::ThreeRegistersU8
            | OperandLayout::ThreeRegistersU128
            | OperandLayout::JumpTable => Some(Immediate::Unsigned),
            OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::TwoRegistersU32 => return None,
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

        assert_eq!(covered, 554);
        assert_eq!(
            every_opcode().len() - covered,
            52,
            "the rows no schema forces an answer for are not the ones the \
             three undecided schemas carry"
        );
    }

    /// The four schemas one answer is unable to cover, named one by one.
    ///
    /// Each pair below shares a schema and a field width and splits on the
    /// opcode alone. `Xadd64U32` counts up to four thousand million where
    /// `Xband64S32` masks below zero, and a fence carries no displacement
    /// where every other atomic carries a signed one. `Xconst64` and
    /// `FConst64` stand here still, and no longer as a pair a schema cannot
    /// part: they carry `RegisterI64` and `RegisterF64` and each schema
    /// forces its row's answer.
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
            (Opcode::VectorAndX128, None),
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
    ///
    /// # Why the whole board is named and not counted
    ///
    /// The four unsigned rows this test is half named after were asked
    /// nothing: a length of twelve stood where they belong, and a length is
    /// answered the same by any twelve rows at all. A row that left the
    /// schema and a row that joined it cancel in a count, and so does a
    /// signed spelling turning unsigned while an unsigned one turns signed —
    /// which is the exact defect the eBPF list's own shortfall was. So both
    /// halves are written out in tag order and held against the whole set,
    /// and the two are held to *partition* it, because a reading that is
    /// neither is what a third answer added to [`Immediate`] would be.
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

        let unsigned: Vec<Opcode> = folded
            .iter()
            .copied()
            .filter(|opcode| opcode.immediate() == Some(Immediate::Unsigned))
            .collect();

        assert_eq!(
            folded,
            [
                Opcode::Xadd32U32,
                Opcode::Xadd64U32,
                Opcode::Xsub32U32,
                Opcode::Xsub64U32,
                Opcode::Xmul32S32,
                Opcode::Xmul64S32,
                Opcode::Xband32S32,
                Opcode::Xband64S32,
                Opcode::Xbor32S32,
                Opcode::Xbor64S32,
                Opcode::Xbxor32S32,
                Opcode::Xbxor64S32,
            ],
            "the schema that carries two readings is carried by some other \
             set of rows than the twelve this splits"
        );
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
        assert_eq!(
            unsigned,
            [
                Opcode::Xadd32U32,
                Opcode::Xadd64U32,
                Opcode::Xsub32U32,
                Opcode::Xsub64U32,
            ],
            "the four counts this schema carries are not the four rows that \
             read their field as a number above zero"
        );
        assert_eq!(
            signed.len().checked_add(unsigned.len()),
            Some(folded.len()),
            "a row folds a constant through this schema and reads its field \
             neither way"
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

        assert_eq!(signed, 244);
        assert_eq!(unsigned, 101);
        assert_eq!(absent, 261);
        assert_eq!(signed + unsigned + absent, 606);
    }

    /// The registry holds no four-byte integer constant read as unsigned.
    ///
    /// The gap [`relocated`]'s doc names, pinned so it cannot be narrated
    /// away and cannot be closed unremarked. A producer that wants a guest
    /// address in a register through [`RelocationKind::Absolute32`] has to
    /// land the four bytes on some row, and every row that carries four bytes
    /// of integer immediate and places them whole reads its field as signed.
    /// An address whose top bit is set therefore arrives sign extended, and
    /// the guest sees a number the linker did not place.
    ///
    /// Turning red is the point. A row added to the registry that carries an
    /// unsigned four-byte integer constant is exactly what closes this, and it
    /// fails here rather than being noticed by whoever next reads a pointer
    /// out of a register.
    #[test]
    fn the_registry_holds_no_unsigned_four_byte_integer_constant() {
        let four_byte: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::RegisterI32 | OperandLayout::RegisterU32
                )
            })
            .filter(|opcode| crate::place::places_constant(*opcode))
            .collect();
        let unsigned: Vec<Opcode> = four_byte
            .iter()
            .copied()
            .filter(|opcode| opcode.immediate() == Some(Immediate::Unsigned))
            .filter(|opcode| {
                opcode
                    .banks()
                    .slots()
                    .iter()
                    .flatten()
                    .all(|bank| matches!(bank, crate::bank::Bank::Integer))
            })
            .collect();
        assert_eq!(
            (four_byte.len(), unsigned.len()),
            (2, 0),
            "the four-byte constants are not the two rows this claim is \
             about, or one of them reads its field the way an address is \
             written: {four_byte:?}",
        );
        assert_eq!(
            relocated(RelocationKind::Absolute32),
            Immediate::Unsigned,
            "an absolute address stopped being unsigned, which is the other \
             half of what makes the count above a gap",
        );
    }

    /// A relocation and the row it lands on answer the same question.
    ///
    /// Two statements held together: [`relocated`] reads a linker's encoding
    /// and knows no opcode, and [`Opcode::immediate`] reads a row and knows
    /// no relocation. What they share is the field, so the answers have to be
    /// the same kind of answer, and this says the four encodings reach both
    /// of the two readings a field has. An encoding that answered one way for
    /// everything would agree with any row at all and say nothing.
    #[test]
    fn the_four_relocations_reach_both_readings_a_field_has() {
        let mut signed = 0_usize;
        let mut unsigned = 0_usize;
        for kind in [
            RelocationKind::Absolute32,
            RelocationKind::Absolute64,
            RelocationKind::PcRelative32,
            RelocationKind::HostCall8,
        ] {
            match relocated(kind) {
                Immediate::Signed => signed += 1,
                Immediate::Unsigned => unsigned += 1,
            }
        }
        assert_eq!(
            (signed, unsigned),
            (1, 3),
            "the relocations do not split into the one displacement and the \
             three addresses",
        );
    }

    /// The delegation answers what the opcode answers.
    #[test]
    fn the_free_accessor_answers_the_opcode() {
        for opcode in every_opcode() {
            assert_eq!(immediate(opcode), opcode.immediate());
        }
    }
}
