//! Which opcodes move the program counter, and how.
//!
//! Whether a spelling is a call, a branch, a plain jump or a return is a fact
//! about the instruction registry, so it is answered here rather than in each
//! stage that has to know. A selection deciding what to spell, a pass
//! deciding what a body reaches, and a decode deciding where a transfer
//! resolves all read the same answer, and an opcode added to the registry
//! changes this file rather than each of them.
//!
//! # The range that used to answer the branch question
//!
//! [`branches`] was a range over the registry's own numbering, held against a
//! second reading off the operand schema, and the two parted on exactly one
//! row: `Xpcadd` carried `RegisterTarget`, which is `BrIf`'s own schema, and
//! takes no branch — it adds the displacement its target field holds to the
//! program counter and writes the sum into a register, so the field a branch
//! spends on a landing is spent on an address.
//!
//! One schema, two roles, and a range was what told them apart. A range is a
//! branch on the order of the tags: its two ends are numbers, a family that
//! grows past one of them keeps answering, and every reader that had the
//! schema had to reach for the numbers anyway.
//!
//! So the row is split. `Xpcadd` carries `RegisterDisplacement` and the
//! branch family carries the four schemas a landing follows a comparison in,
//! and [`branches`] reads those and knows no number at all. The call test
//! names its spellings because they are seven and no schema separates a
//! direct call from an indirect one.

use crate::{
    executable::{Opcode, OperandLayout},
    wire::{self, WireOperand},
};

/// Answers how many of one row's trailing operand bytes are its landing.
///
/// [`crate::consts::TRANSFER_BYTES`] states that a displacement is the tail of
/// every schema that names a target, and states it in prose: nothing answered
/// *which* schemas those are, so every writer that had to place a
/// displacement and every reader that had to recover one carried its own list
/// of them. Three lists of the same six schemas are three chances to be short
/// by the one added last, and a writer short by one schema writes a landing
/// into the field beside it.
///
/// The list stood here for a while and it was a fourth. It named eleven
/// schemas and ended in a catch-all, so a schema added to the registry
/// answered "no trailing landing" by the fact that nobody came back here —
/// which is the same silence, one level up. [`crate::wire`] states every
/// schema's fields in wire order, and a trailing landing is simply the last
/// of them, so this reads that map rather than restating it.
///
/// `None` is the answer for a row whose schema spends no trailing bytes on a
/// landing, and that is not the same claim as "reaches nowhere".
/// [`Opcode::BrTable32`] carries a landing for every arm of its table, and
/// carries none of them at the tail, so it answers `None` here and `true` to
/// [`branches`]; a caller asking where a *single* displacement sits is
/// asking this, and a caller asking whether the counter moves is asking
/// those.
///
/// Three sources wear that tail — a landing among this body's steps, a record
/// in the image's table, and an address a linker resolved. They are three
/// numbers and [`crate::signature`] keeps them apart; the question here is
/// where the four bytes sit, which is one answer for all three.
#[inline]
#[must_use]
pub const fn trailing_landing_bytes(opcode: Opcode) -> Option<usize> {
    let map = wire::fields(opcode.operand_layout());
    let Some(last) = map.len().checked_sub(1) else {
        return None;
    };
    let field = map[last];
    match field.operand {
        WireOperand::Target | WireOperand::Record | WireOperand::Address => {
            Some(field.extent.width().bytes())
        }
        WireOperand::Register(_)
        | WireOperand::Signed
        | WireOperand::Unsigned
        | WireOperand::Wide
        | WireOperand::TargetIndex
        | WireOperand::TargetOffset
        | WireOperand::SyscallId
        | WireOperand::ArmCount
        | WireOperand::Arm
        | WireOperand::PackedRegisterWord
        | WireOperand::PackedShiftWord
        | WireOperand::GuardedAddressWord
        | WireOperand::FrameSaveWord => None,
    }
}

/// Answers whether one opcode takes a branch when its operands say so.
///
/// A branch carries its comparison in the opcode, which is why this is asked
/// of the opcode and not of the step: a machine that fuses a compare into a
/// branch needs to know before it has looked at an operand.
///
/// Read off [`Opcode::operand_layout`] and knowing no tag. Four schemas carry
/// a landing after a comparison, and they are the four every spelling of the
/// branch family takes: a condition register, two registers, and a register
/// against a one-byte or a four-byte immediate. A row added to the registry
/// under one of those four is a branch by the fact of its schema, and a row
/// that is not a branch cannot be given one of them without saying so here.
#[inline]
pub const fn branches(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        OperandLayout::RegisterTarget
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
    )
}

/// Answers whether one opcode enters another body.
///
/// The indirect forms are included: what they enter is not known until the
/// guest computes it, but that they are calls is what decides whether a
/// selection spells a call at all, and
/// [`crate::ir::Program::callee`] is what answers the ones that can be known.
#[inline]
pub const fn calls(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )
}

/// Answers whether one opcode enters a body named at compile time.
///
/// The one test a caller of [`crate::ir::Program::callee`] wants: an indirect
/// call and a host call are calls, and neither has a record ordinal anyone
/// could answer, so asking for one is a question about this narrower set.
#[inline]
pub const fn calls_direct(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
    )
}

/// The row that takes the branch exactly where one row does not.
///
/// Two facts and not one, because negating a comparison is not always a
/// change of row alone. `!(a < b)` is `a >= b`, and this registry spells no
/// `>=` for two registers: it spells `<=` and reads the operands the other
/// way round. A consumer handed only the opcode would write `b` where the
/// guest wrote `a` and take the branch on every value where they differ.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Inverse {
    /// The row whose condition is this row's negation.
    pub opcode: Opcode,

    /// Whether that row reads the two operands the other way round.
    pub swapped: bool,
}

/// States the branch family's inverse relation, once, as pairs.
///
/// Each pair is written once and both directions come out of it, so a
/// relation that held one way and not the other cannot be spelled here. The
/// judges beside this hold the set to [`branches`] over the whole tag space,
/// so a branch row added without a partner fails at compile-and-test rather
/// than answering absence to a lowering that then skips it.
macro_rules! inverses {
    ($($left:ident = $right:ident, $swapped:literal;)+) => {
        /// Answers the row that branches exactly where one row does not, and
        /// nothing for a row that takes no branch on its operands.
        ///
        /// **What this closes.** A lowering that rotates a loop, or that
        /// falls through the taken arm, needs the negation of the test the
        /// row carries. Nothing in the registry stated it, so one backend
        /// wrote a table of its own — and that table named fourteen rows of
        /// the fifty-four. The other forty answered absence, and the rotation
        /// that reads this skipped every one of them: the whole
        /// compare-against-an-immediate half of the family, silently, with
        /// every fixture beside it green.
        ///
        /// A `_ => None` closes the match because five hundred and
        /// twenty-nine variants cannot be spelled out here. What makes the
        /// absence a statement rather than a hole is
        /// [`every_branch_row_answers_and_no_other_row_does`], which walks
        /// the whole tag space and holds this set against [`branches`]. A row
        /// that grew a branch schema and no partner is named there.
        ///
        /// [`every_branch_row_answers_and_no_other_row_does`]:
        ///     #method.every_branch_row_answers_and_no_other_row_does
        #[inline]
        #[must_use]
        pub const fn inverse(opcode: Opcode) -> Option<Inverse> {
            match opcode {
                $(
                    Opcode::$left => Some(Inverse {
                        opcode: Opcode::$right,
                        swapped: $swapped,
                    }),
                    Opcode::$right => Some(Inverse {
                        opcode: Opcode::$left,
                        swapped: $swapped,
                    }),
                )+
                _ => None,
            }
        }
    };
}

inverses! {
    BrIf = BrIfNot, false;

    BrIfXeq32 = BrIfXneq32, false;
    BrIfXeq64 = BrIfXneq64, false;
    BrIfXslt32 = BrIfXslteq32, true;
    BrIfXslt64 = BrIfXslteq64, true;
    BrIfXult32 = BrIfXulteq32, true;
    BrIfXult64 = BrIfXulteq64, true;

    BrIfXeq32I8 = BrIfXneq32I8, false;
    BrIfXeq64I8 = BrIfXneq64I8, false;
    BrIfXslt32I8 = BrIfXsgteq32I8, false;
    BrIfXslt64I8 = BrIfXsgteq64I8, false;
    BrIfXsgt32I8 = BrIfXslteq32I8, false;
    BrIfXsgt64I8 = BrIfXslteq64I8, false;
    BrIfXult32U8 = BrIfXugteq32U8, false;
    BrIfXult64U8 = BrIfXugteq64U8, false;
    BrIfXugt32U8 = BrIfXulteq32U8, false;
    BrIfXugt64U8 = BrIfXulteq64U8, false;

    BrIfXeq32I32 = BrIfXneq32I32, false;
    BrIfXeq64I32 = BrIfXneq64I32, false;
    BrIfXslt32I32 = BrIfXsgteq32I32, false;
    BrIfXslt64I32 = BrIfXsgteq64I32, false;
    BrIfXsgt32I32 = BrIfXslteq32I32, false;
    BrIfXsgt64I32 = BrIfXslteq64I32, false;
    BrIfXult32U32 = BrIfXugteq32U32, false;
    BrIfXult64U32 = BrIfXugteq64U32, false;
    BrIfXugt32U32 = BrIfXulteq32U32, false;
    BrIfXugt64U32 = BrIfXulteq64U32, false;
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::consts::TRANSFER_BYTES;

    /// Answers every opcode the registry holds, in wire order.
    ///
    /// Walked over the whole tag space rather than read from a list, because
    /// a list is a second statement of the registry and is short by exactly
    /// the rows added since anybody last looked.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The row the range reading and the schema reading used to part on.
    ///
    /// `Xpcadd` carried `RegisterTarget`, which is `BrIf`'s own schema, and
    /// takes no branch: it adds the displacement its target field holds to
    /// the program counter and writes the sum into a register, so the field a
    /// branch spends on a landing is spent on an address. It carries
    /// `RegisterDisplacement` now, and the schema reading tells them apart
    /// without a tag.
    ///
    /// It stands here because a row that takes the branch schema back is a
    /// row every pass reading [`branches`] would treat as a two-way transfer,
    /// and this is where that is heard.
    #[test]
    fn the_row_that_writes_its_landing_into_a_register_is_no_branch() {
        assert!(!branches(Opcode::Xpcadd));
        assert_eq!(
            trailing_landing_bytes(Opcode::Xpcadd),
            Some(TRANSFER_BYTES),
            "`Xpcadd` spends its trailing bytes on something other than the \
             displacement it adds",
        );
        assert_eq!(
            trailing_landing_bytes(Opcode::BrIf),
            trailing_landing_bytes(Opcode::Xpcadd),
            "the two rows that parted the readings spend different tails",
        );
    }

    /// The branch family is the fifty-four rows the schemas reach.
    ///
    /// The claim the schema reading leaves open: a reading that answered
    /// `false` everywhere would still be a reading. This says how many rows
    /// the set has, so a schema dropped from [`branches`] fails here rather
    /// than passing quietly.
    ///
    /// `BrTable32` is not among them and takes a transfer every time it runs,
    /// so it takes none *when its operands say so*, which is what
    /// [`branches`] asks. Its schema is `JumpTable` and no branch is written
    /// in one.
    #[test]
    fn the_branch_family_is_the_fifty_four_rows_the_schemas_reach() {
        assert_eq!(
            registry()
                .into_iter()
                .filter(|opcode| branches(*opcode))
                .count(),
            54,
            "the branch family is not the size the registry's schemas reach",
        );
        assert!(!branches(Opcode::BrTable32));
    }

    /// A call is a call under both of the two readings a caller has.
    ///
    /// [`calls_direct`] is a narrowing of [`calls`], and the narrowing is the
    /// whole of what separates them, so a spelling that answers
    /// `calls_direct` and not `calls` would give a caller of
    /// [`crate::ir::Program::callee`] a record ordinal for a step no
    /// selection treats as a call.
    /// The one indirect transfer this registry carries reaches a record.
    ///
    /// `XJump` stood beside `CallIndirect` under one schema and reached a
    /// **guest program counter** a register holds. It is gone, and the value
    /// that removed it is worth keeping where the next such row will be
    /// proposed.
    ///
    /// Seven lanes in this tree had to spell it and **all seven refused**:
    /// the six machines, each saying that a transfer it emits names a place
    /// *it* chose, and — the one the argument for keeping the row rested on —
    /// the walking lane as well, which resolves a transfer to a step ordinal
    /// its own decoder settled and bailed `Unsupported` like the rest. No
    /// frontend emitted it; every one of its seventeen mentions across the
    /// tree was a refusal or a classifier routing it to one.
    ///
    /// **Zero producers and zero consumers**, and five hundred and
    /// twenty-eight other rows paying for an arm apiece that could only
    /// refuse. A refusal is not an implementation, and a family every body
    /// refuses has never been judged by any of them.
    ///
    /// So this holds the property that made it removable: an indirect
    /// transfer here reaches something the *image* names. A row that reaches
    /// a counter the guest computed is a row nothing in this tree can lower,
    /// and it lands on this line.
    #[test]
    fn the_indirect_transfers_reach_records_and_not_counters() {
        let indirect: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::RegisterIndirect
                )
            })
            .collect();

        assert_eq!(
            indirect,
            [Opcode::CallIndirect],
            "the registry carries an indirect transfer beside the one that \
             enters a record, and every lane in this tree refuses those",
        );
        assert!(calls(Opcode::CallIndirect));
        assert!(!calls_direct(Opcode::CallIndirect));
        assert!(!branches(Opcode::CallIndirect));
    }

    #[test]
    fn every_direct_call_is_a_call() {
        let loose: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| calls_direct(*opcode) && !calls(*opcode))
            .collect();
        assert!(
            loose.is_empty(),
            "{} spellings enter a body named at compile time and are not \
             calls: {loose:?}",
            loose.len(),
        );
        assert_eq!(
            (
                registry().into_iter().filter(|o| calls(*o)).count(),
                registry().into_iter().filter(|o| calls_direct(*o)).count(),
            ),
            (7, 5),
            "the call set is not the one the registry holds",
        );
    }

    /// A branch and a call are different rows, and neither is the other.
    ///
    /// `Call1` through `Call4` carry a register-and-record schema, which
    /// holds a landing
    /// exactly as a branch schema does, so a schema reading that took every
    /// row carrying a target for a branch would have taken the entries with
    /// it and every pass reading [`branches`] would then treat a call as a
    /// two-way transfer.
    #[test]
    fn no_row_is_both_a_branch_and_a_call() {
        let both: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| branches(*opcode) && calls(*opcode))
            .collect();
        assert!(
            both.is_empty(),
            "{} rows answer as a branch and as a call at once: {both:?}",
            both.len(),
        );
    }

    /// Every branch row states its inverse and no other row does.
    ///
    /// This is what makes the `_ => None` in [`inverse`] a statement. The
    /// relation is written as pairs and a pair list cannot say it is
    /// complete; this says it, by holding the set that answers against the
    /// set [`branches`] reaches, over the whole tag space and reading no
    /// name.
    ///
    /// A row added under a branch schema without a partner lands here. So
    /// does a partner written for a row that takes no branch, which is the
    /// other direction and the one a pair list drifts in.
    #[test]
    fn every_branch_row_answers_and_no_other_row_does() {
        let apart: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| branches(*opcode) != inverse(*opcode).is_some())
            .collect();

        assert!(
            apart.is_empty(),
            "{} rows branch without an inverse or state one without \
             branching: {apart:?}",
            apart.len(),
        );
        assert_eq!(
            registry()
                .into_iter()
                .filter(|opcode| inverse(*opcode).is_some())
                .count(),
            54,
            "the branch family is not the size the inverse relation reaches",
        );
    }

    /// Negating twice is the row itself, and it reads its operands the way it
    /// started.
    ///
    /// The claim a pair list makes and cannot check: a relation spelled one
    /// row at a time can send `a` to `b` and `b` to `c`. Walked over every
    /// row rather than over the pairs, so it reads the answer and not the
    /// statement.
    ///
    /// The swap is held with it. Two swaps are no swap, so a pair that said
    /// `true` in one direction and `false` in the other would be a lowering
    /// that reverses operands on the way out of a rotation and not on the way
    /// back in.
    #[test]
    fn negating_twice_is_the_row_itself() {
        for opcode in registry() {
            let Some(negated) = inverse(opcode) else {
                continue;
            };
            let Some(again) = inverse(negated.opcode) else {
                panic!("{opcode:?} negates to a row that negates to nothing")
            };

            assert_eq!(again.opcode, opcode, "{opcode:?}");
            assert_eq!(again.swapped, negated.swapped, "{opcode:?}");
            assert_ne!(
                negated.opcode, opcode,
                "{opcode:?} is its own inverse, so it branches both ways at \
                 once"
            );
        }
    }

    /// A row and its inverse are the same instruction but for the test.
    ///
    /// The check a pair list needs most, because the way a hand-written pair
    /// goes wrong is a width or a schema slipping: `BrIfXslt32` paired with
    /// `BrIfXslteq64` is a relation every count above still accepts. All four
    /// of the things the registry states about a branch have to match — the
    /// operand schema, the register files, the width the comparison reads at,
    /// and the immediate reading — because negating a test changes the test
    /// and nothing else.
    #[test]
    fn a_row_and_its_inverse_read_the_same_operands() {
        for opcode in registry() {
            let Some(negated) = inverse(opcode) else {
                continue;
            };
            let against = negated.opcode;

            assert_eq!(
                opcode.operand_layout(),
                against.operand_layout(),
                "{opcode:?} negates to a row decoded by another schema",
            );
            assert_eq!(
                opcode.banks(),
                against.banks(),
                "{opcode:?} negates to a row reading another register file",
            );
            assert_eq!(
                crate::width::width(opcode),
                crate::width::width(against),
                "{opcode:?} negates to a row comparing at another width",
            );
            assert_eq!(
                opcode.immediate(),
                against.immediate(),
                "{opcode:?} negates to a row reading its immediate the other \
                 way",
            );
        }
    }

    /// The rows that swap their operands are the eight order comparisons
    /// between two registers.
    ///
    /// Swapping is what the registry's own shape forces: it spells `<` and
    /// `<=` for two registers and spells `>` and `>=` by turning the operands
    /// around, so the negation of `<` is a `<=` read backwards. Every row
    /// that compares against an immediate has a `>` spelling of its own —
    /// the immediate cannot move to the left — so none of those swap.
    ///
    /// Written as the whole set because the number is what a consumer acts
    /// on: eight of the fifty-four, and a ninth appearing means a spelling
    /// arrived that this reasoning does not cover.
    #[test]
    fn the_rows_that_swap_are_the_eight_between_two_registers() {
        let swapping: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| inverse(*opcode).is_some_and(|it| it.swapped))
            .collect();

        assert_eq!(
            swapping,
            [
                Opcode::BrIfXslt32,
                Opcode::BrIfXslteq32,
                Opcode::BrIfXult32,
                Opcode::BrIfXulteq32,
                Opcode::BrIfXslt64,
                Opcode::BrIfXslteq64,
                Opcode::BrIfXult64,
                Opcode::BrIfXulteq64,
            ],
            "the rows that negate by turning their operands around are not \
             the order comparisons between two registers",
        );
        for opcode in swapping {
            assert_eq!(
                opcode.operand_layout(),
                OperandLayout::TwoRegistersTarget,
                "{opcode:?} swaps operands it does not have two of",
            );
        }
    }
}
