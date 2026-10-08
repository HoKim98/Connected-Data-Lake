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
    operands::OpCode,
    wire::{self, WireOperand},
};

/// The in-record destinations carried by one complete instruction.
///
/// A transfer either carries no destination, one destination, or the borrowed
/// table selected by a register.  Keeping the three shapes closed means a
/// control-flow walk cannot mistake a call's record ordinal or a trap's
/// program counter for a landing in the current body.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Landings<'a> {
    /// The instruction does not transfer within its record.
    None,

    /// The instruction carries one destination in the current record.
    One(u32),

    /// The instruction selects one destination from a borrowed table.
    Table(&'a [Option<u32>]),
}

/// Reads the destination-bearing layouts without restating opcode names.
macro_rules! row_landings {
    (Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterTarget, $operands:ident) => {
        Landings::One($operands.target)
    };
    (TwoRegistersTarget, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterImmediate8Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterImmediate32Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (SteppedTarget, $operands:ident) => {
        Landings::One($operands.landing)
    };
    (JumpTable, $operands:ident) => {
        Landings::Table($operands.arms)
    };
    ($layout:ident, $operands:ident) => {{
        let _ = $operands;
        Landings::None
    }};
}

/// Gives every carried instruction the landing shape its schema declares.
macro_rules! carried_landings {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        impl OpCode<'_> {
            /// Answers every in-record destination this instruction carries.
            ///
            /// The operand layout is the single declaration of where a
            /// landing lives.  A row added under a destination-bearing layout
            /// therefore joins this answer in the same edit, while record
            /// calls and trap sites remain distinct sources.
            #[inline]
            #[must_use]
            pub fn landings(&self) -> Landings<'_> {
                match self {
                    $(Self::$name(operands) => {
                        row_landings!($layout, operands)
                    })+
                }
            }
        }
    };
}

crate::opcode_registry!(carried_landings);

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
        | WireOperand::FrameSaveWord
        | WireOperand::SpillSlot => None,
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
    matches!(reach(opcode), Some(Reach::Tested))
}

/// How one row that takes its landing on its operands gets there.
///
/// **The one statement, and [`branches`] and [`steps_and_branches`] are two
/// readings of it.** They used to be two `matches!` over the operand schema
/// standing side by side, each answering `bool`, and a consumer asked
/// whichever one it had heard of. That is what put the ordering rule
/// [`steps_and_branches`] documents into prose: a consumer that asked "does
/// this row take a branch?" got `false` for the stepped row and stopped, and
/// nothing in the format could say it had asked half a question.
///
/// A closed answer says it. A consumer that matches this names both arms or
/// the build stops, and the arm it would have skipped is the one that writes
/// a register — so the forwarding pass that answered a load from a stale cell
/// and the definition counter that counted one write where there are two both
/// fail to compile rather than to run.
///
/// # Why the two readings stay
///
/// They are what a consumer with one question asks, and each is now derived
/// from this rather than stated beside it. Two statements of one fact can
/// part — a schema added to one list and not the other is a row that branches
/// and does not — and derived readings cannot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The row reads its operands, compares them, and goes. It writes no
    /// register at all, which is what every schema but one of this family
    /// means.
    Tested,

    /// The row adds its step into the register it names, writes the sum back
    /// into that register, and *then* compares the sum and goes.
    ///
    /// So it is a transfer by its tail and a definition by its first operand,
    /// and both halves are true at once.
    SteppedThenTested,
}

/// Answers how one row reaches the landing it takes on its operands, and
/// nothing for a row that takes none.
///
/// Read off [`Opcode::operand_layout`] and knowing no tag, for the reason
/// [`branches`] was: five schemas carry a landing after a comparison, and a
/// row added to the registry under one of them is a branch by the fact of its
/// schema.
///
/// `None` is not "reaches nowhere". [`Opcode::Jump`] goes every time it runs
/// and every call enters a body; neither takes its landing *on its operands*,
/// which is what this asks. [`trailing_landing_bytes`] is what says where a
/// displacement sits, whatever this answers.
#[inline]
#[must_use]
pub const fn reach(opcode: Opcode) -> Option<Reach> {
    match opcode.operand_layout() {
        OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => Some(Reach::Tested),
        OperandLayout::SteppedTarget => Some(Reach::SteppedThenTested),
        _ => None,
    }
}

/// Answers whether one row takes its branch on a register it also writes.
///
/// **The one property of this registry that two readings disagree about, and
/// the disagreement is the point.** Every other row that ends in a landing is
/// a test and a landing and nothing else: it reads its operands, compares
/// them, and goes. A `SteppedTarget` row adds its step to a register, writes
/// the sum back, and *then* compares the sum. So it is a transfer by its tail
/// and a definition by its first operand, and a consumer that settles it with
/// one question gets whichever half it asked about.
///
/// [`branches`] answers **false** here and that is deliberate. What that
/// reading is for is "this row's whole content is a test and a landing", and
/// a pass that treats this row that way loses the write. A reachability walk
/// still has to follow the landing, and [`trailing_landing_bytes`] is what
/// says so — the tail is there whatever this answers.
///
/// # The trap this exists to close
///
/// A consumer that asks "does this row transfer?" before it asks "what does
/// this row write?" answers *nothing written*, because no other transfer of
/// this registry writes anything. Two things then go wrong at once and
/// neither shows up as a refusal: a forwarding pass answers a load from the
/// register's stale cell, because it does not know the register was just
/// overwritten; and a definition counter counts one definition where there
/// are two. Both produce a guest that runs and answers the wrong number.
///
/// # The order, and where it is now kept
///
/// "Ask this before you ask whether the row transfers" stood here as prose,
/// and prose is not a contract: **nothing refused a consumer that asked the
/// other question alone, and nothing in this crate judged the rule at all.**
/// A rule stated only in a doc comment has never been held to anything.
///
/// It is [`Reach`] that keeps it now. One closed answer carries both halves,
/// so a consumer that matches it names the stepped arm or the build stops,
/// and there is no order left to get wrong. This reading and [`branches`] are
/// derived from it and cannot part;
/// [`the_two_readings_of_one_landing_cannot_part`] holds all three over the
/// whole tag space.
///
/// A row this answers true for writes [`Register`]-many operands the way any
/// arithmetic row does, and carries a landing besides.
///
/// [`Register`]: crate::register::Register
/// [`the_two_readings_of_one_landing_cannot_part`]:
///     #method.the_two_readings_of_one_landing_cannot_part
#[inline]
#[must_use]
pub const fn steps_and_branches(opcode: Opcode) -> bool {
    matches!(reach(opcode), Some(Reach::SteppedThenTested))
}

/// Answers whether one opcode enters another body.
///
/// The indirect forms are included: what they enter is not known until the
/// guest computes it, but that they are calls is what decides whether a
/// selection spells a call at all, and
/// [`crate::ir::Program::callee`] is what answers the ones that can be known.
///
/// Every operator row is included as well: it executes what `Call1`
/// executes, entering the portable body its record names, and a machine that
/// answers the row with its own engines answers that same call.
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
            | crate::operator_rows!()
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
            | crate::operator_rows!()
    )
}

/// Whether the row standing after this one can be reached from it.
///
/// A closed pair and never a `bool`, because a reader that held a `bool`
/// named `terminator` would be asked *terminator of what* — a call ends a
/// step and control comes back, a branch ends a step and control may or may
/// not, and only these four end a step and never continue.
///
/// **What this is for.** A walk that wants to know whether two steps of one
/// body stand on one road asks two things: whether anything between them
/// leaves, and whether anything between them is landed on from somewhere
/// else. This answers the first. A walk that asked only the second calls a
/// landing reached from one place a fork, and a landing reached from one
/// place is a join of one road with nothing — which is not a fork at all.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Onward {
    /// Control continues at the row standing after this one, whether or not
    /// this row also reaches somewhere else.
    Continues,

    /// Control never continues at the row standing after this one.
    Leaves,
}

/// Answers whether control can continue at the row standing after this one.
///
/// Three of the four are read off [`Opcode::operand_layout`] and not off a
/// name, for the reason [`branches`] is: `Target`, `Site` and `JumpTable` are
/// schemas the registry gives to exactly one row each, and a second row given
/// one of them is answered here by the fact of its schema. `Ret` carries the
/// `None` schema, which `Nop` carries too, so it is the one name spelled —
/// and the judge beside this holds the whole set over the tag space, so a
/// row added beside it fails the count rather than being answered as
/// continuing.
#[inline]
#[must_use]
pub const fn onward(opcode: Opcode) -> Onward {
    if matches!(opcode, Opcode::Ret) {
        return Onward::Leaves;
    }
    if matches!(
        opcode.operand_layout(),
        OperandLayout::Target | OperandLayout::Site | OperandLayout::JumpTable
    ) {
        return Onward::Leaves;
    }
    Onward::Continues
}

/// States the branch family's inverse relation, once, as pairs.
///
/// Each pair is written once and both directions come out of it, so a
/// relation that held one way and not the other cannot be spelled here. The
/// judges beside this hold the set to [`branches`] over the whole tag space,
/// so a branch row added without a partner fails at compile-and-test rather
/// than answering absence to a lowering that then skips it.
///
/// # The second fact this used to carry
///
/// The answer was a record of a row **and a flag**, because `!(a < b)` is
/// `a >= b` and the registry spelled no `>=` between two registers: it
/// spelled `<=` and had the consumer read the operands backwards. So a
/// consumer that took the row and dropped the flag wrote `b` where the guest
/// wrote `a` and branched on every value where they differ, and eight of the
/// fifty-four rows carried the trap.
///
/// The registry spells the `>` and `>=` rows between two registers now, for
/// the reason [`crate::compose::reversed_form`] states, and every negation is
/// a change of row alone. The flag would be `false` at every row that
/// answers, which is a field carrying no fact, so it is gone and this answers
/// the row.
macro_rules! inverses {
    ($($left:ident = $right:ident;)+) => {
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
        pub const fn inverse(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(
                    Opcode::$left => Some(Opcode::$right),
                    Opcode::$right => Some(Opcode::$left),
                )+
                _ => None,
            }
        }
    };
}

inverses! {
    BrIf = BrIfNot;

    BrIfXeq32 = BrIfXneq32;
    BrIfXeq64 = BrIfXneq64;
    BrIfXslt32 = BrIfXsgteq32;
    BrIfXslt64 = BrIfXsgteq64;
    BrIfXsgt32 = BrIfXslteq32;
    BrIfXsgt64 = BrIfXslteq64;
    BrIfXult32 = BrIfXugteq32;
    BrIfXult64 = BrIfXugteq64;
    BrIfXugt32 = BrIfXulteq32;
    BrIfXugt64 = BrIfXulteq64;

    BrIfXeq32I8 = BrIfXneq32I8;
    BrIfXeq64I8 = BrIfXneq64I8;
    BrIfXslt32I8 = BrIfXsgteq32I8;
    BrIfXslt64I8 = BrIfXsgteq64I8;
    BrIfXsgt32I8 = BrIfXslteq32I8;
    BrIfXsgt64I8 = BrIfXslteq64I8;
    BrIfXult32U8 = BrIfXugteq32U8;
    BrIfXult64U8 = BrIfXugteq64U8;
    BrIfXugt32U8 = BrIfXulteq32U8;
    BrIfXugt64U8 = BrIfXulteq64U8;

    BrIfXeq32I32 = BrIfXneq32I32;
    BrIfXeq64I32 = BrIfXneq64I32;
    BrIfXslt32I32 = BrIfXsgteq32I32;
    BrIfXslt64I32 = BrIfXsgteq64I32;
    BrIfXsgt32I32 = BrIfXslteq32I32;
    BrIfXsgt64I32 = BrIfXslteq64I32;
    BrIfXult32U32 = BrIfXugteq32U32;
    BrIfXult64U32 = BrIfXugteq64U32;
    BrIfXugt32U32 = BrIfXulteq32U32;
    BrIfXugt64U32 = BrIfXulteq64U32;
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{
        bank::IntegerFile,
        consts::TRANSFER_BYTES,
        operands,
        register::{Banked, Register},
    };

    /// Answers every opcode the registry holds, in wire order.
    ///
    /// Walked over the whole tag space rather than read from a list, because
    /// a list is a second statement of the registry and is short by exactly
    /// the rows added since anybody last looked.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Carried instructions expose only destinations in their own record.
    #[test]
    fn carried_landings_keep_steps_tables_and_records_distinct() {
        let arms = [Some(7), None, Some(11)];
        assert_eq!(
            OpCode::Jump(operands::Jump { target: 5 }).landings(),
            Landings::One(5),
        );
        assert_eq!(
            OpCode::BrTable32(operands::BrTable32 {
                index: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                arms: &arms,
            })
            .landings(),
            Landings::Table(&arms),
        );
        assert_eq!(
            OpCode::Call(operands::Call { record: 9 }).landings(),
            Landings::None,
        );
        assert_eq!(OpCode::Nop(operands::Nop {}).landings(), Landings::None,);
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

    /// The branch family is the sixty-two rows the schemas reach.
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
    fn the_branch_family_is_the_sixty_two_rows_the_schemas_reach() {
        assert_eq!(
            registry()
                .into_iter()
                .filter(|opcode| branches(*opcode))
                .count(),
            62,
            "the branch family is not the size the registry's schemas reach",
        );
        assert!(!branches(Opcode::BrTable32));
    }

    /// The two readings of one landing cannot part, and both halves of the
    /// stepped row are true at once.
    ///
    /// The judge the ordering rule never had. It walks the whole tag space
    /// and holds [`branches`] and [`steps_and_branches`] against the one
    /// answer both are read from, so a row that branched under one reading
    /// and not the other lands here — and it holds the stepped row's two
    /// halves together, which is the pair a consumer that asked one question
    /// used to lose.
    ///
    /// The counts are on the line because the sets are what a consumer acts
    /// on: fifty-four rows are a test and a landing, two are a definition and
    /// a landing, and a row arriving in either set without a reason is caught
    /// by arriving.
    #[test]
    fn the_two_readings_of_one_landing_cannot_part() {
        let mut tested = 0;
        let mut stepped = 0;

        for opcode in registry() {
            match reach(opcode) {
                Some(Reach::Tested) => {
                    tested += 1;
                    assert!(
                        branches(opcode),
                        "{opcode:?} is a test and a landing and answers no \
                         branch",
                    );
                    assert!(
                        !steps_and_branches(opcode),
                        "{opcode:?} writes nothing and answers as a row that \
                         does",
                    );
                }
                Some(Reach::SteppedThenTested) => {
                    stepped += 1;
                    assert!(
                        !branches(opcode),
                        "{opcode:?} writes a register and answers to the \
                         reading that means it writes none",
                    );
                    assert!(
                        steps_and_branches(opcode),
                        "{opcode:?} steps and branches and answers neither",
                    );
                    assert_eq!(
                        trailing_landing_bytes(opcode),
                        Some(TRANSFER_BYTES),
                        "{opcode:?} steps and branches and spends its tail \
                         on something other than the landing",
                    );
                    assert!(
                        !calls(opcode),
                        "{opcode:?} steps, branches, and enters a body",
                    );
                }
                None => {
                    assert!(
                        !branches(opcode) && !steps_and_branches(opcode),
                        "{opcode:?} takes no landing on its operands and \
                         answers one of the two readings of one",
                    );
                }
            }
        }

        assert_eq!(
            (tested, stepped),
            (62, 2),
            "the rows that reach a landing on their operands are not the \
             sixty-two that only test and the two that step first",
        );
    }

    /// A row that goes every time it runs takes no landing on its operands.
    ///
    /// The negative canary for [`reach`]. `Jump` reaches somewhere else
    /// unconditionally, `BrTable32` reaches an arm of its own table every
    /// time, and a call enters a body: all three move the counter and none of
    /// them is what [`Reach`] answers. A reading that took every row carrying
    /// a landing would put all of them in the branch family, which is the
    /// mistake the schema reading exists to avoid.
    #[test]
    fn a_row_that_goes_every_time_takes_no_landing_on_its_operands() {
        for opcode in [
            Opcode::Jump,
            Opcode::BrTable32,
            Opcode::Call,
            Opcode::Call1,
            Opcode::CallIndirect,
            Opcode::Ret,
        ] {
            assert_eq!(
                reach(opcode),
                None,
                "{opcode:?} answers as a row that tests its operands and \
                 lands",
            );
        }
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
            62,
            "the branch family is not the size the inverse relation reaches",
        );
    }

    /// Negating twice is the row itself.
    ///
    /// The claim a pair list makes and cannot check: a relation spelled one
    /// row at a time can send `a` to `b` and `b` to `c`. Walked over every
    /// row rather than over the pairs, so it reads the answer and not the
    /// statement.
    #[test]
    fn negating_twice_is_the_row_itself() {
        for opcode in registry() {
            let Some(negated) = inverse(opcode) else {
                continue;
            };
            let Some(again) = inverse(negated) else {
                panic!("{opcode:?} negates to a row that negates to nothing")
            };

            assert_eq!(again, opcode, "{opcode:?}");
            assert_ne!(
                negated, opcode,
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
            let Some(against) = inverse(opcode) else {
                continue;
            };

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

    /// No branch row negates by turning its operands around.
    ///
    /// The judge that replaces the flag, and the reason the flag could go.
    /// Negating a row and turning its operands around is a rewrite that
    /// changes what the row reads as well as what it tests, and the eight
    /// rows that needed it were the order comparisons between two registers:
    /// the registry spelled `<` and `<=` there and spelled `>` and `>=` by
    /// having the consumer read backwards.
    ///
    /// A negation is a change of row alone exactly when the negated test is
    /// itself a row of the family, so this holds every branch row's inverse
    /// against the reversal relation: `a` negated is a row that tests `a`'s
    /// own operands in `a`'s own order, which is the same as saying the
    /// inverse is not the reversal of anything. Held from
    /// [`crate::compose::reversed_form`] rather than from a list of names, so
    /// a spelling added without its `>` twin lands here.
    #[test]
    fn no_branch_row_negates_by_turning_its_operands_around() {
        let mut walked = 0;
        for opcode in registry() {
            let Some(negated) = inverse(opcode) else {
                continue;
            };
            walked += 1;

            let Some(reversed) = crate::compose::reversed_form(negated) else {
                continue;
            };
            assert_ne!(
                reversed, opcode,
                "{opcode:?} negates to a row that tests it backwards, so a \
                 consumer taking the row alone reads the wrong operand",
            );
        }

        assert_eq!(
            walked, 62,
            "the branch family is not the size this judge was written \
             against",
        );
    }

    /// The two-register branch family spells the ten tests the immediate one
    /// does.
    ///
    /// The registry's own shape is what forced the flag: the immediate half
    /// spelled ten tests at each width — `==`, `!=`, and `<`, `>`, `<=`, `>=`
    /// signed and unsigned — because an immediate cannot move to the left,
    /// and the two-register half spelled six because a consumer was assumed
    /// to turn the registers around for free.
    ///
    /// That assumption is what [`crate::compose::reversed_form`] answers, and
    /// it is not free where the operands sit in two different places. So the
    /// two halves spell the same ten tests now, and this holds the counts
    /// against each other rather than against a number: twenty rows under the
    /// two-register schema and twenty under each immediate schema, at the two
    /// widths together.
    #[test]
    fn the_two_register_branch_family_spells_what_the_immediate_one_does() {
        let counted = |layout: OperandLayout| {
            registry()
                .into_iter()
                .filter(|opcode| opcode.operand_layout() == layout)
                .count()
        };

        assert_eq!(
            counted(OperandLayout::TwoRegistersTarget),
            counted(OperandLayout::RegisterImmediate8Target),
            "the two-register branch family spells a different number of \
             tests than the byte-wide immediate one",
        );
        assert_eq!(
            counted(OperandLayout::RegisterImmediate8Target),
            counted(OperandLayout::RegisterImmediate32Target),
            "the two immediate branch families spell different tests",
        );
        assert_eq!(
            counted(OperandLayout::TwoRegistersTarget),
            20,
            "the branch family does not spell ten tests at each of the two \
             widths",
        );
    }

    /// The rows control never continues past are the four, and every other
    /// row continues.
    ///
    /// The positive and the negative of one claim, held over the whole tag
    /// space. A branch continues — it is the arm a reading spelled from the
    /// word *terminator* gets wrong, and getting it wrong turns every
    /// conditional into a wall a forwarding walk refuses to cross.
    #[test]
    fn the_rows_control_never_continues_past_are_four() {
        let mut leaves = 0_usize;
        let mut continues = 0_usize;
        for opcode in (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag) {
            match onward(opcode) {
                Onward::Leaves => leaves += 1,
                Onward::Continues => continues += 1,
            }
        }
        assert_eq!(leaves, 4, "the rows that always leave are not four");
        assert!(
            continues > 500,
            "the walk covered only {continues} continuing rows",
        );
        assert_eq!(onward(Opcode::Ret), Onward::Leaves);
        assert_eq!(onward(Opcode::Jump), Onward::Leaves);
        assert_eq!(onward(Opcode::Trap), Onward::Leaves);
        assert_eq!(onward(Opcode::BrTable32), Onward::Leaves);
        assert_eq!(
            onward(Opcode::BrIf),
            Onward::Continues,
            "a conditional branch is read as leaving, so every fork becomes \
             a wall",
        );
        assert_eq!(
            onward(Opcode::Call),
            Onward::Continues,
            "a call is read as leaving, so control never comes back",
        );
        assert_eq!(onward(Opcode::Nop), Onward::Continues);
    }
}
