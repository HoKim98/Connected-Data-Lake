//! Which opcodes move the program counter, and how.
//!
//! Whether a spelling is a call, a branch, a plain jump or a return is a fact
//! about the instruction registry, so it is answered here rather than in each
//! stage that has to know. A selection deciding what to spell, a pass
//! deciding what a body reaches, and a decode deciding where a transfer
//! resolves all read the same answer, and an opcode added to the registry
//! changes this file rather than each of them.
//!
//! The branch test is a range over the registry's own numbering because the
//! branch family is laid out as one contiguous run; naming fifty-four
//! spellings one at a time would be a second statement of that run, and the
//! two would drift the first time a comparison is added. The call test names
//! its spellings because they are seven and are not contiguous with anything.
//!
//! A range carries a fault of its own: its two ends are numbers, and a family
//! that grows past one of them keeps answering. So the run is held to a
//! second reading that names no number. [`branches_by_schema`] answers the
//! same question off the operand schema each row declares, and the tests
//! below hold the two together over the whole tag space and name the one row
//! they part on. A range whose end stops naming its family's last row keeps
//! answering, and this is the only place that hears it.

use crate::{
    consts::TRANSFER_BYTES,
    executable::{Opcode, OperandLayout},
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
/// `None` is the answer for a row whose schema spends no trailing bytes on a
/// landing, and that is not the same claim as "reaches nowhere".
/// [`Opcode::BrTable32`] carries a landing for every arm of its table, and
/// carries none of them at the tail, so it answers `None` here and `true` to
/// [`branches`]; a caller asking where a *single* displacement sits is
/// asking this, and a caller asking whether the counter moves is asking
/// those.
#[inline]
pub const fn trailing_landing_bytes(opcode: Opcode) -> Option<usize> {
    match opcode.operand_layout() {
        OperandLayout::Target
        | OperandLayout::RegistersTarget(_)
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => Some(TRANSFER_BYTES),
        _ => None,
    }
}

/// Answers whether one opcode takes a branch when its operands say so.
///
/// A branch carries its comparison in the opcode, which is why this is asked
/// of the opcode and not of the step: a machine that fuses a compare into a
/// branch needs to know before it has looked at an operand.
///
/// A range and therefore held to a second reading of the registry that names
/// no number. [`branches_by_schema`] answers the same question off the
/// operand schema each row declares, the two are compared over the whole tag
/// space by the tests below, and the one row they part on is named there with
/// the reason. Every other reading of a family this tree writes as a range
/// goes wrong where the family grows, and nothing says so.
#[inline]
pub const fn branches(opcode: Opcode) -> bool {
    let tag = opcode.tag();
    tag >= Opcode::BrIf.tag() && tag <= Opcode::BrIfXugteq64U32.tag()
}

/// Answers whether one opcode's operand schema is one a branch is written in.
///
/// The second reading, off [`Opcode::operand_layout`], which each row of the
/// registry declares beside its tag. Four schemas carry a landing after a
/// comparison, and they are the four every spelling of the branch family
/// takes: a condition register, two registers, and a register against a
/// one-byte or a four-byte immediate.
///
/// Written here rather than inside the test so a machine may reach for it,
/// and so the two answers stand side by side where a reader compares them.
/// Neither is derived from the other: this one reads a schema and knows no
/// number, and [`branches`] reads two numbers and knows no schema.
#[inline]
pub const fn branches_by_schema(opcode: Opcode) -> bool {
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

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    /// Answers every opcode the registry holds, in wire order.
    ///
    /// Walked over the whole tag space rather than read from a list, because
    /// a list is a second statement of the registry and is short by exactly
    /// the rows added since anybody last looked.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The one row the branch run and the branch schemas part on, and the one
    /// beside it a reader reaches for.
    ///
    /// `Xpcadd` carries `RegisterTarget`, which is `BrIf`'s own schema, and
    /// takes no branch: it adds the displacement its target field holds to
    /// the program counter and writes the sum into a register, so the field a
    /// branch spends on a landing is spent on an address. The schema reading
    /// cannot see the difference, and the run can.
    ///
    /// `BrTable32` sits at the tag directly after the run's end and takes a
    /// transfer every time it runs, so it takes none *when its operands say
    /// so*, which is what [`branches`] asks. Its schema is `JumpTable` and no
    /// branch is written in one, so the schema reading agrees. It is written
    /// down because the row after a range's end is where every range in this
    /// tree has gone wrong.
    const APART: [Opcode; 1] = [Opcode::Xpcadd];

    /// The branch run and the schemas that carry a landing name one set,
    /// apart from the rows named above.
    ///
    /// Two readings of the registry that share no statement: one is two tags
    /// and knows no schema, the other is four schemas and knows no tag. A row
    /// added inside the run without a branch schema, a branch spelled outside
    /// the run, and a range whose end stops naming the family's last row are
    /// each a difference here, and each of them is silent everywhere else.
    #[test]
    fn the_branch_run_and_the_schemas_that_carry_a_target_agree() {
        let apart: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| branches(*opcode) != branches_by_schema(*opcode))
            .collect();
        assert_eq!(
            apart,
            Vec::from(APART),
            "the branch run and the branch schemas name different sets, and \
             the rows they part on are not the ones written down",
        );
    }

    /// The run holds the whole branch family and the family holds the run.
    ///
    /// The claim the agreement above leaves open: two readings that both
    /// answered `false` everywhere would agree. This says how many rows the
    /// set has and that both readings reach the same count, so a run
    /// collapsed to nothing fails here rather than passing quietly.
    #[test]
    fn the_branch_family_is_the_fifty_four_rows_both_readings_reach() {
        let run = registry().into_iter().filter(|opcode| branches(*opcode));
        let schema = registry()
            .into_iter()
            .filter(|opcode| branches_by_schema(*opcode))
            .filter(|opcode| !APART.contains(opcode));
        assert_eq!(
            (run.clone().count(), schema.clone().count()),
            (54, 54),
            "the branch family is not the size both readings of the registry \
             reach",
        );
        assert!(
            run.eq(schema),
            "the two readings reach the same count over different rows",
        );
    }

    /// A call is a call under both of the two readings a caller has.
    ///
    /// [`calls_direct`] is a narrowing of [`calls`], and the narrowing is the
    /// whole of what separates them, so a spelling that answers
    /// `calls_direct` and not `calls` would give a caller of
    /// [`crate::ir::Program::callee`] a record ordinal for a step no
    /// selection treats as a call.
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
    /// `Call1` through `Call4` carry `RegistersTarget`, which holds a landing
    /// exactly as a branch schema does, so a schema reading that took every
    /// row carrying a target for a branch would have taken the entries with
    /// it and every pass reading [`branches`] would then treat a call as a
    /// two-way transfer.
    #[test]
    fn no_row_is_both_a_branch_and_a_call() {
        let both: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                (branches(*opcode) || branches_by_schema(*opcode))
                    && calls(*opcode)
            })
            .collect();
        assert!(
            both.is_empty(),
            "{} rows answer as a branch and as a call at once: {both:?}",
            both.len(),
        );
    }
}
