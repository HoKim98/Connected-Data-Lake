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
//! branch family is laid out as one contiguous run; naming ninety-six
//! spellings one at a time would be a second statement of that run, and the
//! two would drift the first time a comparison was added. The call test names
//! its spellings because they are five and are not contiguous with anything.

use crate::executable::Opcode;

/// Answers whether one opcode takes a branch when its operands say so.
///
/// A branch carries its comparison in the opcode, which is why this is asked
/// of the opcode and not of the step: a machine that fuses a compare into a
/// branch needs to know before it has looked at an operand.
#[inline]
pub const fn branches(opcode: Opcode) -> bool {
    let tag = opcode.tag();
    tag >= Opcode::BrIf.tag() && tag <= Opcode::BrIfXugteq64U32.tag()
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
