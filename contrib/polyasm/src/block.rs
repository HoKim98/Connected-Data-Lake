//! Where a basic block begins in one function's bytecode.
//!
//! Block partitioning is a property of the code itself, not a check upon it: a
//! branch target starts a block and an instruction after a terminator starts a
//! block, whether or not anything is verifying the function. It lives outside
//! `verify` so that a build which excludes the verifier (as every measured
//! build must) still knows where its blocks are.

extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{Function, Opcode};

/// Returns the ascending program counters that begin each basic block.
///
/// Answers `None` when a branch names a target past the end of the code,
/// because a partition that runs off the function is not a partition of it.
pub fn always_block_starts(function: &Function) -> Option<Vec<u32>> {
    let mut starts = vec![0_u32];
    for (pc, instruction) in function.code().iter().enumerate() {
        let next = pc.checked_add(1)?;
        if matches!(instruction.opcode, Opcode::Branch | Opcode::BranchIf) {
            starts.push(u32::try_from(instruction.immediate).ok()?);
        }
        if next < function.code().len() && terminates_block(instruction.opcode)
        {
            starts.push(u32::try_from(next).ok()?);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    if starts.last().is_some_and(|&start| {
        usize::try_from(start)
            .ok()
            .is_none_or(|start| start >= function.code().len())
    }) {
        None
    } else {
        Some(starts)
    }
}

/// Returns whether one opcode ends the block it appears in.
///
/// A transfer of control ends a block whether it leaves the function or stays
/// inside it, so the fall-through successor of any of these begins a new one.
pub(crate) const fn terminates_block(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Branch
            | Opcode::BranchIf
            | Opcode::PortableFallback
            | Opcode::Return
            | Opcode::Trap
    )
}
