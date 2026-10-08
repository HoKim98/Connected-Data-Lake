//! Packet instruction sites become one fixed-role native PolyASM row.
//!
//! The row is `polytime-machine-polyasm`'s [`PacketRow`], the packet row
//! every frontend spells, and the target names its opcode and constant
//! through [`RelocationTarget::packet`]. The interchange convention passes
//! the context in `x0` and the second register in `x1`, answers in `x0`, and
//! a call that moves an argument names the register it moves.

use ::alloc::vec::Vec;
use ::polyasm_format::executable::{InstructionRecord, OperandLayout};
use ::polyasm_format::register::Register;
use ::polyasm_format::result::Result;
use ::polytime_machine_polyasm::{PacketRow, SCRATCH};

use super::invalid;
use ::polyasm::object::RelocationTarget;

pub(super) struct Framing<'a> {
    pub(super) advance: u16,
    pub(super) arguments: &'a [Register],
    pub(super) target: &'a RelocationTarget,
}

pub(super) fn frame(framing: Framing<'_>) -> Result<Option<InstructionRecord>> {
    let Framing {
        advance,
        arguments,
        target,
    } = framing;
    let Some((opcode, constant)) = target.packet() else {
        return Ok(None);
    };
    let (moved, operand) = match opcode.operand_layout() {
        OperandLayout::PacketIndirect => (2, true),
        OperandLayout::PacketRange => (3, true),
        _ => (1, false),
    };
    if arguments.len() > moved {
        return Err(invalid());
    }
    let row = PacketRow {
        answer: Register::R0,
        constant,
        context: arguments.first().copied().unwrap_or(Register::R0),
        opcode,
        operand: operand
            .then(|| arguments.get(1).copied().unwrap_or(Register::R1)),
    };
    let mut spelled = [0_u8; SCRATCH];
    let length = row.write(&mut spelled).map_err(|_| invalid())?;
    let operands: Vec<u8> = spelled.get(..length).ok_or_else(invalid)?.to_vec();
    let length = u16::try_from(length).map_err(|_| invalid())?;
    let advance = advance.max(length);
    let operand_offset = advance.checked_sub(length).ok_or_else(invalid)?;
    Ok(Some(InstructionRecord {
        advance,
        opcode,
        operand_offset,
        operands,
    }))
}
