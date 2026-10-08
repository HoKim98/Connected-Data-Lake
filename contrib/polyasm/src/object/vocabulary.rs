//! The interchange opcode bytes and the PolyASM opcodes they are.
//!
//! The compiler lowers through Pulley, and every Pulley opcode is a PolyASM
//! opcode at a fixed distance: the one-byte space starts at
//! [`OPCODE_BASE`](crate::consts::object::OPCODE_BASE) and the escaped
//! space continues it. The compiler assembles a closed atomic helper from
//! these bytes and the reframe takes them apart again, so both read this one
//! mapping.

use polyasm_format::executable::Opcode;

pub use crate::consts::object::ESCAPE as INTERCHANGE_ESCAPE;
use crate::consts::object::{ESCAPE_BASE, OPCODE_BASE};

/// Names the PolyASM opcode one unescaped interchange opcode byte is.
pub fn interchange_opcode(byte: u8) -> Option<Opcode> {
    Opcode::from_tag(OPCODE_BASE + u16::from(byte))
}

/// Names the PolyASM opcode one interchange escape payload is.
pub fn interchange_escaped_opcode(payload: u16) -> Option<Opcode> {
    Opcode::from_tag(ESCAPE_BASE.checked_add(payload)?)
}

/// Names the interchange escape payload one PolyASM opcode is emitted as.
///
/// The exact inverse of [`interchange_escaped_opcode`], so an opcode the
/// compiler assembles for itself decodes back to the same opcode.
pub fn interchange_escape_payload(opcode: Opcode) -> Option<u16> {
    opcode.tag().checked_sub(ESCAPE_BASE)
}
