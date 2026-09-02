//! The machine PolyASM itself is, and the names it gives what it wrote.
//!
//! # Why the emitter is imported rather than written here
//!
//! A [`Machine`] turns one directive into one instruction, and for this
//! target the instruction is a PolyASM instruction: the directive already
//! carries the opcode tag, so the whole of selection is filling the operand
//! schema [`::polyasm_format::executable::Opcode::operand_layout`] names. That
//! emitter exists, complete and tested, in `polytime-machine-pulley`, whose
//! own module documentation opens with the words "The machine PolyASM
//! bytecode is" -- it writes `Opcode::XmovFp` for a frame pointer, packs
//! three registers into PolyASM's halfword, and answers
//! [`::polyasm_format::executable::InstructionRecord`]'s four fields per
//! instruction. Pulley is Wasmtime's interpreter bytecode and is not that
//! instruction set, so the crate is this one under another name.
//!
//! Importing it is the honest arrangement until it is moved. A second copy
//! would be two encoders for one wire format, which is the failure this crate
//! exists to prevent, and the two would drift in exactly the operand-layout
//! details that are hardest to notice. When the emitter moves into this crate
//! the dependency disappears and nothing above it changes, because everything
//! above names [`PolyasmMachine`] and never the crate it came from.
//!
//! # What this module adds
//!
//! One thing the emitter cannot answer: what a record is *called*. The
//! directive stream carries ordinals and no symbols, so a name has to be
//! synthesised, and the format constrains it twice -- names must be unique
//! and they must ascend strictly across the image. [`record_name`] is that
//! spelling, and it is here rather than in [`crate::image`] because the
//! relocation that names a callee and the function that defines it have to
//! agree on it.

use ::core::str;

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

pub use ::polytime_machine_pulley::{
    Fixup, Frame, Opened, PulleyMachine as PolyasmMachine,
    PulleyMachineOptions as PolyasmMachineOptions, Relocation as Called,
};

use crate::consts::{
    RECORD_NAME_BYTES, RECORD_NAME_DIGITS, RECORD_NAME_PREFIX,
};

/// Writes one record's linker name and answers it.
///
/// Fixed width and zero padded, because the format refuses an image whose
/// function names do not ascend strictly and only a fixed width makes
/// decimal order and lexicographic order the same order. The caller lends the
/// buffer so that naming a record allocates nothing, which is what lets the
/// name be read at the two places that must agree on it -- the function that
/// defines a record and the relocation that calls one.
pub fn record_name(
    ordinal: u32,
    into: &mut [u8; RECORD_NAME_BYTES],
) -> Result<&str> {
    into[0] = RECORD_NAME_PREFIX;
    let mut value = ordinal;
    for index in (0..RECORD_NAME_DIGITS).rev() {
        into[1 + index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    match str::from_utf8(into) {
        Err(_) => bail!(InvalidData, "a record name is not one the wire holds"),
        Ok(name) => Ok(name),
    }
}
