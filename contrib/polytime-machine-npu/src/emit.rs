//! The emission of the machine: every instruction a spelled family names joins
//! the open record whole, so the device families keep their engine form for
//! the schedule and the base families keep their PolyASM form for the PE core.

use ::polytime_core::{
    Result,
    ir::{Instruction, Label, Register, Type},
    machine::Emitter,
};
use ::wasm_direct_core::error::bail;

use crate::{RngdMachine, consts::SPELLS};

/// Writes every instruction of a spelled family into the open record, and
/// stops an instruction of a family the card leaves to another machine.
impl Emitter for RngdMachine {
    fn register(&mut self, ty: Type) -> Register {
        self.names.register(ty)
    }

    fn label(&mut self) -> Label {
        self.names.label()
    }

    fn emit(&mut self, instruction: &Instruction) -> Result<()> {
        if !SPELLS.contains(instruction.families()) {
            bail!(Unsupported, "{instruction:?} lies outside this machine")
        }
        self.body.push(instruction.clone());
        Ok(())
    }
}
