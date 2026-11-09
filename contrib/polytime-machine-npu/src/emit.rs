//! The emission of the machine: every instruction a spelled family names joins
//! the open record whole, so the device families keep their engine form for
//! the schedule and the base families keep their PolyASM form for the PE core,
//! and the record of an extension function the card accelerates keeps its
//! engine.

use ::polytime_core::{
    Result,
    ir::{Extension, Instruction, Label, Record, Register, Type},
    machine::Emitter,
};
use ::wasm_direct_core::error::bail;

use crate::{
    RngdMachine,
    consts::SPELLS,
    extension::{Engine, Function},
};

/// Writes every instruction of a spelled family into the open record, stops
/// an instruction of a family the card leaves to another machine, and keeps
/// the engine of each extension function the card accelerates.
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

    fn emit_extension(
        &mut self,
        extension: &Extension,
        record: &Record,
    ) -> Result<()> {
        let Some(function) = Function::of(extension) else {
            let Extension { namespace, name } = extension;
            bail!(Unsupported, "{namespace}.{name} lies outside this machine")
        };
        let parameters = record.parameters.clone();
        self.engine = Some(Engine {
            function,
            parameters,
        });
        Ok(())
    }
}
