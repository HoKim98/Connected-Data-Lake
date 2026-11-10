//! The just-in-time Backend, whose form compiles a record on its machine at
//! the moment the guest enters it.
//!
//! One compilation stands for one entry: the backend lowers the record the
//! `entry` of the program names, alone. It asks the placement for a machine
//! with the attributes the guard establishes, puts every question of the
//! record to the guard, and then directs the record into that machine, which
//! spells the engine of an extension function it accelerates and each
//! instruction of every other record.
//! Every other record waits for the compilation of its own entry. A program of
//! zero entries loads with zero records opened, and a record the placement
//! leaves to the stepping form reaches zero machines.

#![no_std]

extern crate alloc;

use ::alloc::vec::Vec;
use ::core::iter::once;

use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    ir::{Families, Instruction},
    plugin::Asked,
};
use ::wasm_direct_core::error::bail;

/// The Backend of the just-in-time form.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct JitBackend;

/// Compiles the record a run enters, alone, on its machine.
impl Backend for JitBackend {
    /// The machine and the code bytes of the entered record, or `None` for a
    /// program of zero entries and for a record the placement leaves to the
    /// stepping form.
    type Artifact = Option<(usize, usize)>;

    fn name(&self) -> &str {
        "jit"
    }

    fn compile(&self, compile: Compile<'_, '_>) -> Result<Self::Artifact> {
        let Compile {
            program,
            guard,
            placement,
            machines,
        } = compile;
        let Some(record) = program.entry else {
            return Ok(None);
        };
        let at = usize::try_from(record).ok();
        let Some(source) = at.and_then(|k| program.records.get(k)) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        let offers: Vec<_> =
            machines.iter().map(|each| each.capabilities()).collect();
        let established = guard.establish(record);
        let Some(index) =
            placement.machine_for(program, record, established, &offers)
        else {
            return Ok(None);
        };
        let Some(machine) = machines.get_mut(index) else {
            bail!(InvalidInput, "machine {index} lies outside the set")
        };
        let questions = source.body.iter().flat_map(self::questions);
        if let Some(asked) = once(Asked::Record(record))
            .chain(questions)
            .find(|&asked| !guard.admit(asked))
        {
            bail!(PermissionDenied, "record {record} stops at {asked:?}")
        }
        machine.open(program, record)?;
        machine.emit_record(source)?;
        guard.settle(record)?;
        Ok(Some((index, machine.close()?)))
    }
}

/// Answers every question one instruction puts to the guard.
fn questions(instruction: &Instruction) -> impl Iterator<Item = Asked<'_>> {
    let (read, write) = match *instruction {
        Instruction::Load { ref access, .. }
        | Instruction::Notify { ref access, .. }
        | Instruction::Wait { ref access, .. } => (Some(access), None),
        Instruction::Store { ref access, .. } => (None, Some(access)),
        Instruction::Atomic { ref access, .. }
        | Instruction::Exchange { ref access, .. } => {
            (Some(access), Some(access))
        }
        _ => (None, None),
    };
    let division = instruction.families().contains(Families::DIVIDE);
    once(Asked::Instruction(instruction))
        .chain(read.map(Asked::Read))
        .chain(write.map(Asked::Write))
        .chain(division.then_some(Asked::Division))
}
