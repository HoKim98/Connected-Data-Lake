//! The ahead-of-time Backend, whose form stands every record of a program
//! compiled on its machine before the guest enters any record.
//!
//! The backend walks the records in ordinal order. For each record it asks
//! the placement for a machine with the attributes the guard establishes, puts
//! every question of the record to the guard, and then directs the record into
//! that machine, which spells the engine of an extension function it
//! accelerates and each instruction of every other record. A record the
//! placement leaves to the stepping form reaches zero machines.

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

/// The Backend of the ahead-of-time form.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AotBackend;

/// Compiles every record of the program at once, each on its machine.
impl Backend for AotBackend {
    /// The machine and the code bytes of each record by ordinal, or `None`
    /// for a record the placement leaves to the stepping form.
    type Artifact = Vec<Option<(usize, usize)>>;

    fn name(&self) -> &str {
        "aot"
    }

    fn compile(&self, compile: Compile<'_, '_>) -> Result<Self::Artifact> {
        let Compile {
            program,
            guard,
            placement,
            machines,
        } = compile;
        let offers: Vec<_> =
            machines.iter().map(|each| each.capabilities()).collect();
        let mut laid = Vec::with_capacity(program.records.len());
        for (record, source) in (0..).zip(&program.records) {
            let established = guard.establish(record);
            let Some(index) =
                placement.machine_for(program, record, established, &offers)
            else {
                laid.push(None);
                continue;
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
            laid.push(Some((index, machine.close()?)));
        }
        Ok(laid)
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
