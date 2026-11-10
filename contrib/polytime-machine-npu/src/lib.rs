//! The Furiosa NPU Machine, whose target is the RNGD card reached through its
//! own TUC command schedule.
//!
//! The machine writes each record whole: a device family keeps its engine form
//! and a base family keeps its PolyASM form, so one record becomes the static
//! command and operand ring the card replays and the PE core body beside it.
//! `Vec::<u8>::from(&machine)` answers the command image of every record it
//! closes, in order: each record's ring counts, its command words and its
//! operand words, little endian. A bulk memory operation runs on the transfer
//! engine as a `DMA_W` and its `WAIT`, and the record of a function of the math
//! or the matrix set runs on its engine: the product of two matrices on the
//! DPE and every other function on the vector unit, each as the `SETSFR` words
//! of its register plan, a `LOADSFR` of the Main image, an `EXEC` of the mask
//! of its unit and its `WAIT`; `src/arch` branches name the PEs of a cluster,
//! the slices and the EXEC masks of each engine, RNGD first.
//!
//! `Environment::enter` runs the stages of a record over linear memory and the
//! globals of the machine: the device engines write the result the official
//! task computes and the base instructions run on the PE core, answering the
//! typed results, or `Interrupted` where the run traps or reaches past linear
//! memory. The card reaches linear memory with zero bound guards and holds the
//! card until its loops end, so the machine demands `BOUNDED_MEMORY` and
//! `BOUNDED_LOOPS` of every record it takes. `RngdMachine::try_from(&program)`
//! lays linear memory and the globals ahead of compilation.

#![allow(
    clippy::as_conversions,
    reason = "every cast places a value into an RNGD command word, a register \
              field or a float of the width the device defines for it"
)]
#![no_std]

extern crate alloc;

mod arch;
mod consts;
mod emit;
mod extension;
mod run;
mod schedule;

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::core::mem::take;

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Architecture, Extension, Instruction, Program, Value},
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::ShortPrimitive,
};

use self::{
    arch::Arch,
    consts::{ACCELERATES, DEMANDS, EXTENSIONS, SPELLS},
    extension::{Engine, Function},
    run::Run,
};

/// The Machine of the Furiosa RNGD card; `Vec::<u8>::from(&machine)` answers
/// the command image of every record it closes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RngdMachine {
    /// The device architecture the stages target.
    arch: Arch,
    /// The PolyASM Machine, which names the fresh registers and labels of the
    /// open record.
    names: PolyasmMachine,
    /// The program the machine opens.
    program: Program,
    /// The stages of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Lowered>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The body of the open record.
    body: Vec<Instruction>,
    /// The engine of the extension function the open record holds.
    engine: Option<Engine>,
    /// Linear memory.
    memory: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
}

/// The stages of one record: its body, run on the PE core, its command
/// image, replayed on the engines, and the engine of the extension function
/// it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lowered {
    body: Vec<Instruction>,
    image: Vec<u8>,
    engine: Option<Engine>,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for RngdMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// Answers the command image of every record the machine closes, by ordinal.
impl From<&RngdMachine> for Vec<u8> {
    fn from(machine: &RngdMachine) -> Self {
        let mut image = Vec::new();
        for lowered in machine.laid.values() {
            image.extend_from_slice(&lowered.image);
        }
        image
    }
}

/// The guest state of the card: linear memory, the globals, and a run of the
/// stages of a record.
impl Environment for RngdMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.globals
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let source = self.program.records.get(record.to_usize());
        let Some(source) = source.filter(|_| self.laid.contains_key(&record))
        else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let types = source.results.clone();
        let inputs: Vec<u64> =
            arguments.iter().map(|&v| run::bits(v)).collect();
        let mut run = Run {
            laid: &self.laid,
            program: &self.program,
            memory: self.memory.as_mut_slice(),
            globals: self.globals.as_mut_slice(),
            depth: 0,
        };
        let answers = run.record(record, &inputs)?;
        for ((result, &ty), bits) in results.iter_mut().zip(&types).zip(answers)
        {
            *result = run::value(ty, bits);
        }
        Ok(())
    }
}

/// The RNGD target, which spells float arithmetic, division and bulk memory,
/// accelerates bulk memory on its transfer engine and the math and the matrix
/// sets on its vector unit and its DPE, and demands bounded memory and bounded
/// loops.
impl Machine for RngdMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: ACCELERATES,
            demands: DEMANDS,
            architecture: Architecture::Npu,
            extensions: EXTENSIONS,
        }
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        Function::of(extension).is_some()
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.names.open(program, record)?;
        if self.program.records.is_empty() {
            self.program.clone_from(program);
        }
        // an empty guest state takes the state of the program
        if self.memory.is_empty() && self.globals.is_empty() {
            self.lay(program)?;
        }
        self.body.clear();
        self.engine = None;
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        self.names.close()?;
        let (body, engine) = (take(&mut self.body), self.engine.take());
        let image = schedule::image(self.arch, &body, engine.as_ref());
        let bytes = image.len();
        self.laid.insert(
            record,
            Lowered {
                body,
                image,
                engine,
            },
        );
        Ok(bytes)
    }
}

impl RngdMachine {
    /// Lays linear memory, its data and the globals of `program`.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut memory = Vec::new();
        let reserved = |&n: &usize| memory.try_reserve_exact(n).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| memory.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }
}
