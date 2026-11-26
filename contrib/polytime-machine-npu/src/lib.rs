//! The Furiosa NPU Machine, whose target is the RNGD card reached through its
//! own TUC command schedule.
//!
//! The machine writes each record whole: a device family keeps its engine form
//! and a base family keeps its PolyASM form, so one record becomes the stage
//! text the core of the first processing element streams into the command
//! ring and the PE core body beside it. `Vec::<u8>::from(&machine)` answers
//! the stage text of every record it closes, in order: the relocation groups,
//! the data blocks at 256-byte boundaries and the batch table, each batch its
//! header, its operand cells and its command words, little endian. A bulk
//! memory operation runs on the transfer engine as a `Direct Memory Access`
//! command of its descriptor and the `Wait` of its tag, and the record of a
//! function of the math or the matrix set runs on its engine: the product of
//! two matrices on the DPE and every other function on the vector unit, each
//! as a `Load Registers` of its Main image, a `Start` of the form of its unit
//! and the `Wait` of that Start. The `src/arch` branches carry the command
//! sets of each card, RNGD first: the Tensor Unit Controller, management, PE
//! queue and channel command sets.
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
#[cfg(feature = "linux")]
extern crate std;

mod arch;
mod consts;
mod emit;
mod extension;
mod run;
mod schedule;
#[cfg(feature = "linux")]
mod session;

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
use ::zerocopy::{FromBytes, Immutable, IntoBytes};

use self::{
    arch::Arch,
    consts::{ACCELERATES, DEMANDS, EXTENSIONS, LINE, SPELLS},
    extension::{Engine, Function},
    run::Run,
    schedule::Text,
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
    /// Linear memory, from a 64-byte boundary.
    memory: Vec<Line>,
    /// The globals.
    globals: Vec<Value>,
    /// The card the stages of the machine run on.
    #[cfg(feature = "linux")]
    grant: session::Grant,
}

/// One 64-byte line of linear memory: linear memory starts at a 64-byte
/// boundary on the node as on the card, so each region a channel moves
/// stands at the same place of a line on both sides, the placement the
/// channels move whole and at full rate.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, FromBytes, Immutable, IntoBytes,
)]
#[repr(C, align(64))]
struct Line([u8; LINE]);

/// The stages of one record: its body, run on the PE core, its stage text,
/// streamed into the command ring of the engines, and the engine of the
/// extension function it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lowered {
    body: Vec<Instruction>,
    text: Text,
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
            image.extend_from_slice(&lowered.text.bytes);
        }
        image
    }
}

/// The guest state of the card: linear memory, the globals, and a run of the
/// stages of a record.
impl Environment for RngdMachine {
    fn memory(&mut self) -> &mut [u8] {
        self.memory.as_mut_bytes()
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
        let mut memory = take(&mut self.memory);
        let entered =
            self.enter_lent(record, memory.as_mut_bytes(), arguments, results);
        self.memory = memory;
        entered
    }
}

/// The run of the stages of a record over memory the caller lends.
impl RngdMachine {
    /// Runs the stages over `memory` in place: the PE core body and the card
    /// session reach the bytes the caller holds, and the card moves the
    /// regions each stage names alone.
    fn enter_lent(
        &mut self,
        record: u32,
        memory: &mut [u8],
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
        let laid = &self.laid;
        #[cfg(feature = "linux")]
        let (arch, grant) = (self.arch, &mut self.grant);
        // each record whose stage text holds commands runs on the card where
        // the machine holds the card session, the record entered and each
        // record its calls enter
        let mut stage = |record: u32, inputs: &[u64], memory: &mut [u8]| {
            let text = laid.get(&record).map(|lowered| &lowered.text);
            let text = text.filter(|text| {
                !text.bytes.is_empty()
                    || text.product.is_some()
                    || text.vector.is_some()
                    || text.set.is_some()
                    || text.spelled.is_some()
            });
            cfg_select! {
                feature = "linux" => match text {
                    Some(text) => grant.run(arch, record, text, inputs, memory),
                    None => Ok(None),
                },
                _ => {
                    let _ = (record, text, inputs, memory);
                    Ok(None)
                }
            }
        };
        let mut run = Run {
            laid,
            program: &self.program,
            memory,
            globals: self.globals.as_mut_slice(),
            depth: 0,
            stage: &mut stage,
        };
        let answers = run.record(record, &inputs)?;
        for ((result, &ty), bits) in results.iter_mut().zip(&types).zip(answers)
        {
            *result = run::value(ty, bits);
        }
        Ok(())
    }
}

/// The RNGD target, which spells float arithmetic, division, the size of
/// linear memory and bulk memory, accelerates bulk memory and the memory set
/// on its transfer engines, and demands bounded memory and bounded loops.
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
        let parameters = self.program.records.get(record.to_usize());
        let parameters = parameters.map_or(&[][..], |r| &r.parameters);
        let text =
            schedule::text(self.arch, parameters, &body, engine.as_ref())?;
        let bytes = text.bytes.len();
        self.laid.insert(record, Lowered { body, text, engine });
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
        let reserved =
            |&n: &usize| memory.try_reserve_exact(n.div_ceil(LINE)).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes.div_ceil(LINE), Line([0; LINE]));
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let lines = memory.as_mut_bytes();
            let place = start.and_then(span).and_then(|at| lines.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }
}
