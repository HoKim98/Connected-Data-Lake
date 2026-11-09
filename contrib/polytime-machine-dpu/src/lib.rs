//! The DPU Machine, whose target is the Arm cores of a data processor on a
//! network card, reached through the A64 instructions of the 64-bit Arm
//! architecture.
//!
//! The machine writes each record as one A64 function over a frame of
//! eight-byte slots, one slot per virtual register, and
//! `Vec::<u8>::from(&machine)` answers the image of every record it closes:
//! their code in ordinal order, the trap and the stub of a record outside the
//! machine, and after them the table of each `CallIndirect` signature, which
//! a computed call reads. A body reaches linear memory through the window
//! whose base `x19` holds, the globals through `x20` (eight bytes each in
//! ordinal order) and the exchange area through `x21`, one word for each value
//! a call passes or a return answers.
//!
//! A trap writes `BRK #0`. Integer division traps on a zero divisor and on
//! the quotient of the least value by -1, a trapping truncation traps outside
//! its range, an atomic access takes the acquire and release forms of the
//! large system extensions, and linear memory keeps its size. Imports lie
//! outside the machine, and each bulk move of linear memory writes its
//! default body.
//!
//! `Environment::enter` runs the image on one simulated core over linear
//! memory and the globals of the machine, answering the typed results, or
//! `Interrupted` where the run traps or reaches past its regions. A body
//! reaches the window with zero bound guards and holds its core until its
//! loops end, so the machine demands `BOUNDED_MEMORY` and `BOUNDED_LOOPS` of
//! every record it takes. `DpuMachine::try_from(&program)` lays linear memory
//! and the globals ahead of compilation.

#![feature(core_float_math)]
#![feature(decl_macro)]
#![feature(float_minimum_maximum)]
#![no_std]

extern crate alloc;

mod a64;
mod consts;
mod emit;
mod run;

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Architecture, Families, Program, Type, Value},
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    a64::{Op, Target},
    consts::{ABSENT, DEMANDS, REACH, SPELLS, STACK, TRAP},
    run::Run,
};

/// The Machine of the Arm cores of a data processor;
/// `Vec::<u8>::from(&machine)` answers the image it writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DpuMachine {
    /// The PolyASM Machine, which names the fresh registers and labels of the
    /// open record.
    names: PolyasmMachine,
    /// The program the machine opens.
    program: Program,
    /// The function of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Function>,
    /// The parameter and the result types of each `CallIndirect`, by the
    /// ordinal of its table.
    signatures: Vec<(Vec<Type>, Vec<Type>)>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The function the machine writes.
    text: Function,
    /// Linear memory.
    memory: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
}

/// One function: its instructions, the instruction each label lands on and
/// the count of slots its frame spans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Function {
    ops: Vec<Op>,
    labels: BTreeMap<u32, usize>,
    slots: u32,
}

/// The linked image: its instructions with every transfer at a word, its
/// bytes, and the entry word of each record it holds.
struct Image {
    ops: Vec<Op>,
    bytes: Vec<u8>,
    entries: BTreeMap<u32, usize>,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for DpuMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// Answers the image of every function the machine closes.
impl From<&DpuMachine> for Vec<u8> {
    fn from(machine: &DpuMachine) -> Self {
        machine.link().bytes
    }
}

/// The guest state of the data processor: linear memory, the globals, and a
/// run of the image on one simulated core.
impl Environment for DpuMachine {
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
        let records = self.program.records.iter();
        let words = records
            .map(|each| each.parameters.len().max(each.results.len()))
            .chain([arguments.len(), results.len()])
            .max()
            .unwrap_or_default();
        let mut exchange = vec![0; 8 * words];
        let (words, _) = exchange.as_chunks_mut::<8>();
        for (word, &argument) in words.iter_mut().zip(arguments) {
            *word = self::bits(argument).to_le_bytes();
        }
        let globals = self.globals.iter();
        let mut globals: Vec<u8> = globals
            .flat_map(|&each| self::bits(each).to_le_bytes())
            .collect();
        let Image {
            ops,
            mut bytes,
            entries,
        } = self.link();
        let mut stack = vec![0; STACK];
        let regions = [
            &mut bytes,
            &mut self.memory,
            &mut globals,
            &mut exchange,
            &mut stack,
        ];
        let regions = regions.map(|region| region.as_mut_slice());
        let entry = entries.get(&record).copied().unwrap_or_default();
        let entered = Run::new(&ops, regions).run(entry);
        for (global, word) in self.globals.iter_mut().zip(globals.chunks(8)) {
            *global = self::value(global.ty(), run::word(word));
        }
        entered?;
        let words = exchange.chunks(8);
        for ((result, &ty), word) in results.iter_mut().zip(&types).zip(words) {
            *result = self::value(ty, run::word(word));
        }
        Ok(())
    }
}

/// The A64 target of the data processor, which spells every family apart
/// from imports, accelerates zero families, and demands bounded memory and
/// bounded loops.
impl Machine for DpuMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: Families::empty(),
            demands: DEMANDS,
            architecture: Architecture::Dpu,
            extensions: &[],
        }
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
        self.text = Function::default();
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        self.names.close()?;
        let function = self.finish(record)?;
        let bytes = 4 * function.ops.len();
        self.laid.insert(record, function);
        // the image stays within the reach of a conditional branch
        let code: usize = self.laid.values().map(|each| each.ops.len()).sum();
        let tables = self.signatures.len() * self.program.records.len();
        let words = code + 2 + tables;
        if words > REACH {
            bail!(Unsupported, "the image spans {words} words past {REACH}")
        }
        Ok(bytes)
    }
}

impl DpuMachine {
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

    /// Answers the image: the function of each record in ordinal order, the
    /// trap and the stub of a record outside the machine, and the table of
    /// each signature, which holds for each record of the program the offset
    /// in bytes from the table to its entry, to the stub for a record of the
    /// signature outside the machine, and to the trap for a record of another
    /// signature.
    fn link(&self) -> Image {
        let mut entries = BTreeMap::new();
        let mut at = 0;
        for (&record, function) in &self.laid {
            entries.insert(record, at);
            at += function.ops.len();
        }
        let (trap, absent, tables) = (at, at + 1, at + 2);
        let count = self.program.records.len();
        let mut ops = Vec::with_capacity(tables);
        for function in self.laid.values() {
            let start = ops.len();
            for mut op in function.ops.iter().copied() {
                if let Some(to) = op.target() {
                    *to = Target::At(match *to {
                        Target::Label(label) => {
                            let landing = function.labels.get(&label);
                            start + landing.copied().unwrap_or_default()
                        }
                        Target::Record(callee) => {
                            entries.get(&callee).copied().unwrap_or(absent)
                        }
                        Target::Table(table) => tables + table * count,
                        Target::Trap => trap,
                        Target::At(word) => word,
                    });
                }
                ops.push(op);
            }
        }
        ops.extend([Op::Brk(TRAP), Op::Brk(ABSENT)]);
        let mut bytes: Vec<u8> = (0..)
            .zip(&ops)
            .flat_map(|(at, op)| op.word(at).to_le_bytes())
            .collect();
        for (k, (parameters, results)) in self.signatures.iter().enumerate() {
            let table = tables + k * count;
            for (record, source) in (0..).zip(&self.program.records) {
                let types = source.parameters.iter().map(|each| each.ty);
                let entry = if types.eq(parameters.iter().copied())
                    && source.results == *results
                {
                    entries.get(&record).copied().unwrap_or(absent)
                } else {
                    trap
                };
                let words = entry.wrapping_sub(table).to_u64().low_half();
                bytes.extend(words.wrapping_mul(4).to_le_bytes());
            }
        }
        Image {
            ops,
            bytes,
            entries,
        }
    }
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}
