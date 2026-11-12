//! The GPU Machine, whose target is a graphics processor reached as a compute
//! device through the virtual thread instructions of PTX.
//!
//! The machine writes each record as one PTX function over typed virtual
//! registers, and `Vec::<u8>::from(&machine)` answers the module of every
//! record it closes: their functions, a function that traps for each record
//! outside the machine a call reaches, a dispatch of `CallIndirect` for each
//! signature, the stop, and the entry `polytime` a launch reaches. The entry
//! takes the addresses of linear memory, of the globals (eight bytes each in
//! ordinal order) and of the exchange area (the stop word, then one word for
//! each value a call passes or a return answers), and the ordinal of the
//! record it enters.
//!
//! Thread 0 of the block runs the record, and every other thread waits at a
//! barrier for the tasks thread 0 shares. Each bulk copy and fill becomes the
//! function of a site: where the range it writes lies apart from the range it
//! reads, the lanes of the block take its turns in strides, and elsewhere
//! thread 0 takes every turn in order. The record of a function of the matrix
//! set becomes its engine: `axpy` and the product of two matrices take sites
//! the same way, each lane of a product summing the depth of one cell in
//! order, and the dot product and the sum run in order on thread 0; each
//! engine traps where a slice passes the end of linear memory or a shape
//! reaches past its slices. A trap writes
//! the stop word and ends the block. Integer division traps on a zero divisor
//! and on the quotient of the least value by -1, a trapping truncation traps
//! outside its range, an atomic access traps off its alignment, every other
//! access off its alignment moves its bytes one at a time, and linear memory
//! keeps its size, and imports lie outside the kernel.
//!
//! `Environment::enter` runs the same lines on the lanes of one warp over
//! linear memory and the globals of the machine, and stops with
//! `Interrupted` where the run traps or reaches past its regions. The kernel
//! reaches linear memory with zero bound guards and holds the device until
//! its loops end, so the machine demands `BOUNDED_MEMORY` and `BOUNDED_LOOPS`
//! of every record it takes.

#![feature(core_float_math)]
#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod emit;
mod ptx;
mod run;

use ::alloc::{
    borrow::Cow, collections::BTreeMap, string::ToString, vec, vec::Vec,
};
use ::core::{iter::once, mem::take};

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Architecture, Extension, Program, Type, Value},
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, SplitPrimitive},
};

use self::{
    consts::{
        ACCELERATES, DEMANDS, EXCHANGE, EXTENSIONS, GLOBALS, MEMORY, REGION,
        SPELLS, TASK,
    },
    ptx::{
        Arg, At, Cmp, Function, Kind, Line, Module, Name, Named, Op, Reg,
        Signature, Space, Ty,
    },
    run::Run,
};

/// The Machine of PTX; `Vec::<u8>::from(&machine)` answers the module it
/// writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuMachine {
    /// The PolyASM Machine, which names the fresh registers and labels of the
    /// open record.
    names: PolyasmMachine,
    /// The program the machine opens.
    program: Program,
    /// The function of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Function>,
    /// The function of each site, site `k + 1` at `k`.
    sites: Vec<Function>,
    /// The signature of each dispatch of `CallIndirect`, by ordinal.
    signatures: Vec<Signature>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The function the machine writes.
    text: Text,
    /// Linear memory.
    memory: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
}

/// The function the machine writes, the register holding the address of
/// linear memory in it, and the label of its trap once a branch names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Text {
    function: Function,
    memory: Reg,
    trap: Option<u32>,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for GpuMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// Answers the PTX module of every function the machine closes.
impl From<&GpuMachine> for Vec<u8> {
    fn from(machine: &GpuMachine) -> Self {
        machine.module().to_string().into_bytes()
    }
}

/// The guest state of the kernel: linear memory, the globals, and a run of
/// the module on the lanes of one warp.
impl Environment for GpuMachine {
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
        let words = source.parameters.len().max(types.len()) + 1;
        let mut exchange = vec![0; 8 * words];
        let (words, _) = exchange[8..].as_chunks_mut::<8>();
        for (word, &argument) in words.iter_mut().zip(arguments) {
            *word = self::bits(argument).to_le_bytes();
        }
        let globals = self.globals.iter();
        let mut globals: Vec<u8> = globals
            .flat_map(|&each| self::bits(each).to_le_bytes())
            .collect();
        let mut memory = take(&mut self.memory);
        let module = self.module();
        let regions = [&mut memory, &mut globals, &mut exchange];
        let regions = regions.map(|region| region.as_mut_slice());
        let [memory_at, globals_at, exchange_at] =
            [1, 2, 3].map(|region: u64| region << REGION);
        let values = [memory_at, globals_at, exchange_at, record.into()];
        let entered = Run::new(&module, regions).run(values);
        self.memory = memory;
        for (global, word) in self.globals.iter_mut().zip(globals.chunks(8)) {
            *global = self::value(global.ty(), run::word(word));
        }
        entered?;
        if run::word(&exchange[..8]) != 0 {
            bail!(Interrupted, "record {record} traps")
        }
        let words = exchange[8..].chunks(8);
        for ((result, &ty), word) in results.iter_mut().zip(&types).zip(words) {
            *result = self::value(ty, run::word(word));
        }
        Ok(())
    }
}

/// The PTX target, which spells every family apart from imports,
/// accelerates bulk memory and the matrix set across the lanes of a block,
/// and demands bounded memory and bounded loops.
impl Machine for GpuMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: ACCELERATES,
            demands: DEMANDS,
            architecture: Architecture::Gpu,
            extensions: EXTENSIONS,
        }
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        emit::accelerated(extension).is_some()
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
        let source = &program.records[record.to_usize()];
        self.text = Text::default();
        let parameters = source.parameters.iter();
        let parameters = parameters.map(|&each| self.reg(each)).collect();
        self.text.function.parameters = parameters;
        let results = source.results.iter().map(|&ty| Kind::of(ty));
        self.text.function.results = results.collect();
        self.text.memory = self.base()?;
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        self.names.close()?;
        // past the end of its body the record answers zeros
        let mut zeros = Vec::new();
        for kind in self.text.function.results.clone() {
            zeros.push(self.constant(kind, 0)?);
        }
        self.put(Line::Ret(zeros))?;
        let function = self.finish();
        let bytes = Named(Name::Record(record), &function).to_string().len();
        self.laid.insert(record, function);
        Ok(bytes)
    }
}

impl GpuMachine {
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

    /// Answers the module: the functions of the records and the sites the
    /// machine closes, a function that traps for each record outside the
    /// machine a call reaches, the dispatch of each signature, the stop and
    /// the entry.
    fn module(&self) -> Module<'_> {
        let records = self.laid.iter();
        let records = records.map(|(&k, each)| (Name::Record(k), each));
        let sites = (1..).zip(&self.sites);
        let sites = sites.map(|(k, each)| (Name::Site(k), each));
        let mut functions: BTreeMap<_, _> = records
            .chain(sites)
            .map(|(name, each)| (name, Cow::Borrowed(each)))
            .collect();
        let lines = self.laid.values().chain(&self.sites);
        for line in lines.flat_map(|each| &each.lines) {
            if let Line::Call {
                to: Name::Record(record),
                ..
            } = *line
            {
                functions
                    .entry(Name::Record(record))
                    .or_insert_with(|| Cow::Owned(self.stub(record)));
            }
        }
        for (k, signature) in (0..).zip(&self.signatures) {
            let dispatch = Cow::Owned(self.dispatch(signature));
            functions.insert(Name::Indirect(k), dispatch);
        }
        functions.insert(Name::Stop, Cow::Owned(self::stop()));
        functions.insert(Name::Entry, Cow::Owned(self.entry()));
        Module { functions }
    }

    /// Answers the function of `record`, outside the machine, which traps.
    fn stub(&self, record: u32) -> Function {
        let mut stub = Function::default();
        if let Some(source) = self.program.records.get(record.to_usize()) {
            let kinds = source.parameters.iter().map(|each| Kind::of(each.ty));
            let parameters = kinds.map(|kind| stub.fresh(kind)).collect();
            stub.parameters = parameters;
            stub.results =
                source.results.iter().map(|&ty| Kind::of(ty)).collect();
        }
        stub.lines =
            vec![Line::call(Name::Stop, Vec::new()), Line::Ret(Vec::new())];
        stub
    }

    /// Answers the dispatch of `signature`: it calls the record of the
    /// ordinal its first parameter holds among the records of the machine
    /// with the signature, and traps for every other ordinal.
    fn dispatch(&self, (callee, arguments, results): &Signature) -> Function {
        let mut dispatch = Function::default();
        let callee = dispatch.fresh(*callee);
        let arguments: Vec<Reg> =
            arguments.iter().map(|&kind| dispatch.fresh(kind)).collect();
        let answers: Vec<Reg> =
            results.iter().map(|&kind| dispatch.fresh(kind)).collect();
        let flag = dispatch.fresh(Kind::Pred);
        let args: Vec<Arg> =
            arguments.iter().map(|&each| each.into()).collect();
        for (label, &record) in (0..).zip(self.laid.keys()) {
            let source = &self.program.records[record.to_usize()];
            let kinds = source.parameters.iter().map(|each| Kind::of(each.ty));
            let answered = source.results.iter().map(|&ty| Kind::of(ty));
            if !kinds.eq(arguments.iter().map(|each| each.kind))
                || !answered.eq(results.iter().copied())
            {
                continue;
            }
            let ordinal = Arg::Imm(record.into());
            dispatch.lines.extend([
                Line::alu(
                    Op::Setp(Cmp::Ne),
                    callee.kind.word(),
                    flag,
                    [callee.into(), ordinal],
                ),
                Line::Bra {
                    when: Some((flag, true)),
                    to: label,
                },
                Line::Call {
                    to: Name::Record(record),
                    args: args.clone(),
                    results: answers.clone(),
                },
                Line::Ret(answers.clone()),
                Line::Label(label),
            ]);
        }
        dispatch.lines.extend([
            Line::call(Name::Stop, Vec::new()),
            Line::Ret(Vec::new()),
        ]);
        dispatch.parameters = once(callee).chain(arguments).collect();
        dispatch.results.clone_from(results);
        dispatch
    }

    /// Answers the entry: thread 0 lays the addresses of the run in the
    /// shared array, enters the record of the ordinal of the last parameter
    /// with the words of the exchange area, writes its answers back and ends
    /// the tasks, and every other thread takes the task of each barrier up to
    /// the end.
    fn entry(&self) -> Function {
        let mut entry = Function::default();
        let pointers = [Kind::B64; 3].map(|kind| entry.fresh(kind));
        let record = entry.fresh(Kind::B32);
        entry.parameters = pointers.into_iter().chain(once(record)).collect();
        let [lane, lanes] = [Kind::B32; 2].map(|kind| entry.fresh(kind));
        let (flag, task) = (entry.fresh(Kind::Pred), entry.fresh(Kind::B64));
        let (work, end, done) = (0, 1, 2);
        let mut labels = 3..;
        let mut lines = Vec::new();
        for pointer in pointers {
            lines.push(Line::alu(Op::Cvta, Ty::U64, pointer, [pointer.into()]));
        }
        lines.extend([
            Line::alu(Op::Mov, Ty::U32, lane, [Arg::Tid]),
            Line::alu(Op::Mov, Ty::U32, lanes, [Arg::Ntid]),
            Line::alu(
                Op::Setp(Cmp::Ne),
                Ty::B32,
                flag,
                [lane.into(), Arg::Imm(0)],
            ),
            Line::Bra {
                when: Some((flag, true)),
                to: work,
            },
        ]);
        for (from, at) in pointers.into_iter().zip([MEMORY, GLOBALS, EXCHANGE])
        {
            lines.push(Line::Store {
                space: Space::Shared,
                ty: Ty::B64,
                at: At::Shared(at),
                from,
            });
        }
        let exchange = pointers[2];
        for &ordinal in self.laid.keys() {
            let source = &self.program.records[ordinal.to_usize()];
            let next = labels.next().unwrap_or_default();
            let kinds = source.parameters.iter().map(|each| Kind::of(each.ty));
            let arguments: Vec<Reg> =
                kinds.map(|kind| entry.fresh(kind)).collect();
            let kinds = source.results.iter().map(|&ty| Kind::of(ty));
            let answers: Vec<Reg> =
                kinds.map(|kind| entry.fresh(kind)).collect();
            lines.extend([
                Line::alu(
                    Op::Setp(Cmp::Ne),
                    Ty::B32,
                    flag,
                    [record.into(), Arg::Imm(ordinal.into())],
                ),
                Line::Bra {
                    when: Some((flag, true)),
                    to: next,
                },
            ]);
            let words = (8..).step_by(8);
            for (&to, offset) in arguments.iter().zip(words.clone()) {
                lines.push(Line::Load {
                    space: Space::Global,
                    ty: to.kind.whole(),
                    to,
                    at: At::Reg(exchange, offset),
                });
            }
            lines.push(Line::Call {
                to: Name::Record(ordinal),
                args: arguments.iter().map(|&each| each.into()).collect(),
                results: answers.clone(),
            });
            for (&from, offset) in answers.iter().zip(words) {
                lines.push(Line::Store {
                    space: Space::Global,
                    ty: from.kind.whole(),
                    at: At::Reg(exchange, offset),
                    from,
                });
            }
            lines.extend([
                Line::Bra {
                    when: None,
                    to: end,
                },
                Line::Label(next),
            ]);
        }
        lines.extend([
            Line::call(Name::Stop, Vec::new()),
            Line::Label(end),
            Line::alu(Op::Mov, Ty::B64, task, [Arg::Imm(0)]),
            Line::Store {
                space: Space::Shared,
                ty: Ty::B64,
                at: At::Shared(TASK),
                from: task,
            },
            Line::Barrier,
            Line::Ret(Vec::new()),
            Line::Label(work),
            Line::Barrier,
            Line::Load {
                space: Space::Shared,
                ty: Ty::B64,
                to: task,
                at: At::Shared(TASK),
            },
            Line::alu(
                Op::Setp(Cmp::Eq),
                Ty::B64,
                flag,
                [task.into(), Arg::Imm(0)],
            ),
            Line::Bra {
                when: Some((flag, true)),
                to: done,
            },
        ]);
        for (site, _) in (1..).zip(&self.sites) {
            let skip = labels.next().unwrap_or_default();
            let call = vec![lane.into(), lanes.into()];
            lines.extend([
                Line::alu(
                    Op::Setp(Cmp::Ne),
                    Ty::B64,
                    flag,
                    [task.into(), Arg::Imm(site.into())],
                ),
                Line::Bra {
                    when: Some((flag, true)),
                    to: skip,
                },
                Line::call(Name::Site(site), call),
                Line::Label(skip),
            ]);
        }
        lines.extend([
            Line::Barrier,
            Line::Bra {
                when: None,
                to: work,
            },
            Line::Label(done),
            Line::Ret(Vec::new()),
        ]);
        entry.lines = lines;
        entry
    }
}

/// Answers the stop: it writes one into the stop word, ends the tasks of the
/// block and ends the thread.
fn stop() -> Function {
    let mut stop = Function::default();
    let (exchange, word) = (stop.fresh(Kind::B64), stop.fresh(Kind::B64));
    stop.lines = vec![
        Line::Load {
            space: Space::Shared,
            ty: Ty::B64,
            to: exchange,
            at: At::Shared(EXCHANGE),
        },
        Line::alu(Op::Mov, Ty::B64, word, [Arg::Imm(1)]),
        Line::Store {
            space: Space::Global,
            ty: Ty::B64,
            at: At::Reg(exchange, 0),
            from: word,
        },
        Line::alu(Op::Mov, Ty::B64, word, [Arg::Imm(0)]),
        Line::Store {
            space: Space::Shared,
            ty: Ty::B64,
            at: At::Shared(TASK),
            from: word,
        },
        Line::Barrier,
        Line::Exit,
    ];
    stop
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
