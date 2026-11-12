//! The WebAssembly Machine, whose target is a WebAssembly engine that
//! instantiates a module.
//!
//! The machine writes each record as one function of a module, each virtual
//! register as one local of its type, and lays every record out in the one
//! module that `Vec::<u8>::from(&machine)` answers. The labels of a record
//! open structured blocks: a transfer to a later label leaves the blocks up
//! to it, and a transfer to an earlier label enters a loop that dispatches on
//! the segment of that label. `MemoryCopy` and `MemoryFill` take the bulk
//! instructions of linear memory, and the record of a function of the matrix
//! set takes its engine: the dot product and the sum run in order, and `axpy`
//! and the product of two matrices take vectors of 128 bits where their turns
//! stay apart, each cell summing its depth in order, so every engine answers
//! what the fallback body answers; a product traps where its shape reaches past
//! its slices. The record of a function of the vector set that takes the lanes
//! of its vectors and answers the lanes of one takes the instruction of 128
//! bits of its name over the vectors of those lanes.
//!
//! The module imports its environment: function 0 `polytime.absent`, which
//! the body of each record outside the machine calls; each import of the
//! program as `host.<name>`; linear memory as `polytime.memory`, with 64-bit
//! addresses wherever the program names a 64-bit address; and each global as
//! `polytime.<ordinal>`. It exports each record by its ordinal and holds each
//! record in its table at its ordinal, which `CallIndirect` indexes. The
//! machine holds the guest state in a Wasmtime store, and
//! `Environment::enter` runs a record of the module there: a trap of the
//! guest stops the run with `Interrupted`, and a call of an import or of a
//! record outside the machine stops it with `Unsupported`. The engine keeps
//! every access inside linear memory, so the machine demands zero
//! attributes.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod emit;

use ::alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use ::core::{iter::repeat, mem::take};

use ::polyasm_format::Bytecode;
use ::polytime_core::{
    Result,
    ir::{
        Access, Architecture, Attributes, Extension, Instruction, Label,
        Program, Register, Type, Value,
    },
    machine::{Capabilities, Environment, Machine},
};
use ::wasm_direct_core::{
    error::{Error, bail, error},
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};
use ::wasmtime::{
    Engine, Global, GlobalType, Instance, Linker, Memory, MemoryType, Module,
    Mutability, Store, Trap, Val, ValType,
};

use self::consts::{
    ABSENT, ACCELERATES, CONSTS, END, EXTENSIONS, FUNCREF, FUNCTION,
    FUNCTION_KIND, GLOBAL_KIND, HEADER, HOST, MACHINE, MEMORY, MEMORY_KIND,
    MUTABLE, RETURN, SECTIONS, SPELLS, STUB, VALUES, WIDE,
};

/// The Machine of WebAssembly; `Vec::<u8>::from(&machine)` answers the
/// module it lays out, and `WasmMachine::try_from(&program)` lays the guest
/// state of `program` ahead of every record.
#[derive(Debug, Default)]
pub struct WasmMachine {
    /// The function types of the module, the type of the absent import
    /// first.
    types: Vec<(Vec<Type>, Vec<Type>)>,
    /// The name and the type of each import of the program.
    imports: Vec<(String, usize)>,
    /// The type of each record, and the body of each record the machine
    /// closes.
    records: Vec<(usize, Option<Vec<u8>>)>,
    /// `true` where linear memory takes 64-bit addresses.
    wide: bool,
    /// The globals of the guest.
    globals: Vec<Value>,
    /// The guest state in the engine.
    state: Option<State>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The text of the open record.
    text: Text,
}

/// Answers the module of every record: each record the machine closes holds
/// its body, and each other record calls the absent import.
impl From<&WasmMachine> for Vec<u8> {
    fn from(machine: &WasmMachine) -> Self {
        let mut module = HEADER.to_vec();
        if machine.state.is_none() {
            return module;
        }
        let first = 1 + machine.imports.len().to_u64();
        let records = machine.records.len().to_u64();
        let types = machine.types.iter().map(|(parameters, results)| {
            let mut entry = vec![FUNCTION];
            for types in [parameters, results] {
                let values = types.iter().map(|&ty| VALUES[self::ordinal(ty)]);
                values.collect::<Vec<_>>().write(&mut entry);
            }
            entry
        });
        let mut imports =
            vec![self::entry(&[MACHINE, ABSENT], &[FUNCTION_KIND, 0])];
        for (name, ty) in &machine.imports {
            let kind = [vec![FUNCTION_KIND], self::number(ty.to_u64())];
            imports.push(self::entry(&[HOST, name], &kind.concat()));
        }
        let limits = if machine.wide { WIDE } else { 0 };
        let memory = [MEMORY_KIND, limits, 0];
        imports.push(self::entry(&[MACHINE, MEMORY], &memory));
        for (ordinal, value) in machine.globals.iter().enumerate() {
            let ty = VALUES[self::ordinal(value.ty())];
            let name = ordinal.to_string();
            let global = [GLOBAL_KIND, ty, MUTABLE];
            imports.push(self::entry(&[MACHINE, &name], &global));
        }
        let functions = machine.records.iter();
        let functions = functions.map(|&(ty, _)| self::number(ty.to_u64()));
        let table = [vec![FUNCREF, 0], self::number(records)].concat();
        let exports = (0..records).map(|record| {
            let kind = [vec![FUNCTION_KIND], self::number(first + record)];
            self::entry(&[&record.to_string()], &kind.concat())
        });
        let mut element = vec![0, CONSTS[0], 0, END];
        (first..first + records)
            .collect::<Vec<_>>()
            .write(&mut element);
        let codes = machine.records.iter().map(|(_, body)| {
            let mut code = Vec::new();
            body.as_deref().unwrap_or(&STUB).to_vec().write(&mut code);
            code
        });
        let sections = [
            types.collect(),
            imports,
            functions.collect(),
            vec![table],
            exports.collect(),
            vec![element],
            codes.collect(),
        ];
        for (id, entries) in SECTIONS.into_iter().zip(sections) {
            let mut content = self::number(entries.len().to_u64());
            content.extend(entries.concat());
            module.push(id);
            content.write(&mut module);
        }
        module
    }
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for WasmMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// The guest state in the engine: linear memory, the globals and the run of
/// each record the machine closes.
impl Environment for WasmMachine {
    fn memory(&mut self) -> &mut [u8] {
        match &mut self.state {
            Some(state) => state.memory.data_mut(&mut state.store),
            None => &mut [],
        }
    }

    fn grow(&mut self, pages: u64) -> Option<u64> {
        let state = self.state.as_mut()?;
        state.memory.grow(&mut state.store, pages).ok()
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
        let module = Vec::<u8>::from(&*self);
        let laid = self.records.get(record.to_usize());
        let ty = laid.and_then(|(ty, body)| body.as_ref().map(|_| *ty));
        let (Some(ty), Some(state)) = (ty, &mut self.state) else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let invalid = |stop: ::wasmtime::Error| {
            error!(InvalidData, "the module stops at {stop}")
        };
        let held = state.instance.take().filter(|(bytes, _)| *bytes == module);
        let (module, instance) = match held {
            Some(held) => held,
            None => {
                let engine = state.store.engine().clone();
                let compiled =
                    Module::new(&engine, &module).map_err(invalid)?;
                let mut linker = Linker::new(&engine);
                let store = &state.store;
                linker
                    .define(store, MACHINE, MEMORY, state.memory)
                    .map_err(invalid)?;
                for (ordinal, &global) in state.globals.iter().enumerate() {
                    let name = ordinal.to_string();
                    linker
                        .define(store, MACHINE, &name, global)
                        .map_err(invalid)?;
                }
                linker
                    .define_unknown_imports_as_traps(&compiled)
                    .map_err(invalid)?;
                let instance = linker
                    .instantiate(&mut state.store, &compiled)
                    .map_err(invalid)?;
                (module, instance)
            }
        };
        let name = record.to_string();
        let function = instance.get_func(&mut state.store, &name);
        state.instance = Some((module, instance));
        let Some(function) = function else {
            bail!(InvalidData, "the module exports zero records named {name}")
        };
        for (global, &value) in state.globals.iter().zip(&self.globals) {
            let value = self::val(value.ty(), self::bits(value));
            global.set(&mut state.store, value).map_err(invalid)?;
        }
        let (parameters, answers) = &self.types[ty];
        let passed = arguments.iter().map(|&each| self::bits(each));
        let passed = parameters.iter().zip(passed.chain(repeat(0)));
        let passed: Vec<_> =
            passed.map(|(&ty, bits)| self::val(ty, bits)).collect();
        let mut values = vec![Val::I32(0); answers.len()];
        let run = function.call(&mut state.store, &passed, &mut values);
        for (value, global) in self.globals.iter_mut().zip(&state.globals) {
            *value = self::value(value.ty(), &global.get(&mut state.store));
        }
        match run {
            Ok(()) => {}
            Err(stop) if stop.is::<Trap>() => {
                bail!(Interrupted, "record {record} traps at {stop}")
            }
            Err(stop) => {
                bail!(
                    Unsupported,
                    "record {record} reaches past the machine at {stop}"
                )
            }
        }
        let answered = results.iter_mut().zip(&values).zip(answers);
        for ((result, value), &ty) in answered {
            *result = self::value(ty, value);
        }
        Ok(())
    }
}

/// The WebAssembly target, which spells the families of `SPELLS`,
/// accelerates the bulk memory family, the matrix set and the functions of
/// the vector set over the lanes of their vectors, and demands zero
/// attributes.
impl Machine for WasmMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: ACCELERATES,
            demands: Attributes::empty(),
            architecture: Architecture::Wasm,
            extensions: EXTENSIONS,
        }
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        emit::accelerated(extension).is_some()
            || emit::lanewise(extension).is_some()
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        if self.state.is_none() {
            self.lay(program)?;
        }
        let ordinal = record.to_usize();
        let source = program.records.get(ordinal);
        let Some(source) = source.filter(|_| ordinal < self.records.len())
        else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        let above = source.parameters.above().max(source.body.above());
        let Ok(fresh) = u32::try_from(above) else {
            bail!(InvalidInput, "the names of record {record} pass u32::MAX")
        };
        self.text = Text {
            parameters: source.parameters.len(),
            results: source.results.clone(),
            registers: fresh,
            labels: fresh,
            ..Text::default()
        };
        for &parameter in &source.parameters {
            let ty = VALUES[self::ordinal(parameter.ty)];
            let local = self.text.locals.len().to_u64();
            self.text.locals.push(ty);
            self.text.slots.insert((parameter.index, ty), local);
        }
        // the dispatch local, which holds the segment a transfer enters
        self.text.locals.push(VALUES[0]);
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        // past the end of its body the record answers zeros
        for ty in take(&mut self.text.results) {
            self.literal(ty, 0);
        }
        self.put(&[RETURN]);
        let body = take(&mut self.text).finish(record)?;
        let bytes = body.len();
        self.records[record.to_usize()].1 = Some(body);
        Ok(bytes)
    }
}

impl WasmMachine {
    /// Lays the guest state of `program` in a fresh store, linear memory with
    /// its data and the globals, and the function types of its records and
    /// imports.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let bodies = program.records.iter().flat_map(|each| &each.body);
        let wide = bodies
            .filter_map(self::address)
            .any(|each| each.ty == Type::I64);
        let pages = program.pages;
        let limits = if wide {
            Some(MemoryType::new64(pages, None))
        } else {
            u32::try_from(pages).ok().map(|n| MemoryType::new(n, None))
        };
        let mut store = Store::new(&Engine::default(), ());
        let memory = limits.and_then(|ty| Memory::new(&mut store, ty).ok());
        let Some(memory) = memory else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the engine")
        };
        let linear = memory.data_mut(&mut store);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| linear.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        let mut globals = Vec::with_capacity(program.globals.len());
        for &value in &program.globals {
            let ty = GlobalType::new(self::kind(value.ty()), Mutability::Var);
            let initial = self::val(value.ty(), self::bits(value));
            let global = Global::new(&mut store, ty, initial);
            globals.push(global.map_err(|stop| error!(OutOfMemory, "{stop}"))?);
        }
        self.types = vec![(Vec::new(), Vec::new())];
        let imports: Vec<_> = program
            .imports
            .iter()
            .map(|each| {
                let ty = (each.parameters.clone(), each.results.clone());
                (each.name.clone(), self.signature(ty))
            })
            .collect();
        let records: Vec<_> = program
            .records
            .iter()
            .map(|each| {
                let parameters = each.parameters.iter().map(|p| p.ty);
                let ty = (parameters.collect(), each.results.clone());
                (self.signature(ty), None)
            })
            .collect();
        (self.imports, self.records) = (imports, records);
        (self.wide, self.globals) = (wide, program.globals.clone());
        self.state = Some(State {
            store,
            memory,
            globals,
            instance: None,
        });
        Ok(())
    }

    /// Answers the index of the function type `ty`, which the module holds
    /// from then on.
    fn signature(&mut self, ty: (Vec<Type>, Vec<Type>)) -> usize {
        let held = self.types.iter().position(|each| *each == ty);
        held.unwrap_or_else(|| {
            self.types.push(ty);
            self.types.len() - 1
        })
    }
}

/// The guest state in the engine: the store, linear memory, the globals, and
/// the module the store instantiates with its instance.
#[derive(Debug)]
struct State {
    /// The store of the guest.
    store: Store<()>,
    /// Linear memory.
    memory: Memory,
    /// The globals, by ordinal.
    globals: Vec<Global>,
    /// The bytes of the module and its instance.
    instance: Option<(Vec<u8>, Instance)>,
}

/// The text of one record: its locals, its code and the landings its
/// transfers wait for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Text {
    /// The count of the parameters, whose locals open the locals.
    parameters: usize,
    /// The types of the values the record returns.
    results: Vec<Type>,
    /// The value type of each local, by index.
    locals: Vec<u8>,
    /// The local of each register, by number and value type.
    slots: BTreeMap<(u32, u8), u64>,
    /// The code of the body.
    code: Vec<u8>,
    /// The segment each label opens.
    landings: BTreeMap<u32, u32>,
    /// The segment the code writes.
    segment: u32,
    /// The blocks the code opens inside the segment.
    depth: u32,
    /// Each branch waiting for its depth: the place of its padded number, the
    /// segment and the depth of the branch, and its label, or `None` for the
    /// dispatch loop.
    waiting: Vec<(usize, u32, u32, Option<Label>)>,
    /// The number of the next fresh register.
    registers: u32,
    /// The number of the next fresh label.
    labels: u32,
}

/// A piece of PolyASM IR, which names registers and labels.
trait Names {
    /// Answers the number above every register and every label this piece
    /// names.
    fn above(&self) -> u64;
}

impl Names for Access {
    fn above(&self) -> u64 {
        self.address.above()
    }
}
impl Names for Label {
    fn above(&self) -> u64 {
        u64::from(self.0) + 1
    }
}

impl Names for Register {
    fn above(&self) -> u64 {
        u64::from(self.index) + 1
    }
}

impl<T: Names> Names for [T] {
    fn above(&self) -> u64 {
        self.iter().map(T::above).max().unwrap_or(0)
    }
}

names! {
    Label(label), Jump(label), Branch { condition, to },
    Switch { index, targets, default }, Call { arguments, results },
    CallIndirect { callee, arguments, results }, Host { arguments, results },
    Return(values), Trap, Const { to }, Move { to, from },
    Select { to, condition, then, otherwise }, Unary { to, from },
    Binary { to, a, b }, Compare { to, a, b }, Convert { to, from },
    Load { to, access }, Store { from, access }, Atomic { to, access, value },
    Exchange { to, access, expected, replacement },
    Notify { to, access, count }, Wait { to, access, expected, timeout },
    Fence, GlobalGet { to }, GlobalSet { from }, MemorySize { to },
    MemoryGrow { to, pages }, MemoryCopy { to, from, length },
    MemoryFill { to, value, length }, MemoryInit { to, from, length },
    DataDrop {}, TableGet { to, index }, TableSet { index, from },
    TableSize { to }, TableGrow { to, value, count },
    TableFill { to, value, count }, TableCopy { to, from, count },
    TableInit { to, from, count }, ElemDrop {},
}

/// Writes the names of every instruction from one row per variant: the
/// variant and each of its fields that names registers or labels.
macro names($(
    $variant:ident $(($item:ident))? $({ $($field:ident),* })?
),* $(,)?) {
    impl Names for Instruction {
        fn above(&self) -> u64 {
            match self {
                $(Self::$variant $(($item))? $({ $($field,)* .. })? => {
                    0_u64 $(.max($item.above()))? $($(.max($field.above()))*)?
                })*
            }
        }
    }
}

/// Answers the register of `instruction` that holds an address of linear
/// memory or a count of its pages, whose type sets the width of addresses.
fn address(instruction: &Instruction) -> Option<Register> {
    match *instruction {
        Instruction::Load { access, .. }
        | Instruction::Store { access, .. }
        | Instruction::Atomic { access, .. }
        | Instruction::Exchange { access, .. }
        | Instruction::Notify { access, .. }
        | Instruction::Wait { access, .. } => Some(access.address),
        Instruction::MemorySize { to }
        | Instruction::MemoryGrow { to, .. }
        | Instruction::MemoryCopy { to, .. }
        | Instruction::MemoryFill { to, .. }
        | Instruction::MemoryInit { to, .. } => Some(to),
        _ => None,
    }
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the entry of an import or an export: its `names`, then its
/// `description`.
fn entry(names: &[&str], description: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    for name in names {
        name.as_bytes().to_vec().write(&mut entry);
    }
    entry.extend_from_slice(description);
    entry
}

/// Answers the value type of the engine for `ty`.
fn kind(ty: Type) -> ValType {
    match ty {
        Type::I32 => ValType::I32,
        Type::I64 => ValType::I64,
        Type::F32 => ValType::F32,
        Type::F64 => ValType::F64,
    }
}

/// Answers `value` as an unsigned number.
fn number(value: u64) -> Vec<u8> {
    let mut number = Vec::new();
    value.write(&mut number);
    number
}

/// Answers the index of `ty` among `I32`, `I64`, `F32` and `F64`, the order
/// of every table by type.
pub(crate) const fn ordinal(ty: Type) -> usize {
    match ty {
        Type::I32 => 0,
        Type::I64 => 1,
        Type::F32 => 2,
        Type::F64 => 3,
    }
}

/// Answers the value of the engine of `ty` the low bits of `bits` hold.
fn val(ty: Type, bits: u64) -> Val {
    match ty {
        Type::I32 => Val::I32(bits.low_half().cast_signed()),
        Type::I64 => Val::I64(bits.cast_signed()),
        Type::F32 => Val::F32(bits.low_half()),
        Type::F64 => Val::F64(bits),
    }
}

/// Answers the value of `ty` that `val` holds.
fn value(ty: Type, val: &Val) -> Value {
    match ty {
        Type::I32 => Value::I32(val.i32().unwrap_or(0).cast_unsigned()),
        Type::I64 => Value::I64(val.i64().unwrap_or(0).cast_unsigned()),
        Type::F32 => Value::F32(val.f32().map_or(0, f32::to_bits)),
        Type::F64 => Value::F64(val.f64().map_or(0, f64::to_bits)),
    }
}
