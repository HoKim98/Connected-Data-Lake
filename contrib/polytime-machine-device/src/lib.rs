//! The Device Machine, whose target is a device of the node a runner reaches:
//! the program that loads an artifact onto the device and launches it.
//!
//! The machine composes the Machine that writes the artifact and hands every
//! instruction and every extension function to it, so the emission, the bytes
//! of each record, the extension functions it accelerates and the
//! capabilities placement sees stay those of the composed machine.
//! `Environment::enter` takes the artifact of the composed machine and starts
//! the runner once with zero shells between: the runner reads the artifact on
//! its standard input and takes the ordinal of the record and the bits of each
//! argument in decimal after its own arguments. Its standard output stands as
//! the linear memory the machine lends the guest, and its exit code lands in
//! the first result. A runner stopping at a signal answers `Interrupted`, a
//! runner out of reach answers `NotFound`, and a record outside the closed
//! records answers `Unsupported`. `DeviceMachine::from((machine, runner))`
//! composes `machine` with the runner, its program first and then its own
//! arguments.

#![feature(decl_macro)]

use ::core::{fmt::Display, iter::once};
use ::std::{
    collections::BTreeSet,
    io::{self, Write},
    process::{Command, Output, Stdio},
    thread,
};

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Extension, Label, Program,
        Record, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::wasm_direct_core::error::{bail, error};

/// The Machine of a device a runner launches;
/// `DeviceMachine::from((machine, runner))` composes the machine that writes
/// the artifact with the runner.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceMachine<M> {
    /// The Machine that writes the artifact of every record.
    machine: M,
    /// The program that loads the artifact onto the device and launches it,
    /// then its own arguments.
    runner: Vec<String>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The ordinals of the records the machine closes.
    laid: BTreeSet<u32>,
    /// The standard output of the last run, the linear memory of the guest.
    memory: Vec<u8>,
}

/// Composes `machine`, which writes the artifact, with `runner`, the program
/// that launches it and then its own arguments.
impl<M> From<(M, Vec<String>)> for DeviceMachine<M> {
    fn from((machine, runner): (M, Vec<String>)) -> Self {
        Self {
            machine,
            runner,
            open: None,
            laid: BTreeSet::new(),
            memory: Vec::new(),
        }
    }
}

/// The guest state of the device: the linear memory the runner lends, and one
/// run of the runner for each entry.
impl<M> Environment for DeviceMachine<M>
where
    for<'a> Vec<u8>: TryFrom<&'a M, Error: Display>,
{
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        if !self.laid.contains(&record) {
            bail!(Unsupported, "record {record} lies outside this environment")
        }
        let Some((program, flags)) = self.runner.split_first() else {
            bail!(NotFound, "the machine names zero runners")
        };
        let artifact = Vec::<u8>::try_from(&self.machine);
        let artifact =
            artifact.map_err(|stop| error!(InvalidData, "{stop}"))?;
        let values = arguments.iter().map(self::bits);
        let values = once(u64::from(record)).chain(values);
        let values = values.map(|each| each.to_string());
        let mut command = Command::new(program);
        let output = match self::run(command.args(flags).args(values), artifact)
        {
            Ok(output) => output,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                bail!(NotFound, "{program} stays out of reach: {error}")
            }
            Err(error) => bail!(Unsupported, "{program} stops: {error}"),
        };
        let Some(code) = output.status.code() else {
            bail!(Interrupted, "{program} stops at {}", output.status)
        };
        self.memory = output.stdout;
        if let Some(first) = results.first_mut() {
            *first = Value::I32(code.cast_unsigned());
        }
        Ok(())
    }
}

/// The device target, which spells, accelerates and demands what the machine
/// writing its artifact does.
impl<M: Machine> Machine for DeviceMachine<M>
where
    for<'a> Vec<u8>: TryFrom<&'a M, Error: Display>,
{
    fn capabilities(&self) -> Capabilities {
        self.machine.capabilities()
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        self.machine.accelerates(extension)
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.machine.open(program, record)?;
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let bytes = self.machine.close()?;
        self.laid.extend(self.open.take());
        Ok(bytes)
    }
}

emits! {
    emit_label(label: Label), emit_jump(to: Label),
    emit_branch(condition, to: Label),
    emit_switch(index, targets: &[Label], default: Label),
    emit_call(record: u32, arguments: &[Register], results: &[Register]),
    emit_call_indirect(callee, arguments: &[Register], results: &[Register]),
    emit_host(import: u32, arguments: &[Register], results: &[Register]),
    emit_return(values: &[Register]), emit_trap(),
    emit_const(to, value: Value), emit_move(to, from),
    emit_select(to, condition, then, otherwise),
    emit_unary(op: Unary, to, from), emit_binary(op: Binary, to, a, b),
    emit_compare(op: Compare, to, a, b), emit_convert(op: Convert, to, from),
    emit_load(to, access: Access, signed: bool),
    emit_store(from, access: Access),
    emit_atomic(op: Atomic, to, access: Access, value),
    emit_exchange(to, access: Access, expected, replacement), emit_fence(),
    emit_global_get(to, global: u32), emit_global_set(global: u32, from),
    emit_memory_size(to), emit_memory_grow(to, pages),
    emit_memory_copy(to, from, length), emit_memory_fill(to, value, length),
    emit_notify(to, access: Access, count),
    emit_wait(to, access: Access, expected, timeout),
    emit_memory_init(segment: u32, to, from, length),
    emit_data_drop(segment: u32), emit_table_get(to, table: u32, index),
    emit_table_set(table: u32, index, from), emit_table_size(to, table: u32),
    emit_table_grow(to, table: u32, value, count),
    emit_table_fill(table: u32, to, value, count),
    emit_table_copy(table: u32, source: u32, to, from, count),
    emit_table_init(table: u32, segment: u32, to, from, count),
    emit_elem_drop(segment: u32),
    emit_extension(extension: &Extension, record: &Record),
}

/// Answers the bits of `value`.
fn bits(value: &Value) -> u64 {
    match *value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Starts `command` with `artifact` on its standard input and answers its
/// status and its standard output; a second thread writes the artifact while
/// this one reads.
fn run(command: &mut Command, artifact: Vec<u8>) -> io::Result<Output> {
    let command = command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.spawn()?;
    let input = child.stdin.take();
    thread::scope(|scope| {
        scope.spawn(move || input.map(|mut each| each.write_all(&artifact)));
        child.wait_with_output()
    })
}

/// Writes the Emitter of the machine from one row per method, each operand of
/// the register type where the row spells its name alone: every method hands
/// its operands to the same method of the composed Machine.
macro emits($($method:ident($($name:ident $(: $ty:ty)?),*)),* $(,)?) {
    /// Writes every instruction through the composed Machine, whose artifact
    /// the runner launches.
    impl<M: Emitter> Emitter for DeviceMachine<M> {
        fn register(&mut self, ty: Type) -> Register {
            self.machine.register(ty)
        }

        fn label(&mut self) -> Label {
            self.machine.label()
        }

        $(fn $method(&mut self, $($name: operand!($($ty)?)),*) -> Result<()> {
            self.machine.$method($($name),*)
        })*
    }
}

/// Answers the type of an operand: the type its row names, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}
