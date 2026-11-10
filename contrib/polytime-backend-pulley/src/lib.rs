//! The Pulley Backend, whose form writes PolyASM IR as Pulley bytecode and
//! steps that bytecode on the Pulley interpreter.
//!
//! One compilation is one run from the entry of the program, the entry
//! parameters at zero. The backend asks the placement for the machine of each
//! record with the attributes the guard establishes, puts every question of
//! each record to the guard, and writes each record as one Pulley function,
//! each bulk move of linear memory through the instructions of its default
//! body.
//! The run then steps the bytecode from the entry. A record steps on the
//! environment of the machine its placement picks, a record the placement
//! leaves to the stepping form steps on the environment of its caller, and an
//! entry so left steps on the unit environment of zero memory, globals and
//! imports. Each import, global, size and growth of linear memory reaches the
//! environment through a call into the host, and a trap of the guest stops the
//! run with `Interrupted`. The backend emits zero instructions of a machine.

#![no_std]

extern crate alloc;

mod consts;
mod write;

use ::alloc::{vec, vec::Vec};
use ::core::{
    cell::Cell,
    iter::once,
    ptr::{self, NonNull},
    slice,
};

use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    consts::PAGE,
    ir::{Families, Instruction, Register, Type, Value},
    machine::{Environment, Machine},
    plugin::Asked,
};
use ::pulley_interpreter::{
    XReg,
    interp::{DoneReason, Vm},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use self::{
    consts::{PLACE, STACK},
    write::Writer,
};

/// The Backend of the Pulley bytecode form.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PulleyBackend;

/// Writes the program as Pulley bytecode and steps the run from its entry on
/// the environments of its machines.
impl Backend for PulleyBackend {
    /// The values of the result types of the entry record, or `None` for a
    /// program of zero entries.
    type Artifact = Option<Vec<Value>>;

    fn name(&self) -> &str {
        "pulley"
    }

    fn compile(&self, compile: Compile<'_, '_>) -> Result<Self::Artifact> {
        let Compile {
            program,
            guard,
            placement,
            machines,
        } = compile;
        let Some(entry) = program.entry else {
            return Ok(None);
        };
        let Some(source) = program.records.get(entry.to_usize()) else {
            bail!(InvalidInput, "record {entry} lies outside the program")
        };
        let offers: Vec<_> =
            machines.iter().map(|each| each.capabilities()).collect();
        // The context of each machine, and of the unit environment past them:
        // the base and the bound of a linear memory.
        let contexts = vec![[Cell::new(0), Cell::new(0)]; machines.len() + 1];
        let address = |index: usize| {
            ptr::from_ref(&contexts[index]).expose_provenance().to_u64()
        };
        let mut places = Vec::with_capacity(program.records.len());
        for (record, _) in (0..).zip(&program.records) {
            let established = guard.establish(record);
            let place =
                placement.machine_for(program, record, established, &offers);
            if let Some(index) = place.filter(|&k| k >= machines.len()) {
                bail!(InvalidInput, "machine {index} lies outside the set")
            }
            places.push(place);
        }
        let addresses: Vec<_> =
            places.iter().map(|place| place.map(address)).collect();
        let mut writer = Writer::new(&program.records, &addresses);
        for (record, source) in (0..).zip(&program.records) {
            let questions = source.body.iter().flat_map(self::questions);
            if let Some(asked) = once(Asked::Record(record))
                .chain(questions)
                .find(|&asked| !guard.admit(asked))
            {
                bail!(PermissionDenied, "record {record} stops at {asked:?}")
            }
            writer.record(source)?;
            guard.settle(record)?;
        }
        let mut writer = writer.finish()?;
        let words = writer.words[entry.to_usize()];
        if words > STACK / size_of::<u64>() {
            bail!(InvalidInput, "record {entry} spans {words} words of stack")
        }
        let Ok(mut vm) = Vm::with_stack(STACK) else {
            bail!(OutOfMemory, "the interpreter holds zero bytes of stack")
        };
        let area = vm.state()[XReg::sp].get_ptr::<u64>().wrapping_sub(words);
        // SAFETY: the area spans `words` words below the top of the stack of
        // the interpreter, which spans `STACK` bytes.
        unsafe { area.write_bytes(0, words) };
        let place = places[entry.to_usize()].unwrap_or(machines.len());
        vm.state_mut()[XReg::sp].set_ptr(area);
        vm.state_mut()[PLACE].set_u64(address(place));
        let mut unit = ();
        self::refresh(&contexts, machines, &mut unit);
        let start = NonNull::from(writer.code.as_mut_slice()).cast::<u8>();
        let offset = writer.entries[entry.to_usize()];
        let mut pc = start.map_addr(|at| at.saturating_add(offset));
        // SAFETY: the run takes zero arguments, and the stack holds its area.
        unsafe { vm.call_start(&[]) };
        loop {
            // SAFETY: every transfer of the bytecode lands on an operation of
            // the bytecode, every access to a frame stays inside the stack of
            // the interpreter, and every access to linear memory stays inside
            // the bound of its context, which holds the memory of its
            // environment.
            match unsafe { vm.call_run(pc) } {
                DoneReason::ReturnToHost(()) => break,
                DoneReason::Trap { pc: at, .. } => {
                    let at = at.addr().get().wrapping_sub(start.addr().get());
                    bail!(Interrupted, "the guest traps at byte {at}")
                }
                DoneReason::CallIndirectHost { resume, .. } => {
                    let state = vm.state();
                    let ordinal = state[XReg::x0].get_u32().to_usize();
                    let Some(site) = writer.sites.get(ordinal) else {
                        bail!(InvalidData, "call {ordinal} lies past the calls")
                    };
                    let held = state[PLACE].get_u64();
                    let index = (0..machines.len())
                        .find(|&k| address(k) == held)
                        .unwrap_or(machines.len());
                    let environment =
                        self::environment(machines, &mut unit, index);
                    self::serve(environment, site, state[XReg::sp].get_ptr())?;
                    self::refresh(&contexts, machines, &mut unit);
                    pc = resume;
                }
            }
        }
        let answers = (0..).zip(&source.results);
        let answers =
            answers.map(|(j, &ty)| self::value(ty, self::word(area, j)));
        Ok(Some(answers.collect()))
    }
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(n) | Value::F32(n) => u64::from(n),
        Value::I64(n) | Value::F64(n) => n,
    }
}

/// Answers the environment of the machine of `index`, or the unit environment
/// past the machines.
fn environment<'e>(
    machines: &'e mut [&mut dyn Machine],
    unit: &'e mut (),
    index: usize,
) -> &'e mut dyn Environment {
    match machines.get_mut(index) {
        Some(machine) => &mut **machine,
        None => unit,
    }
}

/// Answers the low 32 bits of `number`.
fn low(number: u64) -> u32 {
    u32::try_from(number & u64::from(u32::MAX)).unwrap_or(0)
}

/// Answers the registers a call into the host reads and the registers it
/// writes.
fn operands(site: &Instruction) -> (&[Register], &[Register]) {
    match site {
        Instruction::Host {
            arguments, results, ..
        } => (arguments, results),
        Instruction::GlobalGet { to, .. } | Instruction::MemorySize { to } => {
            (&[], slice::from_ref(to))
        }
        Instruction::GlobalSet { from, .. } => (slice::from_ref(from), &[]),
        Instruction::MemoryGrow { to, pages } => {
            (slice::from_ref(pages), slice::from_ref(to))
        }
        _ => (&[], &[]),
    }
}

/// Writes `bits` into word `j` of the area at `area`.
fn put(area: *mut u64, j: usize, bits: u64) {
    // SAFETY: the area spans every word of the call through it, inside the
    // stack of the interpreter.
    unsafe { area.wrapping_add(j).write_unaligned(bits.to_le()) };
}

/// Answers every question one instruction puts to the guard.
fn questions(instruction: &Instruction) -> impl Iterator<Item = Asked<'_>> {
    let (read, write) = match *instruction {
        Instruction::Load { ref access, .. } => (Some(access), None),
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

/// Writes the base and the bound of the linear memory of each environment
/// into its context.
fn refresh(
    contexts: &[[Cell<u64>; 2]],
    machines: &mut [&mut dyn Machine],
    unit: &mut (),
) {
    for (index, [base, bound]) in contexts.iter().enumerate() {
        let memory = self::environment(machines, unit, index).memory();
        base.set(memory.as_mut_ptr().expose_provenance().to_u64().to_le());
        bound.set(memory.len().to_u64().to_le());
    }
}

/// Serves the call into the host `site` on `environment`, its arguments and
/// its answers in the words of the area at `area`.
fn serve(
    environment: &mut dyn Environment,
    site: &Instruction,
    area: *mut u64,
) -> Result<()> {
    let (arguments, results) = self::operands(site);
    let given = (0..).zip(arguments);
    let given: Vec<_> = given
        .map(|(j, each)| self::value(each.ty, self::word(area, j)))
        .collect();
    let mut held: Vec<_> =
        results.iter().map(|each| self::value(each.ty, 0)).collect();
    match *site {
        Instruction::Host { import, .. } => {
            environment.host(import, &given, &mut held)?;
        }
        Instruction::GlobalGet { global, .. } => {
            let globals = environment.globals();
            let Some(&value) = globals.get(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            held[0] = value;
        }
        Instruction::GlobalSet { global, .. } => {
            let globals = environment.globals();
            let Some(value) = globals.get_mut(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            *value = given[0];
        }
        Instruction::MemorySize { to } => {
            let pages = environment.memory().len().to_u64() / PAGE;
            held[0] = self::value(to.ty, pages);
        }
        Instruction::MemoryGrow { to, .. } => {
            let grown = environment.grow(self::bits(given[0]));
            held[0] = self::value(to.ty, grown.unwrap_or(u64::MAX));
        }
        _ => {}
    }
    for (j, &value) in (0..).zip(&held) {
        self::put(area, j, self::bits(value));
    }
    Ok(())
}

/// Answers the value of `ty` the bits hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(self::low(bits)),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(self::low(bits)),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers word `j` of the area at `area`.
fn word(area: *mut u64, j: usize) -> u64 {
    // SAFETY: the area spans every word of the call through it, inside the
    // stack of the interpreter, and the prologue of the caller writes each
    // word ahead of any read.
    u64::from_le(unsafe { area.wrapping_add(j).read_unaligned() })
}
