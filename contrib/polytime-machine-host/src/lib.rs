//! The host Machine, whose target is the x86-64 processor running the
//! process.
//!
//! The machine writes each record as one native function over a frame of
//! eight-byte slots, one slot per virtual register, and maps the function
//! executable at the close of the record. Every base instruction becomes
//! x86-64 instructions over the slots, a call enters the code of its record
//! through the code table, and every run enters on a stack the machine maps,
//! whose frames trap past the budget of that stack. Block
//! moves for `MemoryCopy` and `MemoryFill`, the globals, the growth of linear
//! memory and imports reach the engines of the machine through one entry. The
//! record of an extension function of the math, matrix, cipher and vector sets
//! enters its engine through a second entry, which runs the function of its
//! set as the host processor spells it. The machine holds the guest
//! state, linear memory at one address for its whole life and the globals
//! of the program it lays, and `Environment::enter` runs the code of a
//! record on that state.

#![feature(macro_metavar_expr_concat)]
#![no_std]

extern crate alloc;

mod consts;
mod emit;
mod engine;
mod extension;
mod text;

use ::alloc::{boxed::Box, vec, vec::Vec};
use ::core::{
    fmt,
    iter::repeat_with,
    mem::{take, transmute},
    ptr,
};
use ::libc::{
    MAP_ANONYMOUS, MAP_FAILED, MAP_NORESERVE, MAP_PRIVATE, PROT_EXEC,
    PROT_READ, PROT_WRITE, c_void,
};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Architecture, Attributes, Extension, Instruction, Program, Type, Value,
    },
    machine::{Capabilities, Environment, Machine},
};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    consts::{
        ABSENT, ABSENT_CODE, ACCELERATES, ENTER, EXTENSIONS, RESERVE, ROOM,
        SPELLS, STACK, TRAP,
    },
    extension::{Engine, Function},
    text::Text,
};

/// The answer of the consumer to an import: linear memory, the ordinal of the
/// import, its arguments and its results.
type Answer = dyn FnMut(&mut [u8], u32, &[Value], &mut [Value]) -> Result<()>
    + Send
    + Sync;

/// The Machine of the host processor; `HostMachine::try_from(&program)` lays
/// the guest state of `program` ahead of every record, and
/// `HostMachine::try_from((&program, host))` hands every import to `host`, the
/// answer of the consumer over linear memory.
#[derive(Debug, Default)]
pub struct HostMachine {
    /// The guest state the native code runs on.
    state: State,
    /// The code and the result types of each record the machine closes.
    laid: Vec<Option<Laid>>,
    /// The code of every record outside the machine.
    absent: Option<Code>,
    /// The stack every run enters on and the code of `ENTER`.
    stack: Option<(Code, Code)>,
    /// The ordinal of the open record.
    open: Option<usize>,
    /// The text of the open record.
    text: Text,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for HostMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// Lays the guest state of `program` and hands every import to `host`, which
/// takes linear memory, the ordinal of the import, its arguments and its
/// results.
impl<H> TryFrom<(&Program, H)> for HostMachine
where
    H: FnMut(&mut [u8], u32, &[Value], &mut [Value]) -> Result<()>,
    H: Send + Sync + 'static,
{
    type Error = Error;

    fn try_from((program, host): (&Program, H)) -> Result<Self> {
        let mut machine = Self::try_from(program)?;
        machine.state.host = Some(Host(Box::new(host)));
        Ok(machine)
    }
}

/// The guest state of the host: linear memory, the globals and the code of
/// the records the machine closes.
impl Environment for HostMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.state.linear
    }

    fn grow(&mut self, pages: u64) -> Option<u64> {
        let before = engine::grow(&mut self.state.linear, pages);
        self.state.refresh();
        before
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.state.globals
    }

    fn host(
        &mut self,
        import: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let State { linear, host, .. } = &mut self.state;
        engine::host(host, linear, import, arguments, results)
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let laid = self.laid.get(record.to_usize()).and_then(Option::as_ref);
        let (Some(laid), Some((stack, enter))) = (laid, &self.stack) else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let state = &mut self.state;
        let count = arguments.len().max(results.len());
        if state.passed.len() < count {
            state.passed.resize(count, 0);
        }
        state.passed.fill(0);
        for (word, &value) in state.passed.iter_mut().zip(arguments) {
            *word = engine::bits(value);
        }
        state.limit = stack.at + ROOM;
        state.refresh();
        let code = ptr::with_exposed_provenance::<()>(enter.at);
        // SAFETY: the mapping holds `ENTER`, which calls the code the machine
        // wrote for the record on the stack whose top it takes: a function of
        // the C calling convention over the state, which spans the slots of
        // every frame, the code table and the passed words the code reaches.
        let run: extern "C" fn(*mut State, usize, usize) -> u32 =
            unsafe { transmute(code) };
        let status = run(state, laid.code.at, stack.at + stack.length);
        if let Some(stop) = state.stop.take() {
            return Err(stop);
        }
        match status {
            TRAP => bail!(Interrupted, "record {record} traps"),
            ABSENT => {
                bail!(Unsupported, "record {record} calls off this machine")
            }
            _ => {}
        }
        let answers = results.iter_mut().zip(&state.passed).zip(&laid.results);
        for ((answer, &word), &ty) in answers {
            *answer = engine::value(ty, word);
        }
        Ok(())
    }
}

/// The x86-64 target of the host, which spells the families of `SPELLS` and
/// accelerates the memory family and the math, matrix, cipher and vector
/// sets.
impl Machine for HostMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: ACCELERATES,
            demands: Attributes::empty(),
            architecture: Architecture::Host,
            extensions: EXTENSIONS,
        }
    }

    fn accelerates(&self, extension: &Extension) -> bool {
        Function::of(extension).is_some()
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        if SPELLS.is_empty() {
            bail!(Unsupported, "the host machine writes x86-64 code alone")
        }
        if self.absent.is_none() {
            self.lay(program)?;
        }
        let ordinal = record.to_usize();
        let source = program.records.get(ordinal);
        let Some(source) = source.filter(|_| ordinal < self.laid.len()) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        self.text = Text::default();
        self.open = Some(ordinal);
        for &each in &source.parameters {
            self.text.raise(each);
        }
        for instruction in &source.body {
            let (registers, labels) = emit::names(instruction);
            registers.into_iter().for_each(|each| self.text.raise(each));
            labels.into_iter().for_each(|each| self.text.name(each));
        }
        self.text.results.clone_from(&source.results);
        self.text.prologue();
        self.take(&source.parameters)
    }

    fn close(&mut self) -> Result<usize> {
        let Some(ordinal) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        let mut text = take(&mut self.text);
        text.finish()?;
        let code = self::map(&text.bytes)?;
        self.state.table[ordinal] = code.at;
        self.state.services[ordinal] = text.services;
        self.state.engines[ordinal] = text.engine;
        self.laid[ordinal] = Some(Laid {
            code,
            results: text.results,
        });
        Ok(text.bytes.len())
    }
}

impl HostMachine {
    /// Lays linear memory, its data, the globals and the code table of
    /// `program`, each record outside the machine until it closes.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut linear = Vec::new();
        let reserved =
            |&n: &usize| linear.try_reserve_exact(n.max(RESERVE)).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        linear.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| linear.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        let absent = self::map(&ABSENT_CODE)?;
        let count = program.records.len();
        self.state = State {
            linear,
            globals: program.globals.clone(),
            table: vec![absent.at; count],
            services: vec![Vec::new(); count],
            engines: vec![None; count],
            ..State::default()
        };
        self.state.refresh();
        self.laid = repeat_with(|| None).take(count).collect();
        self.absent = Some(absent);
        self.stack = Some((self::fresh(STACK)?, self::map(&ENTER)?));
        Ok(())
    }
}

/// The guest state of the machine. The native code reads the leading words
/// at the offsets `consts` names.
#[repr(C)]
#[derive(Debug, Default)]
struct State {
    /// The address of linear memory.
    memory: usize,
    /// The bytes linear memory spans.
    bytes: u64,
    /// The address of the words a call passes and a return answers.
    words: usize,
    /// The address of the code of each record, by ordinal.
    entries: usize,
    /// The count of records the code table spans.
    records: u64,
    /// The lowest stack address a frame of the run reaches.
    limit: usize,
    /// The engine entry.
    serve: Option<extern "C" fn(*mut State, *mut u64, u32, u32) -> u32>,
    /// The entry of the engines of extension functions.
    extend: Option<extern "C" fn(*mut State, *mut u64, u32) -> u32>,
    /// Linear memory, which grows inside the capacity `lay` reserves once.
    linear: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
    /// The words a call passes and a return answers.
    passed: Vec<u64>,
    /// The address of the code of each record, by ordinal.
    table: Vec<usize>,
    /// The instructions each record serves through the engines, by ticket.
    services: Vec<Vec<Instruction>>,
    /// The engine of each record of an extension function, by ordinal.
    engines: Vec<Option<Engine>>,
    /// The stop of the engine that stopped the run.
    stop: Option<Error>,
    /// The answer of the consumer to every import.
    host: Option<Host>,
}

impl State {
    /// Writes the addresses and the counts the native code reads.
    fn refresh(&mut self) {
        self.memory = self.linear.as_mut_ptr().expose_provenance();
        self.bytes = self.linear.len().to_u64();
        self.words = self.passed.as_mut_ptr().expose_provenance();
        self.entries = self.table.as_ptr().expose_provenance();
        self.records = self.table.len().to_u64();
        self.serve = Some(engine::service);
        self.extend = Some(engine::extend);
    }
}

/// The answer of the consumer to every import.
struct Host(Box<Answer>);

/// Names the answer, a closure of the consumer.
impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host").finish_non_exhaustive()
    }
}

/// The code of one closed record and the types of the values it returns.
#[derive(Debug)]
struct Laid {
    /// The code.
    code: Code,
    /// The types of the values the record returns.
    results: Vec<Type>,
}

/// One mapping of code or of the stack of the runs.
#[derive(Debug)]
struct Code {
    /// The address of the mapping.
    at: usize,
    /// The bytes the mapping spans.
    length: usize,
}

/// Unmaps the mapping, which every run leaves before the drop.
impl Drop for Code {
    fn drop(&mut self) {
        let at = ptr::with_exposed_provenance_mut(self.at);
        // SAFETY: the address and the length name this mapping.
        unsafe { ::libc::munmap(at, self.length) };
    }
}

/// Maps `length` fresh writable bytes, each page taken at its first touch,
/// and answers the mapping.
fn fresh(length: usize) -> Result<Code> {
    let (protection, flags) = (
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
    );
    // SAFETY: an anonymous private mapping takes fresh pages of the process.
    let at = unsafe {
        ::libc::mmap(ptr::null_mut(), length, protection, flags, -1, 0)
    };
    if at == MAP_FAILED {
        bail!(OutOfMemory, "the host maps zero pages for {length} bytes")
    }
    Ok(Code {
        at: at.expose_provenance(),
        length,
    })
}

/// Maps `text` executable and answers the mapping.
fn map(text: &[u8]) -> Result<Code> {
    let code = self::fresh(text.len().max(1))?;
    let at = ptr::with_exposed_provenance_mut::<c_void>(code.at);
    let length = code.length;
    // SAFETY: the mapping spans `length` writable bytes, the text among them.
    unsafe { ptr::copy_nonoverlapping(text.as_ptr(), at.cast(), text.len()) };
    // SAFETY: the mapping spans `length` bytes.
    if unsafe { ::libc::mprotect(at, length, PROT_READ | PROT_EXEC) } != 0 {
        bail!(
            PermissionDenied,
            "the host keeps {length} code bytes writable"
        )
    }
    Ok(code)
}
