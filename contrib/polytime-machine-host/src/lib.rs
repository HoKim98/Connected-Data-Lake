//! The host Machine, whose target is the x86-64 processor running the
//! process.
//!
//! The machine writes each record as one native function and maps the
//! function executable at the close of the record. The layout of the record
//! gives each virtual register a general register, a register `xmm` or an
//! eight-byte slot of the frame from its live range, slots taken again past
//! their ranges, and the frame starts at zero in the registers alone that
//! live at the entry. Every base instruction becomes x86-64 instructions over
//! those places, a call enters the code of its record through the code
//! table, and every run enters on a stack the machine maps, whose frames trap
//! past the budget of that stack. `MemoryCopy` and `MemoryFill` call their
//! engine entries, the growth of linear memory and imports reach the engines
//! of the machine through one entry, and the globals stand in bits the native
//! code reads and writes during each run. The record of an extension function
//! of the math, matrix, cipher, vector and memory sets enters its engine
//! through a second entry, which runs the function of its set as the host
//! processor spells it. The machine holds the guest state, linear memory at one
//! address for its whole life and the globals of the program it lays, and
//! `Environment::enter` runs the code of a record on that state.
//!
//! `Machine::load` takes the object of native code a frontend compiles for
//! the processor running the process: the machine lays its sections in one
//! mapping, links its relocations, and enters each record through the
//! function of the object from then on, over linear memory, right below which
//! the machine keeps the [`Native`] words at the head of the state. A trap of
//! native code raises an exception, which the unwind tables of the objects
//! carry out to the entry of the run.

#![expect(internal_features, reason = "the entry of a run catches its trap")]
#![feature(
    asm_unwind,
    core_intrinsics,
    macro_metavar_expr_concat,
    sync_unsafe_cell,
    thread_local
)]
#![no_std]

extern crate alloc;

mod consts;
mod emit;
mod engine;
mod extension;
mod layout;
mod memory;
mod object;
mod text;

use ::alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use ::core::{
    fmt,
    intrinsics::catch_unwind,
    iter::repeat_with,
    mem::{take, transmute},
    ptr,
};

use ::libc::c_void;
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Architecture, Attributes, Extension, Import, Instruction, Program,
        Record, Type, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine, Native},
};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, U64Primitive},
};

use self::{
    consts::{
        ABSENT, ABSENT_CODE, ACCELERATES, EXTENSIONS, MAP_ANONYMOUS,
        MAP_FAILED, MAP_NORESERVE, MAP_PRIVATE, PROT_EXEC, PROT_NONE,
        PROT_READ, PROT_WRITE, ROOM, SPELLS, STACK, TRAP,
    },
    extension::{Engine, Function},
    layout::Layout,
    memory::Linear,
    text::Text,
};

/// The engine entry of a bulk move of linear memory over the state, its
/// target, its value or source, and its length.
type Bulk = extern "C" fn(*mut State, u64, u64, u64) -> u32;

/// The answer of the consumer to an import: linear memory, the ordinal of the
/// import, its arguments and its results.
type Answer = dyn FnMut(&mut [u8], u32, &[Value], &mut [Value]) -> Result<()>
    + Send
    + Sync;

/// The Machine of the host processor; `HostMachine::try_from(&program)` lays
/// the guest state of `program` ahead of every record,
/// `HostMachine::try_from((&program, host))` hands every import to `host`, the
/// answer of the consumer over linear memory, and
/// `HostMachine::try_from((&program, host, &machine))` runs the native code
/// `machine` holds over a guest state of its own.
#[derive(Debug, Default)]
pub struct HostMachine {
    /// The guest state the native code runs on.
    state: State,
    /// The code of each record the machine closes.
    laid: Vec<Option<Code>>,
    /// The code each run of a record enters, by ordinal.
    doors: Vec<Door>,
    /// The code of every record outside the machine.
    absent: Option<Code>,
    /// The stack every run enters on.
    stack: Option<Code>,
    /// The native code a frontend compiles, which the machine loads.
    native: Option<Arc<Loaded>>,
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

/// Lays a fresh guest state of `program` over the native code `machine`
/// holds, which every instance shares, and hands every import to `host`.
impl<H> TryFrom<(&Program, H, &HostMachine)> for HostMachine
where
    H: FnMut(&mut [u8], u32, &[Value], &mut [Value]) -> Result<()>,
    H: Send + Sync + 'static,
{
    type Error = Error;

    fn try_from(
        (program, host, machine): (&Program, H, &HostMachine),
    ) -> Result<Self> {
        let mut fresh = Self::try_from((program, host))?;
        fresh.native.clone_from(&machine.native);
        fresh.open_doors(program);
        Ok(fresh)
    }
}

/// The guest state of the host: linear memory, the globals and the code of
/// the records the machine closes.
impl Environment for HostMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.state.linear
    }

    fn grow(&mut self, pages: u64) -> Option<u64> {
        let before = self.state.linear.grow(pages);
        self.state.refresh();
        before
    }

    fn globals(&mut self) -> &mut [Value] {
        let state = &mut self.state;
        let bits = state.linear.bits(state.globals.len());
        for (value, &cell) in state.globals.iter_mut().zip(&*bits) {
            *value = engine::value(value.ty(), cell);
        }
        state.handed = true;
        &mut state.globals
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

    /// Enters the function `r<k>` of native code straight over the word of
    /// its one integer argument, which answers the word of its one integer
    /// result, and every other record through the passed words.
    #[inline(always)]
    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let door = self.doors.get(record.to_usize());
        let Some(door) = door.filter(|it| it.direct != 0) else {
            return self.through(record, arguments, results);
        };
        let state = &mut self.state;
        if state.handed {
            state.take();
        }
        let word = arguments.first().map_or(0, |&value| engine::bits(value));
        let (entry, mask) = (door.direct, door.mask);
        let answer = memory::within(state, || self::call(state, entry, word));
        let Some(answer) = answer else {
            return state.stopped(record, TRAP);
        };
        if let Some(result) = results.first_mut() {
            *result = match mask == u64::MAX {
                true => Value::I64(answer),
                false => Value::I32(engine::low(answer)),
            };
        }
        Ok(())
    }

    /// Enters the function `r<k>` of native code straight over `word`, which
    /// answers the word of the one result, and every other record through
    /// the passed words.
    #[inline(always)]
    fn enter_word(&mut self, record: u32, word: u64) -> Result<u64> {
        let door = self.doors.get(record.to_usize());
        let door = door.filter(|it| it.direct != 0 && !self.state.handed);
        let Some(&Door { direct, mask, .. }) = door else {
            return self.word(record, word, false);
        };
        let state = &mut self.state;
        let at = memory::within(state, || self::call(state, direct, word));
        at.map_or_else(|| self.word(record, word, true), |it| Ok(it & mask))
    }
}

/// The x86-64 target of the host, which spells the families of `SPELLS` and
/// accelerates the memory family and the math, matrix, cipher, vector and
/// memory sets.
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

    /// Answers the bytes of the mapping of linear memory, every byte of it
    /// past the end of linear memory open to zero accesses, whose faults in
    /// native code trap the run.
    fn guards(&self) -> u64 {
        if SPELLS.is_empty() {
            return 0;
        }
        self.state.linear.reach()
    }

    /// Lays the sections of the objects in one mapping, links them, hands their
    /// unwind tables to the unwinder and enters each record through its
    /// function `e<k>` from then on.
    fn load(&mut self, program: &Program, objects: &[Vec<u8>]) -> Result<bool> {
        if SPELLS.is_empty() {
            return Ok(false);
        }
        if self.absent.is_none() {
            self.lay(program)?;
        }
        let records = program.records.len();
        let (code, entries, frames) = object::link(objects, records)?;
        for &each in &frames {
            // SAFETY: the mapping holds the linked unwind tables of one object
            // there, which end in a zero length.
            unsafe { __register_frame(ptr::with_exposed_provenance(each)) };
        }
        memory::hold();
        let whole = entries.iter().all(|&[at, _]| at != 0);
        let alone = program.records.iter().map(|each| {
            let extension = each.extension.as_ref();
            whole && !extension.is_some_and(|it| self.accelerates(it))
        });
        let alone = alone.collect();
        self.native = Some(Arc::new(Loaded {
            code,
            entries,
            alone,
            frames,
        }));
        self.open_doors(program);
        Ok(true)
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
        if self.alone(ordinal) {
            return Ok(());
        }
        for &each in &source.parameters {
            self.text.raise(each);
        }
        for instruction in &source.body {
            let (registers, labels) = emit::names(instruction);
            registers.into_iter().for_each(|each| self.text.raise(each));
            labels.into_iter().for_each(|each| self.text.name(each));
        }
        self.text.results.clone_from(&source.results);
        let (registers, labels) = (self.text.registers, self.text.labels);
        let (parameters, body) = (&source.parameters, &source.body);
        self.text.layout = Layout::lay(parameters, body, registers, labels);
        self.text.prologue();
        self.take(&source.parameters, 0)
    }

    /// Writes the engine of the extension function `record` holds where this
    /// machine accelerates the function, and its body elsewhere.
    fn emit_record(&mut self, record: &Record) -> Result<()> {
        match record.extension {
            Some(ref extension) if self.accelerates(extension) => {
                self.emit_extension(extension, record)
            }
            _ if self.open.is_some_and(|k| self.alone(k)) => Ok(()),
            _ => self.body(&record.body),
        }
    }

    fn close(&mut self) -> Result<usize> {
        let Some(ordinal) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        if self.alone(ordinal) {
            return Ok(0);
        }
        let mut text = take(&mut self.text);
        text.finish()?;
        let code = self::map(&text.bytes)?;
        self.state.table[ordinal] = code.at;
        self.state.services[ordinal] = text.services;
        self.state.engines[ordinal] = text.engine;
        let native =
            self.native.as_ref().and_then(|it| it.entries.get(ordinal));
        let door = self.doors.get_mut(ordinal);
        if let Some(door) =
            door.filter(|_| native.is_none_or(|&[at, _]| at == 0))
        {
            door.entry = code.at;
        }
        self.laid[ordinal] = Some(code);
        Ok(text.bytes.len())
    }
}

impl HostMachine {
    /// Answers the stop of the straight run of `record` where it `ran`, and
    /// otherwise enters it over `word` through `enter` and answers the bits
    /// of its one result.
    #[cold]
    fn word(&mut self, record: u32, word: u64, ran: bool) -> Result<u64> {
        if ran {
            return self.state.stopped(record, TRAP).map(|()| 0);
        }
        let mut results = [Value::I64(0)];
        self.enter(record, &[Value::I64(word)], &mut results)?;
        Ok(engine::bits(results[0]))
    }

    /// Answers `true` where the native code alone runs the record of
    /// `ordinal`, whose code the machine then writes zero bytes of.
    fn alone(&self, ordinal: usize) -> bool {
        let alone = self.native.as_ref().map(|each| each.alone.get(ordinal));
        alone.flatten() == Some(&true)
    }

    /// Enters `record` over the passed words: the code of a record the
    /// machine writes, or the function `e<k>` of native code.
    #[inline(never)]
    fn through(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let door = self.doors.get(record.to_usize());
        let Some(door) = door.filter(|it| it.entry != 0) else {
            return self::outside(record);
        };
        let state = &mut self.state;
        let count = arguments.len().max(results.len());
        if state.passed.len() < count {
            state.widen(count);
        }
        if arguments.len() < count {
            state.passed[arguments.len()..count].fill(0);
        }
        for (word, &value) in state.passed.iter_mut().zip(arguments) {
            *word = engine::bits(value);
        }
        if state.handed {
            state.take();
        }
        let (start, end) = state.code;
        let status = memory::within(state, || {
            match (start..end).contains(&door.entry) {
                true => self::call(state, door.entry, 0).unwrap_or(TRAP.into()),
                false => self::run(state, door.entry),
            }
        });
        let status = engine::low(status);
        if status != 0 {
            state.stopped(record, status)?;
        }
        let answers = results.iter_mut().zip(&state.passed).zip(&door.results);
        for ((answer, &word), &ty) in answers {
            *answer = engine::value(ty, word);
        }
        Ok(())
    }

    /// Opens the door of each record of `program` the loaded native code
    /// defines, straight into `r<k>` where the record passes one integer at
    /// most and answers one integer at most.
    fn open_doors(&mut self, program: &Program) {
        let Some(native) = self.native.as_ref() else {
            return;
        };
        let code = &native.code;
        self.state.code = (code.at, code.at + code.length);
        let integer = |ty: Type| matches!(ty, Type::I32 | Type::I64);
        let doors = self.doors.iter_mut().zip(&native.entries);
        for ((door, &[entry, direct]), each) in doors.zip(&program.records) {
            let types = each.parameters.iter().map(|it| it.ty);
            let mut types = types.chain(each.results.iter().copied());
            let narrow = each.parameters.len() < 2 && each.results.len() < 2;
            door.mask = match each.results.first() {
                Some(Type::I64) => u64::MAX,
                _ => u32::MAX.into(),
            };
            if entry != 0 {
                door.entry = entry;
                door.direct = if narrow && types.all(integer) {
                    direct
                } else {
                    0
                };
            }
        }
    }

    /// Lays linear memory, its data, the globals and the code table of
    /// `program`, each record outside the machine until it closes.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let Some(bytes) = bytes else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        let mut linear = Linear::map(bytes, program.globals.len())?;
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
        let stack = self::fresh(STACK)?;
        if !memory::fence(stack.at, PROT_NONE) {
            bail!(PermissionDenied, "the host keeps the stack open to its end")
        }
        self.state = State {
            linear,
            globals: program.globals.clone(),
            table: vec![absent.at; count],
            services: vec![Vec::new(); count],
            engines: vec![None; count],
            imports: program.imports.clone(),
            ..State::default()
        };
        self.state.native.limit = stack.at + ROOM;
        self.state.top = stack.at + stack.length;
        self.state.take();
        self.state.refresh();
        self.laid = repeat_with(|| None).take(count).collect();
        let door = |each: &Record| Door {
            results: each.results.clone(),
            ..Door::default()
        };
        self.doors = program.records.iter().map(door).collect();
        self.absent = Some(absent);
        self.stack = Some(stack);
        Ok(())
    }
}

/// The guest state of the machine. The native code reads the leading words
/// at the offsets `consts` names: the [`Native`] words, the words of the
/// leave and the code table.
#[repr(C)]
#[derive(Debug, Default)]
struct State {
    /// The words every native code reads: linear memory, the passed words,
    /// the limit of the frames, the globals and the entries of the engines.
    native: Native,
    /// The address past the stack of the machine, where every run starts.
    top: usize,
    /// The address of the code of each record, by ordinal.
    entries: usize,
    /// The count of records the code table spans.
    records: u64,
    /// The engine entry.
    serve: Option<extern "C" fn(*mut State, *mut u64, u32, u32) -> u32>,
    /// The engine entry of `MemoryCopy`.
    copy: Option<Bulk>,
    /// The engine entry of `MemoryFill`.
    fill: Option<Bulk>,
    /// The imports of the program, by ordinal.
    imports: Vec<Import>,
    /// Linear memory, which grows inside the capacity `lay` reserves once.
    linear: Linear,
    /// The addresses of the native code the machine loads, from the first
    /// byte to the end.
    code: (usize, usize),
    /// The globals, whose bits linear memory holds below the [`Native`]
    /// words, where the native code reads and writes them during a run.
    globals: Vec<Value>,
    /// Whether the consumer holds the globals, whose values the next run
    /// takes into the bits.
    handed: bool,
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
    /// Widens the passed words to `count` words and writes the addresses the
    /// native code reads.
    #[cold]
    fn widen(&mut self, count: usize) {
        self.passed.resize(count, 0);
        self.refresh();
    }

    /// Takes the values of the globals the consumer holds into the bits.
    #[cold]
    fn take(&mut self) {
        self.handed = false;
        let bits = self.linear.bits(self.globals.len());
        for (cell, &value) in bits.iter_mut().zip(&self.globals) {
            *cell = engine::bits(value);
        }
    }

    /// Answers the stop of a run of `record` that answered `status`: the stop
    /// of the engine that stopped it, its trap or its call off this machine.
    /// A trap closes the guard pages of the stack of the machine again.
    #[cold]
    fn stopped(&mut self, record: u32, status: u32) -> Result<()> {
        let bottom = self.native.limit - ROOM;
        if status == TRAP && !memory::fence(bottom, PROT_NONE) {
            ::wasm_direct_core::tracing::warn!(
                "the guard pages of the stack stay open past a trap"
            );
        }
        if let Some(stop) = self.stop.take() {
            return Err(stop);
        }
        match status {
            TRAP => bail!(Interrupted, "record {record} traps"),
            ABSENT => {
                bail!(Unsupported, "record {record} calls off this machine")
            }
            _ => Ok(()),
        }
    }

    /// Writes the addresses and the counts the native code reads.
    fn refresh(&mut self) {
        let native = &mut self.native;
        native.memory = self.linear.as_mut_ptr().expose_provenance();
        native.bytes = self.linear.len().to_u64();
        native.words = self.passed.as_mut_ptr().expose_provenance();
        let bits = self.linear.bits(self.globals.len());
        native.globals = bits.as_mut_ptr().expose_provenance();
        let raise: extern "C-unwind" fn(*mut Native) = memory::raise;
        // SAFETY: native code alone calls the trap entry, whose unwind it
        // carries out to the entry of the run.
        let raise: extern "C" fn(*mut Native) = unsafe { transmute(raise) };
        native.trap = Some(raise);
        native.host = Some(engine::imported);
        native.grow = Some(engine::grown);
        native.extend = Some(engine::extend);
        self.entries = self.table.as_ptr().expose_provenance();
        self.records = self.table.len().to_u64();
        self.serve = Some(engine::service);
        self.copy = Some(engine::copy);
        self.fill = Some(engine::fill);
        self.linear.hold(self.native);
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

/// The native code a frontend compiles for the records of a program.
#[derive(Debug)]
struct Loaded {
    /// The sections of the objects.
    code: Code,
    /// The address of the function `e<k>` that enters each record and of its
    /// function `r<k>`, or zero where the objects hold none, by ordinal.
    entries: Vec<[usize; 2]>,
    /// Whether the native code alone runs each record, by ordinal: every
    /// record where the objects define the function of each record, but the
    /// records of the extension functions the machine accelerates.
    alone: Vec<bool>,
    /// The address of the unwind tables of each object, which the unwinder
    /// holds.
    frames: Vec<usize>,
}

/// Takes the unwind tables of the objects back from the unwinder ahead of the
/// unmap of the code.
impl Drop for Loaded {
    fn drop(&mut self) {
        for &each in &self.frames {
            // SAFETY: the load handed the unwinder these tables.
            unsafe { __deregister_frame(ptr::with_exposed_provenance(each)) };
        }
    }
}

/// The code a run of one record enters and the types of the values it
/// returns.
#[derive(Clone, Debug, Default)]
struct Door {
    /// The address of the code of the record, zero outside the machine.
    entry: usize,
    /// The address of the function `r<k>` of native code a run enters
    /// straight, zero where the run passes the words.
    direct: usize,
    /// The mask of the bits of the first value the record returns: every
    /// bit of a value of 64 bits, the low 32 bits otherwise.
    mask: u64,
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

unsafe extern "C" {
    /// Hands the unwinder the unwind tables of one object at `begin`.
    fn __register_frame(begin: *const u8);

    /// Takes the unwind tables of one object at `begin` back from the
    /// unwinder.
    fn __deregister_frame(begin: *const u8);
}

/// The function of native code one run calls, its arguments and its answer.
struct Run {
    /// The address of linear memory.
    memory: usize,
    /// The word of the argument, then of the answer.
    word: u64,
    /// The address of the function.
    entry: usize,
    /// The address past the stack of the machine.
    top: usize,
}

impl Run {
    /// Calls the function of the run at `run` on the stack of the machine.
    #[inline(always)]
    fn go(run: *mut u8) {
        // SAFETY: the call hands the address of its run.
        let run = unsafe { &mut *run.cast::<Self>() };
        cfg_select! {
            target_arch = "x86_64" => {
                // SAFETY: the function is a function of the Swift calling
                // convention over linear memory in `r13`, below which the state
                // keeps the native words, and a trap unwinds out of the call.
                unsafe {
                    ::core::arch::asm!(
                        "call {switch}",
                        switch = sym self::switch,
                        in("rdi") run.word,
                        in("rsi") run.entry,
                        in("rdx") run.top,
                        inout("r13") run.memory => _,
                        lateout("rax") run.word,
                        clobber_abi("C"),
                        options(may_unwind),
                    );
                }
            }
            _ => {
                // SAFETY: a host of another architecture holds zero native
                // code.
                run.word = unsafe { self::switch(run.word, run.entry, run.top) }
            }
        }
    }

    /// Catches the exception of a trap, which lies in place for the thread.
    #[inline(always)]
    fn caught(_run: *mut u8, _exception: *mut u8) {}
}

/// Answers the stop of an entry of `record`, which lies outside the machine.
#[cold]
fn outside(record: u32) -> Result<()> {
    bail!(Unsupported, "record {record} lies outside this environment")
}

/// Calls the function of native code at `entry` over linear memory of `state`
/// and `word` on the stack of the machine and answers its word, or `None`
/// where the run traps.
#[inline(always)]
fn call(state: &mut State, entry: usize, word: u64) -> Option<u64> {
    let (top, memory) = (state.top, state.native.memory);
    let mut run = Run {
        memory,
        word,
        entry,
        top,
    };
    let at = ptr::from_mut(&mut run).cast();
    // SAFETY: the run lives across the call, and the exception of a trap lies
    // in place for the thread.
    let trapped = unsafe { catch_unwind(Run::go, at, Run::caught) };
    (!trapped).then_some(run.word)
}

/// Runs the code of a record the machine writes at `entry` over `state` on the
/// stack of the machine and answers its status: the code takes the state in
/// `r14` and linear memory in `r15`, and `rbx` holds the stack of the caller.
/// A host of another architecture holds zero code and answers the trap of every
/// run.
#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
fn run(state: &mut State, entry: usize) -> u64 {
    cfg_select! {
        target_arch = "x86_64" => {
            let answer: u64;
            let (top, state) = (state.top, ptr::from_mut(state));
            // SAFETY: the code at `entry` is a function of the C calling
            // convention over the state, which spans the slots of every frame,
            // the code table and the passed words the code reaches; `rbx` and
            // `rbp` stand saved on the stack of the caller.
            unsafe {
                ::core::arch::asm!(
                    "push rbp",
                    "push rbx",
                    "mov rbx, rsp",
                    "mov r15, [r14 + {memory}]",
                    "mov rsp, rdx",
                    "call rcx",
                    "mov rsp, rbx",
                    "pop rbx",
                    "pop rbp",
                    memory = const crate::consts::MEMORY,
                    in("rcx") entry,
                    in("rdx") top,
                    in("rdi") state,
                    inout("r14") state => _,
                    lateout("rax") answer,
                    lateout("r12") _,
                    lateout("r13") _,
                    lateout("r15") _,
                    clobber_abi("C"),
                );
            }
            answer
        }
        _ => TRAP.into(),
    }
}

/// Calls the function at `entry` over linear memory in `r13`, the self register
/// of the Swift calling convention, which the call keeps, and `word` in `rdi`
/// on the stack whose top is `top` and answers its `rax`. The frame pointer
/// `rbp` holds the stack of the caller, and the unwind table reads the frame
/// from it, so the exception of a trap passes back to the caller. A host of
/// another architecture holds zero native code and answers zero.
#[cfg_attr(target_arch = "x86_64", unsafe(naked))]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
unsafe extern "C-unwind" fn switch(word: u64, entry: usize, top: usize) -> u64 {
    cfg_select! {
        target_arch = "x86_64" => {
            ::core::arch::naked_asm!(
                ".cfi_startproc",
                "push rbp",
                ".cfi_def_cfa_offset 16",
                ".cfi_offset rbp, -16",
                "mov rbp, rsp",
                ".cfi_def_cfa_register rbp",
                "mov rsp, rdx",
                "call rsi",
                "mov rsp, rbp",
                "pop rbp",
                ".cfi_def_cfa rsp, 8",
                "ret",
                ".cfi_endproc",
            )
        }
        _ => 0,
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

/// Maps `length` bytes open to zero accesses, which no page backs, and
/// answers the mapping.
fn reserve(length: usize) -> Result<Code> {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    // SAFETY: an anonymous private mapping takes fresh pages of the process.
    let at = unsafe {
        ::libc::mmap(ptr::null_mut(), length, PROT_NONE, flags, -1, 0)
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
    self::fill(self::fresh(text.len().max(1))?, text)
}

/// Copies `text` into the head of the fresh mapping `code`, which spans it,
/// maps `code` executable and answers it.
fn fill(code: Code, text: &[u8]) -> Result<Code> {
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
