//! The PolyASM lane: polytime instantiates a PolyASM image the way Wasmtime
//! instantiates a WebAssembly module.
//!
//! [`PolytimeLane::open`] reads a container through the PolyASM frontend of a
//! `polytime::Runtime`. Each [`PolytimeTemplate::instantiate`] lays the guest
//! state of the program on a fresh host machine, whose imports run the host
//! functions wasm-direct links under their names, and enters the records a
//! work publishes under the names
//! `wasm-direct::guest::<namespace>::<name>::<kind>` there, so a work answers
//! the calls of
//! [`::wasm_direct_core::dylib::handle::GuestWorkHandle`] the way a Wasmtime
//! work does. [`PolytimeMode`] names the backend that lowers each record onto
//! the host machine; with `runtime-llvm` the first work of the ahead-of-time
//! lane carries every record through the LLVM frontend to native code of the
//! host processor, which the host machine of every work of the module runs.
//! The `Fleet` of `polylogy-graph` places the records of
//! every work as one instance of the user of the lane, the host machine
//! seated on the machine vertex of the polylogy graph the lane reads.

#[cfg(feature = "clap")]
use alloc::borrow::ToOwned;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    alloc::Layout,
    ffi::c_void,
    mem::{self, replace},
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
};

use polylogy_graph::{
    Availability, Calibration, Graph, Kind, Vertex,
    placement::{Fleet, Instance},
};
#[cfg(feature = "runtime-llvm")]
use polytime::frontend_llvm::LlvmFrontend;
use polytime::{
    Runtime,
    backend_aot::AotBackend,
    backend_jit::JitBackend,
    core::{
        consts::PAGE,
        frontend::Frontend,
        ir::{Instruction, Program, Type, Value},
        machine::Environment,
    },
    frontend_polyasm::PolyasmFrontend,
    machine_host::HostMachine,
    machine_wasm::WasmMachine,
};
use wasm_direct_core::{
    dylib::{
        Symbol,
        abi::{CURRENT_GUEST, GuestFutureLayout, GuestLayout, GuestPoll},
        get_symbol, get_symbol_regex,
        handle::{GuestWorkHandle, GuestWorkHandleExt},
        native::NativeWorkModule,
    },
    edma::result::Return,
    error::{Error, ErrorKind, bail},
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
    runtime::{self, Func, GenericType, PrimitiveType},
};

use crate::consts::{ALLOC, DEALLOC, HOME};

/// Answers the host machine that holds the native code of the program of
/// `inner`: the PolyASM frontend reads the container, and the LLVM frontend
/// carries every record to native code of the host processor. A lane without
/// the LLVM frontend answers zero host machines of native code.
fn native(inner: &PolytimeModuleInner) -> Option<HostMachine> {
    cfg_select! {
        feature = "runtime-llvm" => {
            let mut machine = HostMachine::try_from(&inner.program).ok()?;
            let runtime = Runtime {
                frontend: (PolyasmFrontend, LlvmFrontend),
                plugin: (),
                backend: (),
                placement: (),
            };
            runtime.run(&inner.source, &mut [&mut machine]).ok()?;
            Some(machine)
        }
        _ => {
            let _ = inner;
            None
        }
    }
}

/// Which backend lowers the records of a PolyASM container onto the host
/// machine.
///
/// Each variant carries one plain line of its own, because a `clap` value
/// enum prints those lines on a `--help` page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
pub enum PolytimeMode {
    /// lower every record when a work is instantiated
    #[default]
    Aot,
    /// lower each record when a work first enters it
    Jit,
}

impl PolytimeMode {
    /// Answers what this lane is called where a report names it.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aot => "aot",
            Self::Jit => "jit",
        }
    }
}

/// A PolyASM lane, as a host that enters a container asks for it.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeLaneBuilder {
    /// Which lane a PolyASM container is entered on
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-mode",
            env = "POLYTIME_MODE",
            value_enum,
            default_value_t = PolytimeMode::Aot,
        )
    )]
    mode: PolytimeMode,
    /// The polylogy graph whose free machine vertex seats the works
    #[cfg_attr(
        feature = "clap",
        arg(long = "polytime-graph", env = "POLYTIME_GRAPH")
    )]
    graph: Option<PathBuf>,
    /// The user every work of the lane runs for
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-user",
            env = "POLYTIME_USER",
            default_value_t = 0
        )
    )]
    user: u32,
}

impl PolytimeLaneBuilder {
    /// Returns the lane this builder declares.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PolytimeMode {
        self.mode
    }

    /// Creates a [`PolytimeLane`].
    pub fn build(&self) -> Result<PolytimeLane> {
        let graph: Graph = match &self.graph {
            Some(path) => ::serde_json::from_slice(&fs::read(path)?)?,
            None => Graph::default(),
        };
        let free = |each: &&Vertex| {
            let open = each.availability.as_ref();
            each.kind() == Kind::Machine
                && open.is_none_or(Availability::is_free)
        };
        let home = graph.vertices.iter().find(free).map(|each| each.id.clone());
        let seats = Seats {
            fleet: Mutex::new(Fleet::new(graph, Calibration::default())),
            user: self.user,
            home: home.unwrap_or_else(|| HOME.into()),
            next: AtomicU32::new(0),
        };
        Ok(PolytimeLane {
            mode: self.mode,
            seats: Arc::new(seats),
        })
    }
}

/// The lane every container of a run is entered on.
#[derive(Clone, Debug)]
pub struct PolytimeLane {
    mode: PolytimeMode,
    seats: Arc<Seats>,
}

/// The works of one lane, each one instance of its user over one fleet.
#[derive(Debug)]
struct Seats {
    fleet: Mutex<Fleet>,
    user: u32,
    /// The vertex the host machine stands on.
    home: String,
    /// The number of the next instance.
    next: AtomicU32,
}

impl Seats {
    /// Answers the placement of `instance` over `fleet`, the host machine its
    /// one seat.
    fn instance<'a>(&self, fleet: &'a Fleet, instance: u32) -> Instance<'a> {
        let seats = vec![self.home.clone()];
        fleet.instance(self.user, instance, &self.home, seats)
    }
}

impl PolytimeLane {
    /// Returns the lane every container of this lane is entered on.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PolytimeMode {
        self.mode
    }

    /// Reads one container through the PolyASM frontend of a runtime.
    pub fn open(&self, poly: &Path) -> Result<PolytimeModule> {
        let source = fs::read(poly)?;
        let program = PolyasmFrontend.translate(&source)?;
        let records = (0..)
            .zip(&program.records)
            .map(|(record, each)| (each.name.clone(), record))
            .collect();
        let imports = self::link(&program)?;
        Ok(PolytimeModule(Arc::new(PolytimeModuleInner {
            mode: self.mode,
            seats: self.seats.clone(),
            source,
            program,
            records,
            imports,
            native: OnceLock::new(),
        })))
    }
}

/// A global PolyASM work module.
#[derive(Clone, Debug)]
pub struct PolytimeModule(Arc<PolytimeModuleInner>);

/// A global PolyASM work module.
#[derive(Debug)]
struct PolytimeModuleInner {
    mode: PolytimeMode,
    seats: Arc<Seats>,
    /// The container's bytes.
    source: Vec<u8>,
    /// The program the container spells.
    program: Program,
    /// The ordinal of each record, by name.
    records: BTreeMap<String, u32>,
    /// The host function wasm-direct links under the name of each import, by
    /// ordinal.
    imports: Vec<Option<Func>>,
    /// The host machine that holds the native code of the program, which the
    /// first work of the ahead-of-time lane writes and every work shares.
    native: OnceLock<Option<HostMachine>>,
}

impl PolytimeModule {
    /// Answers the lane this module's works are entered on.
    #[inline]
    #[must_use]
    pub fn lane(&self) -> &'static str {
        self.0.mode.name()
    }

    /// Answers the bytes of the guest address type: the type of the size the
    /// allocator record takes, 32 bits for a program of zero such records.
    #[must_use]
    pub fn width(&self) -> usize {
        let mut records = self.0.program.records.iter();
        let wide = records
            .find(|each| each.name == ALLOC)
            .and_then(|each| each.parameters.first())
            .is_some_and(|size| size.ty == Type::I64);
        [size_of::<u32>(), size_of::<u64>()][usize::from(wide)]
    }

    /// Lists all available [`Symbol`]s.
    pub fn symbols(&self) -> Vec<Symbol<String>> {
        let re = get_symbol_regex();
        self.0
            .records
            .keys()
            .filter_map(|haystack| {
                let captures = re.captures(haystack)?;
                let namespace = captures.get(1)?;
                let name = captures.get(2)?;
                let kind = captures.get(3)?;
                if kind.as_str() != "start" {
                    return None;
                }
                Some(Symbol {
                    namespace: namespace.as_str().to_string(),
                    name: name.as_str().to_string(),
                })
            })
            .collect()
    }

    /// Creates a new [`PolytimeTemplate`].
    #[inline]
    pub fn get(&self, symbol: &Symbol<String>) -> Result<PolytimeTemplate> {
        Ok(PolytimeTemplate {
            module: self.clone(),
            symbol: symbol.clone(),
        })
    }
}

/// A global PolyASM work template.
#[derive(Clone, Debug)]
pub struct PolytimeTemplate {
    module: PolytimeModule,
    symbol: Symbol<String>,
}

impl PolytimeTemplate {
    /// Decodes the manifest the work publishes.
    #[inline]
    pub fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        self.instantiate()?.manifest()
    }

    /// Creates a new [`PolytimeWork`].
    pub fn instantiate(&self) -> Result<PolytimeWork> {
        let module = self.module.clone();
        let inner = &module.0;
        let linked = module.clone();
        let host = move |memory: &mut [u8],
                         import: u32,
                         arguments: &[Value],
                         results: &mut [Value]| {
            let (index, inner) = (import.to_usize(), &linked.0);
            let Some(Some(func)) = inner.imports.get(index) else {
                let name = inner.program.imports.get(index).map(|it| &it.name);
                bail!(Unsupported, "{name:?} links zero host functions")
            };
            self::answer(func, memory, arguments, results)
        };
        let aot = inner.mode == PolytimeMode::Aot;
        let native =
            aot.then(|| inner.native.get_or_init(|| self::native(inner)));
        let mut machine = match native.and_then(Option::as_ref) {
            Some(native) => {
                HostMachine::try_from((&inner.program, host, native))?
            }
            None => HostMachine::try_from((&inner.program, host))?,
        };
        let lowered = vec![aot; inner.program.records.len()];
        let instance = inner.seats.next.fetch_add(1, Ordering::Relaxed);
        if aot {
            let fleet = inner.seats.fleet.lock();
            let fleet = fleet.unwrap_or_else(PoisonError::into_inner);
            let runtime = Runtime {
                frontend: PolyasmFrontend,
                plugin: (),
                backend: AotBackend,
                placement: inner.seats.instance(&fleet, instance),
            };
            runtime.run(&inner.source, &mut [&mut machine])?;
            self::seated(&fleet, instance);
            // The compiles of the native code and of the instance leave their
            // pages with the allocator; the host takes them back, so the
            // kernel walks the pages a run holds alone.
            cfg_select! {
                all(target_env = "gnu", target_os = "linux") => {
                    // SAFETY: the trim releases free pages of the allocator.
                    unsafe { ::libc::malloc_trim(0) };
                }
                _ => {}
            }
        }
        let base = machine.memory().as_mut_ptr();
        let Symbol { namespace, name } = &self.symbol;
        let symbol = |kind| {
            inner
                .records
                .get(&get_symbol(namespace, name, kind))
                .copied()
        };
        let vtable = PolytimeVTable {
            start: symbol("start"),
            poll: symbol("poll"),
            drop: symbol("drop"),
            dealloc: symbol("dealloc"),
            manifest_ptr: symbol("manifest-ptr"),
            manifest_len: symbol("manifest-len"),
        };
        let mut work = PolytimeWork {
            module,
            machine,
            instance,
            lowered,
            base,
            ptr: 0,
            state: GuestPoll::Ready,
            layout: GuestFutureLayout::new(
                Layout::new::<()>(),
                Layout::new::<()>(),
                Layout::new::<()>(),
            ),
            ret: ptr::null(),
            vtable,
            passed: Vec::new(),
            answers: Vec::new(),
        };

        // Allocate a temporary `memory layout` space
        let wide = work.module.width() == size_of::<u64>();
        let guest_layout = if wide {
            Layout::new::<GuestFutureLayout<u64>>()
        } else {
            Layout::new::<GuestFutureLayout<u32>>()
        };
        let (size, align) = (guest_layout.size(), guest_layout.align());
        let (layout_ptr, _) = work.alloc_raw(size, align)?;

        // Allocate
        let alloc = get_symbol(namespace, name, "alloc");
        work.ptr = work.call(&alloc, &[layout_ptr])?;
        let layout = work.ptr_from(layout_ptr);
        // SAFETY: the guest writes its layout at the address it allocated.
        work.layout = unsafe {
            if wide {
                layout
                    .cast::<GuestFutureLayout<u64>>()
                    .read_unaligned()
                    .to_native()
            } else {
                layout
                    .cast::<GuestFutureLayout<u32>>()
                    .read_unaligned()
                    .to_native()
            }
        };

        // SAFETY: the future spans the return slot at its offset.
        work.ret = unsafe { work.layout.ret_unchecked(work.ptr()) };

        // Deallocate the temporary `memory layout` space
        let (size, align) = (size.to_u64(), align.to_u64());
        work.call(DEALLOC, &[layout_ptr, size, align])?;
        Ok(work)
    }
}

/// The records one work enters, where the image publishes them.
#[derive(Copy, Clone, Debug)]
struct PolytimeVTable {
    start: Option<u32>,
    poll: Option<u32>,
    drop: Option<u32>,
    dealloc: Option<u32>,
    manifest_ptr: Option<u32>,
    manifest_len: Option<u32>,
}

/// A PolyASM work instance.
pub struct PolytimeWork {
    module: PolytimeModule,
    machine: HostMachine,
    /// The instance of the user of the lane this work runs as.
    instance: u32,
    /// Whether the machine holds each record lowered, by ordinal.
    lowered: Vec<bool>,
    /// The address of linear memory, in place for the life of the machine.
    base: *mut u8,
    ptr: u64,
    state: GuestPoll,
    layout: GuestFutureLayout,
    /// The address of the return slot of the future, in place for the life of
    /// the work.
    ret: *const c_void,
    vtable: PolytimeVTable,
    /// The values the last entry passed.
    passed: Vec<Value>,
    /// The values the last entry answered.
    answers: Vec<Value>,
}

impl PolytimeWork {
    /// Allocates a new box with given memory layout in the guest memory.
    pub fn alloc_layout(&mut self, layout: Layout) -> Result<(u64, *mut u8)> {
        let (virt, phy) = self.alloc_raw(layout.size(), layout.align())?;
        Ok((virt, phy.cast()))
    }

    /// Allocates a new uninitialized box in the guest memory.
    #[inline]
    pub fn alloc_uninit<V>(&mut self) -> Result<(u64, *mut V)> {
        self.alloc_raw(size_of::<V>(), align_of::<V>())
            .map(|(virt, phy)| (virt, phy.cast()))
    }

    /// Allocates a new box of `size` bytes aligned to `align` in the guest
    /// memory.
    fn alloc_raw(
        &mut self,
        size: usize,
        align: usize,
    ) -> Result<(u64, *mut c_void)> {
        let virt = self.call(ALLOC, &[size.to_u64(), align.to_u64()])?;
        if virt == 0 {
            bail!(OutOfMemory, "guest linear memory exhausted")
        }
        Ok((virt, self.ptr_from(virt)))
    }

    /// Enters the record `name` names with `arguments`.
    fn call(&mut self, name: &str, arguments: &[u64]) -> Result<u64> {
        let Some(&record) = self.module.0.records.get(name) else {
            bail!(NotFound, "the image publishes zero records named {name}")
        };
        self.enter(Some(record), arguments)
    }

    /// Enters `record` with `arguments`, lowering first every record it
    /// reaches where the lane lowers each record at its first entry, and
    /// answers the bits of its first result.
    fn enter(&mut self, record: Option<u32>, arguments: &[u64]) -> Result<u64> {
        let Some(record) = record else {
            return self::absent();
        };
        if !self.lowered.get(record.to_usize()).copied().unwrap_or(true) {
            self.lower(record)?;
        }
        let inner = &self.module.0;
        let each = &inner.program.records[record.to_usize()];
        let passed = (each.parameters.iter().zip(arguments))
            .map(|(parameter, &bits)| self::value(parameter.ty, bits));
        self.passed.clear();
        self.passed.extend(passed);
        self.answers.clear();
        self.answers.resize(each.results.len(), Value::I64(0));
        self.machine
            .enter(record, &self.passed, &mut self.answers)?;
        Ok(self.answers.first().map_or(0, |&value| self::bits(value)))
    }

    /// Answers the stop `error` of the entry of `record` on the future of the
    /// work where the machine holds the record lowered, and otherwise lowers
    /// every record it reaches and enters it again.
    #[cold]
    fn again(&mut self, record: u32, error: Error) -> Result<u64> {
        if self.lowered.get(record.to_usize()).copied().unwrap_or(true) {
            return Err(error);
        }
        self.lower(record)?;
        self.machine.enter_word(record, self.ptr)
    }

    /// Lowers every record `record` reaches that the machine holds unlowered.
    #[cold]
    fn lower(&mut self, record: u32) -> Result<()> {
        let inner = &self.module.0;
        for reached in self::reach(&inner.program, record) {
            let lowered = self.lowered.get_mut(reached.to_usize());
            if lowered.is_none_or(|each| replace(each, true)) {
                continue;
            }
            let mut program = inner.program.clone();
            program.entry = Some(reached);
            let source = ::polyasm_format::encode(&program);
            let fleet = inner.seats.fleet.lock();
            let fleet = fleet.unwrap_or_else(PoisonError::into_inner);
            let runtime = Runtime {
                frontend: PolyasmFrontend,
                plugin: (),
                backend: JitBackend,
                placement: inner.seats.instance(&fleet, self.instance),
            };
            runtime.run(&source, &mut [&mut self.machine])?;
            self::seated(&fleet, self.instance);
        }
        Ok(())
    }

    /// Calls a record of the work on its future and answers its poll.
    #[inline(always)]
    fn poll_with(&mut self, record: Option<u32>) -> GuestPoll {
        let answer = record.map(|it| self.machine.enter_word(it, self.ptr));
        match answer {
            Some(Ok(state)) => state.into(),
            answer => self.slow(record, answer.and_then(Result::err)),
        }
    }

    /// Answers the poll of `record` past the stop `error` of its entry on the
    /// future of the work, lowering every record it reaches and entering it
    /// again where the lane lowers each record at its first entry.
    #[cold]
    fn slow(&mut self, record: Option<u32>, error: Option<Error>) -> GuestPoll {
        let answer = match (record, error) {
            (Some(record), Some(error)) => self.again(record, error),
            _ => self::absent(),
        };
        match answer {
            Ok(state) => state.into(),
            Err(error) => self.failed(&error),
        }
    }

    /// Polls the future of a pending work once more and answers its poll.
    #[inline(never)]
    fn resume(&mut self) -> GuestPoll {
        self.state = self.poll_with(self.vtable.poll);
        self.state
    }

    /// Writes the failure `error` of a run into the return slot of the work
    /// and answers the poll of a work that stands ready.
    #[cold]
    fn failed(&self, error: &Error) -> GuestPoll {
        ::wasm_direct_core::tracing::warn!(
            "failed to run a polytime work: {error}"
        );
        self.write_err();
        GuestPoll::Ready
    }

    #[inline]
    fn abort(&mut self) {
        if matches!(self.state, GuestPoll::Pending) {
            mem::drop(self.enter(self.vtable.drop, &[self.ptr]));
            self.state = GuestPoll::Pending
        }
    }

    #[inline]
    fn ptr(&self) -> *mut c_void {
        self.ptr_from(self.ptr)
    }

    #[inline]
    fn ptr_from(&self, ptr: u64) -> *mut c_void {
        self.base.wrapping_add(ptr.to_usize()).cast::<c_void>()
    }

    /// Writes the failure of a run into the return slot of the work.
    fn write_err(&self) {
        // SAFETY: the return slot lies inside the future the guest allocated.
        let ret =
            unsafe { self.layout.ret_unchecked::<Return<()>>(self.ptr()) };
        // SAFETY: the guest memory holds the return slot for the call.
        unsafe { &*ret }.write_err(ErrorKind::Other);
    }
}

impl GuestWorkHandle for PolytimeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        // SAFETY: the future spans the parameters at their offset.
        unsafe { self.layout.params_unchecked(self.ptr()) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        self.ret
    }

    #[inline(always)]
    fn start(&mut self) -> GuestPoll {
        self.state = self.poll_with(self.vtable.start);
        self.state
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        // Do nothing if the work is complete.
        if matches!(self.state, GuestPoll::Ready) {
            return GuestPoll::Ready;
        }
        self.resume()
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match self.enter(self.vtable.manifest_ptr, &[]) {
            Ok(output) => self.ptr_from(output).cast::<u8>().cast_const(),
            Err(_) => ptr::null(),
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        let length = self.enter(self.vtable.manifest_len, &[]);
        length.map_or(0, ShortPrimitive::to_usize)
    }
}

impl Drop for PolytimeWork {
    #[inline]
    fn drop(&mut self) {
        // Release the seats of the instance
        let seats = &self.module.0.seats;
        let fleet = seats.fleet.lock().unwrap_or_else(PoisonError::into_inner);
        fleet.release(seats.user, self.instance);
        mem::drop(fleet);

        // Do nothing if the guest holds zero futures of this work.
        if self.ptr == 0 {
            return;
        }

        // Abort
        self.abort();

        // Dealloc
        mem::drop(self.enter(self.vtable.dealloc, &[self.ptr]));
    }
}

/// A global PolyASM engine a build carries containers through.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeEngineBuilder {}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    #[inline]
    pub fn build(&self) -> Result<PolytimeEngine> {
        Ok(PolytimeEngine)
    }
}

/// A global PolyASM engine a build carries containers through.
#[derive(Copy, Clone, Debug, Default)]
pub struct PolytimeEngine;

impl PolytimeEngine {
    /// Compiles one container into a standalone WebAssembly module through
    /// the WebAssembly machine.
    pub fn compile_wasm(
        &self,
        source: &Path,
        destination: &Path,
    ) -> Result<()> {
        let source = fs::read(source)?;
        let program = PolyasmFrontend.translate(&source)?;
        let mut machine = WasmMachine::try_from(&program)?;
        let runtime = Runtime {
            frontend: PolyasmFrontend,
            plugin: (),
            backend: AotBackend,
            placement: (),
        };
        runtime.run(&source, &mut [&mut machine])?;
        fs::write(destination, Vec::<u8>::from(&machine))?;
        Ok(())
    }
}

/// The host functions wasm-direct links, by name.
#[derive(Clone, Debug, Default)]
struct PolytimeLinker {
    funcs: BTreeMap<String, Func>,
}

impl runtime::Linker for PolytimeLinker {
    #[inline]
    fn add_func(&mut self, name: &str, func: Func) -> Result<()> {
        self.funcs.insert(name.into(), func);
        Ok(())
    }

    #[inline]
    fn add_func_ref(&mut self, name: &str, func: &Func) -> Result<()> {
        self.add_func(name, func.clone())
    }
}

/// Opens one native module that this process enters.
///
/// # Safety
///
/// The obligation is [`NativeWorkModule::new`]'s: opening a library runs its
/// initialization routines, which is conceptually a call of an unknown
/// foreign function, and unloading it runs its termination routines.
pub unsafe fn open_native(object: &Path) -> Result<NativeWorkModule> {
    let path: ::wasm_direct_core::path::PathBuf =
        object.to_path_buf().try_into()?;
    // SAFETY: the obligation is forwarded whole to this caller.
    unsafe { NativeWorkModule::new(&path) }
}

/// Writes one event for each record `instance` holds a seat for in `fleet`:
/// the record a hinted call enters and the record of an extension function.
fn seated(fleet: &Fleet, instance: u32) {
    let seated = fleet.seated().into_iter();
    for each in seated.filter(|it| it.instance == instance) {
        ::wasm_direct_core::tracing::info!(
            user = each.user,
            instance,
            record = %each.record,
            seat = %each.seat,
            stage = ?each.stage,
            "the fleet seats a record"
        );
    }
}

/// Answers `record` and every record its calls reach, every record of the
/// program where a call goes through a register.
fn reach(program: &Program, record: u32) -> BTreeSet<u32> {
    let mut reached = BTreeSet::from([record]);
    let mut pending = vec![record];
    while let Some(each) = pending.pop() {
        let body = program.records.get(each.to_usize());
        for instruction in body.into_iter().flat_map(|each| &each.body) {
            match *instruction {
                Instruction::Call { record, .. } => {
                    if reached.insert(record) {
                        pending.push(record);
                    }
                }
                Instruction::CallIndirect { .. } => {
                    return (0..)
                        .zip(&program.records)
                        .map(|(r, _)| r)
                        .collect();
                }
                _ => {}
            }
        }
    }
    reached
}

/// Answers the value of `ty` whose bits `bits` holds.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the stop of an entry of a work whose image publishes zero records
/// for it.
#[cold]
fn absent() -> Result<u64> {
    bail!(NotFound, "the image publishes zero records of this work")
}

/// Answers the bits of `value`.
#[inline(never)]
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the host function wasm-direct links under the name of each import
/// of `program`, by ordinal.
fn link(program: &Program) -> Result<Vec<Option<Func>>> {
    let mut linker = PolytimeLinker::default();
    ::wasm_direct_core::edma::link(&mut linker)?;
    let imports = program.imports.iter();
    Ok(imports
        .map(|each| linker.funcs.get(&each.name).cloned())
        .collect())
}

/// Runs `func` on the values of one call of the guest and writes its answers
/// into `results`, each pointer an address of the linear memory `memory`.
fn answer(
    func: &Func,
    memory: &mut [u8],
    arguments: &[Value],
    results: &mut [Value],
) -> Result<()> {
    let (args, output) = (func.args(), func.output());
    let size = args.layout().size().max(output.layout().size());
    let mut slots = vec![0_u128; size.div_ceil(size_of::<u128>())];
    let bar = slots.as_mut_ptr().cast::<u8>();
    let (base, len) = (memory.as_mut_ptr(), memory.len());

    // Load arguments
    for (ty, &src) in args.types().iter().zip(arguments) {
        // SAFETY: the slots span every argument at its offset.
        let dst = unsafe { bar.byte_add(ty.offset()) };
        self::read(base, len, ty.ty(), src, dst)?;
    }

    // Lock memory layout
    // SAFETY: a page is a power of two, and linear memory spans whole pages.
    let layout = unsafe { GuestLayout::new_unchecked(len, PAGE.to_usize()) };
    // SAFETY: linear memory stays in place until the call answers.
    unsafe { CURRENT_GUEST.set_memory(base, layout) };

    // Call
    (func.as_inner())(bar);
    // SAFETY: the call answered, and its guest pointers stay unmapped.
    unsafe { CURRENT_GUEST.clear_memory() };

    // Store outputs
    for (ty, dst) in output.types().iter().zip(results) {
        // SAFETY: the slots span every output at its offset.
        let src = unsafe { bar.byte_add(ty.offset()) };
        *dst = self::write(base, len, ty.ty(), src, dst.ty())?;
    }
    Ok(())
}

/// Writes the argument `src` into `dst` as `ty` holds it, a pointer as the
/// address of the byte of linear memory at `base` it names.
fn read(
    base: *mut u8,
    len: usize,
    ty: GenericType,
    src: Value,
    dst: *mut u8,
) -> Result<()> {
    let bits = self::bits(src);
    // SAFETY: `dst` spans one value of `ty`.
    unsafe {
        match ty {
            GenericType::Primitive(ty) => match ty {
                PrimitiveType::Bool => dst.write(u8::from(bits != 0)),
                PrimitiveType::I32 | PrimitiveType::U32 => {
                    dst.cast::<u32>().write(bits.low_half())
                }
                PrimitiveType::I64 | PrimitiveType::U64 => {
                    dst.cast::<u64>().write(bits)
                }
                PrimitiveType::I128 | PrimitiveType::U128 => {
                    bail!(Unsupported, "the polytime lane passes 64-bit values")
                }
            },
            GenericType::ConstPtr | GenericType::MutPtr => {
                // Boundary check
                if bits >= len.to_u64() {
                    bail!(OutOfMemory, "invalid guest pointer conversion")
                }
                let host = base.wrapping_add(bits.to_usize());
                dst.cast::<usize>().write(host.expose_provenance())
            }
        }
    }
    Ok(())
}

/// Answers the value of type `to` that `src` holds as `ty`, a pointer as the
/// offset of the byte of linear memory at `base` it names.
fn write(
    base: *mut u8,
    len: usize,
    ty: GenericType,
    src: *const u8,
    to: Type,
) -> Result<Value> {
    // SAFETY: `src` spans one value of `ty`.
    let bits = unsafe {
        match ty {
            GenericType::Primitive(ty) => match ty {
                PrimitiveType::Bool => u64::from(src.read()),
                PrimitiveType::I32 | PrimitiveType::U32 => {
                    u64::from(src.cast::<u32>().read())
                }
                PrimitiveType::I64 | PrimitiveType::U64 => {
                    src.cast::<u64>().read()
                }
                PrimitiveType::I128 | PrimitiveType::U128 => {
                    bail!(Unsupported, "the polytime lane passes 64-bit values")
                }
            },
            GenericType::ConstPtr | GenericType::MutPtr => {
                // Boundary check
                let host = src.cast::<usize>().read();
                let guest = host.wrapping_sub(base.addr());
                if guest >= len {
                    bail!(OutOfMemory, "invalid host pointer conversion")
                }
                guest.to_u64()
            }
        }
    };
    Ok(self::value(to, bits))
}
