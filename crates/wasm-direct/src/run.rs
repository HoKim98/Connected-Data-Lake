use std::{num::NonZeroUsize, str::FromStr, thread};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{self, Symbol, handle::GuestWorkHandleExt},
    error::{Error, bail},
    result::Result,
    runtime::LocalRuntime,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

use crate::{guest::dispatch, watcher::validate_filename};

/// An enumeration for the WebAssembly runtimes one guest can be run on.
///
/// A verification run selects its engine the way a benchmark does (from the
/// module the target produced), so the only choice left here is which of the
/// WebAssembly runtimes claims a `.wasm`.
#[derive(Copy, Clone, Debug, Parser)]
enum WasmRuntimeType {
    #[cfg(feature = "dylib-wasm-wasmtime")]
    Wasmtime,
}

impl FromStr for WasmRuntimeType {
    type Err = Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self> {
        match s {
            #[cfg(feature = "dylib-wasm-wasmtime")]
            "wasmtime" => Ok(Self::Wasmtime),
            other => bail!(InvalidInput, "unknown wasm runtime: {other}"),
        }
    }
}

/// One opened module, as a run drives the works it publishes.
///
/// The scaffolding a run wraps around a guest is the same whichever engine
/// opened it: pick the works out of the table by name, build a runtime per
/// thread, enter each work once, count what ran. Only the two lines that turn
/// a name into a running guest differ, so those two lines are what this trait
/// is, and [`EngineSet::drive_threads`] is written once above it.
///
/// `Sync`, because every thread of a run drives the works of one module and a
/// module is opened once per process. What is per thread is the runtime and,
/// on the lane that emits, the reservation a work is instantiated against.
trait Driven: Sync {
    /// Drives one selected work of this module to completion, exactly once.
    fn drive(&self, rt: &LocalRuntime, symbol: &Symbol<String>) -> Result<()>;

    /// Answers every work this module publishes.
    fn published(&self, rt: &LocalRuntime) -> Result<Vec<Symbol<String>>>;
}

impl Driven for dylib::native::NativeWorkModule {
    fn drive(&self, rt: &LocalRuntime, symbol: &Symbol<String>) -> Result<()> {
        let Symbol { namespace, name } = symbol.clone();
        // SAFETY: the module was opened through `crate::guest::open_native`,
        // which refuses a library whose strong imports this process does not
        // define, and a work symbol of a native guest carries the work ABI
        // this binary's own bindings write.
        let template = unsafe { self.get(namespace, name) }?;
        let instance = template.instantiate()?.typed()?;
        EngineSet::run_with(rt, instance)
    }

    /// Answers every work symbol the object publishes.
    ///
    /// The runtime is what reads the file the symbols are listed out of, so a
    /// caller that drives on one thread reads the table on that thread.
    #[inline]
    fn published(&self, rt: &LocalRuntime) -> Result<Vec<Symbol<String>>> {
        rt.block_on(self.symbols())
    }
}

#[cfg(feature = "dylib-polytime")]
impl Driven for polytime::PolytimeModule {
    #[inline]
    fn drive(&self, rt: &LocalRuntime, symbol: &Symbol<String>) -> Result<()> {
        let instance = self.get(symbol)?.instantiate()?.typed()?;
        EngineSet::run_with(rt, instance)
    }

    /// Answers every work the container publishes.
    ///
    /// The container carried its own table into the open, so nothing is read
    /// off a file here and no runtime is asked for.
    #[inline]
    fn published(&self, _rt: &LocalRuntime) -> Result<Vec<Symbol<String>>> {
        Ok(self.symbols())
    }
}

/// The engines one verification run may load a guest onto.
struct EngineSet {
    name: Option<String>,
    namespace: Option<String>,
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeLane,
    rt: LocalRuntime,
    /// What a thread of this run builds its own runtime from.
    ///
    /// [`Self::rt`] is this thread's and cannot be lent to another: a local
    /// runtime drives the tasks of the thread it was built on. A run that
    /// drives a guest on more than one thread therefore carries the request
    /// rather than the runtime, and each thread answers it for itself.
    runtime: RuntimeBuilder,
    /// How many threads each selected work is driven on at once.
    threads: Option<NonZeroUsize>,
    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
}

impl EngineSet {
    /// Returns whether one symbol survives the declared filters.
    #[inline]
    fn accepts(&self, namespace: &str, name: &str) -> bool {
        !self.namespace.as_ref().is_some_and(|it| it != namespace)
            && !self.name.as_ref().is_some_and(|it| it != name)
    }

    /// Drives one already instantiated work to completion, exactly once.
    ///
    /// The runtime is handed in rather than read off the engine, because a
    /// run that drives a guest on more than one thread has one runtime per
    /// thread and a local runtime drives only the thread it was built on.
    #[inline]
    fn run_with<T: dylib::handle::GuestWorkHandle>(
        rt: &LocalRuntime,
        mut instance: dylib::handle::TypedGuestWork<(), (), T>,
    ) -> Result<()> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Running one guest work to completion");

        rt.block_on(async move { instance().await })
    }

    /// Answers which of a module's works this run drives, in the order they
    /// are driven in.
    ///
    /// The table is sorted by name, and a name is what picks a work out of
    /// it. An ordinal into that table reads as a source position and names a
    /// different work than the reader means: for the yield guest the seventh
    /// row is `epipe-stage-2` and the twenty-seventh is `yield-now-by-guest`,
    /// which is the order the names sort in rather than the order the guest's
    /// source declares them. A report that read one as the other named the
    /// wrong work for every failure it listed, so the ordinal has no filter
    /// here and [`EngineSet::accepts`] answers on namespace and name alone.
    ///
    /// The work is selected before any thread starts, so every thread drives
    /// the same works in the same order and a filter is applied once rather
    /// than once per thread.
    fn selected<M: Driven>(&self, module: &M) -> Result<Vec<Symbol<String>>> {
        let mut symbols = module.published(&self.rt)?;
        symbols.sort();
        symbols.retain(|symbol| self.accepts(&symbol.namespace, &symbol.name));
        Ok(symbols)
    }

    /// Drives every selected work of one module once, on this thread.
    fn drive_all<M: Driven>(
        rt: &LocalRuntime,
        module: &M,
        selected: &[Symbol<String>],
    ) -> Result<usize> {
        let mut ran = 0;
        for symbol in selected {
            module.drive(rt, symbol)?;
            ran += 1
        }
        Ok(ran)
    }

    /// Drives every selected work of one module on every thread this run
    /// asked for, and reports how many guests were entered.
    ///
    /// What is done once per process (opening the module, reading its table,
    /// applying the filter) has already happened when this is called. What is
    /// per thread happens inside it: the runtime a work is driven on, and, on
    /// the lane that emits, the reservation the work is instantiated against.
    /// A reservation made for the whole run would show its address to the
    /// thread that made it and leave every other thread's guest with no
    /// memory at all, which is why nothing here reserves and
    /// the PolyASM lane reserves per thread as it instantiates instead.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "drive_threads",
        level = tracing::Level::INFO,
        skip(self, module, selected),
        fields(works = selected.len(), threads = ?self.threads),
        err(Display),
    ))]
    fn drive_threads<M: Driven>(
        &self,
        module: &M,
        selected: &[Symbol<String>],
    ) -> Result<usize> {
        let peers = self
            .threads
            .map_or(0, |threads| threads.get().saturating_sub(1));
        thread::scope(|scope| {
            let mut running = Vec::with_capacity(peers);
            for _ in 0..peers {
                let runtime = self.runtime.clone();
                running.push(scope.spawn(move || {
                    let rt = runtime.build_local()?;
                    Self::drive_all(&rt, module, selected)
                }));
            }
            let mut ran = Self::drive_all(&self.rt, module, selected)?;
            for peer in running {
                let Ok(answer) = peer.join() else {
                    bail!(
                        Interrupted,
                        "a thread of this run left without answering"
                    )
                };
                ran += answer?;
            }
            Ok(ran)
        })
    }

    /// Runs every selected work of a native module, and reports how many ran.
    ///
    /// A native guest and nothing else. The container an emitted image was
    /// written from is no concern of this lane: it neither looks for one
    /// beside the object nor reserves anything from it, because a native guest
    /// addresses no guest memory and an object that does is refused by
    /// [`crate::guest::open_native`] as an image belonging to the lane that
    /// emits.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "run_native",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn run_native(&self, filename: ::std::path::PathBuf) -> Result<usize> {
        // SAFETY: the library is one this caller named, and what it may
        // refuse to open is answered before it is mapped.
        let module = unsafe { crate::guest::open_native(&filename) }?;
        let selected = self.selected(&module)?;
        self.drive_threads(&module, &selected)
    }

    /// Runs every selected work of one PolyASM container, each exactly once.
    ///
    /// Which lane the container is entered on is the lane's own answer and
    /// nothing this function decides: an image is emitted and opened, or the
    /// container is decoded in this process, and either way what comes back
    /// publishes works under the names the container carries.
    ///
    /// What this answers is how many works ran and never how many the table
    /// holds. Counting the table made every name this command was ever given
    /// answer the same number: a name no guest publishes reported as many
    /// works as a name that exists, no guest was entered either way, and every
    /// green this lane ever printed had measured nothing. So the count is the
    /// number of guests driven, [`Self::ran`] refuses a run that drove none,
    /// and a name that selects nothing is refused here exactly as it is for a
    /// native module.
    #[cfg(feature = "dylib-polytime")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "run_polytime",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn run_polytime(&self, filename: ::std::path::PathBuf) -> Result<usize> {
        let module = self.polytime.open(&filename)?;
        let selected = self.selected(&module)?;
        self.drive_threads(&module, &selected)
    }

    #[cfg(feature = "dylib-wasm-wasmtime")]
    /// Runs one guest work of a Wasmtime module, exactly once.
    ///
    /// `precompiled` names which loader is used and is never inferred here.
    /// `load` is `Module::new`, which compiles the whole module through
    /// Cranelift on every process, so a measured run given a `.wasm` reports
    /// one compilation of the module on top of the work. That cost scales
    /// with module size rather than with the guest's own workload, and
    /// neither the native engine nor a deserialized one pays it.
    ///
    /// The table is ordered before it is filtered, so the works of one module
    /// are driven in the same order on this engine as on the others and a
    /// name picks out the same work wherever it is asked for.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "run_wasmtime",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn run_wasmtime(
        &self,
        filename: ::std::path::PathBuf,
        precompiled: bool,
    ) -> Result<usize> {
        type Arch = u32;

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Loading a Wasmtime module: precompiled={precompiled}"
        );

        // SAFETY: a precompiled artifact is one `precompile_module_file`
        // wrote from this binary's own engine configuration into a directory
        // this run is given.
        let module = match precompiled {
            true => unsafe {
                self.wasmtime.load_precompiled::<Arch>(&filename)?
            },
            false => self.wasmtime.load::<Arch>(&filename)?,
        };

        let mut symbols: Vec<_> = module.symbols().collect();
        symbols.sort();
        let mut ran = 0;
        for symbol in symbols {
            let Symbol { namespace, name } = symbol;
            if !self.accepts(namespace, name) {
                continue;
            }
            let template = module.get(namespace.into(), name.into())?;
            let instance = template.instantiate()?.typed()?;
            Self::run_with(&self.rt, instance)?;
            ran += 1
        }
        Ok(ran)
    }

    /// Runs one artifact, and refuses a run that drove no work at all.
    ///
    /// A filter that matches nothing selects nothing, every loop above then
    /// falls out of its `for` with no error, and the process exits 0 having
    /// measured its own startup and called it a guest. That is a recorded
    /// falsehood, and never a recorded failure, and it is not hypothetical:
    /// `#[export]` kebab-cases the name it is handed, so the work declared as
    /// `name = "scale00"` is published as `scale-00`, and `--name scale00`
    /// produced a complete `perf stat` block, an `exit_status 0` and a figure
    /// that belonged to no guest. A `--work` ordinal is worse still, because
    /// an out-of-range index is a number that always looks well formed.
    ///
    /// So an empty selection is an error, and the two callers of a filter (a
    /// name and an ordinal) fail the same way rather than one of them being
    /// caught by counting output files afterwards.
    ///
    /// A precompiled artifact is asked for by name rather than found by
    /// looking beside the module. Preferring a sibling `.cwasm` whenever one
    /// happened to exist would make "did this run compile?" depend on what an
    /// earlier run left in the directory, which is the same class of silent
    /// substitution as a lane falling back: the measurement has to declare
    /// what it wants and fail if it is not there.
    fn run(
        &self,
        filename: ::std::path::PathBuf,
        wasm: Option<WasmRuntimeType>,
    ) -> Result<()> {
        let display = filename.display().to_string();

        #[cfg(feature = "dylib-wasm-wasmtime")]
        if filename.extension().is_some_and(|ext| ext == "cwasm") {
            return Self::ran(self.run_wasmtime(filename, true)?, &display);
        }
        let Some(ty) = validate_filename(&filename) else {
            bail!(InvalidData, "unsupported path: {display}")
        };
        let ran = dispatch!(
            ty,
            self.run_native(filename)?,
            self.run_polytime(filename)?,
            match wasm {
                #[cfg(feature = "dylib-wasm-wasmtime")]
                Some(WasmRuntimeType::Wasmtime) | None =>
                    self.run_wasmtime(filename, false)?,
                #[cfg(not(feature = "dylib-wasm-wasmtime"))]
                _ =>
                    bail!(Unsupported, "this build has no WebAssembly runtime"),
            },
        );
        Self::ran(ran, &display)
    }

    /// Accepts a run that drove at least one work and refuses one that did not.
    #[inline]
    fn ran(ran: usize, display: &str) -> Result<()> {
        if ran == 0 {
            bail!(InvalidInput, "no guest work is selected: {display}")
        }
        Ok(())
    }
}

/// Execute one guest work exactly once
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    /// Directory the compiled guest artifact is left in
    #[arg(long, value_name = "DIR")]
    artifact_dir: Option<::std::path::PathBuf>,

    /// Target module package features
    #[arg(short = 'F', long, value_name = "FEATURE")]
    features: Option<String>,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    #[cfg(feature = "machine-targets")]
    #[command(flatten)]
    machine: crate::machine::Selection,

    /// Target module name
    #[arg(long)]
    name: Option<String>,

    /// Target module namespace
    #[arg(long)]
    namespace: Option<String>,

    /// Target module package
    #[arg(short = 'p', long, value_name = "PACKAGE")]
    package: Vec<String>,

    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeLaneBuilder,

    /// Target module profile
    #[arg(long, value_name = "PROFILE", default_value = "dev")]
    profile: String,

    /// How many threads each selected work is driven on at once
    #[arg(long, value_name = "COUNT")]
    threads: Option<NonZeroUsize>,

    /// Target triple
    #[arg(long, value_name = "TARGET")]
    target: Vec<String>,

    /// Target toolchain
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,

    /// Target wasm module runtime
    #[arg(long, value_name = "RUNTIME")]
    wasm: Option<WasmRuntimeType>,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

impl Builder {
    /// Compiles what the request names, then runs it.
    ///
    /// The compile is the same request the `build` command issues, read from
    /// one place so the two commands cannot ask `cargo` for different things.
    ///
    /// A precompiled artifact is left beside every wasm module here and not
    /// on the measured pass. A measured run must not compile and Wasmtime's
    /// `Module::new` does, so the compile happens in the pass that is already
    /// allowed to compile because it is the one that ran `cargo`, and the
    /// measured pass is handed the `.cwasm` by name. With no artifact
    /// directory there is nothing to hand it to, so nothing is written.
    ///
    /// No PolyASM image is written here, and none is looked for. The lane that
    /// enters a container emits its own image at the moment it opens one, so
    /// an image left in a caller's directory would be a second copy that no
    /// run of this binary reads. An image an earlier `build` did leave beside
    /// a container this request also names is passed over rather than entered,
    /// which is what keeps one guest from being run twice under two names.
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self {
            artifact_dir,
            features,
            mut files,
            #[cfg(feature = "machine-targets")]
            machine,
            name,
            namespace,
            package,
            #[cfg(feature = "dylib-polytime")]
            polytime,
            profile,
            target,
            threads,
            toolchain,
            wasm,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        let temp = crate::build::Request {
            artifact_dir: artifact_dir.as_deref(),
            features: features.as_deref(),
            package: &package,
            profile: &profile,
            target: &target,
            toolchain: toolchain.as_deref(),
        }
        .compile(&mut files)?;

        #[cfg(feature = "machine-targets")]
        if machine.selected() {
            #[cfg(feature = "tracing")]
            ::wasm_direct_core::edma::EDMABuilder::observe(rt.edma.openark);
            if name.is_some()
                || namespace.is_some()
                || threads.is_some()
                || wasm.is_some()
            {
                bail!(
                    InvalidInput,
                    "machine record execution uses --machine-record and its register ABI"
                )
            }
            let result = machine.run(&files);
            drop(temp);
            return result;
        }

        #[cfg(feature = "dylib-wasm-wasmtime")]
        if let Some(dir) = artifact_dir.as_deref() {
            crate::build::precompile_wasm(&wasmtime.build()?, &files, dir)?;
        }

        let engine = EngineSet {
            name,
            namespace,
            #[cfg(feature = "dylib-polytime")]
            polytime: polytime.build()?,
            rt: rt.clone().build_local()?,
            runtime: rt,
            threads,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime: wasmtime.build()?,
        };

        for filename in &files {
            if crate::guest::is_emitted_image(&files, filename) {
                continue;
            }
            engine.run(filename.clone(), wasm)?
        }
        drop(temp);
        Ok(())
    }
}
