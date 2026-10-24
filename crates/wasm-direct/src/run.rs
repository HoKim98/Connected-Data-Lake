use std::{num::NonZeroUsize, str::FromStr, thread};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{self, Symbol, handle::GuestWorkHandleExt},
    edma::result::Return,
    error::{Error, bail},
    result::Result,
    runtime::LocalRuntime,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

use crate::{guest::dispatch, watcher::module_type};

/// An enumeration for the WebAssembly runtimes one guest runs on.
///
/// A run selects its engine the way a benchmark does (from the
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
        // which admits only a library whose strong imports this process
        // defines, and a work symbol of a native guest carries the work ABI
        // this binary's own bindings write.
        let template = unsafe { self.get(namespace, name) }?;
        EngineSet::run_with(rt, symbol, template.instantiate()?)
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
        EngineSet::run_with(rt, symbol, self.get(symbol)?.instantiate()?)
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

/// The engines one run loads a guest onto.
struct EngineSet {
    name: Option<String>,
    namespace: Option<String>,
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeLane,
    rt: LocalRuntime,
    /// What a thread of this run builds its own runtime from.
    ///
    /// [`Self::rt`] belongs to this thread alone: a local runtime drives the
    /// tasks of the thread it was built on. A run that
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
    ///
    /// The work's own layout names its results: a unit work runs as it is,
    /// and a work answering one primitive word writes that answer to the
    /// standard output beside its symbol.
    fn run_with<T: dylib::handle::GuestWorkHandle>(
        rt: &LocalRuntime,
        symbol: &Symbol<String>,
        instance: T,
    ) -> Result<()> {
        let layout = instance.layout();
        let answers = |results: Result<::core::alloc::Layout>| results.is_ok();
        if answers(layout.validate_typed::<(), Return<()>>()) {
            return Self::run_typed::<(), T>(rt, symbol, instance);
        }
        if answers(layout.validate_typed::<(), Return<u8>>()) {
            return Self::run_typed::<u8, T>(rt, symbol, instance);
        }
        if answers(layout.validate_typed::<(), Return<u16>>()) {
            return Self::run_typed::<u16, T>(rt, symbol, instance);
        }
        if answers(layout.validate_typed::<(), Return<u32>>()) {
            return Self::run_typed::<u32, T>(rt, symbol, instance);
        }
        if answers(layout.validate_typed::<(), Return<u64>>()) {
            return Self::run_typed::<u64, T>(rt, symbol, instance);
        }
        Self::run_typed::<u128, T>(rt, symbol, instance)
    }

    /// Drives one work whose results are `R` to completion, exactly once.
    fn run_typed<R, T>(
        rt: &LocalRuntime,
        symbol: &Symbol<String>,
        instance: T,
    ) -> Result<()>
    where
        R: Copy + ::core::fmt::Debug,
        T: dylib::handle::GuestWorkHandle,
    {
        ::wasm_direct_core::tracing::debug!(
            "Running one guest work to completion"
        );

        let mut instance = instance.typed::<(), R>()?;
        let answer = rt.block_on(async move { instance().await })?;
        if size_of::<R>() != 0 {
            let Symbol { namespace, name } = symbol;
            ::wasm_direct_core::tracing::info!(
                "{namespace}/{name}: {answer:?}"
            );
        }
        Ok(())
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
    #[::wasm_direct_core::tracing::instrument(
        name = "drive_threads",
        level = Level::INFO,
        fields(works = selected.len(), threads = ?self.threads),
        err(Display),
    )]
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
    /// addresses no guest memory and an object that does stops at
    /// [`crate::guest::open_native`] as an image belonging to the lane that
    /// emits.
    #[::wasm_direct_core::tracing::instrument(
        name = "run_native",
        level = Level::INFO,
        fields(filename = ?filename),
        err(Display),
    )]
    fn run_native(&self, filename: ::std::path::PathBuf) -> Result<usize> {
        // SAFETY: the library is one this caller named, and the open answers
        // an error for an object outside this process's reach before it is
        // mapped.
        let module = unsafe { crate::guest::open_native(&filename) }?;
        let selected = self.selected(&module)?;
        self.drive_threads(&module, &selected)
    }

    /// Runs every selected work of one PolyASM container, each exactly once.
    ///
    /// Which lane the container is entered on is the lane's own answer: an
    /// image is emitted and opened, or the container is decoded in this
    /// process, and either way what comes back publishes works under the names
    /// the container carries.
    ///
    /// What this answers is how many works ran, so the count is the number of
    /// guests driven, [`Self::ran`] stops a run that drove none
    /// with an error, and a name that selects nothing stops here exactly as
    /// it does for a native module.
    #[cfg(feature = "dylib-polytime")]
    #[::wasm_direct_core::tracing::instrument(
        name = "run_polytime",
        level = Level::INFO,
        fields(filename = ?filename),
        err(Display),
    )]
    fn run_polytime(&self, filename: ::std::path::PathBuf) -> Result<usize> {
        let module = self.polytime.open(&filename)?;
        let selected = self.selected(&module)?;
        self.drive_threads(&module, &selected)
    }

    #[cfg(feature = "dylib-wasm-wasmtime")]
    /// Runs one guest work of a Wasmtime module, exactly once.
    ///
    /// `precompiled` names which loader is used, as the caller declares it.
    /// `load` is `Module::new`, which compiles the whole module through
    /// Cranelift on every process, so a measured run given a `.wasm` reports
    /// one compilation of the module on top of the work. That cost scales
    /// with module size rather than with the guest's own workload, and
    /// neither the native engine nor a deserialized one pays it.
    ///
    /// The table is ordered before it is filtered, so the works of one module
    /// are driven in the same order on this engine as on the others and a
    /// name picks out the same work wherever it is asked for.
    #[::wasm_direct_core::tracing::instrument(
        name = "run_wasmtime",
        level = Level::INFO,
        fields(filename = ?filename, precompiled = ?precompiled),
        err(Display),
    )]
    fn run_wasmtime(
        &self,
        filename: ::std::path::PathBuf,
        precompiled: bool,
    ) -> Result<usize> {
        type Arch = u32;

        ::wasm_direct_core::tracing::debug!(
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
            let symbol = Symbol {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
            };
            Self::run_with(&self.rt, &symbol, template.instantiate()?)?;
            ran += 1
        }
        Ok(ran)
    }

    /// Runs one artifact, and stops with an error when it drove no work.
    ///
    /// A filter that matches nothing selects nothing, so an empty selection is
    /// an error: `#[export]` kebab-cases the name it is handed (the work
    /// declared as `name = "scale00"` is published as `scale-00`), and a run
    /// of zero works measures the process startup alone. The two callers of a
    /// filter (a name and an ordinal) fail the same way.
    ///
    /// A precompiled artifact is asked for by name, so "did this run
    /// compile?" depends on the request alone: the measurement declares what
    /// it wants and fails when it is absent.
    fn run(
        &self,
        filename: ::std::path::PathBuf,
        #[cfg_attr(
            not(feature = "dylib-wasm-wasmtime"),
            expect(
                unused_variables,
                reason = "the runtime choice reaches the WebAssembly arm, which \
                          the wasmtime build compiles"
            )
        )]
        wasm: Option<WasmRuntimeType>,
    ) -> Result<()> {
        let display = filename.display().to_string();

        #[cfg(feature = "dylib-wasm-wasmtime")]
        if filename.extension().is_some_and(|ext| ext == "cwasm") {
            return Self::ran(self.run_wasmtime(filename, true)?, &display);
        }
        let Some(ty) = module_type(&filename) else {
            bail!(InvalidData, "unsupported path: {display}")
        };
        let ran = dispatch!(
            ty,
            self.run_native(filename)?,
            self.run_polytime(filename)?,
            cfg_select! {
                feature = "dylib-wasm-wasmtime" => match wasm {
                    Some(WasmRuntimeType::Wasmtime) | None => {
                        self.run_wasmtime(filename, false)?
                    }
                },
                _ => {
                    let _ = wasm;
                    bail!(
                        Unsupported,
                        "this build carries zero WebAssembly runtimes"
                    )
                }
            },
        );
        Self::ran(ran, &display)
    }

    /// Accepts a run that drove at least one work and stops one that drove
    /// none with an error.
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
    /// one place so the two commands ask `cargo` for the same things.
    ///
    /// A precompiled artifact is left beside every wasm module here, in the
    /// pass that ran `cargo`. Wasmtime's `Module::new` compiles, so the
    /// measured pass takes the `.cwasm` by name and compiles nothing. An
    /// artifact directory is where the `.cwasm` lands, so a request without
    /// one writes none.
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

        let temp = crate::guest::Build {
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
                    "machine record execution uses --machine-record and its \
                     register ABI"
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
