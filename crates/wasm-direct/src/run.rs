use std::str::FromStr;

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{self, Symbol, handle::GuestWorkHandleExt},
    error::{Error, bail},
    path::PathBuf,
    result::Result,
    runtime::LocalRuntime,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

use crate::{guest::dispatch, watcher::validate_filename};

/// An enumeration for the WebAssembly runtimes one guest may be run on.
///
/// A verification run selects its engine the way a benchmark does -- from the
/// module the target produced -- so the only choice left here is which of the
/// WebAssembly runtimes claims a `.wasm`.
#[derive(Copy, Clone, Debug, Parser)]
enum WasmRuntimeType {
    #[cfg(feature = "dylib-wasm-wasmtime")]
    Wasmtime,
}

impl FromStr for WasmRuntimeType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            #[cfg(feature = "dylib-wasm-wasmtime")]
            "wasmtime" => Ok(Self::Wasmtime),
            other => bail!(InvalidInput, "unknown wasm runtime: {other}"),
        }
    }
}

/// The engines one verification run may load a guest onto.
struct EngineSet {
    #[cfg(feature = "dylib-polytime")]
    measure_lanes: bool,
    name: Option<String>,
    namespace: Option<String>,
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeEngine,
    rt: LocalRuntime,
    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
    work: Option<usize>,
}

impl EngineSet {
    /// Returns whether one symbol survives the declared filters.
    fn accepts(&self, namespace: &str, name: &str) -> bool {
        !self.namespace.as_ref().is_some_and(|it| it != namespace)
            && !self.name.as_ref().is_some_and(|it| it != name)
    }

    /// Returns whether one work's table position survives the ordinal filter.
    ///
    /// PolyASM deleted `export` and `import`, so a work there carries no name
    /// to filter on and only its position in the module's own table can pick
    /// it out. Applying the same ordinal to every engine keeps one artifact
    /// addressable on all of them, which is what lets a comparison run the
    /// same bytes rather than one artifact per case.
    fn selects(&self, index: usize) -> bool {
        self.work.is_none_or(|work| work == index)
    }

    /// Drives one already instantiated work to completion, exactly once.
    fn run_with<T: dylib::handle::GuestWorkHandle>(
        &self,
        mut instance: dylib::handle::TypedGuestWork<(), (), T>,
    ) -> Result<()> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Running one guest work to completion");

        self.rt.block_on(async move { instance().await })
    }

    fn run_native(&self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let path: PathBuf = filename.try_into()?;
        let module = unsafe { dylib::native::NativeWorkModule::new(&path)? };

        // get symbols
        //
        // The table is ordered before it is indexed, so an ordinal names the
        // same work on every engine.
        let mut symbols = self.rt.block_on(module.symbols())?;
        symbols.sort();
        for (index, symbol) in symbols.into_iter().enumerate() {
            // filter
            let Symbol { namespace, name } = symbol;
            if !self.accepts(&namespace, &name) || !self.selects(index) {
                continue;
            }

            // instantiate ahead of the run
            let template = unsafe { module.get(namespace, name)? };
            let instance = template.instantiate().typed()?;

            // call
            self.run_with(instance)?
        }
        Ok(())
    }

    /// Runs one `.poly` guest on the Polytime engine, exactly once.
    ///
    /// PolyASM deleted `export` and `import`, so a work carries neither a
    /// namespace nor a name: the artifact addresses its table by number
    /// alone, and an artifact publishes one work per offloadable graph unit.
    #[cfg(feature = "dylib-polytime")]
    fn run_polytime(&self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let mut module = self.polytime.load(&filename)?;

        // run every work the artifact publishes
        //
        // A PolyASM artifact publishes one work per offloadable graph unit, so
        // a module carrying more than one is run in turn rather than refused.
        for (index, id) in module.ids().into_iter().enumerate() {
            // filter
            if !self.selects(index) {
                continue;
            }

            // price the lanes before the placement is solved
            //
            // An unmeasured environment leaves every region on its reference-only
            // internal-Wasm candidate, so a guest that is never measured never
            // reaches the Cranelift-compiled lane. One disposable query prices
            // every lane, and its epoch is what the real placement is solved
            // against.
            if self.measure_lanes {
                let mut probe = module.measure(id)?.typed::<(), ()>()?;
                // The call has to be made from inside the runtime, not handed
                // to it. `block_on` enters the thread-local runtime and only
                // then polls what it was given, so an argument evaluated at
                // the call site runs before that entry: `block_on(probe())`
                // drives the whole measurement query outside the runtime, and
                // the first guest host call needing a work context aborts the
                // process. The abort is unrecoverable rather than an error,
                // because the panic crosses an `extern "C"` boundary and is
                // therefore non-unwinding. Deferring the call into the future
                // is what puts it back inside, exactly as `run_with` and
                // `bench` already do.
                self.rt.block_on(async { probe().await })?;
                // Completion is guest execution too, so it is deferred
                // into the runtime for the same reason the query above is:
                // `complete_lane_measurement` runs the guest's real `Dealloc`
                // role and then measures every demanded region the run never
                // reached. Both execute guest bodies, and a host call in one
                // of them needing a work context aborts the process rather
                // than returning an error.
                let completed =
                    self.rt.block_on(async { probe.complete_lane_measurement() });
                let measured = match completed {
                    Ok(measured) => measured,
                    Err(error) => {
                        bail!(Other, "Polytime refused a lane epoch: {error}")
                    }
                };
                drop(probe);
                module.publish(&measured)?
            }

            // instantiate ahead of the run
            let instance = module.get(id)?.instantiate()?.typed()?;

            // call
            self.run_with(instance)?;
        }
        Ok(())
    }

    #[cfg(feature = "dylib-wasm-wasmtime")]
    fn run_wasmtime(&self, filename: ::std::path::PathBuf) -> Result<()> {
        type Arch = u32;

        // load
        let module = self.wasmtime.load::<Arch>(&filename)?;

        // get symbols
        let mut symbols: Vec<_> = module.symbols().collect();
        symbols.sort();
        for (index, symbol) in symbols.into_iter().enumerate() {
            // filter
            let Symbol { namespace, name } = symbol;
            if !self.accepts(namespace, name) || !self.selects(index) {
                continue;
            }

            // instantiate ahead of the run
            let template = module.get(namespace.into(), name.into())?;
            let instance = template.instantiate()?.typed()?;

            // call
            self.run_with(instance)?
        }
        Ok(())
    }

    fn run(
        &self,
        filename: ::std::path::PathBuf,
        wasm: WasmRuntimeType,
    ) -> Result<()> {
        let Some(ty) = validate_filename(&filename) else {
            bail!(InvalidData, "unsupported path: {}", filename.display())
        };
        dispatch!(
            ty,
            self.run_native(filename),
            self.run_polytime(filename),
            match wasm {
                #[cfg(feature = "dylib-wasm-wasmtime")]
                WasmRuntimeType::Wasmtime => self.run_wasmtime(filename),
            },
        )
    }
}

/// Execute one guest work exactly once.
///
/// The guest is compiled, loaded and instantiated before the work is driven,
/// so a profiler attached to this process sees one guest invocation rather
/// than a measurement harness around it.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    /// Directory the compiled guest artifact is left in
    ///
    /// A profiler attached to a run that compiles measures the compiler, so
    /// a verification pass compiles once into a kept directory and then
    /// profiles a second run given the artifact path directly.
    #[arg(long, value_name = "DIR")]
    artifact_dir: Option<::std::path::PathBuf>,

    /// Target module package features
    #[arg(long, value_name = "FEATURE")]
    features: Option<String>,

    /// Prices every Polytime lane with one disposable query before placement
    ///
    /// An unmeasured environment leaves every region on its reference-only
    /// internal-Wasm candidate, so without this the Cranelift-compiled lane
    /// is never reached however the engine was built.
    #[cfg(feature = "dylib-polytime")]
    #[arg(long)]
    measure_lanes: bool,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    /// Target module name
    #[arg(long)]
    name: Option<String>,

    /// Target module namespace
    #[arg(long)]
    namespace: Option<String>,

    /// Target module package
    #[arg(long, value_name = "PACKAGE")]
    package: Vec<String>,

    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeEngineBuilder,

    /// Target module profile
    #[arg(long, value_name = "PROFILE", default_value = "dev")]
    profile: String,

    /// Target triple
    #[arg(long, value_name = "TARGET")]
    target: Vec<String>,

    /// Target toolchain
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,

    /// Target wasm module runtime
    #[arg(long, value_name = "RUNTIME", default_value = "wasmtime")]
    wasm: WasmRuntimeType,

    /// Target work position in the module's own ordered table
    ///
    /// A PolyASM work carries no name, so this is the only key that picks one
    /// work out of an artifact on every engine alike.
    #[arg(long, value_name = "INDEX")]
    work: Option<usize>,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

impl Builder {
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self {
            artifact_dir,
            features,
            #[cfg(feature = "dylib-polytime")]
            measure_lanes,
            mut files,
            name,
            namespace,
            package,
            #[cfg(feature = "dylib-polytime")]
            polytime,
            profile,
            target,
            toolchain,
            wasm,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
            work,
        } = self;

        // build packages
        let mut temp = None;
        if files.is_empty() {
            temp = crate::guest::Build {
                artifact_dir: artifact_dir.as_deref(),
                features: features.as_deref(),
                package: &package,
                profile: &profile,
                target: &target,
                toolchain: toolchain.as_deref(),
            }
            .run(&mut files)?
        }

        // create engines
        let engine = EngineSet {
            #[cfg(feature = "dylib-polytime")]
            measure_lanes,
            name,
            namespace,
            #[cfg(feature = "dylib-polytime")]
            polytime: polytime.build()?,
            rt: rt.build_local()?,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime: wasmtime.build()?,
            work,
        };

        // start running
        for filename in files {
            engine.run(filename, wasm)?
        }
        Ok(())
    }
}
