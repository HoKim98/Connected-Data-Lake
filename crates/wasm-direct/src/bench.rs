use std::{
    mem::transmute,
    process::{Command, Stdio},
    str::FromStr,
    time::Duration,
};

use clap::Parser;
use criterion::{Bencher, Criterion};
use jiff::SignedDuration;
use pprof::criterion::{Output, PProfProfiler};
use regex::Regex;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        self, Symbol,
        handle::{GuestWorkHandle, GuestWorkHandleExt, TypedGuestWork},
    },
    error::{Error, bail},
    path::PathBuf,
    primitive::SignedPrimitive,
    result::Result,
    runtime::LocalRuntime,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

use crate::{guest::dispatch, watcher::validate_filename};

fn cleanup() -> Result<()> {
    // execute a command
    let mut command = Command::new("bash");
    let status = command
        .arg("-c")
        .arg("echo 3 | sudo tee /proc/sys/vm/drop_caches")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;

    // validate
    if !status.success() {
        bail!(Other, "failed to cleanup");
    }

    // done
    Ok(())
}

#[derive(Debug, Parser)]
#[group(skip)]
struct ProfilerBuilder {
    /// The sample frequency for benchmarks run.
    #[arg(long, default_value_t = 99)]
    frequency: i32,
}

impl ProfilerBuilder {
    /// Creates a [`PProfProfiler`].
    fn build(self) -> Result<PProfProfiler<'static, 'static>> {
        let Self { frequency } = self;

        let output = Output::Flamegraph(None);
        Ok(PProfProfiler::new(frequency, output))
    }
}

#[derive(Debug, Parser)]
#[group(skip)]
struct CriterionBuilder {
    /// The confidence level for benchmarks run.
    #[arg(long, default_value_t = 0.95)]
    confidence_level: f64,

    /// The measurement time for benchmarks run.
    #[arg(long, default_value = "5s")]
    measurement_time: SignedDuration,

    /// The noise threshold for benchmarks run.
    #[arg(long, default_value_t = 0.01)]
    noise_threshold: f64,

    /// The number of resamples for benchmarks run.
    #[arg(long, default_value_t = 100_000)]
    nresamples: usize,

    /// Enables plotting.
    #[arg(long)]
    plots: bool,

    #[command(flatten)]
    profiler: ProfilerBuilder,

    /// The size of the sample for benchmarks run.
    #[arg(long, default_value_t = 100)]
    sample_size: usize,

    /// The default significance level for benchmarks run.
    #[arg(long, default_value_t = 0.05)]
    significance_level: f64,

    /// The warm-up time for benchmarks run.
    #[arg(long, default_value = "3s")]
    warmup_time: SignedDuration,
}

impl CriterionBuilder {
    /// Creates a [`Criterion`].
    fn build(self) -> Result<Criterion> {
        let Self {
            confidence_level,
            measurement_time,
            noise_threshold,
            nresamples,
            plots,
            profiler,
            sample_size,
            significance_level,
            warmup_time,
        } = self;

        fn get_duration(duration: SignedDuration) -> Result<Duration> {
            match duration.as_nanos() {
                ..0 => bail!(InvalidInput, "cannot use negative duration"),
                0 => bail!(InvalidInput, "cannot use zero duration"),
                nanos => Ok(Duration::from_nanos_u128(nanos.to_unsigned())),
            }
        }

        let mut c = Criterion::default()
            .confidence_level(confidence_level)
            .measurement_time(get_duration(measurement_time)?)
            .noise_threshold(noise_threshold)
            .nresamples(nresamples)
            .sample_size(sample_size)
            .significance_level(significance_level)
            .warm_up_time(get_duration(warmup_time)?)
            .with_output_color(true)
            .with_profiler(profiler.build()?);
        if plots {
            c = c.with_plots()
        }
        Ok(c)
    }
}

#[derive(Debug, Parser)]
#[group(skip)]
struct EngineSetBuilder {
    #[command(flatten)]
    criterion: CriterionBuilder,

    /// Target module name
    #[arg(long)]
    name: Option<String>,

    /// Target module namespace
    #[arg(long)]
    namespace: Option<String>,

    /// Runs each benchmark only once.
    #[arg(long)]
    oneshot: bool,

    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeEngineBuilder,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

impl EngineSetBuilder {
    /// Creates an [`EngineSet`].
    fn build(
        self,
        rt: RuntimeBuilder,
        guest_profile: &str,
    ) -> Result<EngineSet> {
        let Self {
            criterion,
            name,
            namespace,
            oneshot,
            #[cfg(feature = "dylib-polytime")]
            polytime,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        let host_profile = env!("PROFILE");
        let profile = if host_profile == guest_profile {
            host_profile.into()
        } else {
            format!("{host_profile}_{guest_profile}")
        };

        Ok(EngineSet {
            criterion: criterion.build()?,
            name: name.map(|ref re| Regex::new(re)).transpose()?,
            namespace: namespace.map(|ref re| Regex::new(re)).transpose()?,
            oneshot,
            #[cfg(feature = "dylib-polytime")]
            polytime: polytime.build()?,
            profile,
            rt: rt.build_local()?,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime: wasmtime.build()?,
        })
    }
}

struct EngineSet {
    criterion: Criterion,
    name: Option<Regex>,
    namespace: Option<Regex>,
    oneshot: bool,
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeEngine,
    profile: String,
    rt: LocalRuntime,
    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
}

impl EngineSet {
    fn bench_with<T: GuestWorkHandle>(
        &mut self,
        id: &str,
        namespace: &str,
        name: &str,
        mut instance: TypedGuestWork<(), (), T>,
    ) {
        // cleanup
        cleanup().unwrap();

        // oneshot
        if self.oneshot {
            let routine = || async move { instance().await.unwrap() };
            return self.rt.block_on(routine());
        }

        // initialize
        let runner = &self.rt;
        let f = |b: &mut Bencher<'_>| {
            let mut b = b.to_async(runner);
            let routine = || {
                // SAFETY: The lifetime was bound to the closure.
                let instance = unsafe {
                    transmute::<
                        &mut TypedGuestWork<(), (), T>,
                        &mut TypedGuestWork<(), (), T>,
                    >(&mut instance)
                };
                async move { instance().await.unwrap() }
            };
            b.iter(routine)
        };

        // call
        let profile = &self.profile;
        let id = format!("{id}::{namespace}::{name}::{profile}");
        self.criterion.bench_function(&id, f);
    }

    fn bench_native(&mut self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let path: PathBuf = filename.clone().try_into()?;
        let module = unsafe { dylib::native::NativeWorkModule::new(&path)? };

        // get symbols
        let mut symbols = self.rt.block_on(module.symbols())?;
        symbols.sort();
        for symbol in symbols {
            // filter
            if self
                .namespace
                .as_ref()
                .is_some_and(|re| !re.is_match(&symbol.namespace))
                || self
                    .name
                    .as_ref()
                    .is_some_and(|re| !re.is_match(&symbol.name))
            {
                continue;
            }

            // get a template
            let Symbol { namespace, name } = symbol.clone();
            let template =
                unsafe { module.get(namespace.clone(), name.clone())? };

            // instantiate
            let instance = template.instantiate().typed()?;

            // call
            let id = filename.file_name().unwrap().to_string_lossy();
            self.bench_with(&id, &namespace, &name, instance)
        }
        Ok(())
    }

    /// Benchmarks one `.poly` guest on the Polytime engine.
    ///
    /// The template is built and instantiated before the timed closure runs,
    /// so what criterion measures is a guest that is already compiled, loaded
    /// and instantiated -- the same starting state `bench_wasm` gives the
    /// wasmtime side.
    #[cfg(feature = "dylib-polytime")]
    fn bench_polytime(&mut self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let mut module = self.polytime.load(&filename)?;

        // instantiate ahead of the measurement
        //
        // A PolyASM artifact publishes one work per offloadable graph unit, so
        // every published identity is measured in turn rather than the module
        // being refused for carrying more than one.
        for id in module.ids() {
            // price every lane on one discarded representative query
            //
            // An unmeasured placement leaves every region on its reference-only
            // internal-Wasm candidate, so the guest criterion times would never
            // reach a compiled lane at all. This query is run and thrown away
            // before the timed closure exists.
            let mut measurement: TypedGuestWork<(), (), _> =
                module.measure(id)?.typed()?;
            self.rt.block_on(async { measurement().await })?;
            // Completion is guest execution too, so it is deferred into the
            // runtime for the same reason the query above is:
            // `complete_lane_measurement` runs the guest's real `Dealloc` role
            // and then measures every demanded region the run never reached.
            // Both execute guest bodies, and a host call in one of them
            // needing a work context aborts the process rather than returning
            // an error.
            let measured = self
                .rt
                .block_on(async { measurement.complete_lane_measurement() })?;
            drop(measurement);
            module.publish(&measured)?;

            let instance = module.get(id)?.instantiate()?.typed()?;

            // call
            //
            // PolyASM deleted `export` and `import`, so a work carries neither
            // a namespace nor a name: the artifact addresses its work table by
            // numeric identity alone.
            let file = filename.file_name().unwrap().to_string_lossy();
            let id = format!("{id:#010x}");
            self.bench_with(&file, "", &id, instance);
        }
        Ok(())
    }

    fn bench_wasm(
        &mut self,
        filename: ::std::path::PathBuf,
        rt: WasmRuntimeType,
    ) -> Result<()> {
        match rt {
            #[cfg(feature = "wasmer-compiler-cranelift")]
            WasmRuntimeType::WasmerCranelift => {
                let backend = dylib::wasmer::WasmerBackend::Cranelift;
                self.bench_wasm_wasmer(filename, backend)
            }
            #[cfg(feature = "wasmer-compiler-llvm")]
            WasmRuntimeType::WasmerLLVM => {
                let backend = dylib::wasmer::WasmerBackend::LLVM;
                self.bench_wasm_wasmer(filename, backend)
            }
            #[cfg(feature = "wasmer-runtime-wamr")]
            WasmRuntimeType::WasmerWamr => {
                let backend = dylib::wasmer::WasmerBackend::Wamr;
                self.bench_wasm_wasmer(filename, backend)
            }
            #[cfg(feature = "dylib-wasm-wasmtime")]
            WasmRuntimeType::Wasmtime => {
                self.bench_wasm_wasmtime(filename, false)
            }
        }
    }

    #[cfg(feature = "dylib-wasm-wasmer")]
    fn bench_wasm_wasmer(
        &mut self,
        filename: ::std::path::PathBuf,
        backend: dylib::wasmer::WasmerBackend,
    ) -> Result<()> {
        let engine = dylib::wasmer::WasmerEngine::new(backend);
        let path = filename.to_string_lossy();
        let module = engine.load::<u32>(&path)?;

        // get symbols
        let mut symbols: Vec<_> = module.symbols().collect();
        symbols.sort();
        for symbol in symbols {
            // filter
            if self
                .namespace
                .as_ref()
                .is_some_and(|re| !re.is_match(&symbol.namespace))
                || self
                    .name
                    .as_ref()
                    .is_some_and(|re| !re.is_match(&symbol.name))
            {
                continue;
            }

            // get a template
            let Symbol {
                ref namespace,
                ref name,
            } = symbol;
            let template = module.get(namespace.into(), name.into())?;

            // instantiate
            let instance = template.instantiate()?.typed()?;

            // call
            let id = filename.file_name().unwrap().to_string_lossy();
            self.bench_with(&id, namespace, name, instance)
        }
        Ok(())
    }

    /// Benchmarks every selected work of one Wasmtime module.
    ///
    /// `precompiled` names which loader is used and is never inferred here.
    /// The load, the template and the instantiation all happen before
    /// `bench_with`, so a criterion sample never contains a compilation
    /// either way; what a `.wasm` adds is one whole-module Cranelift compile
    /// inside the process, which a profiler wrapped around the process does
    /// see even though the reported per-iteration times do not.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    fn bench_wasm_wasmtime(
        &mut self,
        filename: ::std::path::PathBuf,
        precompiled: bool,
    ) -> Result<()> {
        type Arch = u32;

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Loading a Wasmtime module: precompiled={precompiled}"
        );

        // load
        //
        // SAFETY: a precompiled artifact is one `precompile_module_file`
        // wrote from this binary's own engine configuration into a directory
        // this run was given.
        let module = match precompiled {
            true => unsafe {
                self.wasmtime.load_precompiled::<Arch>(&filename)?
            },
            false => self.wasmtime.load::<Arch>(&filename)?,
        };

        // get symbols
        let mut symbols: Vec<_> = module.symbols().collect();
        symbols.sort();
        for symbol in symbols {
            // filter
            if self
                .namespace
                .as_ref()
                .is_some_and(|re| !re.is_match(&symbol.namespace))
                || self
                    .name
                    .as_ref()
                    .is_some_and(|re| !re.is_match(&symbol.name))
            {
                continue;
            }

            // get a template
            let Symbol { namespace, name } = symbol;
            let template = module.get(namespace.into(), name.into())?;

            // instantiate
            let instance = template.instantiate()?.typed()?;

            // call
            let id = filename.file_name().unwrap().to_string_lossy();
            self.bench_with(&id, namespace, name, instance)
        }
        Ok(())
    }
}

/// An enumeration for supported WebAssembly runtimes.
#[derive(Copy, Clone, Debug, Parser)]
enum WasmRuntimeType {
    #[cfg(feature = "wasmer-compiler-cranelift")]
    WasmerCranelift,
    #[cfg(feature = "wasmer-compiler-llvm")]
    WasmerLLVM,
    #[cfg(feature = "wasmer-runtime-wamr")]
    WasmerWamr,
    #[cfg(feature = "dylib-wasm-wasmtime")]
    Wasmtime,
}

impl FromStr for WasmRuntimeType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            #[cfg(feature = "wasmer-compiler-cranelift")]
            "wasmer-cranelift" => Ok(Self::WasmerCranelift),
            #[cfg(feature = "wasmer-compiler-llvm")]
            "wasmer-llvm" => Ok(Self::WasmerLLVM),
            #[cfg(feature = "wasmer-runtime-wamr")]
            "wasmer-wamr" => Ok(Self::WasmerWamr),
            #[cfg(feature = "dylib-wasm-wasmtime")]
            "wasmtime" => Ok(Self::Wasmtime),
            other => bail!(InvalidInput, "unknown wasm runtime: {other}"),
        }
    }
}

/// Execute a standalone benchmarker.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    #[command(flatten)]
    engine: EngineSetBuilder,

    /// Target module package features
    #[arg(long, value_name = "FEATURE")]
    features: Option<String>,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    /// Target module package
    #[arg(long, value_name = "PACKAGE")]
    package: Vec<String>,

    /// Target module profile
    #[arg(long, value_name = "PROFILE", default_value = "production")]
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
}

impl Builder {
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self {
            engine,
            features,
            mut files,
            package,
            profile,
            target,
            toolchain,
            wasm,
        } = self;

        // build packages
        let mut temp = None;
        if files.is_empty() {
            temp = crate::guest::Build {
                artifact_dir: None,
                features: features.as_deref(),
                package: &package,
                profile: &profile,
                target: &target,
                toolchain: toolchain.as_deref(),
            }
            .run(&mut files)?
        }

        // create engines
        let mut engine = engine.build(rt, &profile)?;

        // start benchmarking
        for filename in files {
            // A precompiled artifact is asked for by name rather than found
            // beside the module, exactly as `run` asks for it: preferring a
            // sibling whenever one existed would make "did this process
            // compile?" depend on what an earlier one left behind.
            #[cfg(feature = "dylib-wasm-wasmtime")]
            if filename.extension().is_some_and(|ext| ext == "cwasm") {
                engine.bench_wasm_wasmtime(filename, true)?;
                continue;
            }
            let Some(ty) = validate_filename(&filename) else {
                bail!(InvalidData, "unsupported path: {}", filename.display())
            };
            dispatch!(
                ty,
                engine.bench_native(filename)?,
                engine.bench_polytime(filename)?,
                engine.bench_wasm(filename, wasm)?,
            )
        }
        drop(temp);
        Ok(())
    }
}
