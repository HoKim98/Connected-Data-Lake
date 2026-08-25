use std::{
    fs,
    mem::transmute,
    process::{Command, Stdio, exit},
    str::FromStr,
    time::Duration,
};

use clap::Parser;
use criterion::{Bencher, Criterion};
use jiff::SignedDuration;
use pprof::criterion::{Output, PProfProfiler};
use regex::Regex;
use tempfile::TempDir;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        Symbol,
        handle::{GuestWorkHandle, GuestWorkHandleExt, TypedGuestWork},
        native::NativeWorkModule,
        wasmer::{WasmerBackend, WasmerEngine},
        wasmtime::{WasmtimeEngine, WasmtimeEngineBuilder},
    },
    error::{Error, bail},
    path::PathBuf,
    primitive::SignedPrimitive,
    result::Result,
    runtime::LocalRuntime,
};

use polyasm_host::map_result as polyasm_map_result;
use polyasm_runtime::local_host_bound_environment;

use crate::{
    gateway::{
        NAME, NAMESPACE,
        polyasm::{
            Engine as PolytimeEngine, EngineBuilder as PolytimeEngineBuilder,
            WORK as POLYASM_WORK,
        },
    },
    watcher::{ModuleType, validate_filename},
};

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

    #[command(flatten)]
    polytime: PolytimeEngineBuilder,

    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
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
            polytime,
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
            polytime: polytime.build()?,
            profile,
            rt: rt.build_local()?,
            wasmtime: wasmtime.build()?,
        })
    }
}

struct EngineSet {
    criterion: Criterion,
    name: Option<Regex>,
    namespace: Option<Regex>,
    oneshot: bool,
    polytime: PolytimeEngine,
    profile: String,
    rt: LocalRuntime,
    wasmtime: WasmtimeEngine,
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
        let module = unsafe { NativeWorkModule::new(&path)? };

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

    /// Benchmarks one `.poly` guest on the PolyASM engine.
    ///
    /// The template is built and instantiated before the timed closure runs,
    /// so what criterion measures is a guest that is already compiled, loaded
    /// and instantiated -- the same starting state `bench_wasm` gives the
    /// wasmtime side.
    fn bench_polyasm(&mut self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let path: PathBuf = filename.clone().try_into()?;
        let module = self.polytime.load(&path)?;
        let environment = polyasm_map_result(local_host_bound_environment(
            self.polytime.workload(),
        ))?;

        // instantiate ahead of the measurement
        let template = module.get(POLYASM_WORK, &environment)?;
        let instance = template.instantiate()?.typed()?;

        // call
        let id = filename.file_name().unwrap().to_string_lossy();
        self.bench_with(&id, NAMESPACE, NAME, instance);
        Ok(())
    }

    fn bench_wasm(
        &mut self,
        filename: ::std::path::PathBuf,
        rt: WasmRuntimeType,
    ) -> Result<()> {
        match rt {
            // WasmRuntimeType::Wamr => self.bench_wasm_wamr(filename),
            WasmRuntimeType::WasmerCranelift => {
                let backend = WasmerBackend::Cranelift;
                self.bench_wasm_wasmer(filename, backend)
            }
            WasmRuntimeType::WasmerLLVM => {
                let backend = WasmerBackend::LLVM;
                self.bench_wasm_wasmer(filename, backend)
            }
            WasmRuntimeType::WasmerWamr => {
                let backend = WasmerBackend::Wamr;
                self.bench_wasm_wasmer(filename, backend)
            }
            WasmRuntimeType::Wasmtime => self.bench_wasm_wasmtime(filename),
        }
    }

    // fn bench_wasm_wamr(
    //     &mut self,
    //     filename: ::std::path::PathBuf,
    // ) -> Result<()> {
    //     let engine: WamrRuntime<u32> = WamrRuntime::try_default()?;
    //     let path = filename.to_string_lossy();
    //     let module = engine.load(&path)?;

    //     for symbol in module.symbols() {
    //         if self
    //             .namespace
    //             .as_ref()
    //             .is_some_and(|re| !re.is_match(&symbol.namespace))
    //             || self
    //                 .name
    //                 .as_ref()
    //                 .is_some_and(|re| !re.is_match(&symbol.name))
    //         {
    //             continue;
    //         }

    //         let Symbol { namespace, name } = symbol;
    //         let template = module.get(namespace.clone(), name.clone())?;
    //         let mut pool = template.create_pool_wasm32();
    //         let instance = self
    //             .rt
    //             .block_on(async move { pool.instantiate().await })?
    //             .typed()?;

    //         let id = filename.file_name().unwrap().to_string_lossy();
    //         self.bench_with(&id, &namespace, &name, instance)
    //     }
    //     Ok(())
    // }

    fn bench_wasm_wasmer(
        &mut self,
        filename: ::std::path::PathBuf,
        backend: WasmerBackend,
    ) -> Result<()> {
        let engine = WasmerEngine::new(backend);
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

    fn bench_wasm_wasmtime(
        &mut self,
        filename: ::std::path::PathBuf,
    ) -> Result<()> {
        type Arch = u32;

        // load
        let module = self.wasmtime.load::<Arch>(&filename)?;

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
    // Wamr,
    WasmerCranelift,
    WasmerLLVM,
    WasmerWamr,
    Wasmtime,
}

impl FromStr for WasmRuntimeType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            // "wamr" => Ok(Self::Wamr),
            "wasmer-cranelift" => Ok(Self::WasmerCranelift),
            "wasmer-llvm" => Ok(Self::WasmerLLVM),
            "wasmer-wamr" => Ok(Self::WasmerWamr),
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
        let mut dir = None;
        if files.is_empty() {
            // create an artifact directory
            let dir = dir.get_or_try_insert_with(TempDir::new)?;

            // build a command
            let mut command = Command::new("cargo");
            if let Some(toolchain) = &toolchain {
                command.arg(format!("+{toolchain}"));
            }
            command
                .arg("-Z")
                .arg("unstable-options")
                .arg("build")
                .arg("--artifact-dir")
                .arg(dir.path())
                .arg("--profile")
                .arg(&profile);

            if let Some(features) = &features {
                command.arg("--features");
                command.arg(features);
            }

            for package in &package {
                command.arg("--package");
                command.arg(package);
            }
            for target in &target {
                command.arg("--target");
                command.arg(target);
            }

            // execute
            let status = command.status()?;
            if !status.success() {
                exit(status.code().unwrap_or_default())
            }

            // apply
            for entry in fs::read_dir(dir.path())? {
                let entry = entry?;
                let path = entry.path();
                if validate_filename(&path).is_some() {
                    files.push(path)
                }
            }
        }

        // create engines
        let mut engine = engine.build(rt, &profile)?;

        // start benchmarking
        for filename in files {
            match validate_filename(&filename) {
                Some(ModuleType::Native) => engine.bench_native(filename)?,
                Some(ModuleType::Polyasm) => engine.bench_polyasm(filename)?,
                Some(ModuleType::Wasm) => engine.bench_wasm(filename, wasm)?,
                None => {
                    bail!(
                        InvalidData,
                        "unsupported path: {}",
                        filename.display()
                    )
                }
            }
        }
        Ok(())
    }
}
