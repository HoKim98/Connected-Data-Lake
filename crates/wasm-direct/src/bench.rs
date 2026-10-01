use std::{
    io::Write,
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
    primitive::SignedPrimitive,
    result::Result,
    runtime::LocalRuntime,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

use crate::{guest::dispatch, watcher::validate_filename};

/// Drops the kernel's page, dentry and inode caches before one measurement.
///
/// The write itself is attempted first, because a process that already holds
/// the privilege owes nothing to another program: the file is one byte wide
/// and writing it is the whole of the operation.
///
/// A process that does not hold it reaches the same file through `sudo`,
/// which is executed directly. No shell stands between: the pipeline this
/// replaces spelled `bash -c "echo 3 | sudo tee ..."`, which put a shell, a
/// builtin and a pipe in front of one write, and answered a quoting mistake
/// inside that string as an ordinary non-zero status the caller read as a
/// kernel refusal.
fn cleanup() -> Result<()> {
    const DROP: &str = "/proc/sys/vm/drop_caches";
    const ASKED: &[u8] = b"3\n";

    if ::std::fs::write(DROP, ASKED).is_ok() {
        return Ok(());
    }

    let mut child = Command::new("sudo")
        .arg("tee")
        .arg(DROP)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    match child.stdin.take() {
        Some(mut asking) => asking.write_all(ASKED)?,
        None => bail!(Other, "sudo took no stdin to write the request on"),
    }
    let status = child.wait()?;

    // validate
    if !status.success() {
        bail!(Other, "failed to cleanup");
    }

    // done
    Ok(())
}

/// The guest package measured when a request names neither a path nor a
/// package.
const DEFAULT_PACKAGE: &str = "polyasm-bench-guest";

/// The features [`DEFAULT_PACKAGE`] is built with as a native library.
const DEFAULT_FEATURES: &str = "unwind";

#[derive(Debug, Parser)]
#[group(skip)]
struct ProfilerBuilder {
    /// The sample frequency for benchmarks run
    #[arg(long, default_value_t = 99)]
    frequency: i32,
}

impl ProfilerBuilder {
    /// Creates a [`PProfProfiler`].
    #[inline]
    fn build(self) -> Result<PProfProfiler<'static, 'static>> {
        let Self { frequency } = self;

        let output = Output::Flamegraph(None);
        Ok(PProfProfiler::new(frequency, output))
    }
}

#[derive(Debug, Parser)]
#[group(skip)]
struct CriterionBuilder {
    /// The confidence level for benchmarks run
    #[arg(long, default_value_t = 0.95)]
    confidence_level: f64,

    /// The measurement time for benchmarks run
    #[arg(long, default_value = "5s")]
    measurement_time: SignedDuration,

    /// The noise threshold for benchmarks run
    #[arg(long, default_value_t = 0.01)]
    noise_threshold: f64,

    /// The number of resamples for benchmarks run
    #[arg(long, default_value_t = 100_000)]
    nresamples: usize,

    /// Enables plotting
    #[arg(long)]
    plots: bool,

    #[command(flatten)]
    profiler: ProfilerBuilder,

    /// The size of the sample for benchmarks run
    #[arg(long, default_value_t = 100)]
    sample_size: usize,

    /// The default significance level for benchmarks run
    #[arg(long, default_value_t = 0.05)]
    significance_level: f64,

    /// The warm-up time for benchmarks run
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

        #[inline]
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

    /// Runs each benchmark only once
    #[arg(long)]
    oneshot: bool,

    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeLaneBuilder,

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
    polytime: polytime::PolytimeLane,
    profile: String,
    rt: LocalRuntime,
    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
}

impl EngineSet {
    /// Registers one work as a benchmark, or leaves it unmeasured.
    ///
    /// A work that refuses answers a value, and a refusal that reached
    /// `unwrap` inside the measured closure took the whole process with it:
    /// one scenario's refusal left every scenario after it unmeasured, so a
    /// run that could have reported seven numbers reported none. Asking the
    /// work once before the benchmark is registered is what keeps a refusal
    /// to the one row it belongs to.
    ///
    /// The probe is a call and not a guess, so a work that answers here is a
    /// work the measurement can drive. The `unwrap` inside the closure stays:
    /// a work that answered once and then refuses mid-measurement is an
    /// anomaly, and swallowing it would time a failure path as though it were
    /// the work. A row that is missing says more than a row that is wrong.
    fn bench_with<T: GuestWorkHandle>(
        &mut self,
        id: &str,
        namespace: &str,
        name: &str,
        lane: Option<&str>,
        mut instance: TypedGuestWork<(), (), T>,
    ) {
        // cleanup
        let cleaned = cleanup();
        if cleaned.is_err() {
            #[cfg(feature = "tracing")]
            ::tracing::warn!(
                "{id}::{namespace}::{name} is left unmeasured because the \
                 run before it could not be cleaned up: {cleaned:?}"
            );
            return;
        }

        // oneshot
        if self.oneshot {
            let ran = self.rt.block_on(async { instance().await });
            if ran.is_err() {
                #[cfg(feature = "tracing")]
                ::tracing::warn!("{id}::{namespace}::{name} refuses: {ran:?}");
            }
            return;
        }

        // probe
        let probed = self.rt.block_on(async { instance().await });
        if probed.is_err() {
            #[cfg(feature = "tracing")]
            ::tracing::warn!(
                "{id}::{namespace}::{name} is left unmeasured because the \
                 work refuses: {probed:?}"
            );
            return;
        }

        // initialize
        let runner = &self.rt;
        let f = |b: &mut Bencher<'_>| {
            let mut b = b.to_async(runner);
            let routine = || {
                // SAFETY: The lifetime is bound to the closure.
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
        //
        // The lane comes last, after the profile, because an engine that
        // answers one lane adds nothing there and a row of it reads exactly as
        // it always has. A PolyASM row carries which of the two retired it,
        // which is the one thing two rows of one container under one profile
        // differ by.
        let profile = &self.profile;
        let mut id = format!("{id}::{namespace}::{name}::{profile}");
        if let Some(lane) = lane {
            id.push_str("::");
            id.push_str(lane);
        }
        self.criterion.bench_function(&id, f);
    }

    /// Returns whether one symbol survives the declared filters.
    ///
    /// One reading of the two patterns, so a lane cannot be stricter or looser
    /// than the lane it is compared against. Four engines wrote this out four
    /// times, and four copies of a filter are four chances for a comparison to
    /// measure two different selections and report them side by side.
    #[inline]
    fn accepts(&self, namespace: &str, name: &str) -> bool {
        !self
            .namespace
            .as_ref()
            .is_some_and(|re| !re.is_match(namespace))
            && !self.name.as_ref().is_some_and(|re| !re.is_match(name))
    }

    /// Benchmarks every selected work of a native module.
    ///
    /// A native guest and nothing else. No container is looked for beside the
    /// object and no guest memory is reserved from one, because a native guest
    /// addresses none: an object that does is an emitted PolyASM image, which
    /// belongs to the lane that emits it and is refused by
    /// [`crate::guest::open_native`] rather than entered here against a
    /// mapping this lane never made.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "bench_native",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn bench_native(&mut self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        //
        // SAFETY: the library is one this caller named, and what it may
        // refuse to open is answered before it is mapped.
        let module = unsafe { crate::guest::open_native(&filename) }?;

        // get symbols
        let mut symbols = self.rt.block_on(module.symbols())?;
        symbols.sort();
        for symbol in symbols {
            // filter
            if !self.accepts(&symbol.namespace, &symbol.name) {
                continue;
            }

            // get a template
            let Symbol { namespace, name } = symbol.clone();
            // SAFETY: the module was opened through the door that refuses a
            // library this process cannot resolve, and a work symbol of a
            // native guest carries the work ABI this binary's bindings write.
            let template =
                unsafe { module.get(namespace.clone(), name.clone()) }?;

            // instantiate
            let instance = template.instantiate()?.typed()?;

            // call
            let id = filename.file_name().unwrap().to_string_lossy();
            self.bench_with(&id, &namespace, &name, None, instance)
        }
        Ok(())
    }

    /// Benchmarks every selected work of one PolyASM container.
    ///
    /// The lane the container is entered on is declared, carried by
    /// [`polytime::PolytimeLane`] and read off it here. Before this,
    /// the arm this replaces named the container's own file with its extension
    /// replaced and handed *that* to the native lane, so a benchmark of a
    /// `.poly` measured whatever shared object happened to lie beside it: an
    /// image from an older revision, from another engine's flags, or from a
    /// build that never ran at all. The engine this file held was never read.
    ///
    /// The image, where one is emitted, is written when the container is
    /// opened and by this process. So what a row reports is a guest this run
    /// compiled under the flags this run was given.
    ///
    /// A row is named after the container this command was handed, which is
    /// what every other lane of this file does with what it was handed. The
    /// image is this run's own output and stands in a directory the lane
    /// removes, so a row carrying its name would name a file no reader finds
    /// and would say nothing about which container was measured.
    ///
    /// Which lane retired the work is written after the profile, because one
    /// container measured on both lanes answers two rows that agree on every
    /// other part of the name.
    ///
    /// The template is built and instantiated before the timed closure runs, so
    /// what criterion measures is a guest that is already compiled, loaded and
    /// instantiated, the same starting state the Wasmtime side is given.
    #[cfg(feature = "dylib-polytime")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "bench_polytime",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn bench_polytime(&mut self, filename: ::std::path::PathBuf) -> Result<()> {
        // load
        let module = self.polytime.open(&filename)?;

        // get symbols
        let id = filename.file_name().unwrap_or_default().to_string_lossy();
        let lane = module.mode().name();
        for symbol in module.symbols() {
            // filter
            if !self.accepts(&symbol.namespace, &symbol.name) {
                continue;
            }

            // get a template, and instantiate
            let instance = module.get(&symbol)?.instantiate()?.typed()?;

            // call
            self.bench_with(
                &id,
                &symbol.namespace,
                &symbol.name,
                Some(lane),
                instance,
            )
        }
        Ok(())
    }

    /// Benchmarks one `.wasm` module on the runtime a caller named.
    ///
    /// Which runtime claims the module is declared and never inferred, for the
    /// reason every lane of this file is declared: a run that answered a
    /// module on whichever engine happened to accept it would report one
    /// engine's time under another engine's name.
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "bench_wasm_wasmer",
        level = tracing::Level::INFO,
        skip(self, backend),
        err(Display),
    ))]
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
            if !self.accepts(&symbol.namespace, &symbol.name) {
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
            self.bench_with(&id, namespace, name, None, instance)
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "bench_wasm_wasmtime",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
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
        // this run is given.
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
            if !self.accepts(symbol.namespace, symbol.name) {
                continue;
            }

            // get a template
            let Symbol { namespace, name } = symbol;
            let template = module.get(namespace.into(), name.into())?;

            // instantiate
            let instance = template.instantiate()?.typed()?;

            // call
            let id = filename.file_name().unwrap().to_string_lossy();
            self.bench_with(&id, namespace, name, None, instance)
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

    #[inline]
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

/// Execute a standalone benchmarker
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    #[command(flatten)]
    engine: EngineSetBuilder,

    /// Target module package features
    #[arg(short = 'F', long, value_name = "FEATURE")]
    features: Option<String>,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    #[cfg(feature = "machine-targets")]
    #[command(flatten)]
    machine: crate::machine::Selection,

    /// Machine benchmark measurements, written without plot artifacts.
    #[cfg(feature = "machine-targets")]
    #[arg(long, default_value = "PERF.csv", value_name = "PERF.csv")]
    machine_perf: ::std::path::PathBuf,

    /// Target module package
    #[arg(short = 'p', long, value_name = "PACKAGE")]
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
    #[arg(long, value_name = "RUNTIME")]
    wasm: Option<WasmRuntimeType>,
}

impl Builder {
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self {
            engine,
            features,
            mut files,
            #[cfg(feature = "machine-targets")]
            machine,
            #[cfg(feature = "machine-targets")]
            machine_perf,
            package,
            profile,
            target,
            toolchain,
            wasm,
        } = self;

        // build packages
        //
        // A request that names neither a path nor a package measures the
        // PolyASM benchmark guest as a native library, the same build the
        // native lane of `polyasm-bench-runner` measures.
        let (package, features) = match (files.is_empty(), package.is_empty())
        {
            (true, true) => (
                vec![DEFAULT_PACKAGE.into()],
                features.or_else(|| Some(DEFAULT_FEATURES.into())),
            ),
            _ => (package, features),
        };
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

        #[cfg(feature = "machine-targets")]
        if machine.selected() {
            #[cfg(feature = "tracing")]
            ::wasm_direct_core::edma::EDMABuilder::observe(rt.edma.openark);
            if engine.name.is_some()
                || engine.namespace.is_some()
                || wasm.is_some()
            {
                bail!(
                    InvalidInput,
                    "machine benchmarks use --machine-record and its register ABI"
                )
            }
            let result = machine.bench(crate::machine::Benchmarking {
                files: &files,
                output: &machine_perf,
                samples: if engine.oneshot {
                    1
                } else {
                    engine.criterion.sample_size
                },
            });
            drop(temp);
            return result;
        }

        // create engines
        let mut engine = engine.build(rt, &profile)?;

        // start benchmarking
        for filename in &files {
            // An image an earlier `build` left beside a container this
            // request also names is passed over rather than measured: the
            // container is what the PolyASM lane emits from, and a row read
            // off a stale image would report this run's flags over another
            // run's artifact.
            if crate::guest::is_emitted_image(&files, filename) {
                continue;
            }
            let filename = filename.clone();

            // A precompiled artifact is asked for by name rather than found
            // beside the module, exactly as `run` asks for it: preferring a
            // sibling whenever one exists would make "did this process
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
                match wasm {
                    Some(wasm) => engine.bench_wasm(filename, wasm)?,
                    #[cfg(feature = "dylib-wasm-wasmtime")]
                    None => engine
                        .bench_wasm(filename, WasmRuntimeType::Wasmtime)?,
                    #[cfg(not(feature = "dylib-wasm-wasmtime"))]
                    None => bail!(
                        Unsupported,
                        "a WebAssembly runtime must be selected"
                    ),
                },
            )
        }
        drop(temp);
        Ok(())
    }
}
