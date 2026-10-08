//! Builds the guest for every lane and measures each scenario on each lane.
//!
//! One guest is measured on every named engine under one set of numbers: the
//! native engine over a shared object, Wasmtime over a `.wasm`, and the two
//! PolyASM lanes over one `.poly`. Each lane is one `wasm-direct bench`
//! process over its artifact, handed the same scenarios, the same criterion
//! settings, the same payload and the same pin, so a difference between two
//! rows is the engine. The PolyASM lanes reach the container through the
//! `polytime` runtimes `wasm-direct-dylib-polytime` composes: the emitting
//! lane through the ahead-of-time backend and the host machine's emission,
//! the in-process lane through the stepping backend. The run itself reads the
//! same container through a runtime of the PolyASM frontend and the cost
//! plugin, and reports its records, steps and price beside the timings.
//!
//! Every fact is one `key<TAB>value` line: `scenarios`, `src_bytes`, each
//! build's `*_build_exit`, `poly_records`, `poly_steps` and `poly_price`, and
//! for each lane `bench_<lane>_exit` and `sink_after_<lane>`, the bytes the
//! ePipe work left in its sink.

use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    path::{self, Path, PathBuf},
    process::{Command, ExitCode},
    time::Duration,
};

use clap::Args;
use polytime_frontend_polyasm::PolyasmFrontendOptions;
use polytime_plugin_cost::CostOptions;
use wasm_direct_example_polyasm_bench_guest::consts::{
    NAMESPACE, SINK, SOURCE,
};

use crate::{
    child::{self, Pin},
    consts::{
        ARTIFACTS_DIR, BENCH_TIMEOUT, BENCHMARKER, BENCHMARKER_FEATURES, BLOCK,
        BLOCKS, BUILD_ROOT, BUILD_TIMEOUT, CARGO, CONFIDENCE_LEVEL,
        CRITERION_DIR, EDMA_KIND, EMITTER, EMITTER_FEATURES, EMITTER_KEY,
        EMITTER_PACKAGE, GUEST_DIR, HOST_DIR, LANES, MEASUREMENT_TIME, OUTPUT,
        PACKAGE, POLYASM_BACKEND, POLYASM_TARGET, POLYASM_TOOLCHAIN, PROFILE,
        RANDOM, RUN_DIR, SAMPLE_SIZE, SCENARIOS, WARMUP_TIME, WASM_TARGET,
    },
    inspect::Survey,
    lane::{Artifact, Lane},
    output::Facts,
    scenarios,
};

/// Build the guest on every lane and measure each scenario
#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Where every build tree, artifact and record of this run stands
    #[arg(
        long,
        value_name = "DIR",
        env = "POLYASM_BENCH_BUILD_ROOT",
        default_value = BUILD_ROOT,
    )]
    build_root: PathBuf,

    /// The scenario lists whose works this run measures
    #[arg(
        long,
        value_name = "PATH",
        value_delimiter = ',',
        default_value = SCENARIOS,
    )]
    scenarios: Vec<PathBuf>,

    /// The engines this run measures the guest on
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = LANES)]
    lane: Vec<Lane>,

    /// The cargo profile the benchmarker and the guest are built under
    #[arg(long, value_name = "PROFILE", default_value = PROFILE)]
    profile: String,

    /// The benchmarker features this run is taken with
    #[arg(long, value_name = "FEATURES", default_value = BENCHMARKER_FEATURES)]
    features: String,

    /// A benchmarker already built; by default the run builds one under the
    /// build root
    #[arg(long, value_name = "PATH")]
    benchmarker: Option<PathBuf>,

    /// The PolyASM LLVM emitter the toolchain lowers the guest with; by
    /// default the run builds one under the build root
    #[arg(long, value_name = "PATH", env = "POLYASM_LLVM_EMITTER")]
    emitter: Option<PathBuf>,

    /// The guest package every lane measures
    #[arg(long, value_name = "PACKAGE", default_value = PACKAGE)]
    package: String,

    /// The target the PolyASM lanes' guest is compiled for
    #[arg(long, value_name = "TARGET", default_value = POLYASM_TARGET)]
    polyasm_target: String,

    /// The toolchain that carries the PolyASM target
    #[arg(
        long,
        value_name = "TOOLCHAIN",
        env = "POLYASM_BENCH_TOOLCHAIN",
        default_value = POLYASM_TOOLCHAIN,
    )]
    polyasm_toolchain: String,

    /// The codegen backend that lowers the PolyASM guest
    #[arg(long, value_name = "BACKEND", default_value = POLYASM_BACKEND)]
    polyasm_backend: String,

    /// The 4-KiB blocks of the payload the ePipe work copies
    #[arg(long, value_name = "BLOCKS", default_value_t = BLOCKS)]
    blocks: u64,

    /// A file whose leading blocks every lane copies, random bytes by default
    #[arg(long, value_name = "PATH")]
    payload: Option<PathBuf>,

    /// The samples criterion collects for every work
    #[arg(long, value_name = "COUNT", default_value_t = SAMPLE_SIZE)]
    sample_size: usize,

    /// How long criterion warms one work up for
    #[arg(long, value_name = "TIME", default_value = WARMUP_TIME)]
    warmup_time: String,

    /// How long criterion measures one work for
    #[arg(long, value_name = "TIME", default_value = MEASUREMENT_TIME)]
    measurement_time: String,

    /// The confidence level of every reported interval
    #[arg(long, value_name = "LEVEL", default_value = CONFIDENCE_LEVEL)]
    confidence_level: String,

    /// The physical CPU every measured process is pinned to
    #[arg(long, value_name = "CPU", env = "EXAMPLE_CPU")]
    cpu: Option<usize>,

    /// The NUMA node a pinned measured process allocates from
    #[arg(long, value_name = "NODE", env = "EXAMPLE_NUMA_NODE")]
    numa_node: Option<usize>,

    /// How long one build is given, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = BUILD_TIMEOUT)]
    build_timeout: u64,

    /// How long one measured lane is given, in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = BENCH_TIMEOUT)]
    bench_timeout: u64,

    /// The parallel jobs of every build
    #[arg(short = 'j', long, value_name = "N")]
    jobs: Option<u32>,

    /// Build from the local registry and sources alone
    #[arg(long)]
    offline: bool,

    /// The cargo every build runs; a toolchain proxy, so `+TOOLCHAIN` picks
    /// the PolyASM one
    #[arg(long, value_name = "PATH", default_value = CARGO)]
    cargo: PathBuf,

    /// Where this run's facts are written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,

    /// Arguments handed to the benchmarker of every lane
    #[arg(last = true, value_name = "ARG")]
    forwarded: Vec<String>,
}

/// Where one run keeps what it builds, what it reads and what it records.
struct Layout {
    /// The build tree of the benchmarker and the emitter.
    host: PathBuf,

    /// The build trees of the guest, one per artifact kind.
    guest: PathBuf,

    /// The artifacts every lane reads, one directory per artifact kind.
    artifacts: PathBuf,

    /// The benchmarker's working directory, which holds the payload and the
    /// sink.
    run: PathBuf,

    /// The criterion records of every lane.
    criterion: PathBuf,
}

impl Layout {
    /// Answers where everything stands under `root`, as absolute paths so a
    /// child in another working directory reads the same files.
    fn new(root: &Path) -> io::Result<Self> {
        let root = path::absolute(root)?;
        let layout = Self {
            host: root.join(HOST_DIR),
            guest: root.join(GUEST_DIR),
            artifacts: root.join(ARTIFACTS_DIR),
            run: root.join(RUN_DIR),
            criterion: root.join(CRITERION_DIR),
        };
        fs::create_dir_all(&layout.run)?;
        fs::create_dir_all(&layout.criterion)?;
        Ok(layout)
    }

    /// Answers the artifact `lane` reads, given the guest's file stem.
    fn artifact(&self, artifact: Artifact, stem: &str) -> PathBuf {
        self.artifacts
            .join(artifact.directory())
            .join(artifact.file(stem))
    }
}

/// Answers the directory cargo writes `profile`'s outputs into.
fn profile_directory(profile: &str) -> &str {
    match profile {
        "dev" => "debug",
        "bench" => "release",
        other => other,
    }
}

/// Narrows one exit status to the byte a process exits with.
fn exit(status: i32) -> ExitCode {
    ExitCode::from(u8::try_from(status).unwrap_or(1))
}

/// Builds every lane's guest and measures every scenario on every lane.
pub(crate) fn run(args: &RunArgs) -> io::Result<ExitCode> {
    let mut facts = Facts::open(&args.output)?;
    let layout = Layout::new(&args.build_root)?;
    let stem = args.package.replace('-', "_");

    let scenarios = scenarios::read(&args.scenarios)?;
    facts.say("scenarios", scenarios.len())?;
    let pattern = scenarios::pattern(&scenarios);

    let written = write_payload(args, &layout)?;
    facts.say("src_bytes", written)?;

    let benchmarker = match &args.benchmarker {
        Some(path) => path::absolute(path)?,
        None => {
            let built = build_benchmarker(args, &layout)?;
            facts.say("host_build_exit", built)?;
            if built != 0 {
                return Ok(exit(built));
            }
            layout
                .host
                .join(profile_directory(&args.profile))
                .join(BENCHMARKER)
        }
    };

    let mut artifacts: Vec<Artifact> =
        args.lane.iter().map(|lane| lane.artifact()).collect();
    artifacts.sort_unstable();
    artifacts.dedup();

    let emitter = match (&args.emitter, artifacts.contains(&Artifact::Poly)) {
        (_, false) => None,
        (Some(path), true) => Some(path::absolute(path)?),
        (None, true) => {
            let built = build_emitter(args, &layout)?;
            facts.say("emitter_build_exit", built)?;
            if built != 0 {
                return Ok(exit(built));
            }
            Some(
                layout
                    .host
                    .join(profile_directory(&args.profile))
                    .join(EMITTER),
            )
        }
    };

    for &artifact in &artifacts {
        let built = build_guest(args, &layout, artifact, emitter.as_deref())?;
        facts.say(
            format_args!("guest_build_{}_exit", artifact.directory()),
            built,
        )?;
        if built != 0 {
            return Ok(exit(built));
        }
    }

    if artifacts.contains(&Artifact::Poly) {
        let container = layout.artifact(Artifact::Poly, &stem);
        let frontend = PolyasmFrontendOptions { heap_end: None };
        match Survey::read(&container, frontend, CostOptions::default()) {
            Ok(survey) => {
                facts.say("poly_records", survey.records.len())?;
                facts.say("poly_steps", survey.steps())?;
                facts.say("poly_price", survey.price())?;
            }
            Err(error) => ::wasm_direct_core::tracing::warn!(
                %error,
                "the survey of the PolyASM container stops",
            ),
        }
    }

    let sink = layout.run.join(SINK);
    let mut status = 0;
    for &lane in &args.lane {
        let measured =
            bench(args, &layout, &benchmarker, &stem, &pattern, lane)?;
        facts.say(format_args!("bench_{}_exit", lane.name()), measured)?;
        let left = fs::metadata(&sink).map_or(0, |seen| seen.len());
        facts.say(format_args!("sink_after_{}", lane.name()), left)?;
        match fs::remove_file(&sink) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error);
            }
            _ => {}
        }
        if status == 0 {
            status = measured;
        }
    }
    Ok(exit(status))
}

/// Writes the payload the ePipe work copies, and answers its byte count.
fn write_payload(args: &RunArgs, layout: &Layout) -> io::Result<u64> {
    let wanted = args.blocks.saturating_mul(BLOCK);
    let input =
        File::open(args.payload.as_deref().unwrap_or(Path::new(RANDOM)))?;
    let mut output = File::create(layout.run.join(SOURCE))?;
    let written = io::copy(&mut io::Read::take(input, wanted), &mut output)?;
    output.sync_all()?;
    Ok(written)
}

/// Answers a cargo invocation, on `toolchain` where one is named.
fn cargo(args: &RunArgs, toolchain: Option<&str>) -> Command {
    let mut command = Command::new(&args.cargo);
    if let Some(toolchain) = toolchain {
        command.arg(format!("+{toolchain}"));
    }
    command
}

/// Appends the profile, the build tree and the job settings every build
/// shares.
fn settle(command: &mut Command, args: &RunArgs, target_dir: &Path) {
    command
        .arg("--profile")
        .arg(&args.profile)
        .arg("--target-dir")
        .arg(target_dir);
    if let Some(jobs) = args.jobs {
        command.arg("--jobs").arg(jobs.to_string());
    }
    if args.offline {
        command.arg("--offline");
    }
}

/// Builds the benchmarker every lane is measured through.
fn build_benchmarker(args: &RunArgs, layout: &Layout) -> io::Result<i32> {
    let mut command = cargo(args, None);
    command
        .arg("build")
        .arg("--package")
        .arg(BENCHMARKER)
        .arg("--bin")
        .arg(BENCHMARKER)
        .arg("--no-default-features")
        .arg("--features")
        .arg(&args.features);
    settle(&mut command, args, &layout.host);
    child::wait(command, Duration::from_secs(args.build_timeout))
}

/// Builds the PolyASM LLVM emitter the toolchain's rustc runs.
fn build_emitter(args: &RunArgs, layout: &Layout) -> io::Result<i32> {
    let mut command = cargo(args, None);
    command
        .arg("build")
        .arg("--package")
        .arg(EMITTER_PACKAGE)
        .arg("--bin")
        .arg(EMITTER)
        .arg("--features")
        .arg(EMITTER_FEATURES);
    settle(&mut command, args, &layout.host);
    child::wait(command, Duration::from_secs(args.build_timeout))
}

/// Builds the guest into the artifact one kind of lane reads.
///
/// The PolyASM build names its codegen backend and its emitter through
/// cargo's own configuration, so the toolchain's rustc receives both with the
/// build itself.
fn build_guest(
    args: &RunArgs,
    layout: &Layout,
    artifact: Artifact,
    emitter: Option<&Path>,
) -> io::Result<i32> {
    let toolchain = match artifact {
        Artifact::Poly => Some(args.polyasm_toolchain.as_str()),
        Artifact::Native | Artifact::Wasm => None,
    };
    let mut command = cargo(args, toolchain);
    command
        .args(["-Z", "unstable-options", "build", "--lib", "--package"])
        .arg(&args.package)
        .arg("--artifact-dir")
        .arg(layout.artifacts.join(artifact.directory()));
    settle(&mut command, args, &layout.guest.join(artifact.directory()));
    if let Some(features) = artifact.features() {
        command.arg("--features").arg(features);
    }
    match artifact {
        Artifact::Native => {}
        Artifact::Wasm => {
            command.arg("--target").arg(WASM_TARGET);
        }
        Artifact::Poly => {
            let target = &args.polyasm_target;
            let backend = &args.polyasm_backend;
            command.arg("--target").arg(target).arg("--config").arg(format!(
                "target.{target}.rustflags=[\"-Zcodegen-backend={backend}\"]"
            ));
            if let Some(emitter) = emitter {
                command
                    .arg("--config")
                    .arg(format!("{EMITTER_KEY}={emitter:?}"));
            }
        }
    }
    child::wait(command, Duration::from_secs(args.build_timeout))
}

/// Measures every scenario on one lane, pinned to the core and the node this
/// run names.
fn bench(
    args: &RunArgs,
    layout: &Layout,
    benchmarker: &Path,
    stem: &str,
    pattern: &str,
    lane: Lane,
) -> io::Result<i32> {
    let mut command = Command::new(benchmarker);
    command
        .args(["--edma-kind", EDMA_KIND, "bench", "--profile"])
        .arg(&args.profile)
        .arg("--sample-size")
        .arg(args.sample_size.to_string())
        .arg("--warmup-time")
        .arg(&args.warmup_time)
        .arg("--measurement-time")
        .arg(&args.measurement_time)
        .arg("--confidence-level")
        .arg(&args.confidence_level)
        .arg("--output-directory")
        .arg(&layout.criterion)
        .arg("--namespace")
        .arg(format!("^{NAMESPACE}$"))
        .arg("--name")
        .arg(pattern);
    if let Some(mode) = lane.mode() {
        command.arg("--polytime-mode").arg(mode);
    }
    command
        .args(&args.forwarded)
        .arg(layout.artifact(lane.artifact(), stem))
        .current_dir(&layout.run);
    if let Some(cpu) = args.cpu {
        Pin {
            cpu,
            node: args.numa_node,
        }
        .apply(&mut command);
    }
    child::wait(command, Duration::from_secs(args.bench_timeout))
}
