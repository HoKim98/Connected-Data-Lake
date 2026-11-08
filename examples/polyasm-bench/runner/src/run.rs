//! Builds the guest for every lane and times each scenario on each lane.
//!
//! One guest is timed on every named engine under one set of numbers: the
//! native engine over a shared object, Wasmtime over a `.wasm`, and the two
//! PolyASM lanes over one `.poly`. Each lane is one `wasm-direct bench`
//! process over its artifact, handed the same scenarios and the same
//! criterion settings, so a difference between two rows is the engine. The
//! PolyASM lanes reach the container through the runtime `wasm-direct`
//! composes, and the run reads the same container through a
//! `polytime::Runtime` of the PolyASM frontend for its records and steps.
//!
//! Every fact is one `key<TAB>value` line: `scenarios`, each build's
//! `*_build_exit`, `poly_records`, `poly_steps`, and `bench_<lane>_exit` for
//! each lane.

use std::{
    fs, io,
    path::{self, Path, PathBuf},
    process::{Command, ExitCode},
};

use clap::Args;
use wasm_direct_example_polyasm_bench_guest::consts::NAMESPACE;

use crate::{
    child,
    consts::{
        ARTIFACTS_DIR, BENCHMARKER, BENCHMARKER_FEATURES, CONFIDENCE_LEVEL,
        CRITERION_DIR, EDMA_KIND, FACTS_FILE, GUEST_DIR, HOST_DIR, LANES,
        MEASUREMENT_TIME, PACKAGE, POLYASM_BACKEND, POLYASM_TARGET, PROFILE,
        RUN_DIR, SAMPLE_SIZE, SCENARIOS, WARMUP_TIME, WASM_TARGET,
    },
    inspect::Survey,
    lane::{Artifact, Lane},
    output::Facts,
    scenarios,
};

/// Build the guest on every lane and measure each scenario
#[derive(Debug, Args)]
pub(crate) struct RunArgs {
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

    /// The Cargo profile the benchmarker and the guest build under
    #[arg(long, value_name = "PROFILE", default_value = PROFILE)]
    profile: String,

    /// The benchmarker features of this run
    #[arg(long, value_name = "FEATURES", default_value = BENCHMARKER_FEATURES)]
    features: String,

    /// A benchmarker already built; the run builds one under the build root
    /// by default
    #[arg(long, value_name = "PATH")]
    benchmarker: Option<PathBuf>,

    /// The guest package every lane measures
    #[arg(long, value_name = "PACKAGE", default_value = PACKAGE)]
    package: String,

    /// The target the PolyASM lanes' guest builds for
    #[arg(long, value_name = "TARGET", default_value = POLYASM_TARGET)]
    polyasm_target: String,

    /// The code generator that lowers the PolyASM guest
    #[arg(long, value_name = "BACKEND", default_value = POLYASM_BACKEND)]
    polyasm_backend: String,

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

    /// The parallel jobs of every build
    #[arg(short = 'j', long, value_name = "N")]
    jobs: Option<u32>,

    /// Builds from the local registry and sources alone
    #[arg(long)]
    offline: bool,

    /// Where this run's facts are written; `facts.tsv` under the build root
    /// by default
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Arguments handed to the benchmarker of every lane
    #[arg(last = true, value_name = "ARG")]
    forwarded: Vec<String>,
}

/// What the command line fixes for every run: the build root, the PolyASM
/// toolchain and the Cargo program.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Host<'a> {
    /// Where every build tree, artifact and record of the run stands.
    pub(crate) build_root: &'a Path,
    /// The toolchain that carries the PolyASM target.
    pub(crate) polyasm_toolchain: &'a str,
    /// The Cargo program every build runs.
    pub(crate) cargo: &'a Path,
}

/// Where one run keeps what it builds, what it reads and what it records.
struct Layout {
    /// The build tree of the benchmarker.
    host: PathBuf,
    /// The build trees of the guest, one per artifact kind.
    guest: PathBuf,
    /// The artifacts every lane reads, one directory per artifact kind.
    artifacts: PathBuf,
    /// The benchmarker's working directory.
    run: PathBuf,
    /// The criterion records of every lane.
    criterion: PathBuf,
    /// The facts of the run by default.
    facts: PathBuf,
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
            facts: root.join(FACTS_FILE),
        };
        fs::create_dir_all(&layout.run)?;
        fs::create_dir_all(&layout.criterion)?;
        Ok(layout)
    }

    /// Answers the artifact of `artifact`, given the guest's file stem.
    fn artifact(&self, artifact: Artifact, stem: &str) -> PathBuf {
        self.artifacts
            .join(artifact.directory())
            .join(artifact.file(stem))
    }
}

/// Answers the directory Cargo writes `profile`'s outputs into.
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
pub(crate) fn run(args: &RunArgs, host: &Host<'_>) -> io::Result<ExitCode> {
    let layout = Layout::new(host.build_root)?;
    let mut facts =
        Facts::logged(args.output.as_deref().unwrap_or(&layout.facts))?;
    let stem = args.package.replace('-', "_");

    let scenarios = scenarios::read(&args.scenarios)?;
    facts.say("scenarios", scenarios.len())?;
    let pattern = scenarios::pattern(&scenarios);

    let mut artifacts: Vec<Artifact> =
        args.lane.iter().map(|lane| lane.artifact()).collect();
    artifacts.sort_unstable();
    artifacts.dedup();
    for &artifact in &artifacts {
        let built = build_guest(args, host, &layout, artifact)?;
        facts.say(
            format_args!("guest_build_{}_exit", artifact.directory()),
            built,
        )?;
        if built != 0 {
            return Ok(exit(built));
        }
    }

    if artifacts.contains(&Artifact::Poly) {
        let survey = Survey::read(&layout.artifact(Artifact::Poly, &stem))?;
        facts.say("poly_records", survey.records.len())?;
        facts.say("poly_steps", survey.steps())?;
    }

    let benchmarker = match &args.benchmarker {
        Some(path) => path::absolute(path)?,
        None => {
            let built = build_benchmarker(args, host, &layout)?;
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

    let mut status = 0;
    for &lane in &args.lane {
        let measured =
            bench(args, &layout, &benchmarker, &stem, &pattern, lane)?;
        facts.say(format_args!("bench_{}_exit", lane.name()), measured)?;
        if status == 0 {
            status = measured;
        }
    }
    Ok(exit(status))
}

/// Answers a Cargo invocation, on `toolchain` where one is named.
fn cargo(host: &Host<'_>, toolchain: Option<&str>) -> Command {
    let mut command = Command::new(host.cargo);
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
fn build_benchmarker(
    args: &RunArgs,
    host: &Host<'_>,
    layout: &Layout,
) -> io::Result<i32> {
    let mut command = cargo(host, None);
    command
        .args(["build", "--package", BENCHMARKER, "--bin", BENCHMARKER])
        .args(["--no-default-features", "--features"])
        .arg(&args.features);
    settle(&mut command, args, &layout.host);
    child::status(command)
}

/// Builds the guest into the artifact one kind of lane reads, the PolyASM
/// artifact on the PolyASM toolchain.
fn build_guest(
    args: &RunArgs,
    host: &Host<'_>,
    layout: &Layout,
    artifact: Artifact,
) -> io::Result<i32> {
    let toolchain = match artifact {
        Artifact::Poly => Some(host.polyasm_toolchain),
        Artifact::Native | Artifact::Wasm => None,
    };
    let mut command = cargo(host, toolchain);
    command
        .args(["rustc", "--lib", "--crate-type", "cdylib", "--package"])
        .arg(&args.package);
    let mut built = layout.guest.join(artifact.directory());
    settle(&mut command, args, &built);
    if let Some(features) = artifact.features() {
        command.arg("--features").arg(features);
    }
    match artifact {
        Artifact::Native => {}
        Artifact::Wasm => {
            command.arg("--target").arg(WASM_TARGET);
            built.push(WASM_TARGET);
        }
        Artifact::Poly => {
            let target = &args.polyasm_target;
            let backend = &args.polyasm_backend;
            command.args(["-Zbuild-std=core,alloc", "--target", target]);
            command.arg("--config").arg(format!(
                "target.{target}.rustflags=[\"-Zcodegen-backend={backend}\"]"
            ));
            built.push(target);
        }
    }
    let status = child::status(command)?;
    if status == 0 {
        let stem = args.package.replace('-', "_");
        let directory = built.join(profile_directory(&args.profile));
        fs::create_dir_all(layout.artifacts.join(artifact.directory()))?;
        let file = directory.join(artifact.file(&stem));
        fs::copy(file, layout.artifact(artifact, &stem))?;
    }
    Ok(status)
}

/// Measures every scenario on one lane.
fn bench(
    args: &RunArgs,
    layout: &Layout,
    benchmarker: &Path,
    stem: &str,
    pattern: &str,
    lane: Lane,
) -> io::Result<i32> {
    // Criterion names a record's directory after the first characters of its
    // identity, which the lanes over one artifact share, so each lane keeps
    // its records in a directory of its own.
    let criterion = layout.criterion.join(lane.name());
    fs::create_dir_all(&criterion)?;
    let mut command = Command::new(benchmarker);
    command
        .args(["--edma-kind", EDMA_KIND, "bench", "--profile"])
        .arg(&args.profile)
        .arg("--sample-size")
        .arg(args.sample_size.to_string())
        .args(["--warmup-time", &args.warmup_time])
        .args(["--measurement-time", &args.measurement_time])
        .args(["--confidence-level", &args.confidence_level])
        .arg("--output-directory")
        .arg(&criterion)
        .arg("--namespace")
        .arg(format!("^{NAMESPACE}$"))
        .args(["--name", pattern]);
    if let Some(mode) = lane.mode() {
        command.args(["--polytime-mode", mode]);
    }
    if let Some(frontend) = lane.frontend() {
        command.args(frontend);
    }
    command
        .args(&args.forwarded)
        .arg(layout.artifact(lane.artifact(), stem))
        .current_dir(&layout.run);
    child::status(command)
}
