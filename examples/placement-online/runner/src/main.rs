//! The placement-online runner: one join over changing relations, placed
//! query by query at its data or at a replica, under fixed and adaptive
//! policies.
//!
//! The default command replays every query stream under every policy in
//! this process and writes one JSON line per query to the `--report` file,
//! standard output by default. `bench` runs the same
//! measurement through `wasm-direct bench`, and `analyze` folds the lines
//! into one summary per stream and policy beside the offline minimum.

use std::{io::Write, path::PathBuf};

use clap::{Args as ClapArgs, Parser, Subcommand};
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{
    files,
    medium::{Kind, Retention},
    workload::Dimensions,
};
use wasm_direct_example_placement_online_guest::{
    online::{self, Policy, Settings},
    scenario::Scenario,
};

use self::consts::{
    DEFAULT_BATCH, DEFAULT_BUDGET, DEFAULT_KEYS, DEFAULT_LEFT, DEFAULT_MEDIUM,
    DEFAULT_POLICIES, DEFAULT_QUERIES, DEFAULT_REPETITIONS, DEFAULT_REPORT,
    DEFAULT_RIGHT, DEFAULT_ROOT, DEFAULT_SCENARIOS,
};

mod analyze;
mod bench;
mod consts;

/// Command-line arguments of the placement-online runner.
#[derive(Debug, Parser)]
#[command(
    about = "Places a join at its data or at a replica, query by query",
    args_conflicts_with_subcommands = true
)]
struct Args {
    /// Command to run; its absence runs `run` with the options given here.
    #[command(subcommand)]
    command: Option<Command>,

    /// Options of the default `run`.
    #[command(flatten)]
    run: Run,

    /// Report the command results go to, appended.
    #[arg(
        long,
        global = true,
        env = "PLACEMENT_ONLINE_REPORT",
        default_value = DEFAULT_REPORT
    )]
    report: PathBuf,

    /// Log level and export of every event the runner records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One command of the runner.
#[derive(Debug, Subcommand)]
enum Command {
    /// Replays every stream under every policy in this process.
    Run(Run),
    /// Replays every stream under every policy through `wasm-direct bench`.
    Bench(bench::Bench),
    /// Summarizes observation lines per stream and policy.
    Analyze(analyze::Analyze),
}

/// The options of one online placement measurement.
#[derive(Clone, Debug, ClapArgs)]
struct Measurement {
    /// Left rows of the generated relations.
    #[arg(long, env = "PLACEMENT_ONLINE_LEFT", default_value_t = DEFAULT_LEFT)]
    left: u64,

    /// Right rows of the generated relations.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_RIGHT",
        default_value_t = DEFAULT_RIGHT
    )]
    right: u64,

    /// Distinct join keys of the generated relations.
    #[arg(long, env = "PLACEMENT_ONLINE_KEYS", default_value_t = DEFAULT_KEYS)]
    keys: u64,

    /// Queries of one stream.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_QUERIES",
        default_value_t = DEFAULT_QUERIES
    )]
    queries: u64,

    /// Repetitions of every stream under every policy.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_REPETITIONS",
        default_value_t = DEFAULT_REPETITIONS
    )]
    repetitions: u64,

    /// Query streams: sparse, dense, alternating, burst, churn.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_SCENARIOS",
        value_delimiter = ',',
        default_value = DEFAULT_SCENARIOS
    )]
    scenarios: Vec<Scenario>,

    /// Policies: pull, offload, sync, myopic, credit.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_POLICIES",
        value_delimiter = ',',
        default_value = DEFAULT_POLICIES
    )]
    policies: Vec<Policy>,

    /// Medium source and replica keep: memory, durable or disk.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_MEDIUM",
        default_value = DEFAULT_MEDIUM
    )]
    medium: Kind,

    /// Joined rows per batch.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_BATCH",
        default_value_t = DEFAULT_BATCH
    )]
    batch: usize,

    /// Operator bytes of a disk join.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_OPERATOR_BYTES",
        default_value_t = DEFAULT_BUDGET
    )]
    budget: usize,

    /// Journal segments a durable or disk medium retains.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_RETAIN_SEGMENTS",
        default_value_t = Retention::default().segments
    )]
    retain_segments: usize,

    /// Journal bytes a durable or disk medium retains.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_RETAIN_BYTES",
        default_value_t = Retention::default().bytes
    )]
    retain_bytes: u64,

    /// Directory the measurement creates its stores in.
    #[arg(long, env = "PLACEMENT_ONLINE_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,
}

impl Measurement {
    /// Answers the settings creating stores under `root` and writing
    /// observations to `output`.
    fn settings(&self, root: PathBuf, output: Option<PathBuf>) -> Settings {
        Settings {
            dimensions: Dimensions {
                left: self.left,
                right: self.right,
                keys: self.keys,
            },
            scenarios: self.scenarios.clone(),
            policies: self.policies.clone(),
            queries: self.queries,
            repetitions: self.repetitions,
            medium: self.medium,
            batch: self.batch,
            budget: self.budget,
            retention: Retention {
                segments: self.retain_segments,
                bytes: self.retain_bytes,
            },
            root,
            output,
        }
    }
}

/// The options of `run`.
#[derive(Clone, Debug, ClapArgs)]
struct Run {
    /// The measurement.
    #[command(flatten)]
    measurement: Measurement,

    /// Observation file; its absence writes to the report.
    #[arg(long)]
    output: Option<PathBuf>,
}

/// Runs the selected command.
fn main() -> Result<()> {
    let Args {
        command,
        run,
        report,
        #[cfg(feature = "tracing")]
        runtime,
    } = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);

    let mut report = files::report(&report)?;
    match command.unwrap_or(Command::Run(run)) {
        Command::Run(run) => {
            let settings = run
                .measurement
                .settings(run.measurement.root.clone(), run.output.clone());
            let mut sink =
                files::observations(run.output.as_deref(), &mut report)?;
            let observations = online::run(&settings, &mut sink)?;
            ::wasm_direct_core::tracing::info!(
                observations,
                medium = %run.measurement.medium,
                "the online placement measurement completed",
            );
        }
        Command::Bench(bench) => bench.run(&mut report)?,
        Command::Analyze(analyze) => analyze.run(&mut report)?,
    }
    report.flush()?;
    Ok(())
}
