//! The placement-cost runner: what a join costs next to its data, and what
//! moving its data next to it costs, over memory, durable and disk media.
//!
//! The default command measures the three strategies in this process over
//! generated relations and writes one JSON line per strategy and cycle to
//! the `--report` file, standard output by default. The other commands
//! prepare TPC-H input, measure the spill join, run a store as a TCP source
//! with its clients, and drive the same measurements through
//! `wasm-direct bench`.

use std::{io::Write, path::PathBuf};

use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{
    files,
    measure::{self, Changes, Input, Settings, Strategy},
    medium::{Kind, Retention},
    spill,
    workload::{Dimensions, Mutations},
};

use self::consts::{
    DEFAULT_BATCH, DEFAULT_BUDGET, DEFAULT_CHANGED, DEFAULT_CYCLES,
    DEFAULT_REPORT, DEFAULT_ROOT,
};

mod bench;
mod consts;
mod prepare;
mod store;

/// Command-line arguments of the placement-cost runner.
#[derive(Debug, Parser)]
#[command(
    about = "Measures a join next to its data against its data moved next \
             to it",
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
        env = "PLACEMENT_REPORT",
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
    /// Measures pull, offload and sync in this process.
    Run(Run),
    /// Measures the disk-partitioned join in this process.
    Spill(Spill),
    /// Generates TPC-H lineitem and orders and imports them as one snapshot.
    Prepare(prepare::Prepare),
    /// Writes the snapshot of two tab-separated relation files.
    Import(store::Import),
    /// Writes one delta of a tab-separated change file.
    Delta(store::DeltaFile),
    /// Serves one store as a TCP source until a stop request.
    Serve(store::Serve),
    /// Commits one delta at a source.
    Push(store::Push),
    /// Synchronizes a durable or disk replica from a source.
    Sync(store::Sync),
    /// Runs the join at a store or at a source and writes its rows.
    Query(store::Query),
    /// Stops a source.
    Stop(store::Stop),
    /// Measures the memory medium through `wasm-direct bench`.
    Bench(bench::Bench),
    /// Measures the durable medium through `wasm-direct bench`.
    BenchDurable(bench::Bench),
    /// Measures the disk medium through `wasm-direct bench`.
    BenchDisk(bench::Bench),
    /// Measures the spill join through `wasm-direct bench`.
    BenchSpill(bench::BenchSpill),
}

/// The bootstrap relations: one snapshot file, or generated ones.
#[derive(Clone, Debug, ClapArgs)]
struct Relations {
    /// Snapshot file of both relations; its absence generates them.
    #[arg(long)]
    snapshot: Option<PathBuf>,

    /// Left rows of the generated relations.
    #[arg(long, env = "PLACEMENT_LEFT", default_value_t = Dimensions::STANDARD.left)]
    left: u64,

    /// Right rows of the generated relations.
    #[arg(long, env = "PLACEMENT_RIGHT", default_value_t = Dimensions::STANDARD.right)]
    right: u64,

    /// Distinct join keys of the generated relations.
    #[arg(long, env = "PLACEMENT_KEYS", default_value_t = Dimensions::STANDARD.keys)]
    keys: u64,
}

impl Relations {
    /// Answers the bootstrap input.
    fn input(&self) -> Input {
        match &self.snapshot {
            Some(path) => Input::Snapshot(path.clone()),
            None => Input::Generated(Dimensions {
                left: self.left,
                right: self.right,
                keys: self.keys,
            }),
        }
    }
}

/// How each generated cycle changes the relations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Cycles {
    /// Rewrites `--changed` left rows, moves one right row, inserts one left
    /// row and moves the predicate every third cycle.
    Spread,
    /// The point changes the TPC-H query files replay.
    Point,
}

/// The journal a durable or disk medium retains.
#[derive(Clone, Debug, ClapArgs)]
struct Journal {
    /// Journal segments a durable or disk medium retains.
    #[arg(
        long,
        env = "PLACEMENT_RETAIN_SEGMENTS",
        default_value_t = Retention::default().segments
    )]
    retain_segments: usize,

    /// Journal bytes a durable or disk medium retains.
    #[arg(
        long,
        env = "PLACEMENT_RETAIN_BYTES",
        default_value_t = Retention::default().bytes
    )]
    retain_bytes: u64,
}

impl Journal {
    /// Answers the retention.
    const fn retention(&self) -> Retention {
        Retention {
            segments: self.retain_segments,
            bytes: self.retain_bytes,
        }
    }
}

/// The options of one placement measurement.
#[derive(Clone, Debug, ClapArgs)]
struct Measurement {
    /// The bootstrap relations.
    #[command(flatten)]
    relations: Relations,

    /// Mutation cycles after the bootstrap.
    #[arg(long, env = "PLACEMENT_CYCLES", default_value_t = DEFAULT_CYCLES)]
    cycles: u64,

    /// How each generated cycle changes the relations.
    #[arg(
        long,
        value_enum,
        env = "PLACEMENT_MUTATIONS",
        default_value = "spread"
    )]
    mutations: Cycles,

    /// Left rows one spread cycle rewrites.
    #[arg(long, env = "PLACEMENT_CHANGED", default_value_t = DEFAULT_CHANGED)]
    changed: u64,

    /// Delta files replacing the generated cycles, one per cycle in order.
    #[arg(long = "delta")]
    deltas: Vec<PathBuf>,

    /// Strategies in the order they run: pull, offload, sync.
    #[arg(
        long,
        env = "PLACEMENT_ORDER",
        value_delimiter = ',',
        default_value = "pull,offload,sync"
    )]
    order: Vec<Strategy>,

    /// Joined rows per batch.
    #[arg(long, env = "PLACEMENT_BATCH", default_value_t = DEFAULT_BATCH)]
    batch: usize,

    /// Operator bytes of a disk join.
    #[arg(
        long,
        env = "PLACEMENT_OPERATOR_BYTES",
        default_value_t = DEFAULT_BUDGET
    )]
    budget: usize,

    /// The journal of the durable and disk media.
    #[command(flatten)]
    journal: Journal,

    /// Directory the measurement creates its stores in.
    #[arg(long, env = "PLACEMENT_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,
}

impl Measurement {
    /// Answers the settings writing observations to `output`.
    fn settings(&self, root: PathBuf, output: Option<PathBuf>) -> Settings {
        let changes = if self.deltas.is_empty() {
            Changes::Generated {
                mutations: match self.mutations {
                    Cycles::Spread => Mutations::Spread {
                        changed: self.changed,
                        keys: self.relations.keys,
                    },
                    Cycles::Point => Mutations::Point,
                },
                cycles: self.cycles,
            }
        } else {
            Changes::Files(self.deltas.clone())
        };
        Settings {
            input: self.relations.input(),
            changes,
            order: self.order.clone(),
            batch: self.batch,
            budget: self.budget,
            retention: self.journal.retention(),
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

    /// Medium both ends keep: memory, durable or disk.
    #[arg(long, env = "PLACEMENT_MEDIUM", default_value = "memory")]
    medium: Kind,

    /// Observation file; its absence writes to the report.
    #[arg(long)]
    output: Option<PathBuf>,
}

/// The options of one spill join.
#[derive(Clone, Debug, ClapArgs)]
struct Join {
    /// The relations.
    #[command(flatten)]
    relations: Relations,

    /// Operator bytes.
    #[arg(
        long,
        env = "PLACEMENT_OPERATOR_BYTES",
        default_value_t = DEFAULT_BUDGET
    )]
    budget: usize,

    /// Joined rows per batch.
    #[arg(long, env = "PLACEMENT_BATCH", default_value_t = DEFAULT_BATCH)]
    batch: usize,

    /// Directory the join creates its partitions in.
    #[arg(long, env = "PLACEMENT_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,
}

impl Join {
    /// Answers the settings writing the observation to `output`.
    fn settings(
        &self,
        root: PathBuf,
        output: Option<PathBuf>,
    ) -> spill::Settings {
        spill::Settings {
            input: self.relations.input(),
            budget: self.budget,
            batch: self.batch,
            root,
            output,
        }
    }
}

/// The options of `spill`.
#[derive(Clone, Debug, ClapArgs)]
struct Spill {
    /// The join.
    #[command(flatten)]
    join: Join,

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
            let observations = measure::run(run.medium, &settings, &mut sink)?;
            ::wasm_direct_core::tracing::info!(
                observations,
                medium = %run.medium,
                "the placement measurement completed",
            );
        }
        Command::Spill(spill) => {
            let settings = spill
                .join
                .settings(spill.join.root.clone(), spill.output.clone());
            let mut sink =
                files::observations(spill.output.as_deref(), &mut report)?;
            spill::measure(&settings, &mut sink)?;
        }
        Command::Prepare(prepare) => prepare.run(&mut report)?,
        Command::Import(import) => import.run(&mut report)?,
        Command::Delta(delta) => delta.run(&mut report)?,
        Command::Serve(serve) => serve.run(&mut report)?,
        Command::Push(push) => push.run(&mut report)?,
        Command::Sync(sync) => sync.run(&mut report)?,
        Command::Query(query) => query.run(&mut report)?,
        Command::Stop(stop) => stop.run()?,
        Command::Bench(bench) => bench.run(Kind::Memory, &mut report)?,
        Command::BenchDurable(bench) => {
            bench.run(Kind::Durable, &mut report)?
        }
        Command::BenchDisk(bench) => bench.run(Kind::Disk, &mut report)?,
        Command::BenchSpill(bench) => bench.run(&mut report)?,
    }
    report.flush()?;
    Ok(())
}
