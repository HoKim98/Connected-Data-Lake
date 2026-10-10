//! Primary campaign of the WebAssembly-originated ePipe: the guest arm
//! against the host, staging-window, pipe and TCP arms over one seeded input
//! stream, in seeded blocks of shuffled rotations per payload fold.
//!
//! The campaign builds the runner, the fold tools and the guest module, runs
//! the schedule, and writes `trials.csv` (one row per arm run), `summary.csv`
//! (per fold and arm, with the guest ratio across blocks) and `arms.log` (the
//! output of every peer) into its result directory.

use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{
    campaign::{
        Geometry, Launcher, Tools, bytes, generate_input, run_slots, schedule,
        write_summary,
    },
    consts::{ARMS, FOLDS, TRIAL_HEADER},
    execute,
};

/// Command line of the primary campaign.
#[derive(Parser)]
#[command(
    name = "epipe-primary-campaign",
    about = "Time the guest ePipe arm against the copy-transport arms"
)]
struct Arguments {
    /// Cargo executable that builds the tools.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path names a repository child.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Result directory; `experiments/epipe-primary` under the target
    /// directory by default.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Bytes of the input stream; K, M, G and T suffixes count powers of
    /// 1024.
    #[arg(long, default_value = "256M", value_parser = bytes)]
    stream_bytes: u64,
    /// The geometry and the grant of every arm.
    #[command(flatten)]
    geometry: Geometry,
    /// Blocks of the schedule.
    #[arg(long, default_value_t = 12)]
    blocks: usize,
    /// Measured rotations per block and fold.
    #[arg(long, default_value_t = 5)]
    rotations: usize,
    /// Warmup rotations per block and fold.
    #[arg(long, default_value_t = 1)]
    warmups: usize,
    /// Seed of the schedule and the input stream.
    #[arg(long, default_value_t = 2320)]
    seed: u64,
    /// Bound of one arm run, in milliseconds.
    #[arg(long, default_value_t = 300_000)]
    arm_timeout_ms: u64,

    /// The log level and export of every event the campaign records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() -> ExitCode {
    let Arguments {
        cargo,
        target_dir,
        output,
        stream_bytes,
        geometry,
        blocks,
        rotations,
        warmups,
        seed,
        arm_timeout_ms,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    execute(|| {
        let target = wasm_direct_example_base::target(&target_dir);
        let output = output.unwrap_or_else(|| {
            target.join("experiments").join("epipe-primary")
        });
        let work = output.join("work");
        fs::create_dir_all(&work)?;
        let tools = Tools::build(&cargo, &target, &work)?;
        let input = work.join("input");
        generate_input(&input, stream_bytes, seed)?;
        let log = File::create(output.join("arms.log"))?;
        let launcher = Launcher {
            tools: &tools,
            geometry: &geometry,
            input: &input,
            work: &work,
            deadline: Duration::from_millis(arm_timeout_ms),
            log: &log,
        };
        let mut trials =
            BufWriter::new(File::create(output.join("trials.csv"))?);
        writeln!(trials, "{TRIAL_HEADER}")?;
        let slots = schedule(seed, blocks, &FOLDS, &ARMS, warmups, rotations);
        let rows =
            run_slots(&launcher, "primary", stream_bytes, &slots, &mut trials)?;
        write_summary(&output.join("summary.csv"), &rows)?;
        ::wasm_direct_core::tracing::info!(
            "primary campaign results: {}",
            output.display()
        );
        fs::remove_dir_all(&work)
    })
}
