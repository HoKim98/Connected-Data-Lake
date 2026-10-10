//! One guest measured on every engine under one set of numbers.
//!
//! The default command builds the guest for the native engine, Wasmtime
//! and PolyASM, and times every work of the scenario lists on every lane
//! through `wasm-direct bench`. The other commands read what a run leaves:
//! `inspect` lists the records of a container with their steps, `report`
//! and `compare` summarize the criterion records per scenario and lane, and
//! `kernel-data` writes the inputs of the academic kernels.

mod child;
mod compose;
mod consts;
mod inspect;
mod kernel_data;
mod lane;
mod output;
mod report;
mod run;
mod scenarios;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use wasm_direct_core::RuntimeBuilder;

use crate::{
    compose::ComposeArgs,
    consts::{BUILD_ROOT, CARGO, POLYASM_TOOLCHAIN},
    inspect::InspectArgs,
    kernel_data::KernelDataArgs,
    report::{CompareArgs, ReportArgs},
    run::{Host, RunArgs},
};

/// Measure one guest on every engine under one set of numbers
#[derive(Parser)]
#[command(args_conflicts_with_subcommands = true)]
struct Arguments {
    /// The command, the measurement by default
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    run: RunArgs,

    /// Where every build tree, artifact and record of a run stands
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        env = "POLYASM_BENCH_BUILD_ROOT",
        default_value = BUILD_ROOT,
    )]
    build_root: PathBuf,

    /// The toolchain that carries the PolyASM target
    #[arg(
        long,
        global = true,
        value_name = "TOOLCHAIN",
        env = "POLYASM_BENCH_TOOLCHAIN",
        default_value = POLYASM_TOOLCHAIN,
    )]
    polyasm_toolchain: String,

    /// The Cargo program every build runs; a toolchain proxy, so
    /// `+TOOLCHAIN` picks the PolyASM one
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = CARGO,
    )]
    cargo: PathBuf,

    /// Log level and export of every event the runner records
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// One command of the measurement.
#[derive(Subcommand)]
enum Command {
    /// Build the guest on every lane and measure each scenario
    Run(Box<RunArgs>),
    /// Run one unit per frontend through every plugin and backend
    Compose(Box<ComposeArgs>),
    /// List the records of a PolyASM container with their steps
    Inspect(InspectArgs),
    /// Summarize the criterion records of one run
    Report(ReportArgs),
    /// Compare the criterion records of two runs
    Compare(CompareArgs),
    /// Write the inputs of the academic kernels
    KernelData(KernelDataArgs),
}

/// Runs the command and reports a stop through tracing.
fn main() -> ExitCode {
    let Arguments {
        command,
        run,
        build_root,
        polyasm_toolchain,
        cargo,
        runtime,
    } = Arguments::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);

    let host = Host {
        build_root: &build_root,
        polyasm_toolchain: &polyasm_toolchain,
        cargo: &cargo,
    };
    let done = match command.unwrap_or_else(|| Command::Run(Box::new(run))) {
        Command::Run(args) => run::run(&args, &host),
        Command::Compose(args) => compose::compose(&args, &host),
        Command::Inspect(args) => {
            inspect::inspect(&args).map(|()| ExitCode::SUCCESS)
        }
        Command::Report(args) => {
            report::report(&args).map(|()| ExitCode::SUCCESS)
        }
        Command::Compare(args) => {
            report::compare(&args).map(|()| ExitCode::SUCCESS)
        }
        Command::KernelData(args) => {
            kernel_data::kernel_data(&args).map(|()| ExitCode::SUCCESS)
        }
    };
    match done {
        Ok(code) => code,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(%error, "polyasm-bench stops");
            ExitCode::FAILURE
        }
    }
}
