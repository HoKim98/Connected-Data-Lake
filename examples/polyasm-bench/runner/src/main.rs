//! The PolyASM measurement: one guest, every engine, one set of numbers.
//!
//! The default command builds the guest for the native engine, Wasmtime and
//! PolyASM, and measures every scenario of the scenario lists on every lane
//! through the workspace benchmarker. The other commands read what a run
//! leaves: `inspect` lists a container's records with their steps and
//! prices, `report` and `compare` summarize criterion's records per scenario
//! and lane, and `kernel-data` writes the academic kernels' inputs and
//! answers.

mod child;
mod consts;
mod inspect;
mod kernel_data;
mod lane;
mod output;
mod report;
mod run;
mod scenarios;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::{
    inspect::InspectArgs,
    kernel_data::KernelDataArgs,
    report::{CompareArgs, ReportArgs},
    run::RunArgs,
};

/// Measure one PolyASM guest on every engine under one set of numbers
#[derive(Debug, Parser)]
#[command(args_conflicts_with_subcommands = true)]
struct Args {
    /// The command, the measurement by default
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    run: RunArgs,
}

/// One command of the measurement.
#[derive(Debug, Subcommand)]
enum Command {
    Run(Box<RunArgs>),
    Inspect(InspectArgs),
    Report(ReportArgs),
    Compare(CompareArgs),
    KernelData(KernelDataArgs),
}

/// Runs the command and reports a stop through tracing.
fn main() -> ExitCode {
    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::tracing_subscriber::fmt()
        .with_writer(::std::io::stderr)
        .init();

    let Args { command, run } = Args::parse();
    let done = match command.unwrap_or_else(|| Command::Run(Box::new(run))) {
        Command::Run(args) => run::run(&args),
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
