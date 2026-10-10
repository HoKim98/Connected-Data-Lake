//! Measures where one join over two changing relations runs.
//!
//! The runner hands the guest's `placement/join-update` work to
//! `wasm-direct` with the request on standard input and writes one JSON line
//! per strategy and cycle: `pull` ships the whole state to a fresh copy,
//! `sync` keeps a copy current with the deltas, and `offload` runs the join
//! at the data and ships its rows back.

mod bench;
mod consts;
mod prepare;
mod store;

use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::Parser;
use serde::Serialize;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_example_placement_cost_guest::{
    measure::{Cycle, Movement},
    medium::Medium,
};

use crate::{
    bench::Launcher,
    consts::{NEWLINE, OFFLOAD, PULL, SYNC},
    prepare::Settings,
};

/// Command-line arguments of the placement-cost runner.
#[derive(Parser)]
#[command(about = "Where one join over two changing relations runs")]
struct Arguments {
    /// The relations, mutation cycles and medium of the measurement.
    #[command(flatten)]
    settings: Settings,

    /// The file receiving one JSON line per strategy and cycle; the log
    /// receives each line as one info event by default.
    #[arg(long, env = "PLACEMENT_OUTPUT")]
    output: Option<PathBuf>,

    /// The programs that run the guest.
    #[command(flatten)]
    launcher: Launcher,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// One strategy of one cycle, as the output file receives it.
#[derive(Clone, Debug, Serialize)]
struct Row {
    /// The strategy.
    strategy: &'static str,
    /// The medium.
    medium: Medium,
    /// The cycle; zero is the bootstrap.
    cycle: u64,
    /// The committed sequence the query reads.
    sequence: u64,
    /// The minimum the query reads.
    minimum: i64,
    /// Left rows at the data.
    left_rows: u64,
    /// Right rows at the data.
    right_rows: u64,
    /// The framed bytes the strategy moves.
    moved_bytes: u64,
    /// Encoding the moved payload.
    encode_ns: u64,
    /// Framing the payload and carrying it over the medium.
    carry_ns: u64,
    /// Decoding and installing the payload.
    install_ns: u64,
    /// Running the join and consuming its rows.
    query_ns: u64,
    /// Every step together.
    total_ns: u64,
    /// The joined rows.
    result_rows: u64,
    /// The distinct keys among them.
    result_groups: u64,
    /// The sum of their values.
    result_sum: i128,
}

impl Row {
    /// Answers the row of `strategy` over `medium`, measured as `movement`
    /// in `cycle`.
    const fn new(
        strategy: &'static str,
        medium: Medium,
        cycle: &Cycle,
        movement: &Movement,
    ) -> Self {
        Self {
            strategy,
            medium,
            cycle: cycle.cycle,
            sequence: cycle.sequence,
            minimum: cycle.minimum,
            left_rows: cycle.left_rows,
            right_rows: cycle.right_rows,
            moved_bytes: movement.bytes,
            encode_ns: movement.encode_ns,
            carry_ns: movement.carry_ns,
            install_ns: movement.install_ns,
            query_ns: movement.query_ns,
            total_ns: movement.total_ns(),
            result_rows: movement.summary.rows,
            result_groups: movement.summary.groups,
            result_sum: movement.summary.sum,
        }
    }
}

/// Runs the measurement and writes its rows.
fn main() -> ExitCode {
    let Arguments {
        settings,
        output,
        launcher,
        runtime,
    } = Arguments::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);

    match measure(&settings, &launcher, output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the placement-cost measurement stops"
            );
            ExitCode::FAILURE
        }
    }
}

/// Runs the work of `settings` through `launcher` and writes one row per
/// strategy and cycle to `output`, or to the log.
fn measure(
    settings: &Settings,
    launcher: &Launcher,
    output: Option<PathBuf>,
) -> Result<()> {
    let request = settings.request()?;
    let answer = launcher.run(&::serde_json::to_vec(&request)?)?;
    let mut sink = output.map(File::create).transpose()?.map(BufWriter::new);
    for line in answer
        .split(|&byte| byte == NEWLINE)
        .filter(|line| !line.is_empty())
    {
        let cycle: Cycle = ::serde_json::from_slice(line)?;
        for (strategy, movement) in [
            (PULL, &cycle.snapshot),
            (SYNC, &cycle.delta),
            (OFFLOAD, &cycle.answer),
        ] {
            let row = Row::new(strategy, request.medium, &cycle, movement);
            match sink.as_mut() {
                Some(sink) => {
                    ::serde_json::to_writer(&mut *sink, &row)?;
                    sink.write_all(&[NEWLINE])?;
                }
                None => {
                    let row = ::serde_json::to_string(&row)?;
                    ::wasm_direct_core::tracing::info!(
                        %row,
                        "one placement strategy measured"
                    );
                }
            }
        }
    }
    if let Some(mut sink) = sink {
        sink.flush()?;
    }
    Ok(())
}
