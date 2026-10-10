//! Places one join over changing relations query by query.
//!
//! The runner hands the guest's `placement/online` work to `wasm-direct`,
//! which replays every query stream and answers the bytes of each query's
//! delta, snapshot and joined rows. The runner then replays every policy
//! over those bytes, the adaptive ones through the `Rent` placement of a
//! composed `polytime::Runtime`, and writes one JSON line per query and one
//! summary line per stream and policy beside the offline minimum.

mod analyze;
mod bench;
mod consts;

use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::Parser;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_example_placement_online_guest::{
    online::{Dimensions, Observation, Request},
    scenario::Scenario,
};

use crate::{
    analyze::Policy,
    bench::Launcher,
    consts::{
        DEFAULT_CARGO, DEFAULT_KEYS, DEFAULT_LEFT, DEFAULT_POLICIES,
        DEFAULT_QUERIES, DEFAULT_RETAIN, DEFAULT_RIGHT, DEFAULT_SCENARIOS,
        DEFAULT_TARGET_DIR,
    },
};

/// Command-line arguments of the placement-online runner.
#[derive(Parser)]
#[command(about = "One join over changing relations, placed query by query")]
struct Arguments {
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

    /// Distinct keys of the generated relations and of every delta.
    #[arg(long, env = "PLACEMENT_ONLINE_KEYS", default_value_t = DEFAULT_KEYS)]
    keys: u64,

    /// Queries of every stream.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_QUERIES",
        default_value_t = DEFAULT_QUERIES
    )]
    queries: u64,

    /// The query streams, comma-separated.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_SCENARIOS",
        value_delimiter = ',',
        value_parser = analyze::scenario,
        default_values = DEFAULT_SCENARIOS
    )]
    scenarios: Vec<Scenario>,

    /// The placement policies, comma-separated.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_POLICIES",
        value_enum,
        value_delimiter = ',',
        default_values_t = DEFAULT_POLICIES
    )]
    policies: Vec<Policy>,

    /// The deltas the source journal keeps behind its committed sequence; a
    /// copy further behind refreshes with the snapshot.
    #[arg(
        long,
        env = "PLACEMENT_ONLINE_RETAIN",
        default_value_t = DEFAULT_RETAIN
    )]
    retain: u64,

    /// The file receiving the query and summary lines; the log receives
    /// each summary line as one info event by default.
    #[arg(long, env = "PLACEMENT_ONLINE_OUTPUT")]
    output: Option<PathBuf>,

    /// Cargo program that builds `wasm-direct` and the guest.
    #[arg(long, env = "CARGO", default_value = DEFAULT_CARGO)]
    cargo: PathBuf,

    /// Cargo target directory of `wasm-direct`, from the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = DEFAULT_TARGET_DIR)]
    target_dir: PathBuf,

    /// A `wasm-direct` binary that runs the guest in place of the build.
    #[arg(long, env = "WASM_DIRECT")]
    wasm_direct: Option<PathBuf>,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// Runs the replay and writes its lines.
fn main() -> ExitCode {
    let Arguments {
        left,
        right,
        keys,
        queries,
        scenarios,
        policies,
        retain,
        output,
        cargo,
        target_dir,
        wasm_direct,
        runtime,
    } = Arguments::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);

    let request = Request {
        dimensions: Dimensions { left, right, keys },
        scenarios,
        queries,
    };
    let launcher = Launcher {
        cargo: &cargo,
        target_dir: &target_dir,
        wasm_direct: wasm_direct.as_deref(),
    };
    match place(&request, &launcher, &policies, retain, output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the placement-online replay stops"
            );
            ExitCode::FAILURE
        }
    }
}

/// Runs the guest replay of `request` through `launcher`, replays every
/// policy over its observations and writes the lines to `output`, or the
/// summary lines to the log.
fn place(
    request: &Request,
    launcher: &Launcher<'_>,
    policies: &[Policy],
    retain: u64,
    output: Option<PathBuf>,
) -> Result<()> {
    let answer = launcher.run(&::serde_json::to_vec(request)?)?;
    let mut observations = Vec::new();
    for line in answer.split(|&byte| byte == b'\n') {
        if !line.is_empty() {
            observations.push(::serde_json::from_slice::<Observation>(line)?);
        }
    }
    let mut sink = match output {
        Some(path) => Some(BufWriter::new(File::create(path)?)),
        None => None,
    };
    for &scenario in &request.scenarios {
        let stream = observations
            .iter()
            .filter(|observation| observation.scenario == scenario)
            .copied()
            .collect::<Vec<_>>();
        let offline = analyze::offline(&stream, retain);
        for &policy in policies {
            let (steps, total) =
                analyze::replay(&stream, policy, retain, offline);
            let summary = ::serde_json::to_string(&total)?;
            match sink.as_mut() {
                Some(sink) => {
                    for step in &steps {
                        writeln!(sink, "{}", ::serde_json::to_string(step)?)?;
                    }
                    writeln!(sink, "{summary}")?;
                }
                None => ::wasm_direct_core::tracing::info!(
                    %summary,
                    "one placement policy replayed"
                ),
            }
        }
    }
    if let Some(mut sink) = sink {
        sink.flush()?;
    }
    Ok(())
}
