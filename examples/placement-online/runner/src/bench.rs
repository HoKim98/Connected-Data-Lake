//! The measurement through `wasm-direct bench`: the native guest library
//! runs `placement/online` once, with its settings on standard input, and
//! writes its observations into a fresh directory.

use std::{io::Write, path::PathBuf};

use clap::Args;
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{benchmarker, files};

use crate::{
    Measurement,
    consts::{DEFAULT_GUEST, DEFAULT_WASM_DIRECT, WORK},
};

/// The options of `bench`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Bench {
    /// The measurement.
    #[command(flatten)]
    measurement: Measurement,

    /// The benchmarker built with its `bench` feature.
    #[arg(
        long,
        env = "EXAMPLE_WASM_DIRECT",
        default_value = DEFAULT_WASM_DIRECT
    )]
    wasm_direct: PathBuf,

    /// The native guest library built with its `works` feature.
    #[arg(
        long,
        env = "EXAMPLE_PLACEMENT_ONLINE_GUEST",
        default_value = DEFAULT_GUEST
    )]
    guest: PathBuf,

    /// Observation file; its absence writes to the report.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl Bench {
    /// Runs `placement/online` once in a fresh directory, then copies its
    /// observations to the output.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let directory = benchmarker::run(
            &self.wasm_direct,
            &self.guest,
            WORK,
            &self.measurement.root,
            |directory, observations| {
                let settings =
                    self.measurement.settings(directory, Some(observations));
                Ok(::serde_json::to_vec(&settings)?)
            },
            &mut files::observations(self.output.as_deref(), report)?,
        )?;
        ::wasm_direct_core::tracing::info!(
            directory = %directory.display(),
            "the online placement benchmark completed",
        );
        Ok(())
    }
}
