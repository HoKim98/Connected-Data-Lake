//! The measurements through `wasm-direct bench`: the native guest library
//! runs one `placement` work once, with its request on standard input, and
//! writes its observations into a fresh directory.

use std::{
    io::Write,
    path::{Path, PathBuf},
};

use clap::Args;
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{benchmarker, medium::Kind};

use crate::{
    Join, Measurement,
    consts::{DEFAULT_GUEST, DEFAULT_WASM_DIRECT},
};

/// The benchmarker and the guest of one measurement.
#[derive(Clone, Debug, Args)]
pub(crate) struct Guest {
    /// The benchmarker built with its `bench` feature.
    #[arg(
        long,
        env = "EXAMPLE_WASM_DIRECT",
        default_value = DEFAULT_WASM_DIRECT
    )]
    wasm_direct: PathBuf,

    /// The native guest library built with its `std` feature.
    #[arg(
        long,
        env = "EXAMPLE_PLACEMENT_COST_GUEST",
        default_value = DEFAULT_GUEST
    )]
    guest: PathBuf,
}

impl Guest {
    /// Runs `work` once in a fresh directory under `root` with `request` on
    /// its standard input, then copies its observations to `report`.
    fn run(
        &self,
        work: &str,
        root: &Path,
        request: impl FnOnce(PathBuf, PathBuf) -> Result<Vec<u8>>,
        report: &mut dyn Write,
    ) -> Result<()> {
        let directory = benchmarker::run(
            &self.wasm_direct,
            &self.guest,
            work,
            root,
            request,
            report,
        )?;
        ::wasm_direct_core::tracing::info!(
            directory = %directory.display(),
            work,
            "the measurement completed",
        );
        Ok(())
    }
}

/// The options of `bench`, `bench-durable` and `bench-disk`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Bench {
    /// The measurement.
    #[command(flatten)]
    measurement: Measurement,

    /// The benchmarker and the guest.
    #[command(flatten)]
    guest: Guest,
}

impl Bench {
    /// Measures `medium` through the benchmarker.
    pub(crate) fn run(
        &self,
        medium: Kind,
        report: &mut dyn Write,
    ) -> Result<()> {
        let work = match medium {
            Kind::Memory => "join-update",
            Kind::Durable => "durable-join-update",
            Kind::Disk => "disk-join-update",
        };
        self.guest.run(
            work,
            &self.measurement.root,
            |root, output| {
                let settings = self.measurement.settings(root, Some(output));
                Ok(serde_json::to_vec(&settings)?)
            },
            report,
        )
    }
}

/// The options of `bench-spill`.
#[derive(Clone, Debug, Args)]
pub(crate) struct BenchSpill {
    /// The join.
    #[command(flatten)]
    join: Join,

    /// The benchmarker and the guest.
    #[command(flatten)]
    guest: Guest,
}

impl BenchSpill {
    /// Measures the spill join through the benchmarker.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        self.guest.run(
            "spill-join",
            &self.join.root,
            |root, output| {
                let settings = self.join.settings(root, Some(output));
                Ok(serde_json::to_vec(&settings)?)
            },
            report,
        )
    }
}
