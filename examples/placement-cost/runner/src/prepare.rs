//! TPC-H input: `tpchgen-cli` writes `lineitem` and `orders` as Parquet, and
//! the placement-cost-parquet runner projects them into one snapshot.
//!
//! The left relation is `lineitem` keyed by `l_orderkey` with the
//! `l_extendedprice` coefficients, the right one `orders` keyed by
//! `o_orderkey` with the `o_totalprice` coefficients; both prices carry
//! scale two, so a joined value carries scale four.

use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use clap::Args;
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::{
    DEFAULT_PARQUET, DEFAULT_SCALE, DEFAULT_TPCHGEN, GENERATION_LOG,
    IMPORT_LOG, LINEITEM, ORDERS, PREPARED_SNAPSHOT,
};

/// The options of `prepare`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Prepare {
    /// TPC-H scale factor.
    #[arg(long, env = "PLACEMENT_SCALE", default_value_t = DEFAULT_SCALE)]
    scale: f64,

    /// New directory receiving the Parquet files, the snapshot and the logs.
    #[arg(long)]
    output: PathBuf,

    /// The TPC-H generator.
    #[arg(long, env = "TPCHGEN_CLI", default_value = DEFAULT_TPCHGEN)]
    tpchgen: PathBuf,

    /// The placement-cost-parquet runner.
    #[arg(
        long,
        env = "EXAMPLE_PLACEMENT_COST_PARQUET",
        default_value = DEFAULT_PARQUET
    )]
    parquet: PathBuf,
}

/// Runs `command` with both output streams in the new file `log`.
fn logged(mut command: Command, log: &Path) -> Result<()> {
    let output = File::create_new(log)?;
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::from(output))
        .status()?;
    if !status.success() {
        bail!(Other, "{status}; the log is {}", log.display())
    }
    Ok(())
}

impl Prepare {
    /// Generates the Parquet files, imports them and writes the snapshot
    /// path to `report`.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        if !self.scale.is_finite() || self.scale <= 0.0 {
            bail!(InvalidInput, "scale factor {}", self.scale)
        }
        fs::create_dir(&self.output)?;
        let mut generation = Command::new(&self.tpchgen);
        generation
            .args(["parquet", "-s", &self.scale.to_string()])
            .args(["-T", "lineitem", "-T", "orders", "-n", "2"])
            .args(["--compression", "UNCOMPRESSED", "--output-dir"])
            .arg(&self.output)
            .arg("--no-progress");
        logged(generation, &self.output.join(GENERATION_LOG))?;

        let snapshot = self.output.join(PREPARED_SNAPSHOT);
        let [left, left_key, left_value] = LINEITEM;
        let [right, right_key, right_value] = ORDERS;
        let mut import = Command::new(&self.parquet);
        import
            .arg("--left")
            .arg(self.output.join(left))
            .args(["--left-key", left_key, "--left-value", left_value])
            .arg("--right")
            .arg(self.output.join(right))
            .args(["--right-key", right_key, "--right-value", right_value])
            .arg("--output")
            .arg(&snapshot);
        logged(import, &self.output.join(IMPORT_LOG))?;

        writeln!(report, "{}", snapshot.display())?;
        Ok(())
    }
}
