//! The placement-cost-parquet runner: two Parquet relations projected into
//! the snapshot the placement-cost measurements start from.
//!
//! Given `--left` and `--right`, the runner projects each relation's key and
//! value columns into one snapshot. Absent those, it writes the relations
//! placement-cost generates as `left.parquet` and `right.parquet` in a new
//! directory under `--root` and imports those. Either way it writes one JSON
//! line naming the snapshot, the rows and value scale of each relation, the
//! scale of a joined value and the snapshot bytes to the `--report` file,
//! standard output by default.

use std::{io::Write, path::PathBuf};

use clap::Parser;
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{
    files,
    workload::{self, Dimensions},
};
use wasm_direct_example_placement_cost_parquet_guest::{Projection, import};

use self::consts::{
    DEFAULT_KEY, DEFAULT_REPORT, DEFAULT_ROOT, DEFAULT_VALUE, LABEL, LEFT_FILE,
    RIGHT_FILE, SNAPSHOT,
};

mod consts;
mod generate;

/// Command-line arguments of the placement-cost-parquet runner.
#[derive(Debug, Parser)]
#[command(
    about = "Projects two Parquet relations into one placement-cost snapshot"
)]
struct Args {
    /// Parquet files of the left relation; their absence generates both
    /// relations.
    #[arg(
        long,
        env = "EXAMPLE_PARQUET_LEFT",
        value_delimiter = ',',
        requires = "right"
    )]
    left: Vec<PathBuf>,

    /// Key column of the left relation.
    #[arg(long, env = "EXAMPLE_PARQUET_LEFT_KEY", default_value = DEFAULT_KEY)]
    left_key: String,

    /// Value column of the left relation.
    #[arg(
        long,
        env = "EXAMPLE_PARQUET_LEFT_VALUE",
        default_value = DEFAULT_VALUE
    )]
    left_value: String,

    /// Parquet files of the right relation.
    #[arg(
        long,
        env = "EXAMPLE_PARQUET_RIGHT",
        value_delimiter = ',',
        requires = "left"
    )]
    right: Vec<PathBuf>,

    /// Key column of the right relation.
    #[arg(long, env = "EXAMPLE_PARQUET_RIGHT_KEY", default_value = DEFAULT_KEY)]
    right_key: String,

    /// Value column of the right relation.
    #[arg(
        long,
        env = "EXAMPLE_PARQUET_RIGHT_VALUE",
        default_value = DEFAULT_VALUE
    )]
    right_value: String,

    /// New snapshot file; its absence writes `snapshot.pcd` in a new
    /// directory under `--root`.
    #[arg(long, env = "EXAMPLE_PARQUET_OUTPUT")]
    output: Option<PathBuf>,

    /// Directory a run creates its own directory in.
    #[arg(long, env = "EXAMPLE_DATA_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,

    /// Left rows of the generated relations.
    #[arg(long, env = "PLACEMENT_LEFT", default_value_t = Dimensions::STANDARD.left)]
    left_rows: u64,

    /// Right rows of the generated relations.
    #[arg(long, env = "PLACEMENT_RIGHT", default_value_t = Dimensions::STANDARD.right)]
    right_rows: u64,

    /// Distinct join keys of the generated relations.
    #[arg(long, env = "PLACEMENT_KEYS", default_value_t = Dimensions::STANDARD.keys)]
    keys: u64,

    /// Report the JSON line goes to, appended.
    #[arg(long, env = "EXAMPLE_PARQUET_REPORT", default_value = DEFAULT_REPORT)]
    report: PathBuf,

    /// Log level and export of every event the runner records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

impl Args {
    /// Answers both projections and the snapshot path, writing the generated
    /// relations first where `--left` and `--right` are absent.
    fn inputs(self) -> Result<(Projection, Projection, PathBuf)> {
        let (left, right, output) = if self.left.is_empty() {
            let directory = files::fresh_directory(&self.root, LABEL)?;
            let store = workload::generate(&Dimensions {
                left: self.left_rows,
                right: self.right_rows,
                keys: self.keys,
            })?;
            let left = directory.join(LEFT_FILE);
            let right = directory.join(RIGHT_FILE);
            generate::write(
                &left,
                &store.left,
                &self.left_key,
                &self.left_value,
            )?;
            generate::write(
                &right,
                &store.right,
                &self.right_key,
                &self.right_value,
            )?;
            let output =
                self.output.unwrap_or_else(|| directory.join(SNAPSHOT));
            (vec![left], vec![right], output)
        } else {
            let output = match self.output {
                Some(output) => output,
                None => {
                    files::fresh_directory(&self.root, LABEL)?.join(SNAPSHOT)
                }
            };
            (self.left, self.right, output)
        };
        Ok((
            Projection {
                files: left,
                key: self.left_key,
                value: self.left_value,
            },
            Projection {
                files: right,
                key: self.right_key,
                value: self.right_value,
            },
            output,
        ))
    }
}

/// Writes the snapshot and its JSON line.
fn main() -> Result<()> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

    let mut report = files::report(&args.report)?;
    let (left, right, output) = args.inputs()?;
    let imported = import(&output, &left, &right)?;
    ::wasm_direct_core::tracing::info!(
        left = imported.left.rows,
        right = imported.right.rows,
        output = %imported.output.display(),
        "the Parquet import completed",
    );
    ::serde_json::to_writer(&mut report, &imported)?;
    writeln!(report)?;
    report.flush()?;
    Ok(())
}
