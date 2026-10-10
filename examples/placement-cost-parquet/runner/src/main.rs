//! Projects two Parquet relations into the snapshot placement-cost starts
//! from.
//!
//! Every file lives in the wasm-direct-fs root `--root`. Given `--left` and
//! `--right`, the runner copies those host files into a fresh directory of
//! the root; otherwise it writes the relations placement-cost generates as
//! `left.parquet` and `right.parquet` there. It then hands the guest's
//! `placement/parquet-import` work to `wasm-direct` with the request on
//! standard input and writes the guest's answer line to `--report`, or to
//! the log.

mod consts;
mod generate;

use std::{
    fs::File,
    io::Write,
    path::{self, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    error::{bail, error},
    result::Result,
};
use wasm_direct_example_placement_cost_parquet_guest::import::{
    Projection, Request,
};
use wasm_direct_fs::store::Store;

use crate::consts::{
    DEFAULT_CARGO, DEFAULT_KEY, DEFAULT_KEYS, DEFAULT_LEFT_ROWS,
    DEFAULT_RIGHT_ROWS, DEFAULT_ROOT, DEFAULT_TARGET_DIR, DEFAULT_VALUE,
    DIRECTORY_LABEL, EDMA_KIND, GUEST_FEATURES, GUEST_PACKAGE, LEFT_FILE,
    NAMESPACE, PROFILE, RIGHT_FILE, SNAPSHOT_FILE, WASM_DIRECT_MANIFEST, WORK,
};

/// Command-line arguments of the placement-cost-parquet runner.
#[derive(Parser)]
#[command(about = "Two Parquet relations projected into one snapshot")]
struct Arguments {
    /// Parquet files of the left relation, comma-separated; with zero
    /// files the runner generates both relations.
    #[arg(
        long,
        env = "PARQUET_LEFT",
        value_delimiter = ',',
        requires = "right"
    )]
    left: Vec<PathBuf>,

    /// Key column of the left relation.
    #[arg(long, env = "PARQUET_LEFT_KEY", default_value = DEFAULT_KEY)]
    left_key: String,

    /// Value column of the left relation.
    #[arg(long, env = "PARQUET_LEFT_VALUE", default_value = DEFAULT_VALUE)]
    left_value: String,

    /// Parquet files of the right relation, comma-separated.
    #[arg(
        long,
        env = "PARQUET_RIGHT",
        value_delimiter = ',',
        requires = "left"
    )]
    right: Vec<PathBuf>,

    /// Key column of the right relation.
    #[arg(long, env = "PARQUET_RIGHT_KEY", default_value = DEFAULT_KEY)]
    right_key: String,

    /// Value column of the right relation.
    #[arg(long, env = "PARQUET_RIGHT_VALUE", default_value = DEFAULT_VALUE)]
    right_value: String,

    /// Left rows of the generated relations.
    #[arg(long, env = "PLACEMENT_LEFT", default_value_t = DEFAULT_LEFT_ROWS)]
    left_rows: u64,

    /// Right rows of the generated relations.
    #[arg(long, env = "PLACEMENT_RIGHT", default_value_t = DEFAULT_RIGHT_ROWS)]
    right_rows: u64,

    /// Distinct keys of the generated relations.
    #[arg(long, env = "PLACEMENT_KEYS", default_value_t = DEFAULT_KEYS)]
    keys: u64,

    /// The wasm-direct-fs root of every file.
    #[arg(long, env = "PLACEMENT_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,

    /// The stored snapshot under the root; `snapshot.pcd` of the fresh
    /// directory by default.
    #[arg(long, env = "PARQUET_OUTPUT")]
    output: Option<String>,

    /// The file receiving the answer line; the log receives it as one info
    /// event by default.
    #[arg(long, env = "PARQUET_REPORT")]
    report: Option<PathBuf>,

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

/// Runs the import and writes its answer.
fn main() -> ExitCode {
    let arguments = Arguments::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(
        arguments.runtime.edma.openark.clone(),
    );

    match import(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the Parquet import stops"
            );
            ExitCode::FAILURE
        }
    }
}

/// Stores the relations of `arguments`, runs the guest import over them
/// and writes its answer line.
fn import(arguments: &Arguments) -> Result<()> {
    let root = path::absolute(&arguments.root)?;
    std::fs::create_dir_all(&root)?;
    let root = root
        .into_os_string()
        .into_string()
        .map_err(|_| error!(InvalidInput, "the root path is UTF-8 text"))?;
    let store = Store::open(&root);
    let directory = format!("{DIRECTORY_LABEL}-{}", std::process::id());
    let (left, right) = if arguments.left.is_empty() {
        let left = format!("{directory}/{LEFT_FILE}");
        let right = format!("{directory}/{RIGHT_FILE}");
        store.write(
            &left,
            generate::left(arguments.left_rows, arguments.keys)
                .parquet(&arguments.left_key, &arguments.left_value)?,
        )?;
        store.write(
            &right,
            generate::right(arguments.right_rows, arguments.keys)
                .parquet(&arguments.right_key, &arguments.right_value)?,
        )?;
        (Vec::from([left]), Vec::from([right]))
    } else {
        (
            copy(&store, &directory, LEFT_FILE, &arguments.left)?,
            copy(&store, &directory, RIGHT_FILE, &arguments.right)?,
        )
    };
    let request = Request {
        root,
        left: Projection {
            files: left,
            key: arguments.left_key.clone(),
            value: arguments.left_value.clone(),
        },
        right: Projection {
            files: right,
            key: arguments.right_key.clone(),
            value: arguments.right_value.clone(),
        },
        output: arguments
            .output
            .clone()
            .unwrap_or_else(|| format!("{directory}/{SNAPSHOT_FILE}")),
    };
    let answer = run(arguments, &::serde_json::to_vec(&request)?)?;
    match &arguments.report {
        Some(path) => File::create(path)?.write_all(&answer)?,
        None => ::wasm_direct_core::tracing::info!(
            answer = %String::from_utf8_lossy(answer.trim_ascii()),
            "the snapshot stands"
        ),
    }
    Ok(())
}

/// Copies the host files `paths` into `directory` of `store` as
/// `<n>-<name>` and answers their stored names.
fn copy(
    store: &Store,
    directory: &str,
    name: &str,
    paths: &[PathBuf],
) -> Result<Vec<String>> {
    let mut names = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        let stored = format!("{directory}/{index}-{name}");
        store.write(&stored, std::fs::read(path)?)?;
        names.push(stored);
    }
    Ok(names)
}

/// Runs the import work with `request` on its standard input and answers
/// its standard output.
fn run(arguments: &Arguments, request: &[u8]) -> Result<Vec<u8>> {
    let repository = wasm_direct_example_base::repository();
    let mut command = match &arguments.wasm_direct {
        Some(binary) => Command::new(binary),
        None => {
            let mut command = Command::new(&arguments.cargo);
            command
                .args(["run", "--release", "--manifest-path"])
                .arg(repository.join(WASM_DIRECT_MANIFEST))
                .arg("--target-dir")
                .arg(repository.join(&arguments.target_dir))
                .args(["--no-default-features", "--"]);
            command
        }
    };
    command
        .current_dir(&repository)
        .args(["--edma-kind", EDMA_KIND, "run"])
        .args(["--namespace", NAMESPACE, "--name", WORK])
        .args(["--profile", PROFILE, "--package", GUEST_PACKAGE])
        .args(["--features", GUEST_FEATURES])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    ::wasm_direct_core::tracing::info!(?command, "running the guest");
    let mut child = command.spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(request)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(Other, "wasm-direct ends with {}", output.status)
    }
    Ok(output.stdout)
}
