//! The retention copy runner: one command line over every measurement and
//! summary of the library, and the default build and batch-stream run.

use std::{
    fs,
    path::PathBuf,
    process::{self, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};

use wasm_direct_example_retention_copy::{
    admission,
    consts::{self, experiment},
    dataset,
    record::{E, Target},
    stream,
};

/// Command-line arguments of the retention copy runner.
#[derive(Debug, ::clap::Parser)]
#[command(
    about = "Run and summarize the retention copy measurements; omitted \
             arguments build and run the batch-stream ones"
)]
struct Args {
    /// Command to run; its absence builds the default executable and guest
    /// and runs the batch-stream measurements.
    #[command(subcommand)]
    command: Option<Command>,

    /// Inputs of one stream.
    #[arg(
        env = "RETENTION_FRAMES",
        long,
        default_value_t = experiment::FRAMES,
        global = true
    )]
    frames: usize,

    /// Repetitions of every measurement; its absence takes 5 batch-stream, 10
    /// admission and 3 dataset repetitions.
    #[arg(env = "RETENTION_REPETITIONS", long, global = true)]
    repetitions: Option<usize>,

    /// Comma-separated copying policies the admission measurement rotates.
    #[arg(
        env = "RETENTION_POLICIES",
        long,
        default_value = consts::admission::POLICIES,
        global = true
    )]
    policies: String,

    /// wasm-direct executable of the default run; its absence builds one.
    #[arg(env = "EXAMPLE_WASM_DIRECT", long)]
    wasm_direct: Option<PathBuf>,

    /// Cargo executable of the default build.
    #[arg(env = "CARGO", long, default_value = "cargo")]
    cargo: PathBuf,

    /// Cargo target directory of the default build, relative to the
    /// repository root unless absolute.
    #[arg(env = "CARGO_TARGET_DIR", long, default_value = "target")]
    cargo_target_dir: PathBuf,

    /// Directory holding the default output root; its absence selects
    /// `examples` under the Cargo target directory.
    #[arg(env = "EXAMPLE_DATA_ROOT", long)]
    example_data_root: Option<PathBuf>,

    /// Log level and export of every event the runner records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One command of the retention copy runner.
#[derive(Debug, ::clap::Subcommand)]
enum Command {
    /// Records every batch-stream measurement into a new output root.
    Bench(Target),
    /// Summarizes every batch-stream measurement of an output root.
    Analyze(stream::Analyze),
    /// Records every heterogeneous admission measurement into a new output
    /// root.
    Admission(Target),
    /// Summarizes every admission measurement of an output root.
    AdmissionAnalyze(admission::Analyze),
    /// Extracts the left-relation records of a PCD1 snapshot.
    DatasetPrepare(dataset::Prepare),
    /// Records every relational dataset measurement into a new output root.
    Dataset(dataset::Run),
    /// Summarizes every dataset measurement of an output root.
    DatasetAnalyze(dataset::Analyze),
}

/// Runs the selected command and logs its failure.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the selected command; its absence builds the default executable and
/// guest and records every batch-stream measurement into a new output root.
fn run() -> Result<(), E> {
    let Args {
        command,
        frames,
        repetitions,
        policies,
        wasm_direct,
        cargo,
        cargo_target_dir,
        example_data_root,
        #[cfg(feature = "tracing")]
        runtime,
    } = ::clap::Parser::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);

    match command {
        Some(Command::Bench(target)) => stream::run(
            &target,
            frames,
            repetitions.unwrap_or(experiment::REPETITIONS),
        ),
        Some(Command::Analyze(command)) => command.run(),
        Some(Command::Admission(target)) => admission::run(
            &target,
            &policies,
            frames,
            repetitions.unwrap_or(consts::admission::REPETITIONS),
        ),
        Some(Command::AdmissionAnalyze(command)) => command.run(),
        Some(Command::DatasetPrepare(command)) => command.run(),
        Some(Command::Dataset(command)) => {
            command.run(repetitions.unwrap_or(consts::dataset::REPETITIONS))
        }
        Some(Command::DatasetAnalyze(command)) => command.run(),
        None => {
            let target = wasm_direct_example_base::target(&cargo_target_dir);
            let executable = match wasm_direct {
                Some(path) => path,
                None => {
                    wasm_direct_example_base::build(
                        &cargo,
                        &target,
                        "crates/wasm-direct/Cargo.toml",
                        &["--no-default-features", "--features", "bench"],
                    )?;
                    target.join("release/wasm-direct")
                }
            };
            wasm_direct_example_base::build(
                &cargo,
                &target,
                "examples/retention-copy/guest/Cargo.toml",
                &["--features", "std"],
            )?;
            let data =
                example_data_root.unwrap_or_else(|| target.join("examples"));
            fs::create_dir_all(&data)?;
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let output = data.join(format!(
                "retention-copy-{}-{}",
                process::id(),
                stamp.as_nanos()
            ));
            let guest = target
                .join("release/libwasm_direct_example_retention_copy_guest.so");
            stream::run(
                &Target {
                    executable,
                    guest,
                    output,
                },
                frames,
                repetitions.unwrap_or(experiment::REPETITIONS),
            )
        }
    }
}
