//! Runs one operator row of the PolyASM guest over generated input bytes.
//! `wasm-direct`'s Polytime lane runs the guest in a worker process and
//! places its rows; the store holds the input, the output and the result
//! row.

mod consts;
mod guest;
mod worker;

use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use clap::{
    ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser,
    parser::ValueSource,
};
use wasm_direct_core::RuntimeBuilder;
use wasm_direct_dylib_polytime::PolytimeLaneBuilder;
use wasm_direct_example_operators_guest::consts::{
    ELAPSED_BYTES, ELEMENT_BYTES, HEADER_BYTES, INPUTS,
};
use wasm_direct_fs::store::Store;

use self::consts::{
    DEFAULT_CARGO, DEFAULT_ELEMENTS, DEFAULT_GUEST_BUILD,
    DEFAULT_GUEST_DIRECTORY, DEFAULT_OPERATION, DEFAULT_OUTPUT,
    DEFAULT_REPEATS, DEFAULT_SCALE, DEFAULT_STORE, DEFAULT_TOOLCHAIN,
    SERVED_WORK, STORE_INPUT, STORE_POLYASM, STORE_RESULT, STORE_RUNTIME_LOG,
    WORKER_OWN,
};

/// Command-line arguments of the operators runner.
#[derive(Parser)]
#[command(about = "One operator row of the PolyASM guest")]
struct Arguments {
    /// Runs as the guest worker the parent starts.
    #[arg(long, hide = true)]
    worker: bool,
    /// PolyASM guest image; a build of the guest library by default.
    #[arg(long)]
    guest: Option<PathBuf>,
    /// wasm-direct-fs store root holding inputs, outputs and the result.
    #[arg(long, default_value = DEFAULT_STORE)]
    store: String,
    /// File receiving the result row.
    #[arg(long, default_value = DEFAULT_OUTPUT)]
    output: PathBuf,
    /// Exports the result row through wasm-direct-fs.
    #[arg(long)]
    result_output: Option<PathBuf>,
    /// Elements of each input tensor.
    #[arg(long, default_value_t = DEFAULT_ELEMENTS)]
    elements: usize,
    /// Operator row identifier.
    #[arg(long, default_value_t = DEFAULT_OPERATION)]
    operation: u64,
    /// Measured repetitions of the row.
    #[arg(long, default_value_t = DEFAULT_REPEATS)]
    repeats: u64,
    /// Scale operand of the row.
    #[arg(long, default_value_t = DEFAULT_SCALE)]
    scale: f64,
    /// Rust toolchain providing the PolyASM targets.
    #[arg(long, env = "POLYASM_TOOLCHAIN", default_value = DEFAULT_TOOLCHAIN)]
    toolchain: String,
    /// Cargo program of the guest build; a toolchain proxy, so `+TOOLCHAIN`
    /// picks the PolyASM one.
    #[arg(long, default_value = DEFAULT_CARGO)]
    cargo: PathBuf,
    /// Cargo target directory of the guest build.
    #[arg(long, default_value = DEFAULT_GUEST_BUILD)]
    build_dir: PathBuf,
    /// Directory receiving the guest image.
    #[arg(long, default_value = DEFAULT_GUEST_DIRECTORY)]
    artifact_dir: PathBuf,
    /// PolyASM lane the worker opens the guest on.
    #[command(flatten)]
    lane: PolytimeLaneBuilder,
    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: RuntimeBuilder,
    /// Settings of this run the command line names, as command-line words
    /// of the worker.
    #[arg(skip)]
    forwarded: Vec<String>,
}

/// Answers every argument the command line names, apart from the ones the
/// parent hands the worker itself, as command-line words.
fn forwarded(matches: &ArgMatches) -> Vec<String> {
    let mut words = Vec::new();
    for arg in Arguments::command().get_arguments() {
        let id = arg.get_id().as_str();
        let Some(long) = arg.get_long() else {
            continue;
        };
        if WORKER_OWN.contains(&id)
            || matches.value_source(id) != Some(ValueSource::CommandLine)
        {
            continue;
        }
        if matches!(arg.get_action(), ArgAction::SetTrue) {
            if matches.get_flag(id) {
                words.push(format!("--{long}"));
            }
            continue;
        }
        for value in matches.get_raw(id).into_iter().flatten() {
            words.push(format!("--{long}={}", value.to_string_lossy()));
        }
    }
    words
}

/// Answers `index` as a float; every index here stays below 2^16.
fn level(index: usize) -> f32 {
    u16::try_from(index).map_or(f32::MAX, f32::from)
}

/// Runs the guest in a worker process fed `input` and answers its stdout and
/// its log.
fn run_guest(
    args: &Arguments,
    guest: &Path,
    input: &[u8],
) -> io::Result<(Vec<u8>, String)> {
    let mut process =
        Command::new(wasm_direct_example_base::current_executable()?)
            .arg("--worker")
            .arg("--guest")
            .arg(guest)
            .arg("--store")
            .arg(&args.store)
            .args(&args.forwarded)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
    let mut pipe = process
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("the worker input pipe is taken"))?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        loop {
            match pipe.write_all(&input) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
    });
    let result = process.wait_with_output()?;
    let sent = writer
        .join()
        .map_err(|_| io::Error::other("the worker input thread stops"))?;
    let log = String::from_utf8_lossy(&result.stderr).into_owned();
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "the worker stopped with {}: {log}{}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
        )));
    }
    sent?;
    Ok((result.stdout, log))
}

/// Runs the guest over the generated input and publishes the result row.
fn run(args: &Arguments) -> io::Result<()> {
    let guest = match &args.guest {
        Some(path) => path.clone(),
        None => guest::build(
            &args.cargo,
            &args.toolchain,
            &args.build_dir,
            &args.artifact_dir,
        )?,
    };
    if args.worker {
        return worker::run(args, &guest);
    }
    if args.elements == 0 || args.repeats == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a row holds at least one element and one repetition",
        ));
    }
    let store = Store::open(&args.store);
    if let Err(error) = store.delete(STORE_RESULT) {
        ::wasm_direct_core::tracing::warn!(
            "failed to delete the stored result: {error}"
        );
    }
    let a = (0..args.elements)
        .map(|i| (level(i % 251) - 125.0) / 32.0)
        .collect::<Vec<_>>();
    let b = (0..args.elements)
        .map(|i| (level(i % 127) + 1.0) / 16.0)
        .collect::<Vec<_>>();
    let c = (0..args.elements)
        .map(|i| (level(i % 67) - 33.0) / 64.0)
        .collect::<Vec<_>>();
    let mut input = Vec::with_capacity(
        HEADER_BYTES + args.elements * ELEMENT_BYTES * INPUTS,
    );
    for word in [
        u64::try_from(args.elements).map_err(io::Error::other)?,
        args.operation,
        args.repeats,
        args.scale.to_bits(),
    ] {
        input.extend_from_slice(&word.to_le_bytes());
    }
    for values in [&a, &b, &c] {
        for &value in values {
            input.extend_from_slice(&value.to_bits().to_le_bytes());
        }
    }
    let publish = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let mut writer = store.writer(name).map_err(io::Error::other)?;
        writer.write_all(bytes)?;
        writer.finish().map_err(io::Error::other)?;
        Ok(())
    };
    publish(STORE_INPUT, &input)?;
    let (answers, log) = run_guest(args, &guest, &input)?;
    publish(STORE_RUNTIME_LOG, log.as_bytes())?;
    let output_bytes = args.elements * ELEMENT_BYTES;
    let frame_bytes = ELAPSED_BYTES + output_bytes;
    if answers.is_empty() || answers.len() % frame_bytes != 0 {
        return Err(io::Error::other(format!(
            "the guest answers {} bytes in {frame_bytes}-byte frames",
            answers.len(),
        )));
    }
    let works = answers.len() / frame_bytes;
    let (elapsed, answer) = answers
        .get(answers.len() - frame_bytes..)
        .ok_or_else(|| io::Error::other("the guest answer frame"))?
        .split_at(ELAPSED_BYTES);
    let device_calls = log
        .lines()
        .filter_map(|line| line.split_once(SERVED_WORK).map(|(_, rest)| rest))
        .filter_map(|line| line.split_once(": ").map(|(_, rest)| rest))
        .filter_map(|line| line.split_whitespace().next()?.parse::<u64>().ok())
        .next_back()
        .unwrap_or(0);
    let guest_ns =
        u64::from_le_bytes(elapsed.try_into().map_err(io::Error::other)?);
    publish(STORE_POLYASM, answer)?;
    let result = serde_json::json!({
        "elements": args.elements,
        "operation": args.operation,
        "repeats": args.repeats,
        "output_bytes": output_bytes,
        "device_calls": device_calls,
        "works": works,
        "lane": args.lane.mode().name(),
        "polyasm_ns": guest_ns,
        "polyasm": STORE_POLYASM,
        "runtime_log": STORE_RUNTIME_LOG,
    });
    publish_result(args, &store, &result)
}

/// Stores the result row, exports it on request and writes it to the
/// output file.
fn publish_result(
    args: &Arguments,
    store: &Store,
    result: &serde_json::Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(result).map_err(io::Error::other)?;
    let mut writer = store.writer(STORE_RESULT).map_err(io::Error::other)?;
    writer.write_all(&bytes)?;
    writer.finish().map_err(io::Error::other)?;
    if let Some(path) = &args.result_output {
        let destination = path.display().to_string();
        store
            .run(move |fs| async move {
                fs.export(STORE_RESULT, &destination).await
            })
            .map_err(io::Error::other)?;
    }
    let mut output = File::create(&args.output)?;
    output.write_all(&bytes)?;
    writeln!(output)?;
    Ok(())
}

/// Runs the experiment and answers its exit status.
fn main() -> ExitCode {
    let matches = Arguments::command().get_matches();
    let mut args = Arguments::from_arg_matches(&matches)
        .unwrap_or_else(|error| error.exit());
    args.forwarded = forwarded(&matches);

    // The worker's standard output carries the guest's answer frames, so the
    // worker reports its errors alone there, and the parent reads a stopped
    // worker's report beside its standard error and prints every event
    if args.worker {
        #[cfg(feature = "tracing")]
        {
            let mut openark = args.runtime.edma.openark.clone();
            openark.log_level = ::wasm_direct_core::tracing::Level::ERROR;
            ::wasm_direct_core::edma::EDMABuilder::observe(openark);
        }
        return match run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                ::wasm_direct_core::tracing::error!(%error, "the operators worker stops");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(%error, "the operators run stops");
            ExitCode::FAILURE
        }
    }
}
