//! Runs the native row body and the supplied PolyASM guest over identical
//! input bytes. The store holds the inputs, outputs and result row.

use std::{
    io::{self, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    time::Instant,
};

use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser};
use wasm_direct_dylib_polytime::PolytimeLaneBuilder;
use wasm_direct_fs::store::Store;

mod initrd;
mod placement;
mod vm;
mod worker;

/// Command-line arguments of the operators runner.
#[derive(Parser)]
struct Arguments {
    /// Runs as the guest worker the parent starts.
    #[arg(long, hide = true)]
    worker: bool,
    /// PolyASM guest artifact.
    #[arg(long)]
    guest: PathBuf,
    /// wasm-direct-fs store root holding inputs, outputs and the result.
    #[arg(long)]
    store: String,
    /// Exports the result row through wasm-direct-fs.
    #[arg(long)]
    result_output: Option<PathBuf>,
    /// Elements of each input tensor.
    #[arg(long, default_value_t = 65536)]
    elements: usize,
    /// Operator row identifier.
    #[arg(long, default_value_t = 1)]
    operation: u64,
    /// Measured repetitions of the row.
    #[arg(long, default_value_t = 100)]
    repeats: u64,
    /// Scale operand of the row.
    #[arg(long, default_value_t = 1.0)]
    scale: f64,
    /// Kernel image of the experiment VM; its presence runs the VM.
    #[arg(long)]
    kernel: Option<PathBuf>,
    /// Initial RAM disk of the VM; the runner builds one when it is absent.
    #[arg(long)]
    initrd: Option<PathBuf>,
    /// Host directory the VM shares with the runner.
    #[arg(long)]
    share: Option<PathBuf>,
    /// Directory of the 9p kernel modules the VM loads.
    #[arg(long)]
    vm_modules: Option<PathBuf>,
    /// Busybox executable of the VM bootstrap.
    #[arg(long, default_value = "/usr/bin/busybox")]
    busybox: PathBuf,
    /// PCI addresses of the devices the experiment may hold.
    #[arg(long = "device")]
    devices: Vec<String>,
    /// Seconds the VM may run.
    #[arg(long, default_value_t = 300)]
    vm_seconds: u64,
    /// Device pool size; omitted selects the complete eligible pool.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    npu_count: Option<u32>,
    /// Eligible management indices; omitted selects every available index.
    #[arg(long, value_delimiter = ',')]
    npu_indices: Vec<u32>,
    /// Research objective to record with this experiment.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=3))]
    goal: u8,
    /// Memory of the VM in MiB.
    #[arg(long, default_value_t = 2048)]
    memory_mib: u64,
    /// PolyASM lane the worker opens the guest on.
    #[command(flatten)]
    lane: PolytimeLaneBuilder,
    /// Lane settings of this run as command-line words of the worker and of
    /// the runner inside the VM.
    #[arg(skip)]
    lane_words: Vec<String>,
}

/// Answers every lane setting `matches` received from the command line or
/// the environment as command-line words.
fn lane_words(matches: &ArgMatches) -> Vec<String> {
    let mut words = Vec::new();
    for arg in PolytimeLaneBuilder::command().get_arguments() {
        let id = arg.get_id().as_str();
        let Some(long) = arg.get_long() else {
            continue;
        };
        if matches.value_source(id).is_none_or(|source| {
            source == clap::parser::ValueSource::DefaultValue
        }) {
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

/// Runs the guest in a worker process fed `input` and answers its stdout and
/// its log.
fn run_guest(args: &Arguments, input: &[u8]) -> io::Result<(Vec<u8>, String)> {
    let mut command =
        Command::new(wasm_direct_example_base::current_executable()?);
    command
        .arg("--worker")
        .arg("--guest")
        .arg(&args.guest)
        .arg("--store")
        .arg(&args.store)
        .arg("--goal")
        .arg(args.goal.to_string())
        .args(
            args.lane_words
                .iter()
                .filter(|word| *word != "--polytime-npu-wait"),
        )
        .arg("--polytime-npu-wait");
    if let Some(count) = args.npu_count {
        command.arg("--npu-count").arg(count.to_string());
    }
    if !args.npu_indices.is_empty() {
        command.arg("--npu-indices").arg(
            args.npu_indices
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    for device in &args.devices {
        command.arg("--device").arg(device);
    }
    let mut process = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = process
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("guest input pipe"))?;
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
        .map_err(|_| io::Error::other("guest input worker"))?;
    let log = String::from_utf8_lossy(&result.stderr).into_owned();
    if !result.status.success() {
        return Err(io::Error::other(log));
    }
    sent?;
    Ok((result.stdout, log))
}

/// Runs the native row and the guest over the same input and publishes the
/// result row.
fn run(args: Arguments) -> io::Result<()> {
    if args.worker {
        return worker::run(&args);
    }
    if args.kernel.is_some() {
        return vm::run(&args);
    }
    if args.elements == 0 || args.repeats == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let store = Store::open(&args.store);
    let _ = store.delete("operators/result");
    let a = (0..args.elements)
        .map(|i| ((i % 251) as f32 - 125.0) / 32.0)
        .collect::<Vec<_>>();
    let b = (0..args.elements)
        .map(|i| ((i % 127) as f32 + 1.0) / 16.0)
        .collect::<Vec<_>>();
    let c = (0..args.elements)
        .map(|i| ((i % 67) as f32 - 33.0) / 64.0)
        .collect::<Vec<_>>();
    let mut input = Vec::with_capacity(32 + args.elements * 12);
    for word in [
        args.elements as u64,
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
    let mut output = vec![0.0; args.elements];
    let apply = |out: &mut [f32]| {
        wasm_direct_example_operators_guest::apply(
            args.operation,
            args.scale,
            &a,
            &b,
            &c,
            out,
        )
        .map_err(|status| io::Error::other(format!("operator status {status}")))
    };
    apply(&mut output)?;
    let mut native = Vec::with_capacity(args.elements * 4);
    let started = Instant::now();
    for _ in 0..args.repeats {
        apply(&mut output)?;
    }
    for value in output {
        native.extend_from_slice(&value.to_bits().to_le_bytes());
    }
    let native_ns = started.elapsed().as_nanos();
    let publish = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let mut writer = store.writer(name).map_err(io::Error::other)?;
        writer.write_all(bytes)?;
        writer.finish().map_err(io::Error::other)?;
        Ok(())
    };
    publish("operators/input", &input)?;
    publish("operators/native", &native)?;
    let (answers, log) = run_guest(&args, &input)?;
    publish("operators/runtime-log", log.as_bytes())?;
    let frame_bytes = 8 + native.len();
    if answers.is_empty() || answers.len() % frame_bytes != 0 {
        return Err(io::Error::other(format!(
            "guest returned {} bytes for {}-byte answers",
            answers.len(),
            frame_bytes
        )));
    }
    let works = answers.len() / frame_bytes;
    let answer = &answers[answers.len() - frame_bytes..];
    let device_calls = log
        .lines()
        .filter_map(|line| line.strip_prefix("Polytime served work "))
        .filter_map(|line| line.split_once(": ").map(|(_, rest)| rest))
        .filter_map(|line| line.split_whitespace().next()?.parse::<u64>().ok())
        .last()
        .unwrap_or(0);
    let guest_ns =
        u64::from_le_bytes(answer[..8].try_into().map_err(io::Error::other)?);
    publish("operators/polyasm", &answer[8..])?;
    let equal = answer[8..] == native;
    let comparable = equal && device_calls > 0 && guest_ns > 0;
    let at_least_native = comparable && u128::from(guest_ns) <= native_ns;
    let performance = if !comparable {
        "ineligible"
    } else if u128::from(guest_ns) < native_ns {
        "ahead"
    } else if u128::from(guest_ns) == native_ns {
        "equal"
    } else {
        "behind"
    };
    let speedup = (guest_ns > 0).then(|| native_ns as f64 / guest_ns as f64);
    let result = serde_json::json!({
        "elements": args.elements, "operation": args.operation, "repeats": args.repeats,
        "output_bytes": native.len(), "bytes_equal": equal, "device_calls": device_calls,
        "baseline": "native operator body", "performance": performance,
        "performance_at_least_native": at_least_native, "native_over_polyasm": speedup,
        "lane": args.lane.mode().name(), "emitter": "llvm", "goal": args.goal, "works": works,
        "npu_count": args.npu_count, "npu_indices": args.npu_indices,
        "native_ns": native_ns.to_string(), "polyasm_ns": guest_ns,
        "native_per_call_ns": native_ns as f64 / args.repeats as f64,
        "polyasm_per_call_ns": guest_ns as f64 / args.repeats as f64,
        "runtime_log": "operators/runtime-log",
    });
    publish_result(&args, &store, &result)?;
    if !equal {
        return Err(io::Error::other("operator output bytes differ"));
    }
    if device_calls == 0 {
        return Err(io::Error::other(
            "the measured work served zero device calls",
        ));
    }
    if !at_least_native {
        return Err(io::Error::other(format!(
            "performance gate: native {native_ns} ns, PolyASM {guest_ns} ns"
        )));
    }
    Ok(())
}

/// Stores the result row, exports it on request and writes it to stdout.
fn publish_result(
    args: &Arguments,
    store: &Store,
    result: &serde_json::Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(result).map_err(io::Error::other)?;
    let mut writer =
        store.writer("operators/result").map_err(io::Error::other)?;
    writer.write_all(&bytes)?;
    writer.finish().map_err(io::Error::other)?;
    if let Some(path) = &args.result_output {
        let destination = path.display().to_string();
        store
            .run(move |fs| async move {
                fs.export("operators/result", &destination).await
            })
            .map_err(io::Error::other)?;
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    writeln!(stdout)?;
    Ok(())
}

/// Runs the experiment and answers its exit status.
fn main() -> ExitCode {
    let matches = Arguments::command().get_matches();
    let mut args = Arguments::from_arg_matches(&matches)
        .unwrap_or_else(|error| error.exit());
    args.lane_words = lane_words(&matches);
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(%error, "the operators run failed");
            ExitCode::FAILURE
        }
    }
}
