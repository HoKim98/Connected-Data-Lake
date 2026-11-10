use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio, exit},
    sync::atomic::{AtomicU32, Ordering},
    thread::sleep,
    time::{Duration, SystemTime},
};

use clap::Parser;
use jiff::{Timestamp, Zoned, tz::TimeZone};
use nix::sys::signal;
use serde::Serialize;
use sysinfo::{
    MINIMUM_CPU_UPDATE_INTERVAL, Pid, ProcessRefreshKind, ProcessStatus,
    ProcessesToUpdate, System,
};
use wasm_direct_core::primitive::{SplitPrimitive, UnsignedPrimitive};

/// The `numactl` options the command runs under.
#[derive(Debug, Serialize, Parser)]
#[group(skip)]
struct NumaArgs {
    /// Runs on every CPU, ignoring the cpuset of the caller.
    #[arg(env = "BENCH_NUMA_ALL", short = 'a', long = "all", global = true)]
    all: bool,

    /// Turns on NUMA balancing.
    #[arg(
        env = "BENCH_NUMA_BALANCING",
        short = 'b',
        long = "balancing",
        global = true
    )]
    balancing: bool,

    /// Interleaves memory across these nodes.
    #[arg(
        env = "BENCH_NUMA_INTERLEAVE",
        short = 'i',
        long = "interleave",
        value_name = "nodes",
        global = true
    )]
    interleave: Vec<String>,

    /// Prefers memory on this node.
    #[arg(
        env = "BENCH_NUMA_PREFERRED",
        short = 'p',
        long = "preferred",
        value_name = "node",
        global = true
    )]
    preferred: Option<String>,

    /// Prefers memory on these nodes.
    #[arg(
        env = "BENCH_NUMA_PREFERRED_MANY",
        short = 'P',
        long = "preferred-many",
        value_name = "node",
        global = true
    )]
    preferred_many: Vec<String>,

    /// Runs on these CPUs alone.
    #[arg(
        env = "BENCH_NUMA_PHYS_CPU_BIND",
        short = 'C',
        long = "physcpubind",
        value_name = "cpus",
        global = true
    )]
    physcpubind: Vec<String>,

    /// Runs on the CPUs of these nodes alone.
    #[arg(
        env = "BENCH_NUMA_CPU_NODE_BIND",
        short = 'N',
        long = "cpunodebind",
        value_name = "nodes",
        global = true
    )]
    cpunodebind: Vec<String>,

    /// Takes memory from these nodes alone.
    #[arg(
        env = "BENCH_NUMA_MEM_BIND",
        short = 'm',
        long = "membind",
        value_name = "nodes",
        global = true
    )]
    membind: Vec<String>,

    /// Takes memory from the local node.
    #[arg(
        env = "BENCH_NUMA_LOCAL_ALLOC",
        short = 'l',
        long = "localalloc",
        global = true
    )]
    localalloc: bool,
}

impl NumaArgs {
    /// Builds the `numactl` command these options describe.
    fn build(&self) -> Command {
        let &Self {
            all,
            balancing,
            ref interleave,
            ref preferred,
            ref preferred_many,
            ref physcpubind,
            ref cpunodebind,
            ref membind,
            localalloc,
        } = self;

        let mut command = Command::new("numactl");

        if all {
            command.arg("--all");
        }
        if balancing {
            command.arg("--balancing");
        }
        if !interleave.is_empty() {
            command.arg("--interleave").args(interleave);
        }
        if let Some(preferred) = preferred {
            command.arg("--preferred").arg(preferred);
        }
        if !preferred_many.is_empty() {
            command.arg("--preferred-many").args(preferred_many);
        }
        if !physcpubind.is_empty() {
            command.arg("--physcpubind").args(physcpubind);
        }
        if !cpunodebind.is_empty() {
            command.arg("--cpunodebind").args(cpunodebind);
        }
        if !membind.is_empty() {
            command.arg("--membind").args(membind);
        }
        if localalloc {
            command.arg("--localalloc");
        }

        command
    }
}

/// Where and how often the statistics land.
#[derive(Debug, Serialize, Parser)]
#[group(skip)]
struct StatArgs {
    /// Captures the standard output of the command into `stdout.log`.
    #[arg(
        env = "BENCH_STAT_CAPTURE_STDOUT",
        long = "capture-stdout",
        global = true
    )]
    capture_stdout: bool,

    /// The milliseconds between two samples.
    #[arg(
        env = "BENCH_STAT_INTERVAL_MS",
        short = 'I',
        long = "interval-ms",
        default_value_t = MINIMUM_CPU_UPDATE_INTERVAL.as_millis().low_half(),
        global = true
    )]
    interval_ms: u64,

    /// The directory every record and log lands in.
    #[arg(
        env = "BENCH_STAT_OUTPUT_DIR",
        short = 'o',
        long = "output-dir",
        value_name = "PATH",
        global = true
    )]
    output_dir: Option<PathBuf>,
}

/// The command line of `dynstat`.
#[derive(Debug, Serialize, Parser)]
#[command(about, author, long_about = None, version)]
struct Args {
    /// The command to run and sample.
    #[arg(last = true)]
    command: Vec<String>,

    /// The `numactl` options the command runs under.
    #[command(flatten)]
    numa: NumaArgs,

    /// Where and how often the statistics land.
    #[command(flatten)]
    stat: StatArgs,

    /// Exits with the status code of the command.
    #[arg(
        env = "BENCH_USE_STATUS_CODE",
        long = "use-status-code",
        global = true
    )]
    use_status_code: bool,

    /// Log level and export of every event the sampler records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    #[serde(skip)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// The first record: the arguments and the start time.
#[derive(Serialize)]
struct Metadata {
    /// The command line.
    #[serde(flatten)]
    args: Args,
    /// The instant the command starts.
    started_at: Zoned,
}

/// The last record: the completion time and the exit status.
#[derive(Serialize)]
struct Finalize {
    /// The instant the command exits.
    completed_at: Zoned,
    /// The status code of the command.
    status_code: i32,
}

/// The sink every record goes to: `stat.jsons` under the output directory,
/// or one info event per record for an absent output directory.
struct StatWriter {
    /// The JSON line each record serializes into on its way to the file.
    buf: Vec<u8>,
    /// `stat.jsons` under the output directory.
    file: Option<fs::File>,
}

impl StatWriter {
    /// Opens `stat.jsons` under `output_dir`, or reports through events for
    /// an absent `output_dir`.
    fn new(output_dir: Option<&Path>) -> Self {
        Self {
            buf: Vec::new(),
            file: output_dir.map(|path| {
                fs::File::create(path.join("stat.jsons"))
                    .expect("the output directory takes `stat.jsons`")
            }),
        }
    }

    /// Writes `value` as one JSON line; the event route serializes it only
    /// when a subscriber records the event.
    fn write<T>(&mut self, value: &T)
    where
        T: Serialize,
    {
        match &mut self.file {
            Some(file) => {
                self.buf.clear();
                ::serde_json::to_writer(&mut self.buf, value)
                    .expect("every stat record serializes into JSON");
                self.buf.push(b'\n');
                file.write_all(&self.buf)
                    .expect("`stat.jsons` takes every stat record");
            }
            None => ::wasm_direct_core::tracing::info!(
                "{}",
                ::serde_json::to_string(value)
                    .expect("every stat record serializes into JSON"),
            ),
        }
    }
}

/// Runs the command under `numactl` and samples its statistics until it
/// exits.
fn main() {
    /// The process the signal handler passes every signal on to.
    static CHILD_PID: AtomicU32 = AtomicU32::new(0);

    // Parse arguments
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

    let &Args {
        ref command,
        ref numa,
        stat:
            StatArgs {
                capture_stdout,
                interval_ms,
                ref output_dir,
            },
        use_status_code,
        ..
    } = &args;

    // Create an output directory
    if let Some(path) = output_dir.as_deref() {
        fs::create_dir_all(path).expect("the output directory opens");
    }

    // Create a stdout file
    let stdout = match output_dir.as_deref() {
        Some(path) if capture_stdout => {
            fs::File::create(path.join("stdout.log"))
                .expect("the output directory takes `stdout.log`")
                .into()
        }
        Some(_) | None => Stdio::inherit(),
    };

    // Create a stderr file
    let stderr = match output_dir.as_deref() {
        Some(path) => fs::File::create(path.join("stderr.log"))
            .expect("the output directory takes `stderr.log`")
            .into(),
        None => Stdio::null(),
    };

    // Spawn a process
    let mut child = numa
        .build()
        .args(command)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("the command spawns");

    // Start estimating the elapsed time
    let started_at = SystemTime::now();

    // Get the `pid`
    let pid = Pid::from_u32(child.id());
    CHILD_PID.store(pid.as_u32(), Ordering::SeqCst);

    /// Passes `signal` on to the command.
    extern "C" fn handle_signal(signal: i32) {
        let pid = CHILD_PID.load(Ordering::SeqCst).to_signed();
        if pid != 0
            && let Ok(signal) = signal.try_into()
        {
            // Passthrough
            let pid = ::nix::unistd::Pid::from_raw(pid);
            if let Err(error) = signal::kill(pid, Some(signal)) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to pass a signal on: {error}"
                );
            }
        }
    }

    // Define a signal action
    let handler = signal::SigHandler::Handler(handle_signal);
    let flags = signal::SaFlags::empty();
    let mask = signal::SigSet::empty();
    let sigaction = signal::SigAction::new(handler, flags, mask);

    // Start passing signals
    for signal in signal::Signal::iterator() {
        // Skip SIGKILL(9), SIGSTOP(19)
        if signal == signal::Signal::SIGKILL
            || signal == signal::Signal::SIGSTOP
        {
            continue;
        }

        // Register
        // SAFETY: `handle_signal` only reads an atomic and sends a signal,
        // both of which are async-signal-safe.
        if let Err(errno) = unsafe { signal::sigaction(signal, &sigaction) } {
            ::wasm_direct_core::tracing::warn!(
                "{signal:?} keeps its default handler: {errno}"
            );
        }
    }

    // Create a stat writer
    let mut writer = StatWriter::new(output_dir.as_deref());

    // Write metadata
    let time_zone = TimeZone::system();
    let metadata = Metadata {
        args,
        started_at: Timestamp::try_from(started_at)
            .unwrap()
            .to_zoned(time_zone.clone()),
    };
    writer.write(&metadata);

    // Collect system information
    let processes_to_update = ProcessesToUpdate::Some(&[pid]);
    let remove_dead_processes = true;
    let refresh_kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_disk_usage()
        .with_memory()
        .with_tasks();
    let mut sys = System::new();

    // Collect stat
    let interval = Duration::from_millis(interval_ms);
    for epoch in 1u32.. {
        // Yield
        let timeout = epoch * interval;
        let elapsed = started_at.elapsed().unwrap();
        let Some(duration) = timeout.checked_sub(elapsed) else {
            continue;
        };
        sleep(duration);

        // Find the process
        sys.refresh_processes_specifics(
            processes_to_update,
            remove_dead_processes,
            refresh_kind,
        );
        let Some(proc) = sys.process(pid) else {
            break;
        };

        // Serialize
        writer.write(proc);

        // Stop if terminated
        if matches!(proc.status(), ProcessStatus::Zombie) {
            break;
        }
    }
    drop(sys);

    // Wait
    let status = child.wait().expect("the command exits");
    let completed_at = Timestamp::now().to_zoned(time_zone);
    let status_code = status.code().unwrap_or_default();

    // Write the final record
    let finalize = Finalize {
        completed_at,
        status_code,
    };
    writer.write(&finalize);
    drop(writer);

    // Exit
    if use_status_code {
        exit(status_code)
    }
}
