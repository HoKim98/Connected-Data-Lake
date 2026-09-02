use std::{
    fmt, fs, io,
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
use wasm_direct_core::primitive::UnsignedPrimitive;

#[derive(Debug, Parser, Serialize)]
#[group(skip)]
struct NumaArgs {
    #[arg(env = "BENCH_NUMA_ALL", short = 'a', long = "all", global = true)]
    all: bool,

    #[arg(
        env = "BENCH_NUMA_BALANCING",
        short = 'b',
        long = "balancing",
        global = true
    )]
    balancing: bool,

    #[arg(
        env = "BENCH_NUMA_INTERLEAVE",
        short = 'i',
        long = "interleave",
        value_name = "nodes",
        global = true
    )]
    interleave: Vec<String>,

    #[arg(
        env = "BENCH_NUMA_PREFERRED",
        short = 'p',
        long = "preferred",
        value_name = "node",
        global = true
    )]
    preferred: Option<String>,

    #[arg(
        env = "BENCH_NUMA_PREFERRED",
        short = 'P',
        long = "preferred-many",
        value_name = "node",
        global = true
    )]
    preferred_many: Vec<String>,

    #[arg(
        env = "BENCH_NUMA_PHYS_CPU_BIND",
        short = 'C',
        long = "physcpubind",
        value_name = "cpus",
        global = true
    )]
    physcpubind: Vec<String>,

    #[arg(
        env = "BENCH_NUMA_CPU_NODE_BIND",
        short = 'N',
        long = "cpunodebind",
        value_name = "nodes",
        global = true
    )]
    cpunodebind: Vec<String>,

    #[arg(
        env = "BENCH_NUMA_MEM_BIND",
        short = 'm',
        long = "membind",
        value_name = "nodes",
        global = true
    )]
    membind: Vec<String>,

    #[arg(
        env = "BENCH_NUMA_LOCAL_ALLOC",
        short = 'l',
        long = "localalloc",
        global = true
    )]
    localalloc: bool,
}

impl NumaArgs {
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

#[derive(Debug, Parser, Serialize)]
#[group(skip)]
struct StatArgs {
    #[arg(
        env = "BENCH_STAT_CAPTURE_STDOUT",
        long = "capture-stdout",
        global = true
    )]
    capture_stdout: bool,

    #[arg(
        short = 'I',
        env = "BENCH_STAT_INTERVAL_MS",
        long = "interval-ms",
        default_value_t = MINIMUM_CPU_UPDATE_INTERVAL.as_millis() as _,
        global = true
    )]
    interval_ms: u64,

    #[arg(
        short = 'o',
        env = "BENCH_STAT_OUTPUT_DIR",
        long = "output-dir",
        value_name = "PATH",
        global = true
    )]
    output_dir: Option<PathBuf>,
}

#[derive(Debug, Parser, Serialize)]
#[command(about, author, long_about = None, version)]
struct Args {
    #[arg(last = true)]
    command: Vec<String>,

    #[command(flatten)]
    numa: NumaArgs,

    #[command(flatten)]
    stat: StatArgs,

    #[arg(
        env = "BENCH_USE_STATUS_CODE",
        long = "use-status-code",
        global = true
    )]
    use_status_code: bool,
}

#[derive(Serialize)]
struct Metadata {
    #[serde(flatten)]
    args: Args,
    started_at: Zoned,
}

#[derive(Serialize)]
struct Finalize {
    completed_at: Zoned,
    status_code: i32,
}

enum StatWriter {
    File(fs::File),
    Stderr(io::Stderr),
}

impl StatWriter {
    fn new(output_dir: Option<&Path>) -> Self {
        match output_dir {
            Some(path) => Self::File(
                fs::File::create(path.join("stat.jsons"))
                    .expect("cannot create a stat file"),
            ),
            None => Self::Stderr(io::stderr()),
        }
    }
}

impl io::Write for StatWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(writer) => writer.write(buf),
            Self::Stderr(writer) => writer.write(buf),
        }
    }

    // #[inline]
    // fn write_vectored(
    //     &mut self,
    //     bufs: &[io::IoSlice<'_>],
    // ) -> io::Result<usize> {
    //     match self {
    //         Self::File(writer) => writer.write_vectored(bufs),
    //         Self::Stderr(writer) => writer.write_vectored(bufs),
    //     }
    // }

    // #[inline]
    // fn is_write_vectored(&self) -> bool {
    //     match self {
    //         Self::File(writer) => writer.is_write_vectored(),
    //         Self::Stderr(writer) => writer.is_write_vectored(),
    //     }
    // }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(writer) => writer.flush(),
            Self::Stderr(writer) => writer.flush(),
        }
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::File(writer) => writer.write_all(buf),
            Self::Stderr(writer) => writer.write_all(buf),
        }
    }

    // #[inline]
    // fn write_all_vectored(
    //     &mut self,
    //     mut bufs: &mut [io::IoSlice<'_>],
    // ) -> io::Result<()> {
    //     match self {
    //         Self::File(writer) => writer.write_all_vectored(bufs),
    //         Self::Stderr(writer) => writer.write_all_vectored(bufs),
    //     }
    // }

    #[inline]
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> io::Result<()> {
        match self {
            Self::File(writer) => writer.write_fmt(args),
            Self::Stderr(writer) => writer.write_fmt(args),
        }
    }
}

fn write<T, W>(mut writer: W, value: &T)
where
    T: Serialize,
    W: io::Write,
{
    ::serde_json::to_writer(&mut writer, value).expect("cannot write a stat");
    writer.write_all(b"\n").expect("cannot write a newline");
}

fn main() {
    static CHILD_PID: AtomicU32 = AtomicU32::new(0);

    // Parse arguments
    let args = Args::parse();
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
    } = &args;

    // Create an output directory
    if let Some(path) = output_dir.as_deref() {
        fs::create_dir_all(path).expect("cannot create an output directory");
    }

    // Create a stdout file
    let stdout = match output_dir.as_deref() {
        Some(path) if capture_stdout => {
            fs::File::create(path.join("stdout.log"))
                .expect("cannot create a stdout file")
                .into()
        }
        Some(_) | None => Stdio::inherit(),
    };

    // Create a stderr file
    let stderr = match output_dir.as_deref() {
        Some(path) => fs::File::create(path.join("stderr.log"))
            .expect("cannot create a stderr file")
            .into(),
        None => Stdio::null(),
    };

    // Spawn a process
    let mut child = numa
        .build()
        .args(command)
        .stdin(Stdio::inherit())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("cannot create a process");

    // Start estimating the elapsed time
    let started_at = SystemTime::now();

    // Get the `pid`
    let pid = Pid::from_u32(child.id());
    CHILD_PID.store(pid.as_u32(), Ordering::SeqCst);

    // Define a signal action
    extern "C" fn handle_signal(signal: i32) {
        let pid = CHILD_PID.load(Ordering::SeqCst).to_signed();
        if pid != 0
            && let Ok(signal) = signal.try_into()
        {
            // Passthrough
            let pid = ::nix::unistd::Pid::from_raw(pid);
            let _ = signal::kill(pid, Some(signal));
        }
    }
    let handler = signal::SigHandler::Handler(handle_signal);
    let flags = signal::SaFlags::empty();
    let mask = signal::SigSet::empty();
    let sigaction = signal::SigAction::new(handler, flags, mask);
    unsafe {
        signal::sigaction(signal::Signal::SIGINT, &sigaction)
            .expect("sigaction failed");
    }

    // Start passing signals
    for signal in signal::Signal::iterator() {
        // Skip SIGKILL(9), SIGSTOP(19)
        if signal == signal::Signal::SIGKILL
            || signal == signal::Signal::SIGSTOP
        {
            continue;
        }

        // Register
        unsafe {
            if let Err(errno) = signal::sigaction(signal, &sigaction) {
                eprintln!("Could not set handler for {signal:?}: {errno}");
            }
        }
    }

    // Create a stat writer
    let mut writer = StatWriter::new(output_dir.as_deref());

    // Write metadata
    let metadata = Metadata {
        args,
        started_at: {
            let timestamp = Timestamp::try_from(started_at).unwrap();
            timestamp.to_zoned(TimeZone::system())
        },
    };
    write(&mut writer, &metadata);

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
        let duration = match timeout.checked_sub(elapsed) {
            Some(idle) => idle,
            None => continue,
        };
        sleep(duration);

        // Find the process
        sys.refresh_processes_specifics(
            processes_to_update,
            remove_dead_processes,
            refresh_kind,
        );
        let proc = match sys.process(pid) {
            Some(proc) => proc,
            None => break,
        };

        // Serialize
        write(&mut writer, proc);

        // Stop if terminated
        if matches!(proc.status(), ProcessStatus::Zombie) {
            break;
        }
    }
    drop(sys);

    // Wait
    let status = child.wait().expect("cannot wait");
    let completed_at = Timestamp::now();
    let status_code = status.code().unwrap_or_default();

    // Write metadata
    let metadata = Finalize {
        completed_at: completed_at.to_zoned(TimeZone::system()),
        status_code,
    };
    write(&mut writer, &metadata);
    drop(writer);

    // Exit
    if use_status_code {
        exit(status_code)
    }
}
