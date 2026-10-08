//! The three-lane PolyASM measurement, as one process.
//!
//! One guest is measured on three engines under one set of numbers: Wasmtime
//! over a `.wasm`, the native lane over a `.so`, and PolyASM over a `.poly`.
//! What each lane is handed, what it is pinned to and what it is asked for is
//! stated once here and read by all three, so a difference between two rows is
//! the engine and never the harness.
//!
//! # Why a program and not a script
//!
//! The shell it replaces spelled the same fifteen flags three times, took its
//! pin from `numactl`, its clock from `timeout`, its payload from `dd` and its
//! reporting from `printf`. Six programs, each with its own failure mode,
//! none of which the shell checked: a `dd` that wrote nothing, a `numactl`
//! that was absent and a `timeout` that killed a run all reached the report as
//! an exit status the next line overwrote. Here the payload is written by this
//! process, the pin is set on the child between `fork` and `exec`, the
//! deadline is this process's own clock, and every lane's status is a value
//! that reaches the report.
//!
//! # What it prints
//!
//! One `key<TAB>value` line per fact, which is the format the reading side
//! already parses. `src_bytes` is what the payload cost, `host_build_exit` is
//! the benchmarker's own build, and each lane answers `bench_<lane>_exit` with
//! the status and `sink_after_<lane>` with the bytes the guest left behind.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

use clap::{Parser, ValueEnum};

mod payload_digest;

#[cfg(test)]
mod payload_tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = wasm_direct_example_base::temporary_root().join(
                format!("polyasm-payload-{}-{unique}", std::process::id()),
            );
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn args(&self) -> Args {
            let mut args =
                Args::parse_from(["wasm-direct-example-polyasm-bench"]);
            args.build_root = self.0.clone();
            args.data_size = 1;
            args
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn replay_preserves_bytes_and_records_digest() {
        let dir = TestDir::new();
        let mut args = dir.args();
        let payload = dir.0.join("input.bin");
        fs::write(&payload, [42; 4096]).unwrap();
        args.payload = Some(payload.clone());
        let layout = Layout::new(&args);
        let (bytes, digest) = write_payload(&args, &layout).unwrap();
        assert_eq!(bytes, 4096);
        assert_eq!(
            digest,
            "fa348f8e8bdec968196a69ee608e4844220726ebfc003ba533594f8d5f1be16e"
        );
        assert_eq!(
            fs::read(&layout.source).unwrap(),
            fs::read(payload).unwrap()
        );
    }

    #[test]
    fn replay_rejects_wrong_size_and_same_inode_without_truncating() {
        let dir = TestDir::new();
        let mut args = dir.args();
        let payload = dir.0.join("input.bin");
        fs::write(&payload, [42; 4095]).unwrap();
        args.payload = Some(payload.clone());
        let layout = Layout::new(&args);
        assert_eq!(
            write_payload(&args, &layout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!layout.source.exists());
        fs::write(&payload, [42; 4096]).unwrap();
        fs::create_dir_all(layout.source.parent().unwrap()).unwrap();
        fs::hard_link(&payload, &layout.source).unwrap();
        assert_eq!(
            write_payload(&args, &layout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::metadata(payload).unwrap().len(), 4096);
    }

    #[test]
    fn default_payload_and_overflow() {
        let dir = TestDir::new();
        let mut args = dir.args();
        let layout = Layout::new(&args);
        let (bytes, digest) = write_payload(&args, &layout).unwrap();
        assert_eq!(bytes, 4096);
        assert_eq!(fs::metadata(&layout.source).unwrap().len(), 4096);
        assert_eq!(digest.len(), 64);
        args.data_size = usize::MAX;
        assert_eq!(
            write_payload(&args, &layout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::metadata(&layout.source).unwrap().len(), 4096);
    }
}

/// How often a running child is asked whether it has finished.
///
/// Fifty milliseconds is far below any deadline here and far above the cost of
/// asking, so a run that ends early is noticed at once and a run that stands
/// for fifteen minutes is asked eighteen thousand times and pays nothing that
/// a measurement can see: the poll happens in this process while the child
/// owns its own core.
const POLL: Duration = Duration::from_millis(50);

/// How long a child is given to leave after it is asked to.
///
/// The same grace the shell's `timeout --kill-after=30s` gave. A child that
/// declines it is killed, because a measurement that hangs holds the pinned
/// core against every lane behind it.
const GRACE: Duration = Duration::from_secs(30);

/// Which engine one lane of this measurement is taken on.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Lane {
    /// hand the wasm module to Wasmtime
    Wasmtime,
    /// hand the shared object to the native engine
    Native,
    /// emit the container into a shared object and enter the image
    PolytimeAot,
    /// enter the container in the benchmarker's own process
    PolytimeJit,
}

impl Lane {
    /// Returns what this lane is called in the report.
    const fn name(self) -> &'static str {
        match self {
            Self::Wasmtime => "wasmtime",
            Self::Native => "native",
            Self::PolytimeAot => "polytime",
            Self::PolytimeJit => "polytime_jit",
        }
    }

    /// Returns the directory the artifact of this lane is looked for in.
    const fn directory(self) -> &'static str {
        match self {
            Self::Wasmtime => "wasmtime",
            Self::Native => "native",
            Self::PolytimeAot | Self::PolytimeJit => "polytime",
        }
    }

    /// Returns the artifact this lane is handed, given the guest's file stem.
    ///
    /// The native lane is handed the library `cargo` names, which carries the
    /// `lib` prefix the other two do not.
    fn artifact(self, stem: &str) -> String {
        match self {
            Self::Wasmtime => format!("{stem}.wasm"),
            Self::Native => format!("lib{stem}.so"),
            Self::PolytimeAot | Self::PolytimeJit => format!("{stem}.poly"),
        }
    }

    /// Returns what the benchmarker is told about the PolyASM lane, if
    /// anything.
    ///
    /// Declared for both PolyASM rows rather than left to the default, because
    /// the two rows differ in exactly this and a row that inherited a default
    /// would be named after a lane nothing selected.
    const fn mode(self) -> Option<&'static str> {
        match self {
            Self::Wasmtime | Self::Native => None,
            Self::PolytimeAot => Some("aot"),
            Self::PolytimeJit => Some("jit"),
        }
    }
}

/// Measure one guest on every named engine, under one set of numbers
#[derive(Debug, Parser)]
struct Args {
    /// Where every build tree and artifact of this measurement stands
    #[arg(
        long,
        value_name = "DIR",
        env = "BUILD_ROOT",
        default_value = "target/example-build"
    )]
    build_root: PathBuf,

    /// Target module name; unset measures every exported work
    #[arg(long)]
    name: Option<String>,

    /// Target module namespace; unset measures every namespace
    #[arg(long)]
    namespace: Option<String>,

    /// Measure every exported work, whatever `--name` and `--namespace` say
    #[arg(long)]
    all: bool,

    /// The cargo profile the benchmarker and the guest are built under
    #[arg(long, value_name = "PROFILE", default_value = "release")]
    profile: String,

    /// The benchmarker features this measurement is taken with
    #[arg(
        short = 'F',
        long,
        value_name = "FEATURE",
        default_value = "bench,dylib-polytime,dylib-wasm-wasmtime,\
                         runtime-interpreter,runtime-jit"
    )]
    features: String,

    /// Which engines this run measures: native `.so`, Wasmtime `.wasm` and
    /// the PolyASM `.poly` emitted to a native image by the host machine
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = [
        Lane::Native,
        Lane::Wasmtime,
        Lane::PolytimeAot,
    ])]
    lane: Vec<Lane>,

    /// Which lowering emits the PolyASM image the AOT lane enters
    #[arg(long, value_name = "EMITTER", default_value = "machine-host")]
    polytime_emitter: String,

    /// The guest package whose artifacts are measured
    #[arg(
        short = 'p',
        long,
        value_name = "PACKAGE",
        default_value = "wasm-direct-example-polyasm-bench-guest"
    )]
    package: String,

    /// The file stem every artifact of the guest carries
    #[arg(
        long,
        value_name = "STEM",
        default_value = "wasm_direct_example_polyasm_bench_guest"
    )]
    stem: String,

    /// Build the guest on every named engine before measuring it
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    build_guest: bool,

    /// The target triple the PolyASM guest is compiled for
    #[arg(
        long,
        value_name = "TARGET",
        default_value = "polyasm32-unknown-unknown"
    )]
    polyasm_target: String,

    /// The toolchain that carries the PolyASM target
    #[arg(long, value_name = "TOOLCHAIN", default_value = "polyasm-gui")]
    polyasm_toolchain: String,

    /// Which codegen backend lowers the PolyASM guest
    #[arg(long, value_name = "BACKEND", default_value = "llvm")]
    polyasm_backend: String,

    /// How many four-kibibyte blocks the guest reads from its source file
    #[arg(long, value_name = "BLOCKS", default_value_t = 64)]
    data_size: usize,

    /// Replay a file of exactly data-size * 4096 bytes on every lane
    #[arg(long, value_name = "PATH")]
    payload: Option<PathBuf>,

    /// How many samples criterion collects for every work
    #[arg(long, value_name = "COUNT", default_value_t = 10)]
    sample_size: usize,

    /// How long criterion warms one work up for
    #[arg(long, value_name = "TIME", default_value = "1s")]
    warmup_time: String,

    /// How long criterion measures one work for
    #[arg(long, value_name = "TIME", default_value = "1s")]
    measurement_time: String,

    /// The confidence level every reported interval is taken at
    #[arg(long, value_name = "LEVEL", default_value = "0.95")]
    confidence_level: String,

    /// Which physical CPU every measured process is pinned to
    #[arg(long, env = "EXAMPLE_CPU", value_name = "CPU")]
    cpu: Option<usize>,

    /// Which NUMA node every measured process allocates from
    #[arg(long, env = "EXAMPLE_NUMA_NODE", value_name = "NODE")]
    numa_node: Option<usize>,

    /// How long the payload write is given
    #[arg(long, value_name = "SECONDS", default_value_t = 60)]
    io_timeout: u64,

    /// How long the benchmarker's own build is given
    #[arg(long, value_name = "SECONDS", default_value_t = 900)]
    host_build_timeout: u64,

    /// How long one guest build is given
    #[arg(long, value_name = "SECONDS", default_value_t = 1800)]
    guest_build_timeout: u64,

    /// How long one measured lane is given
    #[arg(long, value_name = "SECONDS", default_value_t = 3600)]
    bench_timeout: u64,

    /// Where the emitter this measurement needs stands; unset builds
    /// `polyasm-llvm-emit` from this workspace beside the benchmarker
    #[arg(long, env = "POLYASM_LLVM_EMITTER", value_name = "PATH")]
    emitter: Option<PathBuf>,

    /// Every remaining argument, handed to the benchmarker of each lane
    #[arg(trailing_var_arg = true, value_name = "ARG")]
    forwarded: Vec<String>,
}

/// Where this measurement keeps what it builds and what it reads.
struct Layout {
    /// The directory every artifact of every lane is read from.
    artifacts: PathBuf,
    /// The tree the benchmarker and the guest are built into.
    build: PathBuf,
    /// The tree criterion writes its own records into.
    criterion: PathBuf,
    /// The emitter the PolyASM guest is compiled by.
    emitter: PathBuf,
    /// The file the guest reads its payload from.
    source: PathBuf,
    /// The file the guest writes its result to.
    sink: PathBuf,
    /// The benchmarker this measurement drives.
    benchmarker: PathBuf,
}

impl Layout {
    /// Answers where everything stands, from the one root a caller names.
    fn new(args: &Args) -> Self {
        let lake = args.build_root.join("connected-data-lake");
        let artifacts = lake.join("bench-artifacts");
        let build = lake.join("polyasm-bench");
        let benchmarker = build.join(&args.profile).join("wasm-direct");
        let emitter = args.emitter.clone().unwrap_or_else(|| {
            build.join(&args.profile).join("polyasm-llvm-emit")
        });
        Self {
            source: artifacts.join(format!("{}.src", args.package)),
            sink: artifacts.join(format!("{}.sink", args.package)),
            criterion: lake.join("polyasm-bench").join("r1"),
            artifacts: artifacts.join("poly"),
            benchmarker,
            build,
            emitter,
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("polyasm-bench: {error}");
            ExitCode::from(101)
        }
    }
}

/// Drives the whole measurement, and answers what the caller exits with.
///
/// Every step that can fail answers a status rather than ending the process,
/// so a lane that refuses is one row of the report and the lanes behind it are
/// still measured. The build is the one exception: a benchmarker that does not
/// exist measures nothing, and three rows saying so are three copies of one
/// fact.
fn run(args: &Args) -> io::Result<ExitCode> {
    let layout = Layout::new(args);

    let (bytes, digest) = write_payload(args, &layout)?;
    say("src_bytes", bytes);
    say("src_sha256", digest);
    remove_sink(&layout)?;

    let built = build_host(args, &layout)?;
    say("host_build_exit", built);
    if built != 0 {
        return Ok(ExitCode::from(status_byte(built)));
    }
    if args.lane.iter().any(|lane| lane.mode().is_some())
        && !is_executable(&layout.emitter)
    {
        return Err(io::Error::other(format!(
            "{} names no emitter this measurement can run",
            layout.emitter.display(),
        )));
    }

    if args.build_guest {
        for lane in &args.lane {
            let built = build_guest(args, &layout, *lane)?;
            say(&format!("guest_build_{}_exit", lane.name()), built);
            if built != 0 {
                return Ok(ExitCode::from(status_byte(built)));
            }
        }
    }

    let mut worst = 0;
    for lane in &args.lane {
        let measured = bench(args, &layout, *lane)?;
        say(&format!("bench_{}_exit", lane.name()), measured);
        say(&format!("sink_after_{}", lane.name()), sink_bytes(&layout));
        remove_sink(&layout)?;
        if measured != 0 && worst == 0 {
            worst = measured;
        }
    }
    Ok(ExitCode::from(status_byte(worst)))
}

/// Prints one fact of the report.
fn say(key: &str, value: impl std::fmt::Display) {
    println!("{key}\t{value}");
    let _flushed = io::stdout().flush();
}

/// Narrows one exit status to the byte a process exits with.
///
/// A status this process cannot answer with, a signal among them, is reported
/// as one rather than as its own number wrapped into a byte: the number is
/// already in the report, and a wrapped one would be a different failure than
/// the one that happened.
fn status_byte(status: i32) -> u8 {
    u8::try_from(status).unwrap_or(1)
}

/// Writes the shared payload and returns its byte count and SHA-256.
/// The default reads the kernel generator; replay reads an explicitly sized
/// regular file. Hashing happens before building or measuring any lane.
fn write_payload(args: &Args, layout: &Layout) -> io::Result<(usize, String)> {
    use std::os::unix::fs::MetadataExt;

    const BLOCK: usize = 4 << 10;

    let wanted = args.data_size.checked_mul(BLOCK).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload byte count overflows usize",
        )
    })?;
    let mut input = fs::File::open(
        args.payload.as_deref().unwrap_or(Path::new("/dev/urandom")),
    )?;
    if args.payload.is_some() {
        let metadata = input.metadata()?;
        if !metadata.is_file() || metadata.len() != wanted as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "replay payload must be a regular file of exactly {wanted} bytes"
                ),
            ));
        }
        if fs::metadata(&layout.source).is_ok_and(|output| {
            output.dev() == metadata.dev() && output.ino() == metadata.ino()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "replay payload and generated source name the same file",
            ));
        }
    }
    if let Some(parent) = layout.source.parent() {
        fs::create_dir_all(parent)?;
    }
    let deadline = Instant::now() + Duration::from_secs(args.io_timeout);

    let mut written = 0;
    let mut file = fs::File::create(&layout.source)?;
    let mut block = vec![0_u8; BLOCK];
    let mut digest = payload_digest::Sha256::new();
    while written < wanted {
        if Instant::now() > deadline {
            return Err(io::Error::other(format!(
                "the payload stood at {written} of {wanted} bytes when its \
                 deadline passed",
            )));
        }
        let want = BLOCK.min(wanted - written);
        input.read_exact(&mut block[..want])?;
        file.write_all(&block[..want])?;
        digest.update(&block[..want]);
        written += want;
    }
    if args.payload.is_some() && input.read(&mut block[..1])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replay payload grew while it was copied",
        ));
    }
    file.sync_all()?;
    Ok((written, digest.finish()))
}

/// Removes what a previous lane left, so the next one starts from nothing.
fn remove_sink(layout: &Layout) -> io::Result<()> {
    match fs::remove_file(&layout.sink) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Answers how many bytes the guest left in the sink.
///
/// A lane that wrote nothing answers zero and a lane whose file is gone
/// answers the same, because both are "nothing arrived" and the report reads
/// them as one fact.
fn sink_bytes(layout: &Layout) -> u64 {
    fs::metadata(&layout.sink).map_or(0, |seen| seen.len())
}

/// Answers whether one path names a file this process can run.
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    fs::metadata(path).is_ok_and(|seen| {
        seen.is_file() && seen.permissions().mode() & 0o111 != 0
    })
}

/// Builds the benchmarker every lane is measured through, and the PolyASM
/// emitter where no `--emitter` is named.
fn build_host(args: &Args, layout: &Layout) -> io::Result<i32> {
    let mut command = Command::new(cargo());
    command
        .arg("build")
        .arg("--profile")
        .arg(&args.profile)
        .arg("--package")
        .arg("wasm-direct")
        .arg("--no-default-features")
        .arg("--features")
        .arg(&args.features)
        .env("CARGO_TARGET_DIR", &layout.build);
    environment(&mut command, layout);
    let built =
        wait_for(command, Duration::from_secs(args.host_build_timeout))?;
    if built != 0 || args.emitter.is_some() {
        return Ok(built);
    }

    let mut command = Command::new(cargo());
    command
        .arg("build")
        .arg("--profile")
        .arg(&args.profile)
        .arg("--package")
        .arg("polytime-frontend-llvm")
        .arg("--bin")
        .arg("polyasm-llvm-emit")
        .arg("--features")
        .arg("std,tracing")
        .env("CARGO_TARGET_DIR", &layout.build);
    environment(&mut command, layout);
    wait_for(command, Duration::from_secs(args.host_build_timeout))
}

/// Builds the guest one lane is measured over.
fn build_guest(args: &Args, layout: &Layout, lane: Lane) -> io::Result<i32> {
    let mut command = Command::new(&layout.benchmarker);
    command
        .arg("build")
        .arg("--package")
        .arg(&args.package)
        .arg("--profile")
        .arg(&args.profile)
        .arg("--artifact-dir")
        .arg(layout.artifacts.join(lane.directory()));
    match lane {
        Lane::Wasmtime => {
            command.arg("--target").arg("wasm32-unknown-unknown");
        }
        Lane::Native => {
            command.arg("--features").arg("unwind");
        }
        Lane::PolytimeAot | Lane::PolytimeJit => {
            command
                .arg("--target")
                .arg(&args.polyasm_target)
                .arg("--toolchain")
                .arg(&args.polyasm_toolchain);
            backend(&mut command, &args.polyasm_target, &args.polyasm_backend);
        }
    }
    command.env("CARGO_TARGET_DIR", &layout.build);
    environment(&mut command, layout);
    wait_for(command, Duration::from_secs(args.guest_build_timeout))
}

/// Measures one lane, pinned to the core and the node this run declared.
fn bench(args: &Args, layout: &Layout, lane: Lane) -> io::Result<i32> {
    let artifact = layout
        .artifacts
        .join(lane.directory())
        .join(lane.artifact(&args.stem));

    let mut command = Command::new(&layout.benchmarker);
    command
        .arg("bench")
        .arg("--profile")
        .arg(&args.profile)
        .arg("--sample-size")
        .arg(args.sample_size.to_string())
        .arg("--warmup-time")
        .arg(&args.warmup_time)
        .arg("--measurement-time")
        .arg(&args.measurement_time)
        .arg("--confidence-level")
        .arg(&args.confidence_level)
        .arg(&artifact);
    if let Some(mode) = lane.mode() {
        command.arg("--polytime-mode").arg(mode);
    }
    if lane == Lane::PolytimeAot {
        command
            .arg("--polytime-emitter")
            .arg(&args.polytime_emitter);
    }
    if let Some(namespace) = args.namespace.as_deref().filter(|_| !args.all) {
        command.arg("--namespace").arg(namespace);
    }
    if let Some(name) = args.name.as_deref().filter(|_| !args.all) {
        command.arg("--name").arg(name);
    }
    command.args(&args.forwarded);
    command.env("CARGO_TARGET_DIR", &layout.criterion);
    environment(&mut command, layout);
    if let Some(cpu) = args.cpu {
        pin(&mut command, cpu, args.numa_node);
    }
    wait_for(command, Duration::from_secs(args.bench_timeout))
}

/// Names the codegen backend one target's guest is lowered by.
///
/// A sysroot holds what the backend that built it emits, so a guest lowered by
/// the other one reaches an archive of the wrong kind and the linker says so
/// after the whole crate has compiled. The backend is therefore stated beside
/// the toolchain that carries the sysroot rather than left to whichever one
/// `rustc` prefers.
///
/// The flag is appended rather than assigned, so a caller that already asked
/// this target for something keeps it. `CARGO_ENCODED_RUSTFLAGS` is answered
/// as well because `cargo` reads it ahead of any target-specific list: a run
/// under a caller that set one would otherwise carry no backend at all.
fn backend(command: &mut Command, target: &str, named: &str) {
    let flag = format!("-Zcodegen-backend={named}");
    let key = format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        target.replace('-', "_").to_uppercase(),
    );
    let carried = wasm_direct_example_base::setting(&key).unwrap_or_default();
    command.env(&key, format!("{carried} {flag}"));

    if let Ok(encoded) =
        wasm_direct_example_base::setting("CARGO_ENCODED_RUSTFLAGS")
    {
        let joined = match encoded.is_empty() {
            true => flag,
            false => format!("{encoded}\u{1f}{flag}"),
        };
        command.env("CARGO_ENCODED_RUSTFLAGS", joined);
    }
}

/// Returns the `cargo` this measurement builds with.
///
/// The one cargo already running where there is one, so a measurement driven
/// by `cargo run` builds with the same toolchain that built this.
fn cargo() -> PathBuf {
    wasm_direct_example_base::setting_os("CARGO")
        .map_or_else(|| PathBuf::from("cargo"), PathBuf::from)
}

/// Hands one child the environment every process of this measurement runs in.
///
/// Stated once and applied to all of them, because a guest that read its
/// payload from one path while the benchmarker wrote another would report a
/// run over a file nothing filled.
fn environment(command: &mut Command, layout: &Layout) {
    command
        .env("EPIPE_FS_SINK", &layout.sink)
        .env("EPIPE_FS_SRC", &layout.source)
        .env("POLYASM_LLVM_EMITTER", &layout.emitter)
        .env("RUSTC_BOOTSTRAP", "1")
        .env("RUST_BACKTRACE", "full")
        .env("RUST_LOG", "error")
        .env("WASM_DIRECT_EDMA_KIND", "blocking")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
}

/// Pins one child to a core, and to a node where one is named, between `fork`
/// and `exec`.
///
/// Set on the child and never on this process, so the runner keeps whatever
/// the caller gave it and every measured process gets exactly what this run
/// declares. A pin set on the parent would reach the children as an
/// inheritance nothing states, and a caller reading the report could not tell
/// which of the two it was looking at.
///
/// The memory policy is a syscall and not a library call, because the C
/// library publishes no wrapper for it: `numactl --membind` reaches
/// `set_mempolicy` the same way.
fn pin(command: &mut Command, cpu: usize, node: Option<usize>) {
    unsafe {
        command.pre_exec(move || {
            let mut set: libc::cpu_set_t = ::std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(cpu, &mut set);
            if libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set)
                != 0
            {
                return Err(io::Error::last_os_error());
            }
            let Some(node) = node else {
                return Ok(());
            };
            let mask = 1_u64 << node;
            let bound = libc::syscall(
                libc::SYS_set_mempolicy,
                libc::MPOL_BIND,
                &raw const mask,
                u64::BITS + 1,
            );
            if bound != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Runs one child to completion, and kills it where it outstays its deadline.
///
/// The deadline is this process's own clock rather than another program's, so
/// a run that is killed is a status this report carries. A child that declines
/// the ask is given [`GRACE`] and then killed outright: the core it holds is
/// the core every lane behind it is measured on.
fn wait_for(mut command: Command, limit: Duration) -> io::Result<i32> {
    let mut child = command.spawn()?;
    let deadline = Instant::now() + limit;

    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(reported(status));
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(POLL);
    }

    signal(&child, libc::SIGTERM);
    let grace = Instant::now() + GRACE;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(reported(status));
        }
        if Instant::now() >= grace {
            break;
        }
        thread::sleep(POLL);
    }

    signal(&child, libc::SIGKILL);
    let status = child.wait()?;
    Ok(reported(status))
}

/// Asks one child to leave.
///
/// A child that has already gone answers nothing here, because the status the
/// caller is about to read is the answer either way.
fn signal(child: &std::process::Child, number: libc::c_int) {
    let pid = match libc::pid_t::try_from(child.id()) {
        Ok(pid) => pid,
        Err(_) => return,
    };
    // SAFETY: the child is alive as far as this process knows and is reaped by
    // nothing else, so the identifier names it or names nothing.
    let _asked = unsafe { libc::kill(pid, number) };
}

/// Answers what one finished child is reported as.
///
/// A child killed by a signal carries no exit code, and reporting one as zero
/// would say the lane succeeded. The shell's own convention answers it, so a
/// killed run reads as it always has.
fn reported(status: std::process::ExitStatus) -> i32 {
    match status.code() {
        Some(code) => code,
        None => status.signal().map_or(1, |number| 128 + number),
    }
}
