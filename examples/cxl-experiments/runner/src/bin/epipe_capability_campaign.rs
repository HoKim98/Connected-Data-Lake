//! Standalone, fail-closed capability campaign for the WebAssembly ePipe path.
//!
//! The driver intentionally uses no shell, Python, or experiment-framework
//! crate.  It freezes the exact campaign, runner, and guest artifacts, creates
//! a deterministic read-only payload, snapshots and hashes the source tree, and
//! preserves every case outcome.  A positive case must complete both producer
//! and guest.  Each negative case starts no producer and passes only when an
//! ordinary process exit contains the exact runner-owned `(ErrorKind, reason,
//! stage)` record for that rejection site.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{CString, OsStr},
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    mem,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicI32, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const EXPERIMENT_NAME: &str = "V24 Rust guest capability fail-closed campaign";
const RESULT_CSV: &str = "epipe_capability_campaign.csv";
const PROVENANCE: &str = "epipe_capability_campaign.provenance.txt";
const SOURCE_MANIFEST: &str = "epipe_capability_campaign.sources.sha256";
const SOURCE_MANIFEST_FINISHED: &str =
    "epipe_capability_campaign.sources.finished.sha256";
const SOURCE_SNAPSHOT: &str = "epipe_capability_campaign.sources.snapshot";
const LOCAL_PATH_CLOSURE: &str =
    "epipe_capability_campaign.local-path-closure.csv";
const LOCAL_PATH_CLOSURE_FINISHED: &str =
    "epipe_capability_campaign.local-path-closure.finished.csv";
const LOG_DIRECTORY: &str = "epipe_capability_campaign.logs";
const ARTIFACT_DIRECTORY: &str = "epipe_capability_campaign.artifacts";
const EVENTS_LOG: &str = "epipe_capability_campaign.events.log";
const SELF_SOURCE_RELATIVE: &str =
    "examples/cxl-experiments/runner/src/bin/epipe_capability_campaign.rs";
const REQUIRED_RUNNER_PACKAGE: &str = "demo-cxl-guest-runner";
const REQUIRED_RUNNER_ARTIFACT: &str = "cxl-guest-runner";
const REQUIRED_GUEST_PACKAGE: &str = "demo-epipe-guest";
const REQUIRED_GUEST_ARTIFACT: &str = "demo_epipe_guest.wasm";
const REQUIRED_GUEST_MANIFEST: &str = "contrib/demo-epipe-guest/Cargo.toml";
const REQUIRED_GUEST_SOURCE: &str = "contrib/demo-epipe-guest/src/lib.rs";
const LEGACY_GUEST_ROOT: &str = "contrib/demo-cxl-guest";
const MAX_SINGLE_TIMEOUT_MS: u64 = 29 * 60 * 1_000;
const MAX_CLEANUP_INTERVAL_MS: u64 = 60 * 1_000;
const MAX_PROGRESS_INTERVAL_MS: u64 = 30 * 60 * 1_000;
const POSITIVE_PAIR_CLEANUP_PHASES: u64 = 5;
const SINGLE_GROUP_CLEANUP_PHASES: u64 = 3;
const EMBEDDED_SELF_SOURCE: &[u8] =
    include_bytes!("epipe_capability_campaign.rs");

type AnyResult<T> = Result<T, Box<dyn ::std::error::Error + Send + Sync>>;

fn main() {
    if let Err(error) = real_main() {
        eprintln!("epipe-capability-campaign: {error}");
        ::std::process::exit(2);
    }
}

fn real_main() -> AnyResult<()> {
    let args = Args::parse(wasm_direct_example_base::arguments_os().skip(1))?;
    if args.help {
        print_help();
        return Ok(());
    }
    enable_child_subreaper()?;
    install_cleanup_signal_handlers()?;
    let config = Config::resolve(args)?;
    let mut campaign = Campaign::create(config)?;
    let failed = campaign.run()?;
    if SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst) {
        return Err(
            "process supervisor cleanup failed; campaign evidence is invalid"
                .into(),
        );
    }
    if failed == 0 {
        println!(
            "V24 {} PASS: positive stream completed and all 13 isolated negatives returned their expected typed errors.",
            campaign.config.evidence_class.as_str(),
        );
        Ok(())
    } else {
        Err(format!(
            "V24 FAIL: {failed} case(s) violated the oracle; preserved results are under {}",
            campaign.config.output.display()
        )
        .into())
    }
}

fn print_help() {
    println!(
        r#"Usage: epipe-capability-campaign --output PATH [OPTIONS]

Artifact and build paths:
  --repo PATH                 Repository root (default: current directory)
  --output PATH               New, non-existing result directory (required)
  --work-dir PATH             Transient backing-file directory (default: OUTPUT/work)
  --target-dir PATH           New Cargo target directory (default: OUTPUT/fresh-build-target)
  --runner PATH               Legacy prebuilt path (rejected by the final campaign)
  --wasm-guest PATH           Legacy prebuilt path (rejected by the final campaign)
  --wasm-aot PATH             Legacy prebuilt path (rejected by the final campaign)
  --build                     Required: build runner and guest from the captured source
  --cargo PATH                Cargo executable (default: cargo)
  --runner-package NAME       Exact runner package (required: demo-cxl-guest-runner)
  --guest-package NAME        Exact scalar guest package (required: demo-epipe-guest)
  --runner-artifact NAME      Exact runner artifact (required: cxl-guest-runner)
  --guest-artifact NAME       Exact scalar guest artifact (required: demo_epipe_guest.wasm)
  --source-path PATH          Source file/tree to snapshot; repeatable
  --evidence-class CLASS      Required: smoke or final; smoke is never final evidence

Experimental configuration:
  --stream-bytes SIZE         Deterministic input length (default: 16MiB)
  --payload-seed INTEGER      SplitMix64 seed, decimal or 0x-prefixed
  --region-bytes SIZE         Size normalized to power of two and host-page minimum
  --chunk-bytes SIZE          Power-of-two chunk size (default: 64KiB)
  --capacity INTEGER          Ring/window/application credit capacity
  --pool-min-chunks INTEGER   Minimum pool chunks (default: 8)
  --capability INTEGER        Granted capability id (default: 24)
  --fold fnv|crc32c           Payload fold (default: crc32c)
  --case-timeout-ms INTEGER   Per-case wall timeout, at most 1740000 (default: 60000)
  --peer-timeout-ms INTEGER   Protocol wait budget, at most 1740000 (default: 10000)
  --kill-grace-ms INTEGER     TERM/KILL grace, at most 60000 (default: 5000)
  --poll-ms INTEGER           Child poll interval, at most 60000 (default: 5)
  --build-timeout-ms INTEGER  Per build/AOT timeout, at most 1740000 (default: 1740000)
  --cpu-set LIST              Child affinity, e.g. 10,11 or 0-3; 'none' inherits

SIZE accepts an integer optionally followed by B, KiB, MiB, GiB, TiB, or their
single-letter IEC forms. Payload and region sizes have no compiled experimental
ceiling. Individual case, peer, and build waits are capped at 1740 seconds so
every command yields before the campaign's 30-minute progress check; configured
TERM/KILL cleanup phases are included in the total supervised wall budget.
"#
    );
}

#[derive(Debug, Default)]
struct Args {
    help: bool,
    build: bool,
    repo: Option<PathBuf>,
    output: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    target_dir: Option<PathBuf>,
    runner: Option<PathBuf>,
    wasm_guest: Option<PathBuf>,
    wasm_aot: Option<PathBuf>,
    cargo: Option<PathBuf>,
    runner_package: Option<String>,
    guest_package: Option<String>,
    runner_artifact: Option<String>,
    guest_artifact: Option<String>,
    source_paths: Vec<PathBuf>,
    evidence_class: Option<String>,
    stream_bytes: Option<usize>,
    payload_seed: Option<u64>,
    region_bytes: Option<usize>,
    chunk_bytes: Option<usize>,
    capacity: Option<usize>,
    pool_min_chunks: Option<usize>,
    capability: Option<u64>,
    fold: Option<String>,
    case_timeout_ms: Option<u64>,
    peer_timeout_ms: Option<u64>,
    kill_grace_ms: Option<u64>,
    poll_ms: Option<u64>,
    build_timeout_ms: Option<u64>,
    cpu_set: Option<String>,
}

impl Args {
    fn parse<I>(arguments: I) -> AnyResult<Self>
    where
        I: IntoIterator,
        I::Item: Into<::std::ffi::OsString>,
    {
        let mut args = Self::default();
        let mut iter = arguments.into_iter().map(Into::into).peekable();
        while let Some(raw) = iter.next() {
            let text = raw
                .to_str()
                .ok_or("command-line options must be valid UTF-8")?;
            if text == "--help" || text == "-h" {
                args.help = true;
                continue;
            }
            if text == "--build" {
                if args.build {
                    return Err("duplicate --build".into());
                }
                args.build = true;
                continue;
            }
            let (key, inline) = match text.split_once('=') {
                Some((key, value)) => (key, Some(value.to_owned())),
                None => (text, None),
            };
            let value = match inline {
                Some(value) => value,
                None => iter
                    .next()
                    .ok_or_else(|| format!("{key} requires a value"))?
                    .into_string()
                    .map_err(|_| format!("{key} value must be valid UTF-8"))?,
            };
            macro_rules! set_once {
                ($field:ident, $parsed:expr) => {{
                    if args.$field.is_some() {
                        return Err(format!("duplicate {key}").into());
                    }
                    args.$field = Some($parsed);
                }};
            }
            match key {
                "--repo" => set_once!(repo, PathBuf::from(value)),
                "--output" => set_once!(output, PathBuf::from(value)),
                "--work-dir" => set_once!(work_dir, PathBuf::from(value)),
                "--target-dir" => set_once!(target_dir, PathBuf::from(value)),
                "--runner" => set_once!(runner, PathBuf::from(value)),
                "--wasm-guest" => set_once!(wasm_guest, PathBuf::from(value)),
                "--wasm-aot" => set_once!(wasm_aot, PathBuf::from(value)),
                "--cargo" => set_once!(cargo, PathBuf::from(value)),
                "--runner-package" => {
                    set_once!(runner_package, nonempty(key, value)?)
                }
                "--guest-package" => {
                    set_once!(guest_package, nonempty(key, value)?)
                }
                "--runner-artifact" => {
                    set_once!(runner_artifact, filename(key, value)?)
                }
                "--guest-artifact" => {
                    set_once!(guest_artifact, filename(key, value)?)
                }
                "--source-path" => args.source_paths.push(PathBuf::from(value)),
                "--evidence-class" => set_once!(evidence_class, value),
                "--stream-bytes" => {
                    set_once!(stream_bytes, parse_size(key, &value)?)
                }
                "--payload-seed" => {
                    set_once!(payload_seed, parse_u64(key, &value)?)
                }
                "--region-bytes" => {
                    set_once!(region_bytes, parse_size(key, &value)?)
                }
                "--chunk-bytes" => {
                    set_once!(chunk_bytes, parse_size(key, &value)?)
                }
                "--capacity" => set_once!(capacity, parse_usize(key, &value)?),
                "--pool-min-chunks" => {
                    set_once!(pool_min_chunks, parse_usize(key, &value)?)
                }
                "--capability" => {
                    set_once!(capability, parse_u64(key, &value)?)
                }
                "--fold" => set_once!(fold, value),
                "--case-timeout-ms" => {
                    set_once!(case_timeout_ms, parse_u64(key, &value)?)
                }
                "--peer-timeout-ms" => {
                    set_once!(peer_timeout_ms, parse_u64(key, &value)?)
                }
                "--kill-grace-ms" => {
                    set_once!(kill_grace_ms, parse_u64(key, &value)?)
                }
                "--poll-ms" => set_once!(poll_ms, parse_u64(key, &value)?),
                "--build-timeout-ms" => {
                    set_once!(build_timeout_ms, parse_u64(key, &value)?)
                }
                "--cpu-set" => set_once!(cpu_set, value),
                _ => return Err(format!("unknown option {key}").into()),
            }
        }
        Ok(args)
    }
}

fn nonempty(option: &str, value: String) -> AnyResult<String> {
    if value.is_empty() {
        Err(format!("{option} must not be empty").into())
    } else {
        Ok(value)
    }
}

fn filename(option: &str, value: String) -> AnyResult<String> {
    let value = nonempty(option, value)?;
    if Path::new(&value).file_name() != Some(OsStr::new(&value)) {
        return Err(format!("{option} must be a filename, not a path").into());
    }
    Ok(value)
}

fn parse_u64(option: &str, value: &str) -> AnyResult<u64> {
    let clean = value.replace('_', "");
    let parsed = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        clean.parse::<u64>()
    };
    parsed.map_err(|_| {
        format!("{option} requires a non-negative integer, got {value:?}")
            .into()
    })
}

fn parse_usize(option: &str, value: &str) -> AnyResult<usize> {
    usize::try_from(parse_u64(option, value)?)
        .map_err(|_| format!("{option} exceeds host arithmetic width").into())
}

fn parse_size(option: &str, value: &str) -> AnyResult<usize> {
    let compact: String = value
        .chars()
        .filter(|character| *character != '_')
        .collect();
    let split = compact
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(compact.len());
    let (digits, suffix) = compact.split_at(split);
    if digits.is_empty() {
        return Err(
            format!("{option} requires a byte size, got {value:?}").into()
        );
    }
    let base = digits
        .parse::<u64>()
        .map_err(|_| format!("invalid byte size for {option}: {value:?}"))?;
    let multiplier = match suffix.to_ascii_uppercase().as_str() {
        "" | "B" => 1_u64,
        "K" | "KB" | "KIB" => 1_u64 << 10,
        "M" | "MB" | "MIB" => 1_u64 << 20,
        "G" | "GB" | "GIB" => 1_u64 << 30,
        "T" | "TB" | "TIB" => 1_u64 << 40,
        _ => {
            return Err(format!(
                "unsupported IEC suffix in {option}: {value:?}"
            )
            .into());
        }
    };
    let bytes = base
        .checked_mul(multiplier)
        .ok_or_else(|| format!("{option} overflows 64-bit byte arithmetic"))?;
    usize::try_from(bytes)
        .map_err(|_| format!("{option} exceeds host arithmetic width").into())
}

#[derive(Clone, Debug)]
struct Config {
    repo: PathBuf,
    output: PathBuf,
    work_dir: PathBuf,
    target_dir: PathBuf,
    runner_source: PathBuf,
    wasm_source: PathBuf,
    aot_source: Option<PathBuf>,
    cargo: PathBuf,
    rustc: PathBuf,
    cargo_identity: CargoIdentity,
    cargo_executable: Arc<File>,
    rustc_executable: Arc<File>,
    runner_package: String,
    guest_package: String,
    build: bool,
    source_paths: Vec<PathBuf>,
    local_packages: Vec<LocalPackage>,
    cargo_metadata_initial_sha256: String,
    evidence_class: EvidenceClass,
    stream_bytes: usize,
    payload_seed: u64,
    region_requested: usize,
    region_bytes: usize,
    chunk_bytes: usize,
    capacity: usize,
    pool_min_chunks: usize,
    capability: u64,
    unknown_capability: u64,
    fold: Fold,
    case_timeout: Duration,
    peer_timeout_ms: u64,
    excess_wait_ms: u64,
    kill_grace: Duration,
    poll: Duration,
    build_timeout: Duration,
    cpu_set: Vec<usize>,
    host_page_bytes: usize,
    inotify_watch_count_initial: usize,
    embedded_self_source_sha256: String,
    external_cargo_config_candidates: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExecutableIdentity {
    path: PathBuf,
    canonical: PathBuf,
    device: u64,
    inode: u64,
    bytes: u64,
    mode: u32,
    sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CargoIdentity {
    invocation: ExecutableIdentity,
    backend: ExecutableIdentity,
    rustc_invocation: ExecutableIdentity,
    rustc_backend: ExecutableIdentity,
    invocation_version: String,
    backend_version: String,
    rustc_invocation_version: String,
    rustc_backend_version: String,
}

#[derive(Debug)]
struct ResolvedCargo {
    command: PathBuf,
    rustc_command: PathBuf,
    identity: CargoIdentity,
    executable: Arc<File>,
    rustc_executable: Arc<File>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Fold {
    Fnv,
    Crc32c,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum EvidenceClass {
    Smoke,
    Final,
}

impl EvidenceClass {
    fn parse(value: Option<&str>) -> AnyResult<Self> {
        match value {
            Some("smoke") => Ok(Self::Smoke),
            Some("final") => Ok(Self::Final),
            Some(value) => Err(format!(
                "--evidence-class must be smoke or final, got {value:?}"
            )
            .into()),
            None => Err("--evidence-class is required so a smoke run cannot be mistaken for final evidence".into()),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Final => "final",
        }
    }

    const fn eligible(self) -> bool {
        matches!(self, Self::Final)
    }
}

impl Fold {
    fn parse(value: &str) -> AnyResult<Self> {
        match value {
            "fnv" => Ok(Self::Fnv),
            "crc32c" => Ok(Self::Crc32c),
            _ => {
                Err(format!("--fold must be fnv or crc32c, got {value:?}")
                    .into())
            }
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }

    fn seed(self) -> u64 {
        match self {
            Self::Fnv => 0xcbf2_9ce4_8422_2325,
            Self::Crc32c => 0xffff_ffff,
        }
    }

    fn update(self, mut value: u64, bytes: &[u8]) -> u64 {
        match self {
            Self::Fnv => {
                for &byte in bytes {
                    value ^= u64::from(byte);
                    value = value.wrapping_mul(0x0000_0100_0000_01b3);
                }
                value
            }
            Self::Crc32c => {
                let mut crc = value as u32;
                for &byte in bytes {
                    crc ^= u32::from(byte);
                    for _ in 0..8 {
                        let mask = (crc & 1).wrapping_neg();
                        crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
                    }
                }
                u64::from(crc)
            }
        }
    }
}

fn default_cargo_invocation_path(
    home: Option<::std::ffi::OsString>,
) -> AnyResult<PathBuf> {
    let home = home.ok_or(
        "HOME is required to resolve the final Cargo proxy without PATH",
    )?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(format!(
            "HOME must be absolute to resolve the final Cargo proxy: {}",
            home.display()
        )
        .into());
    }
    Ok(home.join(".cargo/bin/cargo"))
}

fn capture_executable_identity(
    path: &Path,
    label: &str,
) -> AnyResult<ExecutableIdentity> {
    if !path.is_absolute() {
        return Err(format!(
            "{label} executable path must be absolute: {}",
            path.display()
        )
        .into());
    }
    let canonical = path.canonicalize().map_err(|error| {
        format!(
            "cannot canonicalize {label} executable {}: {error}",
            path.display()
        )
    })?;
    let metadata = fs::metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect {label} executable {}: {error}",
            canonical.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "{label} executable is not a regular file: {}",
            canonical.display()
        )
        .into());
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o111 == 0 {
        return Err(format!(
            "{label} regular file has no executable bit: {} mode={mode:04o}",
            canonical.display()
        )
        .into());
    }
    Ok(ExecutableIdentity {
        path: path.to_owned(),
        canonical: canonical.clone(),
        device: metadata.dev(),
        inode: metadata.ino(),
        bytes: metadata.len(),
        mode,
        sha256: hash_file(&canonical)?,
    })
}

fn checked_command_stdout(
    program: &Path,
    arguments: &[&str],
    current_dir: &Path,
    label: &str,
) -> AnyResult<String> {
    let output = Command::new(program)
        .current_dir(current_dir)
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1")
        .args(arguments)
        .output()
        .map_err(|error| {
            format!("cannot execute {label} {}: {error}", program.display())
        })?;
    if !output.status.success() {
        return Err(format!(
            "{label} {} failed with {}: {}",
            program.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    let stdout = ::std::str::from_utf8(&output.stdout)
        .map_err(|_| format!("{label} stdout is not UTF-8"))?
        .trim()
        .to_owned();
    if stdout.is_empty() {
        return Err(format!("{label} returned empty stdout").into());
    }
    Ok(stdout)
}

fn resolve_cargo_tool(
    repo: &Path,
    requested: Option<PathBuf>,
) -> AnyResult<ResolvedCargo> {
    let using_default = requested.is_none();
    let default_cargo = default_cargo_invocation_path(
        wasm_direct_example_base::setting_os("HOME"),
    )?;
    let invocation_path = match requested {
        Some(path) => make_absolute(repo, path),
        None => default_cargo.clone(),
    };
    let invocation =
        capture_executable_identity(&invocation_path, "Cargo invocation")?;
    let invocation_version = checked_command_stdout(
        &invocation.path,
        &["-vV"],
        repo,
        "Cargo invocation version",
    )?;
    let rustc_invocation_path = default_cargo
        .parent()
        .ok_or("default Cargo invocation has no parent directory")?
        .join("rustc");
    let rustc_invocation = capture_executable_identity(
        &rustc_invocation_path,
        "rustc invocation",
    )?;
    let rustc_invocation_version = checked_command_stdout(
        &rustc_invocation.path,
        &["-vV"],
        repo,
        "rustc invocation version",
    )?;
    let sysroot_text = checked_command_stdout(
        &rustc_invocation.path,
        &["--print", "sysroot"],
        repo,
        "rustc sysroot resolution",
    )?;
    if sysroot_text.lines().count() != 1 {
        return Err("rustc sysroot resolution returned multiple lines".into());
    }
    let sysroot = PathBuf::from(sysroot_text);
    if !sysroot.is_absolute() {
        return Err(format!(
            "rustc returned a non-absolute sysroot: {}",
            sysroot.display()
        )
        .into());
    }
    let backend_path = if using_default {
        sysroot.join("bin/cargo")
    } else {
        invocation.canonical.clone()
    };
    let backend = capture_executable_identity(&backend_path, "Cargo backend")?;
    let backend_version = checked_command_stdout(
        &backend.path,
        &["-vV"],
        repo,
        "Cargo backend version",
    )?;
    if using_default && invocation_version != backend_version {
        return Err(format!(
            "default Cargo proxy and regular backend disagree: proxy={} backend={}",
            escape_provenance(&invocation_version),
            escape_provenance(&backend_version)
        )
        .into());
    }
    let rustc_backend = capture_executable_identity(
        &sysroot.join("bin/rustc"),
        "rustc backend",
    )?;
    let rustc_backend_version = checked_command_stdout(
        &rustc_backend.path,
        &["-vV"],
        repo,
        "rustc backend version",
    )?;
    if rustc_invocation_version != rustc_backend_version {
        return Err(format!(
            "rustc proxy and regular backend disagree: proxy={} backend={}",
            escape_provenance(&rustc_invocation_version),
            escape_provenance(&rustc_backend_version)
        )
        .into());
    }

    let (executable, fd_path) = pin_executable(&backend, "Cargo")?;
    let (rustc_executable, rustc_fd_path) =
        pin_executable(&rustc_backend, "rustc")?;
    let pinned_version = checked_command_stdout(
        &fd_path,
        &["-vV"],
        repo,
        "pinned Cargo backend version",
    )?;
    if pinned_version != backend_version {
        return Err(
            "pinned Cargo backend version differs from its path identity"
                .into(),
        );
    }
    let pinned_rustc_version = checked_command_stdout(
        &rustc_fd_path,
        &["-vV"],
        repo,
        "pinned rustc backend version",
    )?;
    if pinned_rustc_version != rustc_backend_version {
        return Err(
            "pinned rustc backend version differs from its path identity"
                .into(),
        );
    }
    Ok(ResolvedCargo {
        command: fd_path,
        rustc_command: rustc_fd_path,
        identity: CargoIdentity {
            invocation,
            backend,
            rustc_invocation,
            rustc_backend,
            invocation_version,
            backend_version,
            rustc_invocation_version,
            rustc_backend_version,
        },
        executable,
        rustc_executable,
    })
}

fn pin_executable(
    identity: &ExecutableIdentity,
    label: &str,
) -> AnyResult<(Arc<File>, PathBuf)> {
    let executable = Arc::new(File::open(&identity.path).map_err(|error| {
        format!(
            "cannot pin {label} backend {}: {error}",
            identity.path.display()
        )
    })?);
    let descriptor = executable.as_raw_fd();
    let fd_path = PathBuf::from(format!("/proc/self/fd/{descriptor}"));
    let fd_metadata = executable.metadata()?;
    let fd_sha256 = hash_file(&fd_path)?;
    if fd_metadata.dev() != identity.device
        || fd_metadata.ino() != identity.inode
        || fd_metadata.len() != identity.bytes
        || fd_metadata.mode() & 0o7777 != identity.mode
        || fd_sha256 != identity.sha256
    {
        return Err(format!(
            "{label} backend changed while its executable descriptor was being pinned"
        )
        .into());
    }
    let flags = unsafe { ::libc::fcntl(descriptor, ::libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if flags & ::libc::FD_CLOEXEC == 0 {
        return Err(format!(
            "pinned {label} descriptor unexpectedly lacks close-on-exec"
        )
        .into());
    }
    Ok((executable, fd_path))
}

fn inherit_descriptor_for_command(command: &mut Command, descriptor: i32) {
    unsafe {
        command.pre_exec(move || {
            let flags = ::libc::fcntl(descriptor, ::libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if ::libc::fcntl(
                descriptor,
                ::libc::F_SETFD,
                flags & !::libc::FD_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn validate_cargo_tool_identity(config: &Config) -> AnyResult<CargoIdentity> {
    let invocation = capture_executable_identity(
        &config.cargo_identity.invocation.path,
        "Cargo invocation",
    )?;
    let backend = capture_executable_identity(
        &config.cargo_identity.backend.path,
        "Cargo backend",
    )?;
    let rustc_invocation = capture_executable_identity(
        &config.cargo_identity.rustc_invocation.path,
        "rustc invocation",
    )?;
    let rustc_backend = capture_executable_identity(
        &config.cargo_identity.rustc_backend.path,
        "rustc backend",
    )?;
    let invocation_version = checked_command_stdout(
        &invocation.path,
        &["-vV"],
        &config.repo,
        "Cargo invocation version",
    )?;
    let backend_version = checked_command_stdout(
        &config.cargo,
        &["-vV"],
        &config.repo,
        "pinned Cargo backend version",
    )?;
    let rustc_invocation_version = checked_command_stdout(
        &rustc_invocation.path,
        &["-vV"],
        &config.repo,
        "rustc invocation version",
    )?;
    let rustc_backend_version = checked_command_stdout(
        &config.rustc,
        &["-vV"],
        &config.repo,
        "pinned rustc backend version",
    )?;
    let fd_metadata = config.cargo_executable.metadata()?;
    let fd_sha256 = hash_file(&config.cargo)?;
    let rustc_fd_metadata = config.rustc_executable.metadata()?;
    let rustc_fd_sha256 = hash_file(&config.rustc)?;
    let rustc_fd_flags = unsafe {
        ::libc::fcntl(config.rustc_executable.as_raw_fd(), ::libc::F_GETFD)
    };
    if rustc_fd_flags < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let expected = &config.cargo_identity;
    if invocation != expected.invocation
        || backend != expected.backend
        || rustc_invocation != expected.rustc_invocation
        || rustc_backend != expected.rustc_backend
        || invocation_version != expected.invocation_version
        || backend_version != expected.backend_version
        || rustc_invocation_version != expected.rustc_invocation_version
        || rustc_backend_version != expected.rustc_backend_version
        || fd_metadata.dev() != expected.backend.device
        || fd_metadata.ino() != expected.backend.inode
        || fd_metadata.len() != expected.backend.bytes
        || fd_metadata.mode() & 0o7777 != expected.backend.mode
        || fd_sha256 != expected.backend.sha256
        || rustc_fd_metadata.dev() != expected.rustc_backend.device
        || rustc_fd_metadata.ino() != expected.rustc_backend.inode
        || rustc_fd_metadata.len() != expected.rustc_backend.bytes
        || rustc_fd_metadata.mode() & 0o7777 != expected.rustc_backend.mode
        || rustc_fd_sha256 != expected.rustc_backend.sha256
        || rustc_fd_flags & ::libc::FD_CLOEXEC == 0
    {
        return Err(format!(
            "Cargo/rustc executable identity changed after capture: expected={expected:?} invocation={invocation:?} backend={backend:?} rustc_invocation={rustc_invocation:?} rustc_backend={rustc_backend:?} invocation_version={} backend_version={} rustc_invocation_version={} rustc_backend_version={} pinned_device={} pinned_inode={} pinned_bytes={} pinned_mode={:04o} pinned_sha256={fd_sha256} rustc_pinned_device={} rustc_pinned_inode={} rustc_pinned_bytes={} rustc_pinned_mode={:04o} rustc_pinned_sha256={rustc_fd_sha256} rustc_fd_flags={rustc_fd_flags}",
            escape_provenance(&invocation_version),
            escape_provenance(&backend_version),
            escape_provenance(&rustc_invocation_version),
            escape_provenance(&rustc_backend_version),
            fd_metadata.dev(),
            fd_metadata.ino(),
            fd_metadata.len(),
            fd_metadata.mode() & 0o7777,
            rustc_fd_metadata.dev(),
            rustc_fd_metadata.ino(),
            rustc_fd_metadata.len(),
            rustc_fd_metadata.mode() & 0o7777,
        )
        .into());
    }
    Ok(CargoIdentity {
        invocation,
        backend,
        rustc_invocation,
        rustc_backend,
        invocation_version,
        backend_version,
        rustc_invocation_version,
        rustc_backend_version,
    })
}

/// A provenance record under construction, whose writes answer no error.
///
/// [`fmt::Write`](std::fmt::Write) for [`String`] answers a `Result` whose
/// error arm a growable buffer leaves empty, so a discarded value at every
/// line carries no fact about the record. The one failure that reaches a sink
/// is a [`Display`](std::fmt::Display) implementation refusing to format, and
/// that refusal belongs in the record where whoever audits it sees it, because
/// the bytes it would have produced are missing from the line either way.
struct Dump(String);

impl Dump {
    /// Appends formatted text and closes the line, spelling a formatting
    /// refusal in place of the bytes it costs.
    fn line(&mut self, args: ::std::fmt::Arguments<'_>) {
        match self.0.write_fmt(args) {
            Ok(()) => (),
            Err(::std::fmt::Error) => self.0.push_str("unformattable"),
        }
        self.0.push('\n');
    }

    /// Appends text that carries no formatting arguments.
    fn text(&mut self, value: &str) {
        self.0.push_str(value);
    }

    /// Answers the accumulated record as the bytes a file holds.
    fn into_bytes(self) -> Vec<u8> {
        self.0.into_bytes()
    }
}

fn render_cargo_identity(
    identity: &CargoIdentity,
    label: &str,
    point: &str,
) -> Vec<u8> {
    let mut output = Dump(String::new());
    output.line(format_args!("label={}", escape_provenance(label)));
    output.line(format_args!("point={}", escape_provenance(point)));
    for (name, executable) in [
        ("invocation", &identity.invocation),
        ("backend", &identity.backend),
        ("rustc_invocation", &identity.rustc_invocation),
        ("rustc_backend", &identity.rustc_backend),
    ] {
        output.line(format_args!("{name}_path={}", executable.path.display()));
        output.line(format_args!(
            "{name}_canonical={}",
            executable.canonical.display()
        ));
        output.line(format_args!("{name}_device={}", executable.device));
        output.line(format_args!("{name}_inode={}", executable.inode));
        output.line(format_args!("{name}_bytes={}", executable.bytes));
        output.line(format_args!("{name}_mode={:04o}", executable.mode));
        output.line(format_args!("{name}_sha256={}", executable.sha256));
    }
    output.line(format_args!(
        "invocation_version={}",
        escape_provenance(&identity.invocation_version)
    ));
    output.line(format_args!(
        "backend_version={}",
        escape_provenance(&identity.backend_version)
    ));
    output.line(format_args!(
        "rustc_invocation_version={}",
        escape_provenance(&identity.rustc_invocation_version)
    ));
    output.line(format_args!(
        "rustc_backend_version={}",
        escape_provenance(&identity.rustc_backend_version)
    ));
    output.into_bytes()
}

fn capture_cargo_identity_bracket(
    config: &Config,
    label: &str,
    point: &str,
) -> AnyResult<FrozenFile> {
    let identity = validate_cargo_tool_identity(config)?;
    let path = config.output.join(format!(
        "epipe_capability_campaign.cargo-identity-{}-{}.txt",
        sanitize_component(label),
        sanitize_component(point)
    ));
    durable_write_new(
        &path,
        &render_cargo_identity(&identity, label, point),
        0o444,
    )?;
    describe_frozen(&path)
}

impl Config {
    fn resolve(args: Args) -> AnyResult<Self> {
        let cwd = wasm_direct_example_base::working_directory()?;
        let repo = make_absolute(&cwd, args.repo.unwrap_or(cwd.clone()));
        let repo = repo.canonicalize().map_err(|error| {
            format!(
                "cannot canonicalize repository {}: {error}",
                repo.display()
            )
        })?;
        let output = args.output.ok_or("--output is required")?;
        let output = make_absolute(&repo, output);
        if !args.build {
            return Err(
                "--build is required: final evidence always uses a fresh runner and guest build"
                    .into(),
            );
        }
        let evidence_class =
            EvidenceClass::parse(args.evidence_class.as_deref())?;
        if evidence_class == EvidenceClass::Final && args.cargo.is_some() {
            return Err(
                "final capability evidence requires the source-frozen default cargo command; --cargo is smoke-only"
                    .into(),
            );
        }
        validate_current_build_environment()?;
        let external_cargo_config_candidates =
            external_cargo_config_candidates(
                &repo,
                wasm_direct_example_base::setting_os("HOME"),
            )?;
        validate_absent_external_cargo_configs(
            &external_cargo_config_candidates,
        )?;
        let resolved_cargo = resolve_cargo_tool(&repo, args.cargo)?;
        if args.runner.is_some()
            || args.wasm_guest.is_some()
            || args.wasm_aot.is_some()
        {
            return Err(
                "prebuilt --runner/--wasm-guest/--wasm-aot paths are incompatible with the required fresh build"
                    .into(),
            );
        }
        let target_dir = make_absolute(
            &repo,
            args.target_dir
                .unwrap_or_else(|| output.join("fresh-build-target")),
        );
        if target_dir == output {
            return Err("--target-dir must be distinct from --output".into());
        }
        if target_dir.exists() {
            return Err(format!(
                "fresh --target-dir already exists: {}",
                target_dir.display()
            )
            .into());
        }
        let runner_package = args
            .runner_package
            .unwrap_or_else(|| REQUIRED_RUNNER_PACKAGE.to_owned());
        let guest_package = args
            .guest_package
            .unwrap_or_else(|| REQUIRED_GUEST_PACKAGE.to_owned());
        let runner_artifact = args
            .runner_artifact
            .unwrap_or_else(|| REQUIRED_RUNNER_ARTIFACT.to_owned());
        let guest_artifact = args
            .guest_artifact
            .unwrap_or_else(|| REQUIRED_GUEST_ARTIFACT.to_owned());
        if runner_package != REQUIRED_RUNNER_PACKAGE
            || runner_artifact != REQUIRED_RUNNER_ARTIFACT
            || guest_package != REQUIRED_GUEST_PACKAGE
            || guest_artifact != REQUIRED_GUEST_ARTIFACT
        {
            return Err(format!(
                "capability evidence requires runner {REQUIRED_RUNNER_PACKAGE}/{REQUIRED_RUNNER_ARTIFACT} and scalar guest {REQUIRED_GUEST_PACKAGE}/{REQUIRED_GUEST_ARTIFACT}"
            )
            .into());
        }
        let runner_source =
            target_dir.join("production").join(&runner_artifact);
        let wasm_source = target_dir
            .join("wasm32-unknown-unknown")
            .join("production")
            .join(&guest_artifact);
        let aot_source = None;
        let stream_bytes = args.stream_bytes.unwrap_or(16 << 20);
        let region_requested = args.region_bytes.unwrap_or(16 << 20);
        let host_page_bytes = host_page_size()?;
        let region_bytes =
            normalize_power_of_two(region_requested)?.max(host_page_bytes);
        let chunk_bytes = args.chunk_bytes.unwrap_or(64 << 10);
        let capacity = args
            .capacity
            .unwrap_or_else(|| region_bytes / chunk_bytes.max(1));
        let pool_min_chunks = args.pool_min_chunks.unwrap_or(8);
        let capability = args.capability.unwrap_or(24);
        let unknown_capability = capability.checked_add(1).ok_or(
            "--capability must leave room for the adjacent unknown id",
        )?;
        let peer_timeout_ms = args.peer_timeout_ms.unwrap_or(10_000);
        let case_timeout_ms = args.case_timeout_ms.unwrap_or(60_000);
        let excess_wait_ms = peer_timeout_ms.checked_add(1).ok_or(
            "--peer-timeout-ms must leave room for an out-of-policy value",
        )?;
        let kill_grace_ms = args.kill_grace_ms.unwrap_or(5_000);
        let poll_ms = args.poll_ms.unwrap_or(5);
        let build_timeout_ms = args.build_timeout_ms.unwrap_or(1_740_000);
        let cpu_set = parse_cpu_set(args.cpu_set.as_deref().unwrap_or("none"))?;

        require_positive("--stream-bytes", stream_bytes)?;
        require_positive("--region-bytes", region_requested)?;
        require_positive("--chunk-bytes", chunk_bytes)?;
        require_positive("--capacity", capacity)?;
        require_positive("--pool-min-chunks", pool_min_chunks)?;
        validate_single_timeout_ms("--case-timeout-ms", case_timeout_ms)?;
        validate_single_timeout_ms("--peer-timeout-ms", peer_timeout_ms)?;
        validate_cleanup_interval_ms("--kill-grace-ms", kill_grace_ms)?;
        validate_cleanup_interval_ms("--poll-ms", poll_ms)?;
        validate_single_timeout_ms("--build-timeout-ms", build_timeout_ms)?;
        if !chunk_bytes.is_power_of_two() {
            return Err("--chunk-bytes must be a power of two".into());
        }
        if region_bytes < chunk_bytes {
            return Err("normalized region must hold at least one chunk".into());
        }
        if peer_timeout_ms > case_timeout_ms {
            return Err(
                "--peer-timeout-ms must not exceed --case-timeout-ms".into()
            );
        }
        validate_supervised_budget_ms(
            "positive pair case timeout and sequential cleanup",
            case_timeout_ms,
            kill_grace_ms,
            POSITIVE_PAIR_CLEANUP_PHASES,
        )?;
        validate_supervised_budget_ms(
            "build/AOT timeout and single-group cleanup",
            build_timeout_ms,
            kill_grace_ms,
            SINGLE_GROUP_CLEANUP_PHASES,
        )?;
        region_bytes.checked_add(1).ok_or(
            "normalized region must leave room for an extent violation",
        )?;
        validate_cpu_set(&cpu_set)?;
        let inotify_watch_count_initial = self_inotify_watch_count()?;
        if inotify_watch_count_initial != 0 {
            return Err(format!(
                "capability campaign must not inherit or create inotify watches; found {inotify_watch_count_initial}"
            )
            .into());
        }

        let case_timeout = Duration::from_millis(case_timeout_ms);
        let kill_grace = Duration::from_millis(kill_grace_ms);
        let build_timeout = Duration::from_millis(build_timeout_ms);
        validate_deadline(case_timeout, "--case-timeout-ms")?;
        validate_deadline(kill_grace, "--kill-grace-ms")?;
        validate_deadline(build_timeout, "--build-timeout-ms")?;

        let embedded_self_source_sha256 = sha256_hex(EMBEDDED_SELF_SOURCE);
        let live_self_source_sha256 =
            hash_file(&repo.join(SELF_SOURCE_RELATIVE))?;
        if embedded_self_source_sha256 != live_self_source_sha256 {
            return Err(format!(
                "campaign executable is stale: embedded source digest {embedded_self_source_sha256} != live source digest {live_self_source_sha256}; rebuild this binary"
            )
            .into());
        }

        let mut source_paths = vec![
            "Cargo.toml".into(),
            "Cargo.lock".into(),
            "rust-toolchain.toml".into(),
            ".cargo".into(),
            "examples/cxl-experiments/runner/Cargo.toml".into(),
            SELF_SOURCE_RELATIVE.into(),
        ];
        source_paths.extend(args.source_paths);
        validate_source_paths(&repo, &source_paths)?;

        let work_dir = args
            .work_dir
            .map(|path| make_absolute(&repo, path))
            .unwrap_or_else(|| output.join("work"));
        if target_dir == work_dir
            || target_dir == output.join(LOG_DIRECTORY)
            || target_dir == output.join(ARTIFACT_DIRECTORY)
        {
            return Err(format!(
                "--target-dir collides with a campaign-owned path: {}",
                target_dir.display()
            )
            .into());
        }
        validate_snapshot_isolation(
            &repo,
            &source_paths,
            &output,
            &work_dir,
            &target_dir,
        )?;
        Ok(Self {
            repo,
            output,
            work_dir,
            target_dir,
            runner_source,
            wasm_source,
            aot_source,
            cargo: resolved_cargo.command,
            rustc: resolved_cargo.rustc_command,
            cargo_identity: resolved_cargo.identity,
            cargo_executable: resolved_cargo.executable,
            rustc_executable: resolved_cargo.rustc_executable,
            runner_package,
            guest_package,
            build: true,
            source_paths,
            local_packages: Vec::new(),
            cargo_metadata_initial_sha256: String::new(),
            evidence_class,
            stream_bytes,
            payload_seed: args.payload_seed.unwrap_or(0x24e9_1f5a_c6d3_70b1),
            region_requested,
            region_bytes,
            chunk_bytes,
            capacity,
            pool_min_chunks,
            capability,
            unknown_capability,
            fold: Fold::parse(args.fold.as_deref().unwrap_or("crc32c"))?,
            case_timeout,
            peer_timeout_ms,
            excess_wait_ms,
            kill_grace,
            poll: Duration::from_millis(poll_ms),
            build_timeout,
            cpu_set,
            host_page_bytes,
            inotify_watch_count_initial,
            embedded_self_source_sha256,
            external_cargo_config_candidates,
        })
    }
}

fn require_positive<T>(name: &str, value: T) -> AnyResult<()>
where
    T: PartialEq + Default,
{
    if value == T::default() {
        Err(format!("{name} must be positive").into())
    } else {
        Ok(())
    }
}

fn validate_single_timeout_ms(option: &str, value: u64) -> AnyResult<()> {
    require_positive(option, value)?;
    if value > MAX_SINGLE_TIMEOUT_MS {
        return Err(format!(
            "{option} must not exceed {MAX_SINGLE_TIMEOUT_MS} ms (1740 s) so the command yields before the 30-minute progress check"
        )
        .into());
    }
    Ok(())
}

fn validate_clean_build_environment<I>(names: I) -> AnyResult<()>
where
    I: IntoIterator,
    I::Item: AsRef<OsStr>,
{
    let forbidden = forbidden_build_environment_names(names);
    if forbidden.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "fresh production builds reject inherited code-generation overrides: {}",
            forbidden.join(",")
        )
        .into())
    }
}

fn validate_current_build_environment() -> AnyResult<()> {
    validate_clean_build_environment(
        wasm_direct_example_base::environment().map(|(name, _value)| name),
    )
}

fn forbidden_build_environment_names<I>(names: I) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<OsStr>,
{
    let mut forbidden = names
        .into_iter()
        .filter_map(|name| {
            let name = name.as_ref();
            forbidden_build_environment_name(name)
                .then(|| name.to_string_lossy().into_owned())
        })
        .collect::<Vec<_>>();
    forbidden.sort();
    forbidden.dedup();
    forbidden
}

fn forbidden_build_environment_name(name: &OsStr) -> bool {
    let name = name.as_bytes();
    const EXACT: &[&[u8]] = &[
        b"RUSTFLAGS",
        b"CARGO_ENCODED_RUSTFLAGS",
        b"RUSTDOC",
        b"RUSTDOCFLAGS",
        b"CARGO_ENCODED_RUSTDOCFLAGS",
        b"RUSTC",
        b"RUSTC_BOOTSTRAP",
        b"RUSTC_WRAPPER",
        b"RUSTC_WORKSPACE_WRAPPER",
        b"RUSTUP_HOME",
        b"RUSTUP_TOOLCHAIN",
        b"CARGO_INCREMENTAL",
        b"CARGO_HOME",
        b"CARGO_TARGET_DIR",
        b"CARGO_BUILD_INCREMENTAL",
        b"CARGO_BUILD_RUSTC",
        b"CARGO_BUILD_RUSTC_WRAPPER",
        b"CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        b"CARGO_BUILD_RUSTDOC",
        b"CARGO_BUILD_RUSTFLAGS",
        b"CARGO_BUILD_RUSTDOCFLAGS",
        b"CARGO_BUILD_TARGET",
        b"CARGO_BUILD_TARGET_DIR",
        b"CARGO_BUILD_BUILD_DIR",
        b"CARGO_BUILD_DEP_INFO_BASEDIR",
        b"CRATE_CC_NO_DEFAULTS",
        b"CROSS_COMPILE",
    ];
    EXACT.contains(&name)
        || name.starts_with(b"CARGO_PROFILE_")
        || (name.starts_with(b"CARGO_TARGET_")
            && (name.ends_with(b"_RUSTFLAGS") || name.ends_with(b"_LINKER")))
        || native_tool_override_name(name)
}

fn native_tool_override_name(name: &[u8]) -> bool {
    const STEMS: &[&[u8]] = &[
        b"CC",
        b"CXX",
        b"CPP",
        b"AR",
        b"RANLIB",
        b"NM",
        b"OBJCOPY",
        b"OBJDUMP",
        b"STRIP",
        b"CFLAGS",
        b"CXXFLAGS",
        b"CPPFLAGS",
        b"LDFLAGS",
        b"ARFLAGS",
        b"RANLIBFLAGS",
        b"CXXSTDLIB",
        b"NVCC",
        b"NVFLAGS",
    ];
    STEMS.iter().any(|stem| {
        name == *stem
            || name
                .strip_prefix(*stem)
                .is_some_and(|suffix| suffix.starts_with(b"_"))
            || name
                .strip_suffix(*stem)
                .is_some_and(|prefix| prefix.ends_with(b"_"))
    })
}

fn external_cargo_config_candidates(
    repo: &Path,
    home: Option<::std::ffi::OsString>,
) -> AnyResult<Vec<PathBuf>> {
    if !repo.is_absolute() {
        return Err(
            "repository must be absolute before Cargo config audit".into()
        );
    }
    let home = home.ok_or(
        "HOME is required to audit Cargo's default configuration directory",
    )?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err("HOME must be absolute for the Cargo config audit".into());
    }

    let captured = repo.join(".cargo");
    let mut directories = BTreeSet::new();
    let mut ancestor = repo.parent();
    while let Some(directory) = ancestor {
        directories.insert(directory.join(".cargo"));
        ancestor = directory.parent();
    }
    directories.insert(home.join(".cargo"));
    directories.remove(&captured);

    let mut candidates = Vec::new();
    for directory in directories {
        candidates.push(directory.join("config"));
        candidates.push(directory.join("config.toml"));
    }
    candidates.sort();
    candidates.dedup();
    Ok(candidates)
}

fn present_external_cargo_configs(
    candidates: &[PathBuf],
) -> AnyResult<Vec<PathBuf>> {
    let mut present = Vec::new();
    for candidate in candidates {
        match fs::symlink_metadata(candidate) {
            Ok(_) => present.push(candidate.clone()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot inspect external Cargo config candidate {}: {error}",
                    candidate.display()
                )
                .into());
            }
        }
    }
    Ok(present)
}

fn validate_absent_external_cargo_configs(
    candidates: &[PathBuf],
) -> AnyResult<()> {
    let present = present_external_cargo_configs(candidates)?;
    if present.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "fresh production builds reject repository-external Cargo configuration: {}",
            present
                .iter()
                .map(|path| path.to_string_lossy())
                .collect::<Vec<_>>()
                .join(",")
        )
        .into())
    }
}

fn validate_cleanup_interval_ms(option: &str, value: u64) -> AnyResult<()> {
    require_positive(option, value)?;
    if value > MAX_CLEANUP_INTERVAL_MS {
        return Err(format!(
            "{option} must not exceed {MAX_CLEANUP_INTERVAL_MS} ms"
        )
        .into());
    }
    Ok(())
}

fn validate_supervised_budget_ms(
    label: &str,
    timeout_ms: u64,
    kill_grace_ms: u64,
    cleanup_phases: u64,
) -> AnyResult<()> {
    let cleanup_ms = kill_grace_ms
        .checked_mul(cleanup_phases)
        .ok_or_else(|| format!("{label} cleanup budget overflows"))?;
    let total_ms = timeout_ms
        .checked_add(cleanup_ms)
        .ok_or_else(|| format!("{label} total budget overflows"))?;
    if total_ms > MAX_PROGRESS_INTERVAL_MS {
        return Err(format!(
            "{label} is {total_ms} ms, exceeding the {MAX_PROGRESS_INTERVAL_MS} ms progress interval"
        )
        .into());
    }
    Ok(())
}

fn normalize_power_of_two(value: usize) -> AnyResult<usize> {
    if value == 0 {
        return Err("region size must be positive".into());
    }
    value.checked_next_power_of_two().ok_or_else(|| {
        "region normalization exceeds host arithmetic width".into()
    })
}

fn host_page_size() -> AnyResult<usize> {
    let value = unsafe { ::libc::sysconf(::libc::_SC_PAGESIZE) };
    let page = usize::try_from(value)
        .map_err(|_| "cannot determine a positive host page size")?;
    if page == 0 || !page.is_power_of_two() {
        return Err(
            format!("host page size is not a power of two: {page}").into()
        );
    }
    Ok(page)
}

fn self_inotify_watch_count() -> AnyResult<usize> {
    let mut watches = 0_usize;
    for entry in fs::read_dir("/proc/self/fdinfo")? {
        let entry = entry?;
        let contents = match fs::read_to_string(entry.path()) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for line in contents.lines() {
            if line.starts_with("inotify wd:") {
                watches = watches
                    .checked_add(1)
                    .ok_or("inotify watch count overflow")?;
            }
        }
    }
    Ok(watches)
}

fn validate_deadline(duration: Duration, option: &str) -> AnyResult<()> {
    checked_deadline(duration, option).map(|_| ())
}

fn checked_deadline(duration: Duration, option: &str) -> AnyResult<Instant> {
    Instant::now().checked_add(duration).ok_or_else(|| {
        format!("{option} exceeds the host monotonic-clock range").into()
    })
}

fn make_absolute(base: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn validate_source_paths(
    repo: &Path,
    source_paths: &[PathBuf],
) -> AnyResult<()> {
    for source in source_paths {
        if source.is_absolute()
            || source
                .components()
                .any(|part| part == ::std::path::Component::ParentDir)
        {
            return Err(format!(
                "source path must stay below the repository: {}",
                source.display()
            )
            .into());
        }
        reject_symlink_components(repo, source)?;
        let canonical = repo.join(source).canonicalize().map_err(|error| {
            format!(
                "cannot canonicalize selected source {}: {error}",
                source.display()
            )
        })?;
        if !path_is_within(repo, &canonical) {
            return Err(format!(
                "source path escapes the canonical repository: {} -> {}",
                source.display(),
                canonical.display()
            )
            .into());
        }
    }
    Ok(())
}

fn reject_symlink_components(repo: &Path, relative: &Path) -> AnyResult<()> {
    let mut current = repo.to_owned();
    for component in relative.components() {
        match component {
            ::std::path::Component::CurDir => continue,
            ::std::path::Component::Normal(name) => current.push(name),
            _ => {
                return Err(format!(
                    "source path has a non-repository component: {}",
                    relative.display()
                )
                .into());
            }
        }
        let metadata = fs::symlink_metadata(&current).map_err(|error| {
            format!(
                "cannot inspect source component {}: {error}",
                current.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "source path must not traverse a symlink: {}",
                current.display()
            )
            .into());
        }
    }
    Ok(())
}

fn validate_snapshot_isolation(
    repo: &Path,
    source_paths: &[PathBuf],
    output: &Path,
    work: &Path,
    target: &Path,
) -> AnyResult<()> {
    let output = canonicalize_candidate(output)?;
    let work = canonicalize_candidate(work)?;
    let target = canonicalize_candidate(target)?;
    for relative in source_paths {
        let source = repo.join(relative).canonicalize().map_err(|error| {
            format!(
                "cannot canonicalize selected source {}: {error}",
                relative.display()
            )
        })?;
        if source.is_dir()
            && (path_is_within(&source, &output)
                || path_is_within(&source, &work)
                || path_is_within(&source, &target))
        {
            return Err(format!(
                "output/work/target must not be nested below selected source tree {} (output={}, work={}, target={})",
                source.display(),
                output.display(),
                work.display(),
                target.display()
            )
            .into());
        }
    }
    Ok(())
}

fn canonicalize_candidate(path: &Path) -> AnyResult<PathBuf> {
    let mut existing = path.to_owned();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            format!(
                "cannot resolve non-existing path without an existing ancestor: {}",
                path.display()
            )
        })?;
        suffix.push(name.to_os_string());
        existing = existing
            .parent()
            .ok_or_else(|| format!("path has no parent: {}", path.display()))?
            .to_owned();
    }
    let mut resolved = existing.canonicalize()?;
    for component in suffix.into_iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn path_is_within(root: &Path, candidate: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

fn parse_cpu_set(value: &str) -> AnyResult<Vec<usize>> {
    if value == "none" || value.is_empty() {
        return Ok(Vec::new());
    }
    let mut cpus = BTreeSet::new();
    for component in value.split(',') {
        if component.is_empty() {
            return Err(format!(
                "invalid empty CPU-set component in {value:?}"
            )
            .into());
        }
        if let Some((first, last)) = component.split_once('-') {
            let first = parse_usize("--cpu-set", first)?;
            let last = parse_usize("--cpu-set", last)?;
            if first > last {
                return Err(
                    format!("descending CPU range {component:?}").into()
                );
            }
            let abi_bits = cpu_set_width()?;
            if last >= abi_bits {
                return Err(format!(
                    "CPU range {component:?} exceeds the host cpu_set_t width {abi_bits}"
                )
                .into());
            }
            for cpu in first..=last {
                cpus.insert(cpu);
            }
        } else {
            cpus.insert(parse_usize("--cpu-set", component)?);
        }
    }
    Ok(cpus.into_iter().collect())
}

fn cpu_set_width() -> AnyResult<usize> {
    mem::size_of::<::libc::cpu_set_t>()
        .checked_mul(8)
        .ok_or_else(|| "cannot determine host CPU-set width".into())
}

fn validate_cpu_set(cpus: &[usize]) -> AnyResult<()> {
    if cpus.is_empty() {
        return Ok(());
    }
    let abi_bits = cpu_set_width()?;
    let mut allowed: ::libc::cpu_set_t = unsafe { mem::zeroed() };
    let rc = unsafe {
        ::libc::sched_getaffinity(
            0,
            mem::size_of::<::libc::cpu_set_t>(),
            &mut allowed as *mut ::libc::cpu_set_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    for &cpu in cpus {
        if cpu >= abi_bits {
            return Err(format!(
                "CPU {cpu} exceeds the host cpu_set_t width {abi_bits}"
            )
            .into());
        }
        if !unsafe { ::libc::CPU_ISSET(cpu, &allowed) } {
            return Err(format!(
                "CPU {cpu} is outside this process's allowed affinity"
            )
            .into());
        }
    }
    Ok(())
}

struct SourceMutationWatch {
    fd: i32,
    directory_count: usize,
    directories: BTreeMap<i32, PathBuf>,
}

struct SourceMutationReport {
    detected: bool,
    events: Vec<String>,
}

impl SourceMutationWatch {
    fn start(repo: &Path, entries: &[SourceEntry]) -> AnyResult<Self> {
        let fd = unsafe {
            ::libc::inotify_init1(::libc::IN_NONBLOCK | ::libc::IN_CLOEXEC)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut directories = BTreeSet::new();
        for entry in entries {
            let source = repo.join(&entry.relative);
            let parent = source.parent().ok_or_else(|| {
                format!("source has no parent: {}", source.display())
            })?;
            directories.insert(fs::canonicalize(parent)?);
        }
        let mask = ::libc::IN_MODIFY
            | ::libc::IN_ATTRIB
            | ::libc::IN_CLOSE_WRITE
            | ::libc::IN_MOVED_FROM
            | ::libc::IN_MOVED_TO
            | ::libc::IN_CREATE
            | ::libc::IN_DELETE
            | ::libc::IN_DELETE_SELF
            | ::libc::IN_MOVE_SELF;
        let mut watch_directories = BTreeMap::new();
        for directory in &directories {
            let encoded = CString::new(directory.as_os_str().as_bytes())
                .map_err(|_| {
                    format!(
                        "source watch path contains NUL: {}",
                        directory.display()
                    )
                })?;
            let watch = unsafe {
                ::libc::inotify_add_watch(fd, encoded.as_ptr(), mask)
            };
            if watch < 0 {
                let error = io::Error::last_os_error();
                unsafe {
                    ::libc::close(fd);
                }
                return Err(format!(
                    "cannot watch source directory {}: {error}",
                    directory.display()
                )
                .into());
            }
            if watch_directories.insert(watch, directory.clone()).is_some() {
                unsafe {
                    ::libc::close(fd);
                }
                return Err(format!(
                    "duplicate inotify watch descriptor {watch} for {}",
                    directory.display()
                )
                .into());
            }
        }
        Ok(Self {
            fd,
            directory_count: directories.len(),
            directories: watch_directories,
        })
    }

    fn directory_count(&self) -> usize {
        self.directory_count
    }

    fn finish(mut self) -> AnyResult<SourceMutationReport> {
        let mut events = Vec::new();
        let mut buffer = [0_u8; 64 << 10];
        loop {
            let count = unsafe {
                ::libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len())
            };
            if count > 0 {
                let count = usize::try_from(count)
                    .map_err(|_| "negative inotify byte count")?;
                let mut offset = 0_usize;
                while offset < count {
                    let header_bytes = mem::size_of::<::libc::inotify_event>();
                    if count - offset < header_bytes {
                        return Err("truncated inotify event header".into());
                    }
                    let event = unsafe {
                        ::std::ptr::read_unaligned(
                            buffer
                                .as_ptr()
                                .add(offset)
                                .cast::<::libc::inotify_event>(),
                        )
                    };
                    let name_bytes = usize::try_from(event.len)
                        .map_err(|_| "inotify name length overflow")?;
                    let record_bytes = header_bytes
                        .checked_add(name_bytes)
                        .ok_or("inotify record length overflow")?;
                    if count - offset < record_bytes {
                        return Err("truncated inotify event name".into());
                    }
                    let raw_name =
                        &buffer[offset + header_bytes..offset + record_bytes];
                    let name_end = raw_name
                        .iter()
                        .position(|byte| *byte == 0)
                        .unwrap_or(raw_name.len());
                    let name = String::from_utf8_lossy(&raw_name[..name_end]);
                    let directory =
                        self.directories.get(&event.wd).map_or_else(
                            || PathBuf::from("<unknown-watch>"),
                            Clone::clone,
                        );
                    let path = if name.is_empty() {
                        directory
                    } else {
                        directory.join(name.as_ref())
                    };
                    events.push(format!(
                        "wd={} mask=0x{:08x} cookie={} path={}",
                        event.wd,
                        event.mask,
                        event.cookie,
                        escape_provenance(&path.to_string_lossy())
                    ));
                    offset = offset
                        .checked_add(record_bytes)
                        .ok_or("inotify buffer offset overflow")?;
                }
                continue;
            }
            if count == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => break,
                io::ErrorKind::Interrupted => continue,
                _ => return Err(error.into()),
            }
        }
        let close_result = unsafe { ::libc::close(self.fd) };
        self.fd = -1;
        if close_result != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(SourceMutationReport {
            detected: !events.is_empty(),
            events,
        })
    }
}

impl Drop for SourceMutationWatch {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                ::libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

struct Campaign {
    config: Config,
    logs: PathBuf,
    artifacts: FrozenArtifacts,
    payload: FrozenFile,
    build_brackets: BuildBrackets,
    source_initial: Vec<u8>,
    source_entries: Vec<SourceEntry>,
    source_mutation_watch: Option<SourceMutationWatch>,
    provenance: DurableAppend,
    events: DurableAppend,
    csv: CsvOutput,
}

#[derive(Clone)]
struct FrozenFile {
    path: PathBuf,
    sha256: String,
    bytes: u64,
    mode: u32,
}

#[derive(Clone)]
struct FrozenArtifacts {
    campaign: FrozenFile,
    runner: FrozenFile,
    wasm: FrozenFile,
    aot: FrozenFile,
    aot_compile_seconds: f64,
}

struct BuildBrackets {
    manifests: Vec<FrozenFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LocalPackage {
    id: String,
    name: String,
    manifest_relative: PathBuf,
    root_relative: PathBuf,
    source_roots: Vec<PathBuf>,
    support_paths: Vec<PathBuf>,
}

impl LocalPackage {
    fn is_vendored(&self) -> bool {
        self.root_relative.starts_with("3rd")
    }
}

#[derive(Debug)]
struct MetadataPackage {
    id: String,
    name: String,
    local: bool,
    manifest_path: PathBuf,
    readme: Option<PathBuf>,
    license_file: Option<PathBuf>,
    target_sources: Vec<PathBuf>,
}

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool,
    Number,
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn object(&self) -> Result<&BTreeMap<String, JsonValue>, String> {
        match self {
            Self::Object(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not an object".to_owned()),
        }
    }

    fn array(&self) -> Result<&[JsonValue], String> {
        match self {
            Self::Array(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not an array".to_owned()),
        }
    }

    fn string(&self) -> Result<&str, String> {
        match self {
            Self::String(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not a string".to_owned()),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(bytes: &'a [u8]) -> Result<JsonValue, String> {
        let mut parser = Self { bytes, offset: 0 };
        let value = parser.value(0)?;
        parser.whitespace();
        if parser.offset != bytes.len() {
            return Err(format!(
                "trailing bytes in Cargo metadata JSON at {}",
                parser.offset
            ));
        }
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 256 {
            return Err("Cargo metadata JSON nesting exceeds 256".to_owned());
        }
        self.whitespace();
        match self.bytes.get(self.offset).copied() {
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool)
            }
            Some(b'"') => Ok(JsonValue::String(self.string_value()?)),
            Some(b'[') => self.array_value(depth + 1),
            Some(b'{') => self.object_value(depth + 1),
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Ok(JsonValue::Number)
            }
            other => Err(format!(
                "invalid Cargo metadata JSON token {other:?} at {}",
                self.offset
            )),
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.offset..self.offset + literal.len())
            == Some(literal)
        {
            self.offset += literal.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at {}", self.offset))
        }
    }

    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.offset)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            self.offset += 1;
        }
    }

    fn string_value(&mut self) -> Result<String, String> {
        if self.bytes.get(self.offset) != Some(&b'"') {
            return Err(format!("expected JSON string at {}", self.offset));
        }
        self.offset += 1;
        let mut output = String::new();
        let mut plain_start = self.offset;
        loop {
            let byte = *self.bytes.get(self.offset).ok_or_else(|| {
                "unterminated Cargo metadata JSON string".to_owned()
            })?;
            match byte {
                b'"' => {
                    output.push_str(
                        ::std::str::from_utf8(
                            &self.bytes[plain_start..self.offset],
                        )
                        .map_err(|_| {
                            "Cargo metadata JSON string is not UTF-8".to_owned()
                        })?,
                    );
                    self.offset += 1;
                    return Ok(output);
                }
                b'\\' => {
                    output.push_str(
                        ::std::str::from_utf8(
                            &self.bytes[plain_start..self.offset],
                        )
                        .map_err(|_| {
                            "Cargo metadata JSON string is not UTF-8".to_owned()
                        })?,
                    );
                    self.offset += 1;
                    let escaped = *self
                        .bytes
                        .get(self.offset)
                        .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                    self.offset += 1;
                    match escaped {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{0008}'),
                        b'f' => output.push('\u{000c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => output.push(self.unicode_escape()?),
                        _ => {
                            return Err(format!(
                                "invalid JSON escape {escaped}"
                            ));
                        }
                    }
                    plain_start = self.offset;
                }
                0..=31 => {
                    return Err("control byte in JSON string".to_owned());
                }
                _ => self.offset += 1,
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        let first = self.hex_quad()?;
        let scalar = if (0xd800..=0xdbff).contains(&first) {
            if self.bytes.get(self.offset..self.offset + 2) != Some(b"\\u") {
                return Err("unpaired high surrogate in JSON string".to_owned());
            }
            self.offset += 2;
            let second = self.hex_quad()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err("invalid low surrogate in JSON string".to_owned());
            }
            0x1_0000
                + (u32::from(first - 0xd800) << 10)
                + u32::from(second - 0xdc00)
        } else {
            u32::from(first)
        };
        char::from_u32(scalar)
            .ok_or_else(|| "invalid JSON Unicode scalar".to_owned())
    }

    fn hex_quad(&mut self) -> Result<u16, String> {
        let bytes = self
            .bytes
            .get(self.offset..self.offset + 4)
            .ok_or_else(|| "short JSON Unicode escape".to_owned())?;
        let mut value = 0u16;
        for &byte in bytes {
            value = value
                .checked_mul(16)
                .and_then(|value| {
                    (byte as char)
                        .to_digit(16)
                        .map(|digit| value + digit as u16)
                })
                .ok_or_else(|| "invalid JSON Unicode escape".to_owned())?;
        }
        self.offset += 4;
        Ok(value)
    }

    fn array_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.offset += 1;
        let mut values = Vec::new();
        loop {
            self.whitespace();
            if self.bytes.get(self.offset) == Some(&b']') {
                self.offset += 1;
                return Ok(JsonValue::Array(values));
            }
            values.push(self.value(depth)?);
            self.whitespace();
            match self.bytes.get(self.offset) {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => {
                    return Err(format!(
                        "invalid JSON array at {}",
                        self.offset
                    ));
                }
            }
        }
    }

    fn object_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.offset += 1;
        let mut values = BTreeMap::new();
        loop {
            self.whitespace();
            if self.bytes.get(self.offset) == Some(&b'}') {
                self.offset += 1;
                return Ok(JsonValue::Object(values));
            }
            let key = self.string_value()?;
            self.whitespace();
            if self.bytes.get(self.offset) != Some(&b':') {
                return Err(format!(
                    "JSON object lacks ':' at {}",
                    self.offset
                ));
            }
            self.offset += 1;
            let value = self.value(depth)?;
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key {key:?}"));
            }
            self.whitespace();
            match self.bytes.get(self.offset) {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(JsonValue::Object(values));
                }
                _ => {
                    return Err(format!(
                        "invalid JSON object at {}",
                        self.offset
                    ));
                }
            }
        }
    }

    fn number(&mut self) -> Result<(), String> {
        let start = self.offset;
        while self.bytes.get(self.offset).is_some_and(|byte| {
            matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        }) {
            self.offset += 1;
        }
        let token = ::std::str::from_utf8(&self.bytes[start..self.offset])
            .map_err(|_| "JSON number is not ASCII".to_owned())?;
        token
            .parse::<f64>()
            .map(|_| ())
            .map_err(|_| format!("invalid JSON number {token:?}"))
    }
}

impl Campaign {
    fn create(mut config: Config) -> AnyResult<Self> {
        if let Some(parent) = config.output.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&config.output).map_err(|error| {
            format!(
                "result directory must be new and exclusively owned: {}: {error}",
                config.output.display()
            )
        })?;
        fs::create_dir_all(&config.work_dir)?;
        let logs = config.output.join(LOG_DIRECTORY);
        let artifact_dir = config.output.join(ARTIFACT_DIRECTORY);
        fs::create_dir(&logs)?;
        fs::create_dir(&artifact_dir)?;
        let mut provenance =
            DurableAppend::create(&config.output.join(PROVENANCE))?;
        let mut events =
            DurableAppend::create(&config.output.join(EVENTS_LOG))?;
        provenance.line(&format!("experiment={EXPERIMENT_NAME}"))?;
        provenance.line(&format!("utc_invoked={}", epoch_timestamp()))?;
        provenance.line("result_directory_policy=create-new; prior result directories are immutable")?;
        events.line("campaign directory acquired")?;

        let (
            local_packages,
            cargo_metadata_initial_sha256,
            mut cargo_identity_brackets,
        ) = capture_local_path_closure(&config, &logs, "initial")?;
        validate_capability_package_identity(&local_packages)?;
        for package in &local_packages {
            let roots = if package.is_vendored() {
                ::std::slice::from_ref(&package.root_relative)
            } else {
                package.source_roots.as_slice()
            };
            for root in roots {
                if !config.source_paths.contains(root) {
                    config.source_paths.push(root.clone());
                }
            }
            for support in &package.support_paths {
                if !config.source_paths.contains(support) {
                    config.source_paths.push(support.clone());
                }
            }
        }
        config.local_packages = local_packages;
        config.cargo_metadata_initial_sha256 = cargo_metadata_initial_sha256;
        validate_source_paths(&config.repo, &config.source_paths)?;
        validate_snapshot_isolation(
            &config.repo,
            &config.source_paths,
            &config.output,
            &config.work_dir,
            &config.target_dir,
        )?;
        let local_closure_initial =
            render_local_path_closure(&config.local_packages);
        durable_write_new(
            &config.output.join(LOCAL_PATH_CLOSURE),
            &local_closure_initial,
            0o444,
        )?;
        events.line(&format!(
            "cargo metadata closed {} reachable local path packages",
            config.local_packages.len()
        ))?;

        let source_entries =
            collect_source_entries(&config.repo, &config.source_paths)?;
        assert_no_owned_scripts(&source_entries)?;
        validate_capability_source_identity(&source_entries)?;
        let source_initial = render_source_manifest(&source_entries);
        durable_write_new(
            &config.output.join(SOURCE_MANIFEST),
            &source_initial,
            0o444,
        )?;
        snapshot_sources(
            &config.repo,
            &config.output.join(SOURCE_SNAPSHOT),
            &source_entries,
        )?;
        events.line("source manifest and exact source snapshot frozen")?;
        let source_mutation_watch =
            SourceMutationWatch::start(&config.repo, &source_entries)?;
        events.line(&format!(
            "source mutation watch armed on {} parent directories",
            source_mutation_watch.directory_count()
        ))?;

        if let Some(parent) = config.target_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&config.target_dir).map_err(|error| {
            format!(
                "fresh build target must be acquired with create-new semantics: {}: {error}",
                config.target_dir.display()
            )
        })?;
        let build_brackets =
            run_builds(&config, &logs, &source_initial, &source_entries)?;
        cargo_identity_brackets.extend(build_brackets.manifests);
        let build_brackets = BuildBrackets {
            manifests: cargo_identity_brackets,
        };
        events.line(
            "fresh runner and wasm builds completed in a new target directory",
        )?;
        ensure_regular_executable(&config.runner_source, "runner")?;
        ensure_regular_file(&config.wasm_source, "WebAssembly guest")?;

        let campaign_path = artifact_dir.join("epipe-capability-campaign");
        let runner_path = artifact_dir.join("cxl-guest-runner");
        let wasm_path = artifact_dir.join("guest.wasm");
        let current_exe =
            wasm_direct_example_base::current_executable()?.canonicalize()?;
        ensure_regular_executable(&current_exe, "campaign executable")?;
        freeze_copy(&current_exe, &campaign_path, 0o555)?;
        freeze_copy(&config.runner_source, &runner_path, 0o555)?;
        freeze_copy(&config.wasm_source, &wasm_path, 0o444)?;
        let aot_path = artifact_dir.join("guest.cwasm");
        let aot_begin = Instant::now();
        if let Some(source) = &config.aot_source {
            ensure_regular_file(source, "trusted AOT guest")?;
            freeze_copy(source, &aot_path, 0o444)?;
        } else {
            let temporary = artifact_dir.join("guest.cwasm.part");
            let stdout = logs.join("aot-compile.stdout");
            let stderr = logs.join("aot-compile.stderr");
            let mut command = Command::new(&runner_path);
            command
                .arg("compile-guest")
                .arg("--guest")
                .arg(&wasm_path)
                .arg("--output")
                .arg(&temporary);
            let outcome = run_one_command(
                &mut command,
                &stdout,
                &stderr,
                config.build_timeout,
                config.kill_grace,
                config.poll,
                &[],
            )?;
            if !outcome.success() {
                return Err(format!(
                    "guest AOT compilation failed: {}",
                    outcome.describe()
                )
                .into());
            }
            ensure_regular_file(&temporary, "compiled AOT guest")?;
            fs::rename(&temporary, &aot_path)?;
            set_mode(&aot_path, 0o444)?;
        }
        let aot_compile_seconds = aot_begin.elapsed().as_secs_f64();
        let artifacts = FrozenArtifacts {
            campaign: describe_frozen(&campaign_path)?,
            runner: describe_frozen(&runner_path)?,
            wasm: describe_frozen(&wasm_path)?,
            aot: describe_frozen(&aot_path)?,
            aot_compile_seconds,
        };
        verify_runner_surface(&config, &logs, &artifacts.runner.path)?;
        fs::remove_dir_all(&config.target_dir)?;
        events.line(
            "fresh build target removed after exact artifacts were frozen",
        )?;
        events.line("campaign, runner, wasm guest, and trusted AOT image frozen and hashed")?;

        let payload_path = config.output.join("capability_payload.bin");
        write_deterministic_payload(
            &payload_path,
            config.stream_bytes,
            config.payload_seed,
        )?;
        let payload = describe_frozen(&payload_path)?;
        events.line("deterministic immutable input generated and hashed")?;

        append_initial_provenance(
            &mut provenance,
            &config,
            &source_initial,
            &build_brackets,
            &artifacts,
            &payload,
            source_mutation_watch.directory_count(),
        )?;
        let csv = CsvOutput::create(&config.output.join(RESULT_CSV))?;
        Ok(Self {
            config,
            logs,
            artifacts,
            payload,
            build_brackets,
            source_initial,
            source_entries,
            source_mutation_watch: Some(source_mutation_watch),
            provenance,
            events,
            csv,
        })
    }

    fn run(&mut self) -> AnyResult<usize> {
        let mut failures = 0_usize;
        self.events.line("starting positive case")?;
        let positive = self.run_positive()?;
        if !positive.passed {
            failures += 1;
        }
        self.csv.append(&positive)?;
        self.events.line(&format!(
            "case={} result={} class={}",
            positive.name,
            if positive.passed { "pass" } else { "fail" },
            positive.error_class
        ))?;

        for specification in negative_cases(&self.config)? {
            self.events.line(&format!(
                "starting negative case={}",
                specification.name
            ))?;
            let result = self.run_negative(&specification)?;
            if !result.passed {
                failures += 1;
            }
            self.csv.append(&result)?;
            self.events.line(&format!(
                "case={} result={} class={}",
                result.name,
                if result.passed { "pass" } else { "fail" },
                result.error_class
            ))?;
        }

        let (
            local_packages_finished,
            cargo_metadata_finished_sha256,
            cargo_identity_finished_brackets,
        ) = capture_local_path_closure(&self.config, &self.logs, "finished")?;
        self.build_brackets
            .manifests
            .extend(cargo_identity_finished_brackets);
        let local_closure_finished =
            render_local_path_closure(&local_packages_finished);
        durable_write_new(
            &self.config.output.join(LOCAL_PATH_CLOSURE_FINISHED),
            &local_closure_finished,
            0o444,
        )?;
        let local_closure_initial =
            render_local_path_closure(&self.config.local_packages);
        let local_path_closure_stable = local_packages_finished
            == self.config.local_packages
            && fs::read(self.config.output.join(LOCAL_PATH_CLOSURE))?
                == local_closure_initial
            && hash_file(&self.logs.join("cargo-metadata-initial.stdout"))?
                == self.config.cargo_metadata_initial_sha256;

        let source_finished_entries = collect_source_entries(
            &self.config.repo,
            &self.config.source_paths,
        )?;
        let source_finished = render_source_manifest(&source_finished_entries);
        durable_write_new(
            &self.config.output.join(SOURCE_MANIFEST_FINISHED),
            &source_finished,
            0o444,
        )?;
        let source_manifest_stable = self.source_initial == source_finished;
        let snapshot_stable = verify_snapshot(
            &self.config.output.join(SOURCE_SNAPSHOT),
            &self.source_entries,
        )?;
        let payload_finished = describe_frozen(&self.payload.path)?;
        let campaign_finished = describe_frozen(&self.artifacts.campaign.path)?;
        let runner_finished = describe_frozen(&self.artifacts.runner.path)?;
        let wasm_finished = describe_frozen(&self.artifacts.wasm.path)?;
        let aot_finished = describe_frozen(&self.artifacts.aot.path)?;
        let payload_stable = frozen_matches(&self.payload, &payload_finished);
        let artifacts_stable =
            frozen_matches(&self.artifacts.campaign, &campaign_finished)
                && frozen_matches(&self.artifacts.runner, &runner_finished)
                && frozen_matches(&self.artifacts.wasm, &wasm_finished)
                && frozen_matches(&self.artifacts.aot, &aot_finished);
        let cargo_identity_finished =
            validate_cargo_tool_identity(&self.config)?;
        let cargo_identity_stable =
            cargo_identity_finished == self.config.cargo_identity;
        let cargo_identity_final =
            capture_cargo_identity_bracket(&self.config, "campaign", "final")?;
        self.build_brackets.manifests.push(cargo_identity_final);
        let bracket_stable =
            self.build_brackets.manifests.iter().all(|frozen| {
                describe_frozen(&frozen.path)
                    .is_ok_and(|finished| frozen_matches(frozen, &finished))
            });
        let source_mutation_report = self
            .source_mutation_watch
            .take()
            .ok_or("source mutation watch is absent at completion")?
            .finish()?;
        let transient_source_mutation = source_mutation_report.detected;
        let source_stable =
            source_manifest_stable && !transient_source_mutation;
        let inotify_watch_count_finished = self_inotify_watch_count()?;
        let inotify_stable = self.config.inotify_watch_count_initial == 0
            && inotify_watch_count_finished == 0;
        let build_environment_overrides_finished =
            forbidden_build_environment_names(
                wasm_direct_example_base::environment()
                    .map(|(name, _value)| name),
            );
        let build_environment_stable =
            build_environment_overrides_finished.is_empty();
        let external_cargo_configs_finished = present_external_cargo_configs(
            &self.config.external_cargo_config_candidates,
        )?;
        let external_cargo_configs_stable =
            external_cargo_configs_finished.is_empty();
        let adopted_cleanup_stable = match cleanup_adopted_children(
            self.config.kill_grace,
            self.config.poll,
        ) {
            Ok(()) => true,
            Err(error) => {
                SUPERVISOR_CLEANUP_FAILED.store(true, Ordering::SeqCst);
                self.events.line(&format!(
                    "adopted-child final cleanup failed: {}",
                    escape_provenance(&error.to_string())
                ))?;
                false
            }
        };
        let adopted_child_residue = adopted_direct_children()?.len();
        let supervisor_cleanup_stable = adopted_cleanup_stable
            && adopted_child_residue == 0
            && !SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst);
        let integrity_failures = usize::from(
            !(source_stable
                && snapshot_stable
                && local_path_closure_stable
                && payload_stable
                && artifacts_stable
                && bracket_stable
                && inotify_stable
                && build_environment_stable
                && external_cargo_configs_stable
                && cargo_identity_stable
                && supervisor_cleanup_stable),
        );
        failures = failures
            .checked_add(integrity_failures)
            .ok_or("failure count overflow")?;
        self.csv.finish()?;
        let csv_hash = hash_file(&self.config.output.join(RESULT_CSV))?;
        self.provenance
            .line(&format!("utc_finished={}", epoch_timestamp()))?;
        self.provenance.line(&format!("failed_cases={failures}"))?;
        self.provenance
            .line(&format!("integrity_failures={integrity_failures}"))?;
        self.provenance
            .line(&format!("source_stable={}", u8::from(source_stable)))?;
        self.provenance.line(&format!(
            "source_manifest_stable={}",
            u8::from(source_manifest_stable)
        ))?;
        self.provenance.line(&format!(
            "transient_source_mutation_detected={}",
            u8::from(transient_source_mutation)
        ))?;
        self.provenance.line(&format!(
            "source_mutation_event_count={}",
            source_mutation_report.events.len()
        ))?;
        for (index, event) in source_mutation_report.events.iter().enumerate() {
            self.provenance
                .line(&format!("source_mutation_event_{index}={event}"))?;
        }
        self.provenance
            .line(&format!("snapshot_stable={}", u8::from(snapshot_stable)))?;
        self.provenance.line(&format!(
            "local_path_closure_stable={}",
            u8::from(local_path_closure_stable)
        ))?;
        self.provenance.line(&format!(
            "local_path_closure_finished_sha256={}",
            sha256_hex(&local_closure_finished)
        ))?;
        self.provenance.line(&format!(
            "cargo_metadata_finished_sha256={cargo_metadata_finished_sha256}"
        ))?;
        self.provenance
            .line(&format!("payload_stable={}", u8::from(payload_stable)))?;
        self.provenance.line(&format!(
            "artifacts_stable={}",
            u8::from(artifacts_stable)
        ))?;
        self.provenance
            .line(&format!("bracket_stable={}", u8::from(bracket_stable)))?;
        self.provenance.line(&format!(
            "inotify_watch_count_finished={inotify_watch_count_finished}"
        ))?;
        self.provenance
            .line(&format!("inotify_stable={}", u8::from(inotify_stable)))?;
        self.provenance.line(&format!(
            "build_environment_stable={}",
            u8::from(build_environment_stable)
        ))?;
        self.provenance.line(&format!(
            "build_environment_override_count_finished={}",
            build_environment_overrides_finished.len()
        ))?;
        for (index, name) in
            build_environment_overrides_finished.iter().enumerate()
        {
            self.provenance.line(&format!(
                "build_environment_override_finished_{index}={}",
                escape_provenance(name)
            ))?;
        }
        self.provenance.line(&format!(
            "external_cargo_configs_stable={}",
            u8::from(external_cargo_configs_stable)
        ))?;
        self.provenance.line(&format!(
            "external_cargo_config_present_count_finished={}",
            external_cargo_configs_finished.len()
        ))?;
        for (index, path) in external_cargo_configs_finished.iter().enumerate()
        {
            self.provenance.line(&format!(
                "external_cargo_config_present_finished_{index}={}",
                escape_provenance(&path.to_string_lossy())
            ))?;
        }
        self.provenance.line(&format!(
            "cargo_identity_stable={}",
            u8::from(cargo_identity_stable)
        ))?;
        self.provenance.line(&format!(
            "cargo_identity_bracket_count_finished={}",
            self.build_brackets.manifests.len()
        ))?;
        self.provenance.line(&format!(
            "supervisor_cleanup_stable={}",
            u8::from(supervisor_cleanup_stable)
        ))?;
        self.provenance.line(&format!(
            "process_group_residue={}",
            usize::from(!supervisor_cleanup_stable)
        ))?;
        self.provenance
            .line(&format!("adopted_child_residue={adopted_child_residue}"))?;
        self.provenance.line(&format!(
            "source_manifest_finished_sha256={}",
            sha256_hex(&source_finished)
        ))?;
        self.provenance.line(&format!(
            "payload_sha256_finished={}",
            payload_finished.sha256
        ))?;
        self.provenance.line(&format!(
            "campaign_sha256_finished={}",
            campaign_finished.sha256
        ))?;
        self.provenance.line(&format!(
            "runner_sha256_finished={}",
            runner_finished.sha256
        ))?;
        self.provenance.line(&format!(
            "wasm_guest_sha256_finished={}",
            wasm_finished.sha256
        ))?;
        self.provenance.line(&format!(
            "wasm_aot_sha256_finished={}",
            aot_finished.sha256
        ))?;
        self.provenance
            .line(&format!("result_csv_sha256={csv_hash}"))?;
        self.provenance.line(&format!(
            "final_evidence_eligible={}",
            u8::from(
                failures == 0
                    && !transient_source_mutation
                    && bracket_stable
                    && inotify_stable
                    && build_environment_stable
                    && external_cargo_configs_stable
                    && cargo_identity_stable
                    && supervisor_cleanup_stable
                    && self.config.evidence_class.eligible()
            )
        ))?;
        self.events.line(&format!(
            "campaign complete failed_cases={failures} integrity_failures={integrity_failures}"
        ))?;
        Ok(failures)
    }

    fn run_positive(&self) -> AnyResult<CaseResult> {
        let name = "valid_capability";
        let region =
            self.create_region(name, self.config.region_bytes as u64)?;
        let producer_stdout = self.logs.join("valid.producer.stdout");
        let producer_stderr = self.logs.join("valid.producer.stderr");
        let guest_stdout = self.logs.join("valid.guest.stdout");
        let guest_stderr = self.logs.join("valid.guest.stderr");

        let mut producer_command = Command::new(&self.artifacts.runner.path);
        producer_command
            .arg("produce")
            .arg("--path")
            .arg(&region)
            .arg("--input")
            .arg(&self.payload.path)
            .arg("--size")
            .arg(self.config.region_bytes.to_string())
            .arg("--chunk-size")
            .arg(self.config.chunk_bytes.to_string())
            .arg("--ring-capacity")
            .arg(self.config.capacity.to_string())
            .arg("--pool-min-chunks")
            .arg(self.config.pool_min_chunks.to_string())
            .arg("--timeout-ms")
            .arg(self.config.peer_timeout_ms.to_string())
            .arg("--fold")
            .arg(self.config.fold.as_str());

        let mut guest_command = self.base_guest_consume_command(&region);
        let start = Instant::now();
        let outcome = run_positive_pair(
            &mut producer_command,
            &mut guest_command,
            &producer_stdout,
            &producer_stderr,
            &guest_stdout,
            &guest_stderr,
            self.config.case_timeout,
            self.config.kill_grace,
            self.config.poll,
            &self.config.cpu_set,
        )?;
        let seconds = start.elapsed().as_secs_f64();
        let combined_stdout = self.logs.join("valid.stdout");
        let combined_stderr = self.logs.join("valid.stderr");
        combine_endpoint_logs(
            &combined_stdout,
            &[("producer", &producer_stdout), ("guest", &guest_stdout)],
        )?;
        combine_endpoint_logs(
            &combined_stderr,
            &[("producer", &producer_stderr), ("guest", &guest_stderr)],
        )?;
        let (independent_bytes, independent_fold_value) =
            fold_file(&self.payload.path, self.config.fold)?;
        let producer_stdout_bytes = fs::read(&producer_stdout)?;
        let producer_stderr_bytes = fs::read(&producer_stderr)?;
        let guest_stdout_bytes = fs::read(&guest_stdout)?;
        let guest_stderr_bytes = fs::read(&guest_stderr)?;
        let terminal_evidence = PositiveTerminalEvidence {
            producer: scan_success_terminal_channels(
                &producer_stdout_bytes,
                &producer_stderr_bytes,
            ),
            consumer: scan_success_terminal_channels(
                &guest_stdout_bytes,
                &guest_stderr_bytes,
            ),
            producer_rejections: scan_rejection_channels(
                &producer_stdout_bytes,
                &producer_stderr_bytes,
            ),
            consumer_rejections: scan_rejection_channels(
                &guest_stdout_bytes,
                &guest_stderr_bytes,
            ),
            independent_bytes,
            independent_fold_value,
        };
        let terminal_pass =
            positive_terminal_oracle(&terminal_evidence, self.config.fold);
        remove_file_if_exists(&region)?;

        let passed = outcome.success() && terminal_pass;
        let (rc, termination, class) = if outcome.timed_out {
            (124, "timeout", "timeout")
        } else if outcome.saw_signal() {
            (outcome.compatible_rc(), "signal", "signal")
        } else if outcome.success() && !terminal_pass {
            (0, "exit", "terminal_oracle_mismatch")
        } else if passed {
            (0, "exit", "none")
        } else {
            (outcome.compatible_rc(), "exit", "unexpected_error")
        };
        CaseResult::new(
            name,
            "guest",
            "required",
            "Success",
            "",
            "",
            rc,
            termination,
            seconds,
            true,
            passed,
            class,
            passed,
            None,
            Some(&terminal_evidence),
            combined_stdout,
            combined_stderr,
        )
    }

    fn run_negative(
        &self,
        specification: &NegativeCase,
    ) -> AnyResult<CaseResult> {
        let region_len = match specification.backing {
            Backing::Full => self.config.region_bytes as u64,
            Backing::Truncated => self
                .config
                .region_bytes
                .checked_sub(1)
                .ok_or("truncated case requires a positive region")?
                as u64,
        };
        let region = self.create_region(specification.name, region_len)?;
        let stdout = self.logs.join(format!("{}.stdout", specification.name));
        let stderr = self.logs.join(format!("{}.stderr", specification.name));
        let mut command =
            self.base_host_diagnostic_command(&region, &specification.command);
        command.args(&specification.extra_args);
        let start = Instant::now();
        let outcome = run_one_command(
            &mut command,
            &stdout,
            &stderr,
            self.config.case_timeout,
            self.config.kill_grace,
            self.config.poll,
            &self.config.cpu_set,
        )?;
        let seconds = start.elapsed().as_secs_f64();
        remove_file_if_exists(&region)?;
        let stdout_bytes = fs::read(&stdout)?;
        let stderr_bytes = fs::read(&stderr)?;
        let terminal_evidence =
            scan_negative_terminal_evidence(&stdout_bytes, &stderr_bytes);
        let observed = terminal_evidence.terminal.as_ref();
        let terminal_pass = negative_terminal_oracle(
            &terminal_evidence,
            specification.expected_kind,
            specification.expected_reason,
            specification.expected_stage,
        );
        let ordinary_failure = outcome.ordinary_failure();
        let passed = ordinary_failure && terminal_pass;
        let (termination, class) = if outcome.timed_out {
            ("timeout", "timeout")
        } else if outcome.saw_signal() {
            ("signal", "signal")
        } else if outcome.success() {
            ("exit", "accepted_rejected_input")
        } else if terminal_pass {
            (
                "exit",
                observed.map_or("unexpected_error", |record| {
                    record.reason.as_str()
                }),
            )
        } else {
            ("exit", "terminal_oracle_mismatch")
        };
        CaseResult::new(
            specification.name,
            "host_diagnostic",
            "none",
            specification.expected_kind,
            specification.expected_reason,
            specification.expected_stage,
            outcome.compatible_rc(),
            termination,
            seconds,
            false,
            false,
            class,
            passed,
            observed,
            None,
            stdout,
            stderr,
        )
    }

    fn base_host_diagnostic_command(
        &self,
        region: &Path,
        epipe_command: &str,
    ) -> Command {
        let mut command = Command::new(&self.artifacts.runner.path);
        command
            .arg("host-diagnostic")
            .arg("--path")
            .arg(region)
            .arg("--size")
            .arg(self.config.region_bytes.to_string())
            .arg("--capability")
            .arg(self.config.capability.to_string())
            .arg("--max-wait-ms")
            .arg(self.config.peer_timeout_ms.to_string())
            .arg("--cmd")
            .arg(epipe_command);
        command
    }

    fn base_guest_consume_command(&self, region: &Path) -> Command {
        let mut command = Command::new(&self.artifacts.runner.path);
        command
            .arg("guest-consume")
            .arg("--path")
            .arg(region)
            .arg("--size")
            .arg(self.config.region_bytes.to_string())
            .arg("--chunk-size")
            .arg(self.config.chunk_bytes.to_string())
            .arg("--ring-capacity")
            .arg(self.config.capacity.to_string())
            .arg("--pool-min-chunks")
            .arg(self.config.pool_min_chunks.to_string())
            .arg("--timeout-ms")
            .arg(self.config.peer_timeout_ms.to_string())
            .arg("--fold")
            .arg(self.config.fold.as_str())
            .arg("--guest")
            .arg(&self.artifacts.wasm.path)
            .arg("--guest-aot")
            .arg(&self.artifacts.aot.path)
            .arg("--capability")
            .arg(self.config.capability.to_string());
        command
    }

    fn create_region(&self, case: &str, bytes: u64) -> AnyResult<PathBuf> {
        let path = self.config.work_dir.join(format!(
            "epipe-capability.{}.{}.raw",
            ::std::process::id(),
            sanitize_component(case)
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.set_len(bytes)?;
        file.sync_all()?;
        Ok(path)
    }
}

fn capture_local_path_closure(
    config: &Config,
    logs: &Path,
    phase: &str,
) -> AnyResult<(Vec<LocalPackage>, String, Vec<FrozenFile>)> {
    validate_current_build_environment()?;
    validate_absent_external_cargo_configs(
        &config.external_cargo_config_candidates,
    )?;
    let pre_identity = capture_cargo_identity_bracket(
        config,
        &format!("metadata-{phase}"),
        "pre",
    )?;
    let stdout = logs.join(format!("cargo-metadata-{phase}.stdout"));
    let stderr = logs.join(format!("cargo-metadata-{phase}.stderr"));
    let mut command = Command::new(&config.cargo);
    command
        .current_dir(&config.repo)
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC", &config.rustc)
        .arg("metadata")
        .arg("--locked")
        .arg("--offline")
        .arg("--format-version")
        .arg("1");
    inherit_descriptor_for_command(
        &mut command,
        config.rustc_executable.as_raw_fd(),
    );
    let outcome = run_one_command(
        &mut command,
        &stdout,
        &stderr,
        config.build_timeout,
        config.kill_grace,
        config.poll,
        &[],
    )?;
    validate_current_build_environment()?;
    validate_absent_external_cargo_configs(
        &config.external_cargo_config_candidates,
    )?;
    let post_identity = capture_cargo_identity_bracket(
        config,
        &format!("metadata-{phase}"),
        "post",
    )?;
    if !outcome.success() {
        return Err(format!(
            "cargo metadata ({phase}) failed: {}",
            outcome.describe()
        )
        .into());
    }
    let metadata = fs::read(&stdout)?;
    let closure = parse_local_path_closure(
        &config.repo,
        &metadata,
        &[&config.runner_package, &config.guest_package],
    )?;
    set_mode(&stdout, 0o444)?;
    set_mode(&stderr, 0o444)?;
    Ok((
        closure,
        sha256_hex(&metadata),
        vec![pre_identity, post_identity],
    ))
}

fn parse_local_path_closure(
    repo: &Path,
    metadata: &[u8],
    root_names: &[&String],
) -> AnyResult<Vec<LocalPackage>> {
    let document = JsonParser::parse(metadata).map_err(|error| {
        format!("cannot parse cargo metadata JSON: {error}")
    })?;
    let document = document.object()?;
    let package_values = document
        .get("packages")
        .ok_or("cargo metadata lacks a packages array")?
        .array()?;
    let mut packages = BTreeMap::new();
    for value in package_values {
        let object = value.object()?;
        let id = json_string(object.get("id"), "package.id")?;
        let name = json_string(object.get("name"), "package.name")?;
        let source = object
            .get("source")
            .ok_or("cargo metadata package lacks source")?;
        if !matches!(source, JsonValue::Null | JsonValue::String(_)) {
            return Err(
                "cargo metadata package.source is neither null nor a string"
                    .into(),
            );
        }
        let manifest_path = PathBuf::from(json_string(
            object.get("manifest_path"),
            "package.manifest_path",
        )?);
        let readme =
            json_optional_path(object.get("readme"), "package.readme")?;
        let license_file = json_optional_path(
            object.get("license_file"),
            "package.license_file",
        )?;
        let mut target_sources = Vec::new();
        let targets = object
            .get("targets")
            .ok_or("cargo metadata package.targets is not an array")?
            .array()?;
        for target in targets {
            let target = target.object()?;
            target_sources.push(PathBuf::from(json_string(
                target.get("src_path"),
                "package.targets[].src_path",
            )?));
        }
        let package = MetadataPackage {
            id: id.clone(),
            name,
            local: matches!(source, JsonValue::Null),
            manifest_path,
            readme,
            license_file,
            target_sources,
        };
        if packages.insert(id.clone(), package).is_some() {
            return Err(
                format!("duplicate cargo metadata package id {id:?}").into()
            );
        }
    }

    let resolve = document
        .get("resolve")
        .ok_or("cargo metadata lacks a resolve object")?
        .object()?;
    let node_values = resolve
        .get("nodes")
        .ok_or("cargo metadata resolve lacks nodes")?
        .array()?;
    let mut dependencies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for value in node_values {
        let object = value.object()?;
        let id = json_string(object.get("id"), "resolve.nodes[].id")?;
        let dep_values = object
            .get("deps")
            .ok_or("cargo metadata resolve node lacks deps")?
            .array()?;
        let mut deps = Vec::with_capacity(dep_values.len());
        for dependency in dep_values {
            let dependency = dependency.object()?;
            deps.push(json_string(
                dependency.get("pkg"),
                "resolve.nodes[].deps[].pkg",
            )?);
        }
        deps.sort();
        deps.dedup();
        if dependencies.insert(id.clone(), deps).is_some() {
            return Err(format!(
                "duplicate cargo metadata resolve node {id:?}"
            )
            .into());
        }
    }

    let mut roots = BTreeSet::new();
    for root_name in root_names {
        let candidates = packages
            .values()
            .filter(|package| {
                package.local && package.name == root_name.as_str()
            })
            .map(|package| package.id.clone())
            .collect::<Vec<_>>();
        if candidates.len() != 1 {
            return Err(format!(
                "build root {root_name:?} resolves to {} local packages; exactly one is required",
                candidates.len()
            )
            .into());
        }
        roots.insert(candidates[0].clone());
    }

    let mut reachable = BTreeSet::new();
    let mut pending = roots.into_iter().collect::<VecDeque<_>>();
    while let Some(id) = pending.pop_front() {
        if !reachable.insert(id.clone()) {
            continue;
        }
        let package = packages.get(&id).ok_or_else(|| {
            format!("resolved dependency id {id:?} has no package record")
        })?;
        let deps = dependencies.get(&id).ok_or_else(|| {
            format!(
                "resolved package {:?} ({:?}) has no dependency node",
                package.name, package.id
            )
        })?;
        for dependency in deps {
            if !packages.contains_key(dependency) {
                return Err(format!(
                    "dependency id {dependency:?} has no cargo metadata package"
                )
                .into());
            }
            if !reachable.contains(dependency) {
                pending.push_back(dependency.clone());
            }
        }
    }

    let mut closure = Vec::new();
    for id in reachable {
        let package = packages
            .get(&id)
            .ok_or("reachable cargo package disappeared")?;
        if !package.local {
            continue;
        }
        let manifest_raw = &package.manifest_path;
        if !manifest_raw.is_absolute() {
            return Err(format!(
                "local package {:?} has a non-absolute manifest path: {}",
                package.name,
                manifest_raw.display()
            )
            .into());
        }
        let manifest_raw_relative = manifest_raw.strip_prefix(repo).map_err(|_| {
            format!(
                "local package {:?} manifest is lexically outside the repository: {}",
                package.name,
                manifest_raw.display()
            )
        })?;
        reject_symlink_components(repo, manifest_raw_relative)?;
        let manifest = manifest_raw.canonicalize().map_err(|error| {
            format!(
                "cannot canonicalize local package {:?} manifest {}: {error}",
                package.name,
                manifest_raw.display()
            )
        })?;
        if !path_is_within(repo, &manifest) {
            return Err(format!(
                "local package {:?} manifest canonically escapes the repository: {}",
                package.name,
                manifest.display()
            )
            .into());
        }
        if manifest.file_name() != Some(OsStr::new("Cargo.toml")) {
            return Err(format!(
                "local package {:?} manifest is not Cargo.toml: {}",
                package.name,
                manifest.display()
            )
            .into());
        }
        let root = manifest.parent().ok_or_else(|| {
            format!(
                "local package manifest has no parent: {}",
                manifest.display()
            )
        })?;
        let manifest_relative = manifest
            .strip_prefix(repo)
            .map_err(|_| {
                "canonical local manifest lost repository containment"
            })?
            .to_owned();
        let root_relative = root
            .strip_prefix(repo)
            .map_err(|_| {
                "canonical local package root lost repository containment"
            })?
            .to_owned();
        let source_roots = collect_package_source_roots(repo, package)?;
        let support_paths = collect_package_support_paths(repo, root, package)?;
        closure.push(LocalPackage {
            id: package.id.clone(),
            name: package.name.clone(),
            manifest_relative,
            root_relative,
            source_roots,
            support_paths,
        });
    }
    closure.sort();
    if closure.is_empty() {
        return Err(
            "cargo metadata produced an empty local path closure".into()
        );
    }
    Ok(closure)
}

fn json_string(value: Option<&JsonValue>, field: &str) -> AnyResult<String> {
    value
        .ok_or_else(|| format!("cargo metadata field {field} is absent"))?
        .string()
        .map(str::to_owned)
        .map_err(|_| {
            format!("cargo metadata field {field} is not a string").into()
        })
}

fn collect_package_source_roots(
    repo: &Path,
    package: &MetadataPackage,
) -> AnyResult<Vec<PathBuf>> {
    let mut roots = BTreeSet::new();
    for target in &package.target_sources {
        let source = canonical_repository_regular_file(
            repo,
            target,
            &format!("{} target source", package.name),
        )?;
        if source.file_name() == Some(OsStr::new("build.rs")) {
            roots.insert(source);
        } else {
            let parent = source.parent().ok_or_else(|| {
                format!("target source has no parent: {}", source.display())
            })?;
            roots.insert(parent.to_owned());
        }
    }
    if roots.is_empty() {
        return Err(format!(
            "local package {:?} has no cargo metadata target sources",
            package.name
        )
        .into());
    }
    Ok(roots.into_iter().collect())
}

fn collect_package_support_paths(
    repo: &Path,
    package_root: &Path,
    package: &MetadataPackage,
) -> AnyResult<Vec<PathBuf>> {
    let mut paths = BTreeSet::new();
    for (label, path) in package
        .readme
        .iter()
        .map(|path| ("readme", path))
        .chain(
            package
                .license_file
                .iter()
                .map(|path| ("license_file", path)),
        )
        .chain(
            package
                .target_sources
                .iter()
                .map(|path| ("target source", path)),
        )
    {
        let candidate = if path.is_absolute() {
            path.clone()
        } else {
            package_root.join(path)
        };
        paths.insert(canonical_repository_regular_file(
            repo,
            &candidate,
            &format!("{} {label}", package.name),
        )?);
    }

    let mut directory = package_root;
    loop {
        for relative in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rust-toolchain",
            ".cargo/config.toml",
            ".cargo/config",
        ] {
            let candidate = directory.join(relative);
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(format!(
                        "package control input is a symlink: {}",
                        candidate.display()
                    )
                    .into());
                }
                Ok(metadata) if metadata.is_file() => {
                    paths.insert(canonical_repository_regular_file(
                        repo,
                        &candidate,
                        "package/workspace control input",
                    )?);
                }
                Ok(_) => {
                    return Err(format!(
                        "package control input is not a regular file: {}",
                        candidate.display()
                    )
                    .into());
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if directory == repo {
            break;
        }
        directory = directory.parent().ok_or_else(|| {
            format!(
                "package root escaped repository ancestry: {}",
                package_root.display()
            )
        })?;
        if !path_is_within(repo, directory) {
            return Err(format!(
                "package root escaped repository ancestry: {}",
                package_root.display()
            )
            .into());
        }
    }
    Ok(paths.into_iter().collect())
}

fn canonical_repository_regular_file(
    repo: &Path,
    candidate: &Path,
    label: &str,
) -> AnyResult<PathBuf> {
    if !candidate.is_absolute() {
        return Err(format!(
            "{label} is not absolute: {}",
            candidate.display()
        )
        .into());
    }
    let lexical = candidate.strip_prefix(repo).map_err(|_| {
        format!(
            "{label} is lexically outside the repository: {}",
            candidate.display()
        )
    })?;
    let mut current = repo.to_owned();
    for component in lexical.components() {
        match component {
            ::std::path::Component::CurDir => {}
            ::std::path::Component::Normal(name) => {
                current.push(name);
                let metadata =
                    fs::symlink_metadata(&current).map_err(|error| {
                        format!(
                            "cannot inspect {label} component {}: {error}",
                            current.display()
                        )
                    })?;
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "{label} must not traverse a symlink: {}",
                        current.display()
                    )
                    .into());
                }
            }
            ::std::path::Component::ParentDir => {
                if current == repo || !current.pop() {
                    return Err(format!(
                        "{label} escapes repository ancestry: {}",
                        candidate.display()
                    )
                    .into());
                }
            }
            _ => {
                return Err(format!(
                    "{label} has an invalid component: {}",
                    candidate.display()
                )
                .into());
            }
        }
    }
    let canonical = candidate.canonicalize().map_err(|error| {
        format!(
            "cannot canonicalize {label} {}: {error}",
            candidate.display()
        )
    })?;
    if !path_is_within(repo, &canonical) || !canonical.is_file() {
        return Err(format!(
            "{label} is not a repository-contained regular file: {}",
            canonical.display()
        )
        .into());
    }
    canonical
        .strip_prefix(repo)
        .map(Path::to_owned)
        .map_err(|_| format!("{label} lost repository containment").into())
}

fn json_optional_path(
    value: Option<&JsonValue>,
    field: &str,
) -> AnyResult<Option<PathBuf>> {
    match value {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(value)) => Ok(Some(PathBuf::from(value))),
        Some(_) => Err(format!(
            "cargo metadata field {field} is not null or a string"
        )
        .into()),
    }
}

fn render_local_path_closure(packages: &[LocalPackage]) -> Vec<u8> {
    let mut output = Dump(String::from(
        "package_id,package_name,manifest_relative,package_root_relative,source_roots,support_paths\n",
    ));
    for package in packages {
        let source_roots = package
            .source_roots
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join(";");
        let support_paths = package
            .support_paths
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join(";");
        output.line(format_args!(
            "{},{},{},{},{},{}",
            csv_quote(&package.id),
            csv_quote(&package.name),
            csv_quote(&package.manifest_relative.to_string_lossy()),
            csv_quote(&package.root_relative.to_string_lossy()),
            csv_quote(&source_roots),
            csv_quote(&support_paths),
        ));
    }
    output.into_bytes()
}

fn append_initial_provenance(
    output: &mut DurableAppend,
    config: &Config,
    source_manifest: &[u8],
    build_brackets: &BuildBrackets,
    artifacts: &FrozenArtifacts,
    payload: &FrozenFile,
    source_watch_directory_count: usize,
) -> AnyResult<()> {
    output.line(&format!("repo={}", config.repo.display()))?;
    output.line(&format!("output={}", config.output.display()))?;
    output.line(&format!("work_dir={}", config.work_dir.display()))?;
    output.line(&format!("target_dir={}", config.target_dir.display()))?;
    output.line(&format!("build_requested={}", u8::from(config.build)))?;
    output.line(&format!("runner_package={}", config.runner_package))?;
    output.line(&format!("guest_package={}", config.guest_package))?;
    output.line(&format!(
        "required_guest_manifest={REQUIRED_GUEST_MANIFEST}"
    ))?;
    output.line(&format!("required_guest_source={REQUIRED_GUEST_SOURCE}"))?;
    output.line("legacy_guest_sources=0")?;
    output.line(&format!(
        "evidence_class={}",
        config.evidence_class.as_str()
    ))?;
    output.line("final_evidence_eligible_before_completion=0")?;
    output.line(&format!(
        "git_revision={}",
        command_text(
            "git",
            &["-C", path_text(&config.repo), "rev-parse", "HEAD"]
        )
    ))?;
    output.line(&format!(
        "git_status_porcelain={}",
        escape_provenance(&command_text(
            "git",
            &[
                "-C",
                path_text(&config.repo),
                "status",
                "--porcelain",
                "--untracked-files=normal"
            ]
        ))
    ))?;
    output.line(&format!(
        "rustc={}",
        escape_provenance(&config.cargo_identity.rustc_backend_version)
    ))?;
    output.line(&format!(
        "cargo={}",
        escape_provenance(&config.cargo_identity.backend_version)
    ))?;
    output.line(&format!(
        "cargo_invocation_path={}",
        config.cargo_identity.invocation.path.display()
    ))?;
    output.line(&format!(
        "cargo_invocation_canonical={}",
        config.cargo_identity.invocation.canonical.display()
    ))?;
    output.line(&format!(
        "cargo_invocation_sha256={}",
        config.cargo_identity.invocation.sha256
    ))?;
    output.line(&format!(
        "cargo_backend_path={}",
        config.cargo_identity.backend.path.display()
    ))?;
    output.line(&format!(
        "cargo_backend_canonical={}",
        config.cargo_identity.backend.canonical.display()
    ))?;
    output.line(&format!(
        "cargo_backend_device={}",
        config.cargo_identity.backend.device
    ))?;
    output.line(&format!(
        "cargo_backend_inode={}",
        config.cargo_identity.backend.inode
    ))?;
    output.line(&format!(
        "cargo_backend_sha256={}",
        config.cargo_identity.backend.sha256
    ))?;
    output.line(&format!(
        "rustc_invocation_path={}",
        config.cargo_identity.rustc_invocation.path.display()
    ))?;
    output.line(&format!(
        "rustc_invocation_canonical={}",
        config.cargo_identity.rustc_invocation.canonical.display()
    ))?;
    output.line(&format!(
        "rustc_invocation_sha256={}",
        config.cargo_identity.rustc_invocation.sha256
    ))?;
    output.line(&format!(
        "rustc_backend_path={}",
        config.cargo_identity.rustc_backend.path.display()
    ))?;
    output.line(&format!(
        "rustc_backend_canonical={}",
        config.cargo_identity.rustc_backend.canonical.display()
    ))?;
    output.line(&format!(
        "rustc_backend_device={}",
        config.cargo_identity.rustc_backend.device
    ))?;
    output.line(&format!(
        "rustc_backend_inode={}",
        config.cargo_identity.rustc_backend.inode
    ))?;
    output.line(&format!(
        "rustc_backend_sha256={}",
        config.cargo_identity.rustc_backend.sha256
    ))?;
    output.line(&format!(
        "cargo_invocation_version={}",
        escape_provenance(&config.cargo_identity.invocation_version)
    ))?;
    output.line(&format!(
        "cargo_backend_version={}",
        escape_provenance(&config.cargo_identity.backend_version)
    ))?;
    output.line(&format!(
        "rustc_invocation_version={}",
        escape_provenance(&config.cargo_identity.rustc_invocation_version)
    ))?;
    output.line(&format!(
        "rustc_backend_version={}",
        escape_provenance(&config.cargo_identity.rustc_backend_version)
    ))?;
    output.line("cargo_identity_policy=final default Cargo and rustc resolution ignores PATH; absolute proxies and canonical regular backend paths, devices, inodes, modes, byte lengths, SHA-256 digests, and -vV outputs are exact-gated before and after every metadata/build command and at completion; Cargo executes the initially opened backend inode through /proc/self/fd and receives an inheritable pinned-rustc descriptor as explicit RUSTC")?;
    output.line(&format!(
        "os_release={}",
        escape_provenance(&read_optional("/etc/os-release"))
    ))?;
    output.line(&format!(
        "kernel={}",
        escape_provenance(&read_optional("/proc/version"))
    ))?;
    output.line(&format!(
        "source_manifest={}",
        config.output.join(SOURCE_MANIFEST).display()
    ))?;
    output.line(&format!(
        "source_manifest_sha256={}",
        sha256_hex(source_manifest)
    ))?;
    output.line(&format!(
        "source_snapshot={}",
        config.output.join(SOURCE_SNAPSHOT).display()
    ))?;
    output.line(&format!(
        "cargo_metadata_initial={}",
        config
            .output
            .join(LOG_DIRECTORY)
            .join("cargo-metadata-initial.stdout")
            .display()
    ))?;
    output.line(&format!(
        "cargo_metadata_initial_sha256={}",
        config.cargo_metadata_initial_sha256
    ))?;
    output.line(&format!(
        "local_path_closure={}",
        config.output.join(LOCAL_PATH_CLOSURE).display()
    ))?;
    output.line(&format!(
        "local_path_closure_sha256={}",
        hash_file(&config.output.join(LOCAL_PATH_CLOSURE))?
    ))?;
    output.line(&format!(
        "local_path_closure_packages={}",
        config.local_packages.len()
    ))?;
    output.line("cargo_network_policy=metadata and builds use --locked --offline with CARGO_NET_OFFLINE=true")?;
    output.line("build_environment_override_policy=preflight, immediately before and after every Cargo metadata/build command, and completion audits reject inherited rustup selection, Rust/Cargo profile, target, output/build-directory, rustflags, compiler/wrapper, linker, incremental, dep-info-base, and target-qualified native tool/flag overrides")?;
    output.line("build_environment_audit_initial=pass")?;
    output.line("build_environment_override_count=0")?;
    output.line("repository_cargo_config_policy=repository .cargo is source-snapshotted; inherited CARGO_HOME is rejected; config/config.toml in every repository ancestor and HOME/.cargo must remain absent before and after metadata/build commands and at completion")?;
    output.line(&format!(
        "external_cargo_config_candidate_count={}",
        config.external_cargo_config_candidates.len()
    ))?;
    output.line("external_cargo_config_audit_initial=pass")?;
    output.line("external_cargo_config_present_count=0")?;
    for (index, candidate) in
        config.external_cargo_config_candidates.iter().enumerate()
    {
        output.line(&format!(
            "external_cargo_config_candidate_{index}={}",
            escape_provenance(&candidate.to_string_lossy())
        ))?;
    }
    output.line("metadata_parser=campaign-owned handwritten JSON parser; no serialization dependency")?;
    output.line("driver_direct_dependencies=dynstat,libc")?;
    output.line("local_path_closure_policy=all dependency edges reachable from runner and wasm guest build roots in cargo metadata --locked --offline; owned packages capture Cargo target source/module trees plus Cargo.toml/build.rs/declared and ancestor controls; vendored 3rd package trees retain non-Rust build inputs")?;
    output.line("owned_script_sources=0")?;
    output.line("dep_info_policy=every post-build Cargo/rustc .d file is hashed; every repository-contained dependency must exist unchanged in the initial snapshot")?;
    output.line("mutation_detection=exact live-vs-snapshot manifests immediately before and after each fresh Cargo build plus an inotify parent-directory watch spanning build and campaign completion")?;
    output.line("process_supervisor=Linux child-subreaper; isolated process groups; TERM grace then KILL; waitpid group reap; repeated /proc PPid=self census protects registered peer leaders while TERM/KILL/reaping adopted descendants that escape with setsid/setpgid; process-group and adopted non-zombie+zombie absence gates")?;
    output.line("child_subreaper=1")?;
    output.line("positive_terminal_oracle=exactly one well-formed success record and zero rejection markers in the stdout+stderr union of each endpoint; cross-endpoint run tag, byte count, fold, and fold value agreement")?;
    output.line(&format!(
        "inotify_watch_count_initial={}",
        config.inotify_watch_count_initial
    ))?;
    output.line(&format!(
        "source_mutation_watch_directory_count={source_watch_directory_count}"
    ))?;
    output.line(&format!(
        "build_bracket_manifest_count={}",
        build_brackets.manifests.len()
    ))?;
    for (index, manifest) in build_brackets.manifests.iter().enumerate() {
        output.line(&format!(
            "build_bracket_manifest_{index}={}",
            manifest.path.display()
        ))?;
        output.line(&format!(
            "build_bracket_manifest_{index}_bytes={}",
            manifest.bytes
        ))?;
        output.line(&format!(
            "build_bracket_manifest_{index}_mode={:04o}",
            manifest.mode
        ))?;
        output.line(&format!(
            "build_bracket_manifest_{index}_sha256={}",
            manifest.sha256
        ))?;
    }
    output.line("bracket_stable_at_freeze=1")?;
    output.line(&format!(
        "embedded_self_source_sha256={}",
        config.embedded_self_source_sha256
    ))?;
    output.line(&format!("campaign={}", artifacts.campaign.path.display()))?;
    output.line(&format!("campaign_bytes={}", artifacts.campaign.bytes))?;
    output.line(&format!("campaign_mode={:04o}", artifacts.campaign.mode))?;
    output.line(&format!("campaign_sha256={}", artifacts.campaign.sha256))?;
    output.line(&format!("runner={}", artifacts.runner.path.display()))?;
    output.line(&format!("runner_bytes={}", artifacts.runner.bytes))?;
    output.line(&format!("runner_mode={:04o}", artifacts.runner.mode))?;
    output.line(&format!("runner_sha256={}", artifacts.runner.sha256))?;
    output.line(&format!("wasm_guest={}", artifacts.wasm.path.display()))?;
    output.line(&format!("wasm_guest_bytes={}", artifacts.wasm.bytes))?;
    output.line(&format!("wasm_guest_mode={:04o}", artifacts.wasm.mode))?;
    output.line(&format!("wasm_guest_sha256={}", artifacts.wasm.sha256))?;
    output.line(&format!("wasm_aot={}", artifacts.aot.path.display()))?;
    output.line(&format!("wasm_aot_bytes={}", artifacts.aot.bytes))?;
    output.line(&format!("wasm_aot_mode={:04o}", artifacts.aot.mode))?;
    output.line(&format!("wasm_aot_sha256={}", artifacts.aot.sha256))?;
    output.line(&format!(
        "wasm_aot_compile_seconds={:.9}",
        artifacts.aot_compile_seconds
    ))?;
    output.line(&format!("payload={}", payload.path.display()))?;
    output.line(&format!("payload_bytes={}", payload.bytes))?;
    output.line(&format!("payload_mode={:04o}", payload.mode))?;
    output.line(&format!("payload_sha256={}", payload.sha256))?;
    output.line(
        "payload_generator=SplitMix64 little-endian stream; file mode 0444",
    )?;
    output.line(&format!("payload_seed={}", config.payload_seed))?;
    output.line(&format!("stream_bytes={}", config.stream_bytes))?;
    output.line(&format!(
        "region_requested_bytes={}",
        config.region_requested
    ))?;
    output.line(&format!("host_page_bytes={}", config.host_page_bytes))?;
    output.line(&format!("normalized_region_bytes={}", config.region_bytes))?;
    output.line(&format!("chunk_bytes={}", config.chunk_bytes))?;
    output.line(&format!("capacity={}", config.capacity))?;
    output.line(&format!("pool_min_chunks={}", config.pool_min_chunks))?;
    output.line(&format!("capability={}", config.capability))?;
    output
        .line(&format!("unknown_capability={}", config.unknown_capability))?;
    output.line(&format!("fold={}", config.fold.as_str()))?;
    output.line(&format!(
        "single_timeout_ceiling_ms={MAX_SINGLE_TIMEOUT_MS}"
    ))?;
    output.line(&format!(
        "cleanup_interval_ceiling_ms={MAX_CLEANUP_INTERVAL_MS}"
    ))?;
    output.line(&format!("progress_interval_ms={MAX_PROGRESS_INTERVAL_MS}"))?;
    output.line("timeout_progress_policy=case, peer, and build/AOT waits are each at most 1740 seconds; worst-error positive pair budget includes five sequential TERM/KILL/Drop grace phases; single-group build budget includes three; adopted-child TERM/KILL/reap shares each group's existing SIGKILL deadline and adds no grace phase; the final residue audit has its own at-most-60-second grace; every supervised or final cleanup interval remains below 1800 seconds")?;
    output.line(&format!(
        "case_timeout_ms={}",
        config.case_timeout.as_millis()
    ))?;
    output.line(&format!("peer_timeout_ms={}", config.peer_timeout_ms))?;
    output.line(&format!("kill_grace_ms={}", config.kill_grace.as_millis()))?;
    output.line(&format!("poll_ms={}", config.poll.as_millis()))?;
    output.line(&format!(
        "build_timeout_ms={}",
        config.build_timeout.as_millis()
    ))?;
    output.line(&format!("cpu_set={}", format_cpu_set(&config.cpu_set)))?;
    output.line("positive_execution_origin=guest")?;
    output.line("positive_guest_entry=epipe/consume")?;
    output.line("positive_aot_dependency=required")?;
    output.line("negative_execution_origin=host_diagnostic")?;
    output.line("negative_aot_dependency=none")?;
    output.line("negative_interpreter=runner-owned capability-restricted empty interpreter with regionsrc+noop only")?;
    output.line("negative_oracle=no producer; no payload completion; ordinary non-signal exit; zero success markers in stdout+stderr; zero rejection markers in stdout; exactly one canonical expected ErrorKind+reason+stage rejection immediately before the terminal Error line in stderr")?;
    Ok(())
}

struct BracketCapture {
    live: Vec<u8>,
    snapshot: Vec<u8>,
    files: Vec<FrozenFile>,
}

struct DepInfoInput {
    kind: &'static str,
    bytes: u64,
    sha256: String,
}

fn run_builds(
    config: &Config,
    logs: &Path,
    source_initial: &[u8],
    source_entries: &[SourceEntry],
) -> AnyResult<BuildBrackets> {
    let mut manifests = Vec::new();
    let mut guest = Command::new(&config.cargo);
    guest
        .current_dir(&config.repo)
        .env("CARGO_TARGET_DIR", &config.target_dir)
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC", &config.rustc)
        .arg("build")
        .arg("--locked")
        .arg("--offline")
        .arg("-p")
        .arg(&config.guest_package)
        .arg("--target")
        .arg("wasm32-unknown-unknown")
        .arg("--profile")
        .arg("production")
        .arg("--no-default-features");
    inherit_descriptor_for_command(
        &mut guest,
        config.rustc_executable.as_raw_fd(),
    );
    manifests.extend(run_bracketed_build(
        config,
        logs,
        "guest",
        &mut guest,
        source_initial,
        source_entries,
    )?);

    let mut runner = Command::new(&config.cargo);
    runner
        .current_dir(&config.repo)
        .env("CARGO_TARGET_DIR", &config.target_dir)
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTC", &config.rustc)
        .arg("build")
        .arg("--locked")
        .arg("--offline")
        .arg("-p")
        .arg(&config.runner_package)
        .arg("--profile")
        .arg("production");
    inherit_descriptor_for_command(
        &mut runner,
        config.rustc_executable.as_raw_fd(),
    );
    manifests.extend(run_bracketed_build(
        config,
        logs,
        "runner",
        &mut runner,
        source_initial,
        source_entries,
    )?);
    Ok(BuildBrackets { manifests })
}

fn run_bracketed_build(
    config: &Config,
    logs: &Path,
    label: &str,
    command: &mut Command,
    source_initial: &[u8],
    source_entries: &[SourceEntry],
) -> AnyResult<Vec<FrozenFile>> {
    validate_current_build_environment()?;
    validate_absent_external_cargo_configs(
        &config.external_cargo_config_candidates,
    )?;
    let cargo_pre = capture_cargo_identity_bracket(
        config,
        &format!("build-{label}"),
        "pre",
    )?;
    let pre = capture_build_bracket(config, label, "pre")?;
    validate_pre_build_bracket(
        label,
        source_initial,
        &pre.live,
        &pre.snapshot,
    )?;
    let outcome = run_one_command(
        command,
        &logs.join(format!("build-{label}.stdout")),
        &logs.join(format!("build-{label}.stderr")),
        config.build_timeout,
        config.kill_grace,
        config.poll,
        &[],
    )?;
    validate_current_build_environment()?;
    validate_absent_external_cargo_configs(
        &config.external_cargo_config_candidates,
    )?;
    let cargo_post = capture_cargo_identity_bracket(
        config,
        &format!("build-{label}"),
        "post",
    )?;
    let post = capture_build_bracket(config, label, "post")?;
    validate_post_build_bracket(
        label,
        source_initial,
        &pre.live,
        &pre.snapshot,
        &post.live,
        &post.snapshot,
    )?;
    if !outcome.success() {
        return Err(
            format!("{label} build failed: {}", outcome.describe()).into()
        );
    }
    let dep_info = capture_dep_info_manifest(
        config,
        label,
        &config.target_dir,
        source_entries,
    )?;
    let mut files = vec![cargo_pre];
    files.extend(pre.files);
    files.extend(post.files);
    files.push(cargo_post);
    files.push(dep_info);
    Ok(files)
}

fn capture_build_bracket(
    config: &Config,
    label: &str,
    point: &str,
) -> AnyResult<BracketCapture> {
    let live = render_source_manifest(&collect_source_entries(
        &config.repo,
        &config.source_paths,
    )?);
    let snapshot = render_source_manifest(&collect_snapshot_entries(
        &config.output.join(SOURCE_SNAPSHOT),
    )?);
    let live_path = config.output.join(format!(
        "epipe_capability_campaign.build-{label}.{point}.live.sha256"
    ));
    let snapshot_path = config.output.join(format!(
        "epipe_capability_campaign.build-{label}.{point}.snapshot.sha256"
    ));
    durable_write_new(&live_path, &live, 0o444)?;
    durable_write_new(&snapshot_path, &snapshot, 0o444)?;
    Ok(BracketCapture {
        live,
        snapshot,
        files: vec![
            describe_frozen(&live_path)?,
            describe_frozen(&snapshot_path)?,
        ],
    })
}

fn validate_pre_build_bracket(
    label: &str,
    initial: &[u8],
    live: &[u8],
    snapshot: &[u8],
) -> AnyResult<()> {
    if live != initial {
        return Err(format!(
            "{label} pre-build live source differs from the frozen initial manifest"
        )
        .into());
    }
    if snapshot != initial {
        return Err(format!(
            "{label} pre-build snapshot differs from the frozen initial manifest"
        )
        .into());
    }
    Ok(())
}

fn validate_post_build_bracket(
    label: &str,
    initial: &[u8],
    pre_live: &[u8],
    pre_snapshot: &[u8],
    post_live: &[u8],
    post_snapshot: &[u8],
) -> AnyResult<()> {
    validate_pre_build_bracket(label, initial, pre_live, pre_snapshot)?;
    if post_live != initial || post_live != pre_live {
        return Err(format!(
            "{label} post-build live source differs from its pre-build/frozen manifest"
        )
        .into());
    }
    if post_snapshot != initial || post_snapshot != pre_snapshot {
        return Err(format!(
            "{label} post-build snapshot differs from its pre-build/frozen manifest"
        )
        .into());
    }
    Ok(())
}

fn capture_dep_info_manifest(
    config: &Config,
    label: &str,
    dep_info_root: &Path,
    source_entries: &[SourceEntry],
) -> AnyResult<FrozenFile> {
    let mut depfiles = Vec::new();
    collect_dep_info_files(dep_info_root, dep_info_root, &mut depfiles)?;
    depfiles.sort();
    if depfiles.is_empty() {
        return Err(format!(
            "{label} build produced no Cargo/rustc dep-info under {}",
            dep_info_root.display()
        )
        .into());
    }

    let initial = source_entries
        .iter()
        .map(|entry| (entry.relative.clone(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut repository_inputs: BTreeMap<PathBuf, DepInfoInput> =
        BTreeMap::new();
    let mut depfile_records = Vec::with_capacity(depfiles.len());
    for depfile_relative in depfiles {
        let depfile = dep_info_root.join(&depfile_relative);
        let bytes = fs::read(&depfile)?;
        depfile_records.push((
            depfile_relative,
            bytes.len() as u64,
            sha256_hex(&bytes),
        ));
        for token in parse_dep_info_inputs(&bytes)? {
            let candidate = if token.is_absolute() {
                token
            } else {
                config.repo.join(token)
            };
            let canonical = candidate.canonicalize().map_err(|error| {
                format!(
                    "{label} dep-info input cannot be canonicalized: {}: {error}",
                    candidate.display()
                )
            })?;
            if path_is_within(&config.target_dir, &canonical) {
                continue;
            }
            if !path_is_within(&config.repo, &canonical) {
                continue;
            }
            let relative = canonical
                .strip_prefix(&config.repo)
                .map_err(|_| "dep-info input lost repository containment")?
                .to_owned();
            reject_symlink_components(&config.repo, &relative)?;
            let metadata = fs::metadata(&canonical)?;
            let record = if metadata.is_file() {
                let entry = initial.get(&relative).ok_or_else(|| {
                    format!(
                        "{label} dep-info exposed repository input absent from the initial snapshot: {}",
                        relative.display()
                    )
                })?;
                let current_sha256 = hash_file(&canonical)?;
                if metadata.len() != entry.bytes
                    || current_sha256 != entry.sha256
                {
                    return Err(format!(
                        "{label} dep-info input changed after the initial snapshot: {}",
                        relative.display()
                    )
                    .into());
                }
                DepInfoInput {
                    kind: "source",
                    bytes: metadata.len(),
                    sha256: current_sha256,
                }
            } else if metadata.is_dir() {
                dep_info_directory_input(
                    config,
                    label,
                    &canonical,
                    &relative,
                    source_entries,
                )?
            } else {
                return Err(format!(
                    "{label} dep-info repository input is neither a regular file nor directory: {}",
                    relative.display()
                )
                .into());
            };
            repository_inputs.insert(relative, record);
        }
    }
    if repository_inputs.is_empty() {
        return Err(format!(
            "{label} dep-info contains no repository source input"
        )
        .into());
    }

    let mut output = Dump(String::new());
    output.line(format_args!(
        "policy=post-build-rustc-dep-info-cross-check-v1"
    ));
    output.line(format_args!("build_label={label}"));
    output.line(format_args!("depfiles={}", depfile_records.len()));
    output.line(format_args!(
        "repository_inputs={}",
        repository_inputs.len()
    ));
    output.text("record\tsha256\tbytes\tpath\n");
    for (relative, bytes, sha256) in depfile_records {
        output.line(format_args!(
            "depfile\t{sha256}\t{bytes}\t{}",
            relative.display()
        ));
    }
    for (relative, entry) in repository_inputs {
        output.line(format_args!(
            "{}\t{}\t{}\t{}",
            entry.kind,
            entry.sha256,
            entry.bytes,
            relative.display()
        ));
    }
    let path = config.output.join(format!(
        "epipe_capability_campaign.build-{label}.dep-info.sha256"
    ));
    durable_write_new(&path, &output.into_bytes(), 0o444)?;
    describe_frozen(&path)
}

fn dep_info_directory_input(
    config: &Config,
    label: &str,
    canonical: &Path,
    relative: &Path,
    source_entries: &[SourceEntry],
) -> AnyResult<DepInfoInput> {
    let current = collect_exact_directory_entries(canonical, relative)?;
    let expected = source_entries
        .iter()
        .filter(|entry| entry.relative.starts_with(relative))
        .cloned()
        .collect::<Vec<_>>();
    let snapshot_directory = config.output.join(SOURCE_SNAPSHOT).join(relative);
    if !snapshot_directory.is_dir() {
        return Err(format!(
            "{label} dep-info directory is absent from the initial snapshot: {}",
            relative.display()
        )
        .into());
    }
    let snapshot =
        collect_exact_directory_entries(&snapshot_directory, relative)?;
    let expected_manifest = render_source_manifest(&expected);
    if render_source_manifest(&current) != expected_manifest
        || render_source_manifest(&snapshot) != expected_manifest
    {
        return Err(format!(
            "{label} dep-info directory is not represented exactly and unchanged in the initial snapshot: {}",
            relative.display()
        )
        .into());
    }
    let bytes = expected.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.bytes)
            .ok_or("dep-info directory byte count overflow")
    })?;
    Ok(DepInfoInput {
        kind: "source-directory",
        bytes,
        sha256: sha256_hex(&expected_manifest),
    })
}

fn collect_exact_directory_entries(
    directory: &Path,
    relative: &Path,
) -> AnyResult<Vec<SourceEntry>> {
    let mut entries = collect_snapshot_entries(directory)?;
    for entry in &mut entries {
        entry.relative = relative.join(&entry.relative);
    }
    Ok(entries)
}

fn collect_dep_info_files(
    root: &Path,
    directory: &Path,
    output: &mut Vec<PathBuf>,
) -> AnyResult<()> {
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "dep-info traversal encountered a non-directory root: {}",
            directory.display()
        )
        .into());
    }
    let mut children =
        fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let path = child.path();
        let file_type = child.file_type()?;
        if file_type.is_symlink() {
            return Err(format!(
                "dep-info traversal refuses symlink {}",
                path.display()
            )
            .into());
        }
        if file_type.is_dir() {
            collect_dep_info_files(root, &path, output)?;
        } else if file_type.is_file()
            && path.extension() == Some(OsStr::new("d"))
        {
            output.push(
                path.strip_prefix(root)
                    .map_err(|_| "dep-info path lost root containment")?
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn parse_dep_info_inputs(bytes: &[u8]) -> AnyResult<Vec<PathBuf>> {
    let text = ::std::str::from_utf8(bytes)
        .map_err(|_| "Cargo/rustc dep-info is not UTF-8")?;
    let logical = text.replace("\\\r\n", "").replace("\\\n", "");
    let mut inputs = BTreeSet::new();
    for line in logical.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some((_, dependencies)) = line.split_once(':') else {
            if line.trim().is_empty() {
                continue;
            }
            return Err(format!(
                "malformed Cargo/rustc dep-info line: {line:?}"
            )
            .into());
        };
        for token in split_makefile_tokens(dependencies)? {
            inputs.insert(PathBuf::from(token));
        }
    }
    Ok(inputs.into_iter().collect())
}

fn split_makefile_tokens(text: &str) -> AnyResult<Vec<String>> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            token.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character.is_whitespace() {
            if !token.is_empty() {
                tokens.push(mem::take(&mut token));
            }
        } else {
            token.push(character);
        }
    }
    if escaped {
        return Err("unterminated escape in Cargo/rustc dep-info".into());
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    Ok(tokens)
}

fn verify_runner_surface(
    config: &Config,
    logs: &Path,
    runner: &Path,
) -> AnyResult<()> {
    let stdout = logs.join("runner-help.stdout");
    let stderr = logs.join("runner-help.stderr");
    let mut command = Command::new(runner);
    command.arg("--help");
    let outcome = run_one_command(
        &mut command,
        &stdout,
        &stderr,
        config.case_timeout,
        config.kill_grace,
        config.poll,
        &[],
    )?;
    if !outcome.success() {
        return Err(format!(
            "frozen runner --help failed: {}",
            outcome.describe()
        )
        .into());
    }
    let mut help = fs::read(&stdout)?;
    help.extend(fs::read(&stderr)?);
    for required in [
        b"guest-consume".as_slice(),
        b"host-diagnostic".as_slice(),
        b"compile-guest".as_slice(),
    ] {
        if !contains_bytes(&help, required) {
            return Err(format!(
                "frozen runner lacks required command {:?}",
                String::from_utf8_lossy(required)
            )
            .into());
        }
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Backing {
    Full,
    Truncated,
}

#[derive(Clone, Debug)]
struct NegativeCase {
    name: &'static str,
    expected_kind: &'static str,
    expected_reason: &'static str,
    expected_stage: &'static str,
    command: String,
    extra_args: Vec<String>,
    backing: Backing,
}

fn negative_cases(config: &Config) -> AnyResult<Vec<NegativeCase>> {
    let common = format!(
        "offset=0 size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
        config.region_bytes,
        config.chunk_bytes,
        config.capacity,
        config.pool_min_chunks,
        config.peer_timeout_ms,
        config.fold.as_str()
    );
    let excess_extent = config
        .region_bytes
        .checked_add(1)
        .ok_or("region extent mutation overflow")?;
    let mut cases = vec![
        NegativeCase::plain(
            "unknown_capability",
            "NotFound",
            "capability_not_found",
            "capability_lookup",
            format!(
                "regionsrc capability={} {common}",
                config.unknown_capability
            ),
        ),
        NegativeCase::plain(
            "extent_exceeded",
            "InvalidInput",
            "extent_exceeds_grant",
            "capability_window",
            format!(
                "regionsrc capability={} offset=0 size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
                config.capability,
                excess_extent,
                config.chunk_bytes,
                config.capacity,
                config.pool_min_chunks,
                config.peer_timeout_ms,
                config.fold.as_str()
            ),
        ),
        NegativeCase::plain(
            "raw_filesrc_denied",
            "NotFound",
            "builder_not_installed",
            "graph_builder",
            "filesrc path=ambient-host-path ! noop".to_owned(),
        ),
        NegativeCase::plain(
            "unknown_element",
            "NotFound",
            "builder_not_installed",
            "graph_builder",
            "v24-unknown-element ! noop".to_owned(),
        ),
        NegativeCase::plain(
            "malformed_command",
            "InvalidInput",
            "malformed_command",
            "command_parser",
            format!(
                "regionsrc capability={} offset='unterminated",
                config.capability
            ),
        ),
        NegativeCase::plain(
            "reference_syntax",
            "InvalidInput",
            "reference_unsupported",
            "graph_builder",
            "noop.".to_owned(),
        ),
        NegativeCase::plain(
            "zero_size",
            "InvalidInput",
            "zero_extent",
            "capability_window",
            format!(
                "regionsrc capability={} offset=0 size=0 chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
                config.capability,
                config.chunk_bytes,
                config.capacity,
                config.pool_min_chunks,
                config.peer_timeout_ms,
                config.fold.as_str()
            ),
        ),
        NegativeCase::plain(
            "relative_offset_overflow",
            "InvalidInput",
            "relative_extent_overflow",
            "capability_window",
            format!(
                "regionsrc capability={} offset={} size=1 chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
                config.capability,
                u64::MAX,
                config.chunk_bytes,
                config.capacity,
                config.pool_min_chunks,
                config.peer_timeout_ms,
                config.fold.as_str()
            ),
        ),
        NegativeCase::plain(
            "wait_budget_exceeded",
            "PermissionDenied",
            "wait_exceeds_grant",
            "capability_policy",
            format!(
                "regionsrc capability={} offset=0 size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
                config.capability,
                config.region_bytes,
                config.chunk_bytes,
                config.capacity,
                config.pool_min_chunks,
                config.excess_wait_ms,
                config.fold.as_str()
            ),
        ),
        NegativeCase::policy(
            "command_byte_budget",
            "command_bytes_exceed_policy",
            "resource_admission",
            "noop".to_owned(),
            "--max-command-bytes",
            "3",
        ),
        NegativeCase::policy(
            "parsed_node_budget",
            "parsed_nodes_exceed_policy",
            "resource_admission",
            "noop ! noop".to_owned(),
            "--max-parsed-nodes",
            "1",
        ),
        NegativeCase::policy(
            "queue_entry_budget",
            "queue_entries_exceed_policy",
            "resource_admission",
            "noop ! noop".to_owned(),
            "--max-queue-entries",
            "1",
        ),
        NegativeCase {
            name: "truncated_backing",
            expected_kind: "InvalidInput",
            expected_reason: "backing_map_rejected",
            expected_stage: "backing_map",
            command: format!(
                "regionsrc capability={} {common}",
                config.capability
            ),
            extra_args: Vec::new(),
            backing: Backing::Truncated,
        },
    ];
    cases.shrink_to_fit();
    Ok(cases)
}

impl NegativeCase {
    fn plain(
        name: &'static str,
        expected_kind: &'static str,
        expected_reason: &'static str,
        expected_stage: &'static str,
        command: String,
    ) -> Self {
        Self {
            name,
            expected_kind,
            expected_reason,
            expected_stage,
            command,
            extra_args: Vec::new(),
            backing: Backing::Full,
        }
    }

    fn policy(
        name: &'static str,
        expected_reason: &'static str,
        expected_stage: &'static str,
        command: String,
        option: &str,
        value: &str,
    ) -> Self {
        Self {
            name,
            expected_kind: "InvalidInput",
            expected_reason,
            expected_stage,
            command,
            extra_args: vec![option.to_owned(), value.to_owned()],
            backing: Backing::Full,
        }
    }
}

struct CaseResult {
    name: String,
    execution_origin: String,
    aot_dependency: String,
    expected_kind: String,
    expected_reason: String,
    expected_stage: String,
    observed_kind: String,
    observed_reason: String,
    observed_stage: String,
    producer_terminal_markers: usize,
    consumer_terminal_markers: usize,
    producer_run_tag: String,
    consumer_run_tag: String,
    producer_observed_bytes: String,
    consumer_observed_bytes: String,
    producer_fold: String,
    consumer_fold: String,
    producer_fold_value: String,
    consumer_fold_value: String,
    independent_bytes: String,
    independent_fold_value: String,
    rc: i32,
    termination: String,
    seconds: f64,
    producer_started: bool,
    payload_completed: bool,
    error_class: String,
    passed: bool,
    stdout: PathBuf,
    stderr: PathBuf,
    stdout_sha256: String,
    stderr_sha256: String,
    stdout_success_terminal_markers: usize,
    stdout_success_terminal_malformed: usize,
    stderr_success_terminal_markers: usize,
    stderr_success_terminal_malformed: usize,
    stdout_rejection_markers: usize,
    stdout_rejection_malformed: usize,
    stderr_rejection_markers: usize,
    stderr_rejection_malformed: usize,
    stderr_excerpt: String,
}

impl CaseResult {
    #[expect(
        clippy::too_many_arguments,
        reason = "the record this assembles names one campaign \
                  field per argument, so folding them into a \
                  struct would only move the same list"
    )]
    fn new(
        name: &str,
        execution_origin: &str,
        aot_dependency: &str,
        expected_kind: &str,
        expected_reason: &str,
        expected_stage: &str,
        rc: i32,
        termination: &str,
        seconds: f64,
        producer_started: bool,
        payload_completed: bool,
        error_class: &str,
        passed: bool,
        observed: Option<&TypedRejection>,
        terminal_evidence: Option<&PositiveTerminalEvidence>,
        stdout: PathBuf,
        stderr: PathBuf,
    ) -> AnyResult<Self> {
        let stdout_sha256 = hash_file(&stdout)?;
        let stderr_sha256 = hash_file(&stderr)?;
        let stdout_bytes = fs::read(&stdout)?;
        let stderr_bytes = fs::read(&stderr)?;
        let stdout_success = scan_success_terminals(&stdout_bytes);
        let stderr_success = scan_success_terminals(&stderr_bytes);
        let stdout_rejection = scan_rejections(&stdout_bytes);
        let stderr_rejection = scan_rejections(&stderr_bytes);
        let stderr_excerpt = excerpt(&stderr_bytes, 1_000);
        let producer_terminal = terminal_evidence
            .and_then(|evidence| evidence.producer.records.first());
        let consumer_terminal = terminal_evidence
            .and_then(|evidence| evidence.consumer.records.first());
        Ok(Self {
            name: name.to_owned(),
            execution_origin: execution_origin.to_owned(),
            aot_dependency: aot_dependency.to_owned(),
            expected_kind: expected_kind.to_owned(),
            expected_reason: expected_reason.to_owned(),
            expected_stage: expected_stage.to_owned(),
            observed_kind: observed
                .map_or("", |record| &record.kind)
                .to_owned(),
            observed_reason: observed
                .map_or("", |record| &record.reason)
                .to_owned(),
            observed_stage: observed
                .map_or("", |record| &record.stage)
                .to_owned(),
            producer_terminal_markers: terminal_evidence
                .map_or(0, |evidence| evidence.producer.marker_count),
            consumer_terminal_markers: terminal_evidence
                .map_or(0, |evidence| evidence.consumer.marker_count),
            producer_run_tag: producer_terminal
                .map(|terminal| terminal.run_tag.to_string())
                .unwrap_or_default(),
            consumer_run_tag: consumer_terminal
                .map(|terminal| terminal.run_tag.to_string())
                .unwrap_or_default(),
            producer_observed_bytes: producer_terminal
                .map(|terminal| terminal.observed_bytes.to_string())
                .unwrap_or_default(),
            consumer_observed_bytes: consumer_terminal
                .map(|terminal| terminal.observed_bytes.to_string())
                .unwrap_or_default(),
            producer_fold: producer_terminal
                .map_or("", |terminal| terminal.fold.as_str())
                .to_owned(),
            consumer_fold: consumer_terminal
                .map_or("", |terminal| terminal.fold.as_str())
                .to_owned(),
            producer_fold_value: producer_terminal
                .map(|terminal| terminal.fold_value.to_string())
                .unwrap_or_default(),
            consumer_fold_value: consumer_terminal
                .map(|terminal| terminal.fold_value.to_string())
                .unwrap_or_default(),
            independent_bytes: terminal_evidence
                .map(|evidence| evidence.independent_bytes.to_string())
                .unwrap_or_default(),
            independent_fold_value: terminal_evidence
                .map(|evidence| evidence.independent_fold_value.to_string())
                .unwrap_or_default(),
            rc,
            termination: termination.to_owned(),
            seconds,
            producer_started,
            payload_completed,
            error_class: error_class.to_owned(),
            passed,
            stdout,
            stderr,
            stdout_sha256,
            stderr_sha256,
            stdout_success_terminal_markers: stdout_success.marker_count,
            stdout_success_terminal_malformed: stdout_success.malformed_count,
            stderr_success_terminal_markers: stderr_success.marker_count,
            stderr_success_terminal_malformed: stderr_success.malformed_count,
            stdout_rejection_markers: stdout_rejection.marker_count,
            stdout_rejection_malformed: stdout_rejection.malformed_count,
            stderr_rejection_markers: stderr_rejection.marker_count,
            stderr_rejection_malformed: stderr_rejection.malformed_count,
            stderr_excerpt,
        })
    }
}

struct CsvOutput {
    path: PathBuf,
    stream: BufWriter<File>,
}

impl CsvOutput {
    fn create(path: &Path) -> AnyResult<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let mut output = Self {
            path: path.to_owned(),
            stream: BufWriter::new(file),
        };
        writeln!(
            output.stream,
            "case,execution_origin,aot_dependency,expected_kind,expected_reason,expected_stage,observed_kind,observed_reason,observed_stage,producer_terminal_markers,consumer_terminal_markers,producer_run_tag,consumer_run_tag,producer_observed_bytes,consumer_observed_bytes,producer_fold,consumer_fold,producer_fold_value,consumer_fold_value,independent_bytes,independent_fold_value,rc,termination,seconds,producer_started,payload_completed,error_class,result,stdout_file,stderr_file,stdout_sha256,stderr_sha256,stdout_success_terminal_markers,stdout_success_terminal_malformed,stderr_success_terminal_markers,stderr_success_terminal_malformed,stdout_rejection_markers,stdout_rejection_malformed,stderr_rejection_markers,stderr_rejection_malformed,stderr_excerpt"
        )?;
        output.sync()?;
        Ok(output)
    }

    fn append(&mut self, result: &CaseResult) -> AnyResult<()> {
        let fields = [
            result.name.clone(),
            result.execution_origin.clone(),
            result.aot_dependency.clone(),
            result.expected_kind.clone(),
            result.expected_reason.clone(),
            result.expected_stage.clone(),
            result.observed_kind.clone(),
            result.observed_reason.clone(),
            result.observed_stage.clone(),
            result.producer_terminal_markers.to_string(),
            result.consumer_terminal_markers.to_string(),
            result.producer_run_tag.clone(),
            result.consumer_run_tag.clone(),
            result.producer_observed_bytes.clone(),
            result.consumer_observed_bytes.clone(),
            result.producer_fold.clone(),
            result.consumer_fold.clone(),
            result.producer_fold_value.clone(),
            result.consumer_fold_value.clone(),
            result.independent_bytes.clone(),
            result.independent_fold_value.clone(),
            result.rc.to_string(),
            result.termination.clone(),
            format!("{:.9}", result.seconds),
            u8::from(result.producer_started).to_string(),
            u8::from(result.payload_completed).to_string(),
            result.error_class.clone(),
            if result.passed { "pass" } else { "fail" }.to_owned(),
            result.stdout.display().to_string(),
            result.stderr.display().to_string(),
            result.stdout_sha256.clone(),
            result.stderr_sha256.clone(),
            result.stdout_success_terminal_markers.to_string(),
            result.stdout_success_terminal_malformed.to_string(),
            result.stderr_success_terminal_markers.to_string(),
            result.stderr_success_terminal_malformed.to_string(),
            result.stdout_rejection_markers.to_string(),
            result.stdout_rejection_malformed.to_string(),
            result.stderr_rejection_markers.to_string(),
            result.stderr_rejection_malformed.to_string(),
            result.stderr_excerpt.clone(),
        ];
        let row = fields
            .iter()
            .map(|field| csv_quote(field))
            .collect::<Vec<_>>()
            .join(",");
        writeln!(self.stream, "{row}")?;
        self.sync()
    }

    fn sync(&mut self) -> AnyResult<()> {
        self.stream.flush()?;
        self.stream.get_ref().sync_data()?;
        Ok(())
    }

    /// Syncs the result file and seals it, and answers whether both happened.
    ///
    /// The seal stood in a `Drop` alone, where there is no caller to answer,
    /// and its answer was thrown away with the flush and the sync beside it.
    /// So a run that could not make its own result file read-only finished
    /// reporting success, and the sealing this campaign claims of its output
    /// was a claim nothing here read. It is made on the road that finishes,
    /// where the answer reaches the caller, and nowhere else.
    ///
    /// There is no `Drop` beside this on purpose. A run that ends before it
    /// reaches here is already answering some other error, and the bytes it
    /// wrote reach the disk through the buffer's own teardown; what it must
    /// not do is seal, because a sealed file is this campaign's statement that
    /// the run finished.
    fn finish(&mut self) -> AnyResult<()> {
        self.sync()?;
        set_mode(&self.path, 0o444)
    }
}

fn csv_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

struct DurableAppend {
    stream: BufWriter<File>,
}

impl DurableAppend {
    fn create(path: &Path) -> AnyResult<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            stream: BufWriter::new(file),
        })
    }

    fn line(&mut self, line: &str) -> AnyResult<()> {
        writeln!(self.stream, "{line}")?;
        self.stream.flush()?;
        self.stream.get_ref().sync_data()?;
        Ok(())
    }
}

#[derive(Debug)]
struct PairOutcome {
    producer: ProcessOutcome,
    guest: ProcessOutcome,
    timed_out: bool,
}

impl PairOutcome {
    fn success(&self) -> bool {
        !self.timed_out && self.producer.success() && self.guest.success()
    }

    fn saw_signal(&self) -> bool {
        self.producer.saw_signal() || self.guest.saw_signal()
    }

    fn compatible_rc(&self) -> i32 {
        if self.timed_out {
            124
        } else if !self.guest.success() {
            self.guest.compatible_rc()
        } else {
            self.producer.compatible_rc()
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct ProcessOutcome {
    code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
}

impl ProcessOutcome {
    fn from_status(status: ExitStatus) -> Self {
        Self {
            code: status.code(),
            signal: status.signal(),
            timed_out: false,
        }
    }

    fn timeout(status: Option<ExitStatus>) -> Self {
        match status {
            Some(status) => {
                let mut outcome = Self::from_status(status);
                outcome.timed_out = true;
                outcome
            }
            None => Self {
                code: None,
                signal: Some(::libc::SIGKILL),
                timed_out: true,
            },
        }
    }

    fn success(self) -> bool {
        !self.timed_out && self.code == Some(0) && self.signal.is_none()
    }

    fn ordinary_failure(self) -> bool {
        !self.timed_out
            && self.signal.is_none()
            && matches!(self.code, Some(code) if code != 0)
    }

    fn saw_signal(self) -> bool {
        self.signal.is_some()
    }

    fn compatible_rc(self) -> i32 {
        if self.timed_out {
            124
        } else if let Some(code) = self.code {
            code
        } else if let Some(signal) = self.signal {
            128_i32.saturating_add(signal)
        } else {
            125
        }
    }

    fn describe(self) -> String {
        if self.timed_out {
            "timeout".to_owned()
        } else if let Some(code) = self.code {
            format!("exit({code})")
        } else if let Some(signal) = self.signal {
            format!("signal({signal})")
        } else {
            "unknown termination".to_owned()
        }
    }
}

fn run_one_command(
    command: &mut Command,
    stdout: &Path,
    stderr: &Path,
    timeout: Duration,
    kill_grace: Duration,
    poll: Duration,
    cpus: &[usize],
) -> AnyResult<ProcessOutcome> {
    let stdout_file = create_log(stdout)?;
    let stderr_file = create_log(stderr)?;
    command.stdout(Stdio::from(stdout_file));
    command.stderr(Stdio::from(stderr_file));
    let mut child = ChildGroup::spawn(command, cpus)?;
    let deadline = checked_deadline(timeout, "child timeout")?;
    loop {
        if let Some(status) = child.try_wait_complete(kill_grace, poll)? {
            return Ok(ProcessOutcome::from_status(status));
        }
        if Instant::now() >= deadline {
            let status = child.terminate(kill_grace, poll)?;
            return Ok(ProcessOutcome::timeout(status));
        }
        thread::sleep(
            poll.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the record this assembles names one campaign \
              field per argument, so folding them into a \
              struct would only move the same list"
)]
fn run_positive_pair(
    producer_command: &mut Command,
    guest_command: &mut Command,
    producer_stdout: &Path,
    producer_stderr: &Path,
    guest_stdout: &Path,
    guest_stderr: &Path,
    timeout: Duration,
    kill_grace: Duration,
    poll: Duration,
    cpus: &[usize],
) -> AnyResult<PairOutcome> {
    producer_command.stdout(Stdio::from(create_log(producer_stdout)?));
    producer_command.stderr(Stdio::from(create_log(producer_stderr)?));
    let mut producer = ChildGroup::spawn(producer_command, cpus)?;

    guest_command.stdout(Stdio::from(create_log(guest_stdout)?));
    guest_command.stderr(Stdio::from(create_log(guest_stderr)?));
    let mut guest = match ChildGroup::spawn(guest_command, cpus) {
        Ok(child) => child,
        Err(error) => {
            let _ = producer.terminate(kill_grace, poll);
            return Err(error);
        }
    };
    let deadline = checked_deadline(timeout, "positive-pair timeout")?;
    let mut producer_status = None;
    let mut guest_status = None;
    let mut timed_out = false;
    loop {
        if producer_status.is_none() {
            producer_status = producer.try_wait_complete(kill_grace, poll)?;
        }
        if guest_status.is_none() {
            guest_status = guest.try_wait_complete(kill_grace, poll)?;
        }
        if producer_status.is_some() && guest_status.is_some() {
            break;
        }
        let producer_failed =
            producer_status.is_some_and(|status| !status.success());
        let guest_failed = guest_status.is_some_and(|status| !status.success());
        if producer_failed || guest_failed {
            if producer_status.is_none() {
                producer_status = producer.terminate(kill_grace, poll)?;
            }
            if guest_status.is_none() {
                guest_status = guest.terminate(kill_grace, poll)?;
            }
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            if producer_status.is_none() {
                producer_status = producer.terminate(kill_grace, poll)?;
            }
            if guest_status.is_none() {
                guest_status = guest.terminate(kill_grace, poll)?;
            }
            break;
        }
        thread::sleep(
            poll.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    let producer_outcome = if timed_out {
        ProcessOutcome::timeout(producer_status)
    } else {
        ProcessOutcome::from_status(
            producer_status.ok_or("producer status missing")?,
        )
    };
    let guest_outcome = if timed_out {
        ProcessOutcome::timeout(guest_status)
    } else {
        ProcessOutcome::from_status(guest_status.ok_or("guest status missing")?)
    };
    Ok(PairOutcome {
        producer: producer_outcome,
        guest: guest_outcome,
        timed_out,
    })
}

fn configure_child(command: &mut Command, cpus: &[usize]) {
    let cpus = cpus.to_vec();
    let parent_pid = unsafe { ::libc::getpid() };
    command.env("LC_ALL", "C").env("NO_COLOR", "1");
    unsafe {
        command.pre_exec(move || {
            if ::libc::prctl(::libc::PR_SET_PDEATHSIG, ::libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if ::libc::getppid() != parent_pid {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "campaign parent exited before child exec",
                ));
            }
            if ::libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !cpus.is_empty() {
                let mut set: ::libc::cpu_set_t = mem::zeroed();
                ::libc::CPU_ZERO(&mut set);
                for &cpu in &cpus {
                    ::libc::CPU_SET(cpu, &mut set);
                }
                if ::libc::sched_setaffinity(
                    0,
                    mem::size_of::<::libc::cpu_set_t>(),
                    &set as *const ::libc::cpu_set_t,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

const ACTIVE_GROUP_SLOTS: usize = 2;
const DROP_CLEANUP_GRACE: Duration = Duration::from_secs(5);
const DROP_CLEANUP_POLL: Duration = Duration::from_millis(2);
static ACTIVE_GROUPS: [AtomicI32; ACTIVE_GROUP_SLOTS] =
    [AtomicI32::new(0), AtomicI32::new(0)];
static SUPERVISOR_CLEANUP_FAILED: AtomicBool = AtomicBool::new(false);

fn enable_child_subreaper() -> AnyResult<()> {
    if unsafe { ::libc::prctl(::libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut enabled = 0_i32;
    if unsafe { ::libc::prctl(::libc::PR_GET_CHILD_SUBREAPER, &mut enabled) }
        != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if enabled != 1 {
        return Err("kernel did not enable child-subreaper mode".into());
    }
    Ok(())
}

fn install_cleanup_signal_handlers() -> AnyResult<()> {
    for signal in [
        ::libc::SIGINT,
        ::libc::SIGTERM,
        ::libc::SIGHUP,
        ::libc::SIGQUIT,
    ] {
        let mut action: ::libc::sigaction = unsafe { mem::zeroed() };
        action.sa_sigaction = cleanup_signal_handler as *const () as usize;
        action.sa_flags = 0;
        unsafe { ::libc::sigemptyset(&mut action.sa_mask) };
        if unsafe { ::libc::sigaction(signal, &action, ::std::ptr::null_mut()) }
            != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

extern "C" fn cleanup_signal_handler(signal: i32) {
    for slot in &ACTIVE_GROUPS {
        let pgid = slot.load(Ordering::Relaxed);
        if pgid > 0 {
            unsafe {
                ::libc::kill(-pgid, ::libc::SIGKILL);
            }
        }
    }
    unsafe { ::libc::_exit(128_i32.saturating_add(signal)) }
}

struct GroupRegistration {
    slot: usize,
    pgid: i32,
    active: bool,
}

impl GroupRegistration {
    fn acquire(pgid: i32) -> AnyResult<Self> {
        for (slot, value) in ACTIVE_GROUPS.iter().enumerate() {
            if value
                .compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok(Self {
                    slot,
                    pgid,
                    active: true,
                });
            }
        }
        Err("no free child process-group cleanup slot".into())
    }

    fn clear(&mut self) {
        if self.active {
            let _ = ACTIVE_GROUPS[self.slot].compare_exchange(
                self.pgid,
                0,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            self.active = false;
        }
    }
}

impl Drop for GroupRegistration {
    fn drop(&mut self) {
        self.clear();
    }
}

struct ChildGroup {
    child: Child,
    pgid: i32,
    registration: GroupRegistration,
    leader_status: Option<ExitStatus>,
    cleanup_grace: Duration,
    cleanup_poll: Duration,
    armed: bool,
}

impl ChildGroup {
    fn spawn(command: &mut Command, cpus: &[usize]) -> AnyResult<Self> {
        enable_child_subreaper()?;
        configure_child(command, cpus);
        let mut child = command.spawn()?;
        let pgid = match i32::try_from(child.id()) {
            Ok(pgid) => pgid,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("child pid exceeds i32".into());
            }
        };
        let registration = match GroupRegistration::acquire(pgid) {
            Ok(registration) => registration,
            Err(error) => {
                let _ = signal_process_group(pgid, ::libc::SIGKILL);
                let _ = child.wait();
                return Err(error);
            }
        };
        Ok(Self {
            child,
            pgid,
            registration,
            leader_status: None,
            cleanup_grace: DROP_CLEANUP_GRACE,
            cleanup_poll: DROP_CLEANUP_POLL,
            armed: true,
        })
    }

    fn try_wait_complete(
        &mut self,
        grace: Duration,
        poll: Duration,
    ) -> AnyResult<Option<ExitStatus>> {
        self.remember_cleanup_timing(grace, poll);
        if let Some(status) = self.leader_status {
            if self.armed {
                self.kill_and_verify(grace, poll)?;
                self.disarm();
            }
            return Ok(Some(status));
        }
        let Some(status) = self.child.try_wait()? else {
            return Ok(None);
        };
        self.leader_status = Some(status);
        self.kill_and_verify(grace, poll)?;
        self.disarm();
        Ok(Some(status))
    }

    fn terminate(
        &mut self,
        grace: Duration,
        poll: Duration,
    ) -> AnyResult<Option<ExitStatus>> {
        self.remember_cleanup_timing(grace, poll);
        if self.leader_status.is_none() {
            self.leader_status = self.child.try_wait()?;
        }
        signal_process_group(self.pgid, ::libc::SIGTERM)?;
        let deadline = checked_deadline(grace, "child termination grace")?;
        loop {
            if self.leader_status.is_none() {
                self.leader_status = self.child.try_wait()?;
            }
            if self.leader_status.is_some() {
                reap_group_children(self.pgid)?;
                let population = process_group_population(self.pgid)?;
                if population.total() == 0 && !process_group_exists(self.pgid)?
                {
                    break;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(
                poll.min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        self.kill_and_verify(grace, poll)?;
        self.disarm();
        Ok(self.leader_status)
    }

    fn kill_and_verify(
        &mut self,
        grace: Duration,
        poll: Duration,
    ) -> AnyResult<()> {
        signal_process_group(self.pgid, ::libc::SIGKILL)?;
        let deadline = checked_deadline(grace, "process-group kill deadline")?;
        while self.leader_status.is_none() {
            self.leader_status = self.child.try_wait()?;
            if self.leader_status.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "SIGKILL did not terminate process-group leader {} before the cleanup deadline",
                    self.pgid
                )
                .into());
            }
            thread::sleep(
                poll.min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        verify_process_group_absent(self.pgid, deadline, poll)?;
        cleanup_adopted_children_until(deadline, poll)
    }

    fn remember_cleanup_timing(&mut self, grace: Duration, poll: Duration) {
        self.cleanup_grace = grace;
        self.cleanup_poll = poll;
    }

    fn disarm(&mut self) {
        self.armed = false;
        self.registration.clear();
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if self.armed {
            if self
                .kill_and_verify(self.cleanup_grace, self.cleanup_poll)
                .is_err()
            {
                SUPERVISOR_CLEANUP_FAILED.store(true, Ordering::SeqCst);
            }
            self.disarm();
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct ProcessGroupPopulation {
    non_zombie: usize,
    zombie: usize,
}

impl ProcessGroupPopulation {
    fn total(self) -> usize {
        self.non_zombie.saturating_add(self.zombie)
    }
}

fn process_group_population(pgid: i32) -> AnyResult<ProcessGroupPopulation> {
    let mut population = ProcessGroupPopulation::default();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let Some((_, tail)) = stat.rsplit_once(") ") else {
            return Err(format!("malformed /proc/{pid}/stat").into());
        };
        let mut fields = tail.split_ascii_whitespace();
        let state = fields
            .next()
            .and_then(|field| field.as_bytes().first().copied())
            .ok_or_else(|| format!("missing state in /proc/{pid}/stat"))?;
        let _ppid = fields
            .next()
            .ok_or_else(|| format!("missing parent in /proc/{pid}/stat"))?;
        let process_group = fields
            .next()
            .ok_or_else(|| {
                format!("missing process group in /proc/{pid}/stat")
            })?
            .parse::<i32>()
            .map_err(|_| {
                format!("invalid process group in /proc/{pid}/stat")
            })?;
        if process_group != pgid {
            continue;
        }
        if matches!(state, b'Z' | b'X') {
            population.zombie = population
                .zombie
                .checked_add(1)
                .ok_or("zombie process-group count overflow")?;
        } else {
            population.non_zombie = population
                .non_zombie
                .checked_add(1)
                .ok_or("live process-group count overflow")?;
        }
    }
    Ok(population)
}

fn reap_group_children(pgid: i32) -> AnyResult<usize> {
    let mut reaped = 0_usize;
    loop {
        let mut status = 0_i32;
        let pid =
            unsafe { ::libc::waitpid(-pgid, &mut status, ::libc::WNOHANG) };
        if pid > 0 {
            reaped =
                reaped.checked_add(1).ok_or("reaped-child count overflow")?;
            continue;
        }
        if pid == 0 {
            return Ok(reaped);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(::libc::EINTR) => continue,
            Some(::libc::ECHILD) => return Ok(reaped),
            _ => return Err(error.into()),
        }
    }
}

fn verify_process_group_absent(
    pgid: i32,
    deadline: Instant,
    poll: Duration,
) -> AnyResult<()> {
    loop {
        reap_group_children(pgid)?;
        let population = process_group_population(pgid)?;
        let kernel_group_exists = process_group_exists(pgid)?;
        if population.total() == 0 && !kernel_group_exists {
            return Ok(());
        }
        signal_process_group(pgid, ::libc::SIGKILL)?;
        if Instant::now() >= deadline {
            return Err(format!(
                "process-group {pgid} residue after SIGKILL: non_zombie={} zombie={} kernel_group_exists={}",
                population.non_zombie,
                population.zombie,
                u8::from(kernel_group_exists),
            )
            .into());
        }
        thread::sleep(
            poll.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn signal_process_group(pgid: i32, signal: i32) -> AnyResult<()> {
    let rc = unsafe { ::libc::kill(-pgid, signal) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(::libc::ESRCH) {
        Ok(())
    } else {
        Err(error.into())
    }
}

fn process_group_exists(pgid: i32) -> AnyResult<bool> {
    let rc = unsafe { ::libc::kill(-pgid, 0) };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(::libc::ESRCH) => Ok(false),
        Some(::libc::EPERM) => Ok(true),
        _ => Err(error.into()),
    }
}

#[derive(Copy, Clone, Debug)]
struct AdoptedChild {
    pid: i32,
    state: u8,
}

impl AdoptedChild {
    fn zombie(self) -> bool {
        matches!(self.state, b'Z' | b'X')
    }
}

fn adopted_direct_children() -> AnyResult<Vec<AdoptedChild>> {
    let parent = unsafe { ::libc::getpid() };
    let active_leaders = ACTIVE_GROUPS
        .iter()
        .map(|slot| slot.load(Ordering::SeqCst))
        .filter(|pid| *pid > 0)
        .collect::<BTreeSet<_>>();
    let mut children = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if pid == parent || active_leaders.contains(&pid) {
            continue;
        }
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let Some((_, tail)) = stat.rsplit_once(") ") else {
            return Err(format!("malformed /proc/{pid}/stat").into());
        };
        let mut fields = tail.split_ascii_whitespace();
        let state = fields
            .next()
            .and_then(|field| field.as_bytes().first().copied())
            .ok_or_else(|| format!("missing state in /proc/{pid}/stat"))?;
        let ppid = fields
            .next()
            .ok_or_else(|| format!("missing parent in /proc/{pid}/stat"))?
            .parse::<i32>()
            .map_err(|_| format!("invalid parent in /proc/{pid}/stat"))?;
        if ppid == parent {
            children.push(AdoptedChild { pid, state });
        }
    }
    children.sort_by_key(|child| child.pid);
    Ok(children)
}

fn signal_process(pid: i32, signal: i32) -> AnyResult<()> {
    let rc = unsafe { ::libc::kill(pid, signal) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(::libc::ESRCH) {
        Ok(())
    } else {
        Err(error.into())
    }
}

fn reap_adopted_child(pid: i32) -> AnyResult<bool> {
    loop {
        let mut status = 0_i32;
        let waited =
            unsafe { ::libc::waitpid(pid, &mut status, ::libc::WNOHANG) };
        if waited == pid {
            return Ok(true);
        }
        if waited == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(::libc::EINTR) => continue,
            Some(::libc::ECHILD) => return Ok(true),
            _ => return Err(error.into()),
        }
    }
}

fn cleanup_adopted_children_until(
    deadline: Instant,
    poll: Duration,
) -> AnyResult<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let term_deadline = Instant::now()
        .checked_add(remaining / 2)
        .ok_or("adopted-child TERM deadline overflow")?;
    loop {
        let children = adopted_direct_children()?;
        if children.is_empty() {
            return Ok(());
        }
        for child in children {
            if child.zombie() {
                reap_adopted_child(child.pid)?;
            } else {
                signal_process(child.pid, ::libc::SIGTERM)?;
            }
        }
        if Instant::now() >= term_deadline {
            break;
        }
        thread::sleep(
            poll.min(term_deadline.saturating_duration_since(Instant::now())),
        );
    }

    loop {
        let children = adopted_direct_children()?;
        if children.is_empty() {
            return Ok(());
        }
        for child in &children {
            if child.zombie() {
                reap_adopted_child(child.pid)?;
            } else {
                signal_process(child.pid, ::libc::SIGKILL)?;
            }
        }
        for child in children {
            reap_adopted_child(child.pid)?;
        }
        let residue = adopted_direct_children()?;
        if residue.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "adopted child residue after TERM/KILL: {}",
                residue
                    .iter()
                    .map(|child| format!(
                        "{}:{}",
                        child.pid, child.state as char
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into());
        }
        thread::sleep(
            poll.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn cleanup_adopted_children(grace: Duration, poll: Duration) -> AnyResult<()> {
    cleanup_adopted_children_until(
        checked_deadline(grace, "adopted-child cleanup deadline")?,
        poll,
    )
}

fn create_log(path: &Path) -> AnyResult<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(Into::into)
}

fn combine_endpoint_logs(
    destination: &Path,
    sources: &[(&str, &Path)],
) -> AnyResult<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let mut output = BufWriter::new(file);
    for (label, source) in sources {
        writeln!(output, "===== {label} =====")?;
        let mut input = BufReader::new(File::open(source)?);
        io::copy(&mut input, &mut output)?;
        writeln!(output)?;
    }
    output.flush()?;
    output.get_ref().sync_all()?;
    Ok(())
}

#[derive(Clone, Debug)]
struct SourceEntry {
    relative: PathBuf,
    bytes: u64,
    sha256: String,
}

fn collect_snapshot_entries(snapshot: &Path) -> AnyResult<Vec<SourceEntry>> {
    let metadata = fs::symlink_metadata(snapshot).map_err(|error| {
        format!(
            "cannot inspect frozen source snapshot {}: {error}",
            snapshot.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "frozen source snapshot is not a directory: {}",
            snapshot.display()
        )
        .into());
    }
    let mut paths = BTreeSet::new();
    walk_snapshot_tree(snapshot, Path::new(""), &mut paths)?;
    let mut entries = Vec::with_capacity(paths.len());
    for relative in paths {
        let absolute = snapshot.join(&relative);
        entries.push(SourceEntry {
            relative,
            bytes: fs::metadata(&absolute)?.len(),
            sha256: hash_file(&absolute)?,
        });
    }
    Ok(entries)
}

fn walk_snapshot_tree(
    snapshot: &Path,
    relative: &Path,
    paths: &mut BTreeSet<PathBuf>,
) -> AnyResult<()> {
    let directory = snapshot.join(relative);
    let mut children =
        fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let child_relative = relative.join(child.file_name());
        let file_type = child.file_type()?;
        if file_type.is_symlink() {
            return Err(format!(
                "frozen source snapshot contains symlink {}",
                child_relative.display()
            )
            .into());
        }
        if file_type.is_dir() {
            walk_snapshot_tree(snapshot, &child_relative, paths)?;
        } else if file_type.is_file() {
            paths.insert(child_relative);
        } else {
            return Err(format!(
                "frozen source snapshot contains unsupported entry {}",
                child_relative.display()
            )
            .into());
        }
    }
    Ok(())
}

fn collect_source_entries(
    repo: &Path,
    roots: &[PathBuf],
) -> AnyResult<Vec<SourceEntry>> {
    let mut paths = BTreeSet::new();
    for relative in roots {
        let absolute = repo.join(relative);
        let metadata = fs::symlink_metadata(&absolute).map_err(|error| {
            format!(
                "cannot inspect source path {}: {error}",
                absolute.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "source root must not be a symlink: {}",
                relative.display()
            )
            .into());
        }
        if metadata.is_file() {
            paths.insert(relative.clone());
        } else if metadata.is_dir() {
            walk_source_tree(repo, relative, &mut paths)?;
        } else {
            return Err(format!(
                "unsupported source path type: {}",
                relative.display()
            )
            .into());
        }
    }
    let mut entries = Vec::with_capacity(paths.len());
    for relative in paths {
        let absolute = repo.join(&relative);
        let metadata = fs::metadata(&absolute)?;
        entries.push(SourceEntry {
            relative,
            bytes: metadata.len(),
            sha256: hash_file(&absolute)?,
        });
    }
    Ok(entries)
}

fn walk_source_tree(
    repo: &Path,
    relative: &Path,
    paths: &mut BTreeSet<PathBuf>,
) -> AnyResult<()> {
    let absolute = repo.join(relative);
    let mut children =
        fs::read_dir(&absolute)?.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let child_relative = relative.join(child.file_name());
        let metadata = child.file_type()?;
        if metadata.is_dir() {
            if !matches!(
                child.file_name().to_str(),
                Some("target" | ".git" | "__pycache__")
            ) {
                walk_source_tree(repo, &child_relative, paths)?;
            }
        } else if metadata.is_file() {
            if child_relative.starts_with("3rd")
                || owned_source_file_selected(&child_relative)
            {
                paths.insert(child_relative);
            }
        } else if metadata.is_symlink() {
            return Err(format!(
                "source snapshot does not silently follow symlink {}",
                child_relative.display()
            )
            .into());
        }
    }
    Ok(())
}

fn owned_source_file_selected(path: &Path) -> bool {
    matches!(
        path.extension().and_then(OsStr::to_str),
        Some("rs" | "toml" | "lalrpop")
    )
}

fn validate_capability_package_identity(
    packages: &[LocalPackage],
) -> AnyResult<()> {
    let guest = packages
        .iter()
        .filter(|package| package.name == REQUIRED_GUEST_PACKAGE)
        .collect::<Vec<_>>();
    if guest.len() != 1
        || guest[0].manifest_relative != Path::new(REQUIRED_GUEST_MANIFEST)
    {
        return Err(format!(
            "capability closure requires exactly one {REQUIRED_GUEST_PACKAGE} at {REQUIRED_GUEST_MANIFEST}"
        )
        .into());
    }
    if packages.iter().any(|package| {
        package.name == "demo-cxl-guest"
            || package.root_relative.starts_with(LEGACY_GUEST_ROOT)
    }) {
        return Err(
            "legacy demo-cxl-guest entered the capability build closure".into(),
        );
    }
    Ok(())
}

fn validate_capability_source_identity(
    entries: &[SourceEntry],
) -> AnyResult<()> {
    for required in [REQUIRED_GUEST_MANIFEST, REQUIRED_GUEST_SOURCE] {
        if !entries
            .iter()
            .any(|entry| entry.relative == Path::new(required))
        {
            return Err(format!(
                "mandatory scalar guest source is absent from the snapshot: {required}"
            )
            .into());
        }
    }
    if entries
        .iter()
        .any(|entry| entry.relative.starts_with(LEGACY_GUEST_ROOT))
    {
        return Err(
            "legacy demo-cxl-guest source entered the capability snapshot"
                .into(),
        );
    }
    Ok(())
}

fn assert_no_owned_scripts(entries: &[SourceEntry]) -> AnyResult<()> {
    let offenders = entries
        .iter()
        .filter(|entry| !entry.relative.starts_with("3rd"))
        .filter(|entry| {
            matches!(
                entry.relative.extension().and_then(OsStr::to_str),
                Some("sh" | "py")
            )
        })
        .map(|entry| entry.relative.display().to_string())
        .collect::<Vec<_>>();
    if offenders.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "project-owned shell/Python sources are forbidden: {}",
            offenders.join(", ")
        )
        .into())
    }
}

fn render_source_manifest(entries: &[SourceEntry]) -> Vec<u8> {
    let mut manifest = Dump(String::new());
    for entry in entries {
        manifest.line(format_args!(
            "{}  {}  {}",
            entry.sha256,
            entry.bytes,
            entry.relative.display()
        ));
    }
    manifest.into_bytes()
}

fn snapshot_sources(
    repo: &Path,
    snapshot: &Path,
    entries: &[SourceEntry],
) -> AnyResult<()> {
    fs::create_dir(snapshot)?;
    for entry in entries {
        let destination = snapshot.join(&entry.relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        freeze_copy(&repo.join(&entry.relative), &destination, 0o444)?;
    }
    let mut directories = Vec::new();
    collect_directories(snapshot, &mut directories)?;
    directories
        .sort_by_key(|path| ::std::cmp::Reverse(path.components().count()));
    for directory in directories {
        set_mode(&directory, 0o555)?;
    }
    Ok(())
}

fn collect_directories(
    path: &Path,
    directories: &mut Vec<PathBuf>,
) -> AnyResult<()> {
    directories.push(path.to_owned());
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect_directories(&entry.path(), directories)?;
        }
    }
    Ok(())
}

fn verify_snapshot(
    snapshot: &Path,
    entries: &[SourceEntry],
) -> AnyResult<bool> {
    Ok(render_source_manifest(&collect_snapshot_entries(snapshot)?)
        == render_source_manifest(entries))
}

fn freeze_copy(source: &Path, destination: &Path, mode: u32) -> AnyResult<()> {
    let mut input = BufReader::new(File::open(source)?);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let mut output = BufWriter::new(file);
    io::copy(&mut input, &mut output)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    set_mode(destination, mode)?;
    Ok(())
}

fn describe_frozen(path: &Path) -> AnyResult<FrozenFile> {
    let metadata = fs::metadata(path)?;
    Ok(FrozenFile {
        path: path.to_owned(),
        sha256: hash_file(path)?,
        bytes: metadata.len(),
        mode: metadata.permissions().mode() & 0o7777,
    })
}

fn frozen_matches(initial: &FrozenFile, finished: &FrozenFile) -> bool {
    initial.path == finished.path
        && initial.bytes == finished.bytes
        && initial.mode == finished.mode
        && initial.sha256 == finished.sha256
}

fn ensure_regular_file(path: &Path, label: &str) -> AnyResult<()> {
    let metadata = fs::metadata(path).map_err(|error| {
        format!("{label} missing at {}: {error}", path.display())
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "{label} is not a regular file: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn ensure_regular_executable(path: &Path, label: &str) -> AnyResult<()> {
    ensure_regular_file(path, label)?;
    if fs::metadata(path)?.permissions().mode() & 0o111 == 0 {
        return Err(
            format!("{label} is not executable: {}", path.display()).into()
        );
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> AnyResult<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn write_deterministic_payload(
    path: &Path,
    bytes: usize,
    seed: u64,
) -> AnyResult<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut output = BufWriter::new(file);
    let mut generator = SplitMix64::new(seed);
    let mut remaining = bytes;
    let mut buffer = vec![0_u8; (64 << 10).min(bytes.max(1))];
    while remaining != 0 {
        let count = remaining.min(buffer.len());
        generator.fill(&mut buffer[..count]);
        output.write_all(&buffer[..count])?;
        remaining -= count;
    }
    output.flush()?;
    output.get_ref().sync_all()?;
    set_mode(path, 0o444)?;
    Ok(())
}

fn fold_file(path: &Path, fold: Fold) -> AnyResult<(u64, u64)> {
    let mut input = BufReader::new(File::open(path)?);
    let mut buffer = [0_u8; 64 * 1024];
    let mut bytes = 0_u64;
    let mut value = fold.seed();
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read)?)
            .ok_or("independent payload byte count overflow")?;
        value = fold.update(value, &buffer[..read]);
    }
    Ok((bytes, value))
}

struct SplitMix64 {
    state: u64,
    pending: [u8; 8],
    pending_offset: usize,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self {
            state: seed,
            pending: [0; 8],
            pending_offset: 8,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            if self.pending_offset == self.pending.len() {
                self.pending = self.next_u64().to_le_bytes();
                self.pending_offset = 0;
            }
            *byte = self.pending[self.pending_offset];
            self.pending_offset += 1;
        }
    }
}

fn durable_write_new(path: &Path, bytes: &[u8], mode: u32) -> AnyResult<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut output = BufWriter::new(file);
    output.write_all(bytes)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    set_mode(path, mode)?;
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> AnyResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn excerpt(bytes: &[u8], maximum: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut output = String::new();
    let mut previous_space = false;
    for character in text.chars() {
        let character = if character.is_whitespace() {
            ' '
        } else {
            character
        };
        if character == ' ' && previous_space {
            continue;
        }
        if output.chars().count() >= maximum {
            break;
        }
        output.push(character);
        previous_space = character == ' ';
    }
    output.trim().to_owned()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SuccessTerminal {
    role: String,
    origin: String,
    run_tag: u64,
    observed_bytes: u64,
    fold: String,
    fold_value: u64,
}

#[derive(Debug, Default)]
struct TerminalScan {
    marker_count: usize,
    malformed_count: usize,
    records: Vec<SuccessTerminal>,
}

impl TerminalScan {
    fn exact_one(&self) -> Option<&SuccessTerminal> {
        if self.marker_count == 1
            && self.malformed_count == 0
            && self.records.len() == 1
        {
            self.records.first()
        } else {
            None
        }
    }

    fn no_markers(&self) -> bool {
        self.marker_count == 0
            && self.malformed_count == 0
            && self.records.is_empty()
    }
}

#[derive(Debug)]
struct PositiveTerminalEvidence {
    producer: TerminalScan,
    consumer: TerminalScan,
    producer_rejections: RejectionScan,
    consumer_rejections: RejectionScan,
    independent_bytes: u64,
    independent_fold_value: u64,
}

fn scan_success_terminals(stdout: &[u8]) -> TerminalScan {
    const MARKER: &[u8] = b"EPIPE_TERMINAL";
    let mut scan = TerminalScan::default();
    for raw_line in stdout.split(|byte| *byte == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let occurrences = line
            .windows(MARKER.len())
            .filter(|window| *window == MARKER)
            .count();
        if occurrences == 0 {
            continue;
        }
        scan.marker_count = scan.marker_count.saturating_add(occurrences);
        let record = if occurrences == 1 && line.starts_with(MARKER) {
            ::std::str::from_utf8(line)
                .ok()
                .and_then(parse_success_terminal_line)
        } else {
            None
        };
        match record {
            Some(record) => scan.records.push(record),
            None => {
                scan.malformed_count = scan.malformed_count.saturating_add(1);
            }
        }
    }
    scan
}

fn scan_success_terminal_channels(
    stdout: &[u8],
    stderr: &[u8],
) -> TerminalScan {
    let stdout_scan = scan_success_terminals(stdout);
    let stderr_scan = scan_success_terminals(stderr);
    TerminalScan {
        marker_count: stdout_scan
            .marker_count
            .saturating_add(stderr_scan.marker_count),
        malformed_count: stdout_scan
            .malformed_count
            .saturating_add(stderr_scan.malformed_count),
        records: stdout_scan
            .records
            .into_iter()
            .chain(stderr_scan.records)
            .collect(),
    }
}

fn parse_success_terminal_line(line: &str) -> Option<SuccessTerminal> {
    let fields = line.split(' ').collect::<Vec<_>>();
    if fields.len() != 9
        || fields.iter().any(|field| field.is_empty())
        || fields[0] != "EPIPE_TERMINAL"
        || fields[1] != "v=1"
        || fields[8] != "terminal=success"
    {
        return None;
    }
    let role = fields[2].strip_prefix("role=")?;
    let origin = fields[3].strip_prefix("origin=")?;
    let run_tag = parse_canonical_u64(fields[4].strip_prefix("run_tag=")?)?;
    let observed_bytes =
        parse_canonical_u64(fields[5].strip_prefix("observed_bytes=")?)?;
    let fold = fields[6].strip_prefix("fold=")?;
    let fold_value =
        parse_canonical_u64(fields[7].strip_prefix("fold_value=")?)?;
    if !matches!(role, "producer" | "consumer")
        || !matches!(origin, "guest" | "host")
        || !matches!(fold, "fnv" | "crc32c")
        || run_tag == 0
    {
        return None;
    }
    Some(SuccessTerminal {
        role: role.to_owned(),
        origin: origin.to_owned(),
        run_tag,
        observed_bytes,
        fold: fold.to_owned(),
        fold_value,
    })
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    let parsed = value.parse::<u64>().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

fn positive_terminal_oracle(
    evidence: &PositiveTerminalEvidence,
    expected_fold: Fold,
) -> bool {
    if !evidence.producer_rejections.no_markers()
        || !evidence.consumer_rejections.no_markers()
    {
        return false;
    }
    let Some(producer) = evidence.producer.exact_one() else {
        return false;
    };
    let Some(consumer) = evidence.consumer.exact_one() else {
        return false;
    };
    producer.role == "producer"
        && producer.origin == "host"
        && consumer.role == "consumer"
        && consumer.origin == "guest"
        && producer.run_tag == consumer.run_tag
        && producer.observed_bytes == evidence.independent_bytes
        && consumer.observed_bytes == evidence.independent_bytes
        && producer.fold == expected_fold.as_str()
        && consumer.fold == expected_fold.as_str()
        && producer.fold_value == evidence.independent_fold_value
        && consumer.fold_value == evidence.independent_fold_value
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TypedRejection {
    kind: String,
    reason: String,
    stage: String,
}

#[derive(Debug, Default)]
struct RejectionScan {
    marker_count: usize,
    malformed_count: usize,
    records: Vec<TypedRejection>,
}

impl RejectionScan {
    fn exact_one(&self) -> Option<&TypedRejection> {
        if self.marker_count == 1
            && self.malformed_count == 0
            && self.records.len() == 1
        {
            self.records.first()
        } else {
            None
        }
    }

    fn no_markers(&self) -> bool {
        self.marker_count == 0
            && self.malformed_count == 0
            && self.records.is_empty()
    }
}

fn scan_rejections(bytes: &[u8]) -> RejectionScan {
    const MARKER: &[u8] = b"EPIPE_REJECTION";
    let mut scan = RejectionScan::default();
    for raw_line in bytes.split(|byte| *byte == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let occurrences = line
            .windows(MARKER.len())
            .filter(|window| *window == MARKER)
            .count();
        if occurrences == 0 {
            continue;
        }
        scan.marker_count = scan.marker_count.saturating_add(occurrences);
        let record = if occurrences == 1 && line.starts_with(MARKER) {
            ::std::str::from_utf8(line)
                .ok()
                .and_then(parse_rejection_line)
        } else {
            None
        };
        match record {
            Some(record) => scan.records.push(record),
            None => {
                scan.malformed_count = scan.malformed_count.saturating_add(1);
            }
        }
    }
    scan
}

fn scan_rejection_channels(stdout: &[u8], stderr: &[u8]) -> RejectionScan {
    let stdout_scan = scan_rejections(stdout);
    let stderr_scan = scan_rejections(stderr);
    RejectionScan {
        marker_count: stdout_scan
            .marker_count
            .saturating_add(stderr_scan.marker_count),
        malformed_count: stdout_scan
            .malformed_count
            .saturating_add(stderr_scan.malformed_count),
        records: stdout_scan
            .records
            .into_iter()
            .chain(stderr_scan.records)
            .collect(),
    }
}

fn parse_rejection_line(line: &str) -> Option<TypedRejection> {
    let fields = line.split(' ').collect::<Vec<_>>();
    if fields.len() != 5
        || fields.iter().any(|field| field.is_empty())
        || fields[0] != "EPIPE_REJECTION"
        || fields[1] != "v=1"
    {
        return None;
    }
    let kind = fields[2].strip_prefix("kind=")?;
    let reason = fields[3].strip_prefix("reason=")?;
    let stage = fields[4].strip_prefix("stage=")?;
    if !machine_token(kind) || !machine_token(reason) || !machine_token(stage) {
        return None;
    }
    Some(TypedRejection {
        kind: kind.to_owned(),
        reason: reason.to_owned(),
        stage: stage.to_owned(),
    })
}

/// Extracts the runner-owned structured rejection immediately before its
/// established terminal `Error` line. Free-form text elsewhere is ignored and
/// can never satisfy the oracle.
fn terminal_rejection(stderr: &[u8]) -> Option<TypedRejection> {
    let text = ::std::str::from_utf8(stderr).ok()?;
    let lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    let terminal = *lines.last()?;
    let terminal_kind = terminal
        .strip_prefix("Error: Error { kind: ")?
        .strip_suffix(" }")?;
    let structured = *lines.get(lines.len().checked_sub(2)?)?;
    let record = parse_rejection_line(structured)?;
    if record.kind != terminal_kind {
        return None;
    }
    Some(record)
}

#[derive(Debug)]
struct NegativeTerminalEvidence {
    stdout_success: TerminalScan,
    stderr_success: TerminalScan,
    stdout_rejection: RejectionScan,
    stderr_rejection: RejectionScan,
    terminal: Option<TypedRejection>,
}

fn scan_negative_terminal_evidence(
    stdout: &[u8],
    stderr: &[u8],
) -> NegativeTerminalEvidence {
    NegativeTerminalEvidence {
        stdout_success: scan_success_terminals(stdout),
        stderr_success: scan_success_terminals(stderr),
        stdout_rejection: scan_rejections(stdout),
        stderr_rejection: scan_rejections(stderr),
        terminal: terminal_rejection(stderr),
    }
}

fn negative_terminal_oracle(
    evidence: &NegativeTerminalEvidence,
    expected_kind: &str,
    expected_reason: &str,
    expected_stage: &str,
) -> bool {
    if !evidence.stdout_success.no_markers()
        || !evidence.stderr_success.no_markers()
        || !evidence.stdout_rejection.no_markers()
    {
        return false;
    }
    let Some(scanned) = evidence.stderr_rejection.exact_one() else {
        return false;
    };
    let Some(terminal) = evidence.terminal.as_ref() else {
        return false;
    };
    scanned == terminal
        && terminal.kind == expected_kind
        && terminal.reason == expected_reason
        && terminal.stage == expected_stage
}

fn machine_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn sanitize_component(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric()
                || character == '-'
                || character == '_'
            {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn format_cpu_set(cpus: &[usize]) -> String {
    if cpus.is_empty() {
        "inherit".to_owned()
    } else {
        cpus.iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn epoch_timestamp() -> String {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            format!("{}.{:09}Z", duration.as_secs(), duration.subsec_nanos())
        }
        Err(error) => format!("pre-epoch-{}Z", error.duration().as_nanos()),
    }
}

fn escape_provenance(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn read_optional(path: &str) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| format!("unavailable: {error}"))
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap_or("<non-UTF8-path>")
}

fn command_text(program: &str, arguments: &[&str]) -> String {
    match Command::new(program).args(arguments).output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => format!(
            "unavailable: status={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => format!("unavailable: {error}"),
    }
}

// Minimal, streaming SHA-256 implementation. Keeping it local makes artifact
// identity independent of a shell utility or an additional Rust dependency.
struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            block: [0; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        while !input.is_empty() {
            if self.block_len == 0 && input.len() >= 64 {
                let mut block = [0_u8; 64];
                block.copy_from_slice(&input[..64]);
                self.compress(&block);
                input = &input[64..];
                continue;
            }
            let count = (64 - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + count]
                .copy_from_slice(&input[..count]);
            self.block_len += count;
            input = &input[count..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block = [0; 64];
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut output = [0_u8; 32];
        for (chunk, word) in output.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        output
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut words = [0_u32; 64];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            words[index] =
                u32::from_be_bytes(chunk.try_into().expect("four-byte chunk"));
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] =
            self.state;
        for index in 0..64 {
            let sum1 =
                e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ ((!e) & g);
            let temporary1 = h
                .wrapping_add(sum1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 =
                a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temporary2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temporary1);
            d = c;
            c = b;
            b = a;
            a = temporary1.wrapping_add(temporary2);
        }
        for (state, value) in
            self.state.iter_mut().zip([a, b, c, d, e, f, g, h])
        {
            *state = state.wrapping_add(value);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn hash_file(path: &Path) -> AnyResult<String> {
    let mut input = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 << 10];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static SUPERVISOR_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// A [`Display`](std::fmt::Display) implementation that refuses leaves the
    /// line short, and the record says so where the bytes stop. Dropping the
    /// `Result` instead lets a truncated provenance record read as a whole
    /// one, and a record is the only thing an audit of a finished campaign
    /// has to go on.
    #[test]
    fn dump_spells_a_formatting_refusal() {
        struct Refuses;

        impl ::std::fmt::Display for Refuses {
            fn fmt(
                &self,
                _: &mut ::std::fmt::Formatter<'_>,
            ) -> ::std::fmt::Result {
                Err(::std::fmt::Error)
            }
        }

        let refuses = Refuses;
        let mut dump = Dump(String::new());
        dump.line(format_args!("point={refuses}"));

        assert_eq!(dump.into_bytes(), b"point=unformattable\n");
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut hasher = Sha256::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        assert_eq!(
            hex(&hasher.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        for (length, expected) in [
            (
                55,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            (
                65,
                "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
            ),
        ] {
            assert_eq!(sha256_hex(&vec![b'a'; length]), expected);
        }
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn size_parser_is_checked_and_configurable() {
        assert_eq!(parse_size("x", "1").unwrap(), 1);
        assert_eq!(parse_size("x", "64KiB").unwrap(), 65_536);
        assert_eq!(parse_size("x", "2_MiB").unwrap(), 2_097_152);
        assert!(parse_size("x", "1XB").is_err());
    }

    #[test]
    fn timeout_policy_checks_individual_and_composed_boundaries() {
        for option in [
            "--case-timeout-ms",
            "--peer-timeout-ms",
            "--build-timeout-ms",
        ] {
            assert!(validate_single_timeout_ms(option, 1_740_000).is_ok());
            assert!(validate_single_timeout_ms(option, 1_741_000).is_err());
            assert!(validate_single_timeout_ms(option, 0).is_err());
        }
        for option in ["--kill-grace-ms", "--poll-ms"] {
            assert!(validate_cleanup_interval_ms(option, 60_000).is_ok());
            assert!(validate_cleanup_interval_ms(option, 60_001).is_err());
            assert!(validate_cleanup_interval_ms(option, 0).is_err());
        }
        assert!(validate_supervised_budget_ms(
            "positive",
            1_740_000,
            12_000,
            POSITIVE_PAIR_CLEANUP_PHASES,
        )
        .is_ok());
        assert!(validate_supervised_budget_ms(
            "positive",
            1_740_000,
            12_001,
            POSITIVE_PAIR_CLEANUP_PHASES,
        )
        .is_err());
        assert!(validate_supervised_budget_ms(
            "single",
            1_740_000,
            20_000,
            SINGLE_GROUP_CLEANUP_PHASES,
        )
        .is_ok());
        assert!(validate_supervised_budget_ms(
            "single",
            1_740_000,
            20_001,
            SINGLE_GROUP_CLEANUP_PHASES,
        )
        .is_err());
    }

    #[test]
    fn fresh_build_environment_rejects_codegen_overrides_by_name() {
        for forbidden in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTDOC",
            "RUSTDOCFLAGS",
            "CARGO_ENCODED_RUSTDOCFLAGS",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "CARGO_INCREMENTAL",
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_TARGET",
            "CARGO_BUILD_TARGET_DIR",
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_BUILD_DEP_INFO_BASEDIR",
            "CARGO_PROFILE_PRODUCTION_OPT_LEVEL",
            "CARGO_PROFILE_RELEASE_LTO",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CC",
            "CC_x86_64-unknown-linux-gnu",
            "CC_x86_64_unknown_linux_gnu",
            "HOST_CC",
            "TARGET_CC",
            "ARFLAGS_x86_64_unknown_linux_gnu",
            "x86_64_unknown_linux_gnu_RANLIB",
            "HOST_CFLAGS",
            "TARGET_LDFLAGS",
            "CXXSTDLIB",
            "NVCC_aarch64_unknown_linux_gnu",
            "CRATE_CC_NO_DEFAULTS",
            "CROSS_COMPILE",
        ] {
            assert!(forbidden_build_environment_name(OsStr::new(forbidden)));
            assert!(validate_clean_build_environment([forbidden]).is_err());
        }
        for allowed in [
            "PATH",
            "HOME",
            "CARGO_NET_OFFLINE",
            "CARGO_BUILD_JOBS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "CCACHE_DIR",
            "TARGET_DIRECTORY",
            "WASI_SYSROOT",
            "LD_LIBRARY_PATH",
        ] {
            assert!(!forbidden_build_environment_name(OsStr::new(allowed)));
        }
        assert!(validate_clean_build_environment(["PATH", "HOME"]).is_ok());
        let error = validate_clean_build_environment([
            "RUSTFLAGS",
            "CARGO_PROFILE_PRODUCTION_OPT_LEVEL",
        ])
        .unwrap_err()
        .to_string();
        assert!(error.contains("CARGO_PROFILE_PRODUCTION_OPT_LEVEL,RUSTFLAGS"));
        assert_eq!(
            forbidden_build_environment_names([
                "RUSTFLAGS",
                "PATH",
                "RUSTFLAGS",
                "CARGO_BUILD_TARGET",
            ]),
            vec!["CARGO_BUILD_TARGET", "RUSTFLAGS"]
        );
    }

    #[test]
    fn final_default_tool_resolution_ignores_path_shadow_entries() {
        let root = test_temp_directory("path-shadow");
        let home = root.join("home");
        let trusted = home.join(".cargo/bin/cargo");
        let shadow = root.join("shadow/cargo");
        fs::create_dir_all(trusted.parent().unwrap()).unwrap();
        fs::create_dir_all(shadow.parent().unwrap()).unwrap();
        fs::copy("/bin/true", &trusted).unwrap();
        fs::copy("/bin/false", &shadow).unwrap();
        let adversarial_path =
            format!("{}:/usr/bin:/bin", shadow.parent().unwrap().display());
        assert!(adversarial_path.starts_with(
            &shadow.parent().unwrap().to_string_lossy().to_string()
        ));
        let selected =
            default_cargo_invocation_path(Some(home.into_os_string())).unwrap();
        assert_eq!(selected, trusted);
        assert_ne!(selected, shadow);
        assert_eq!(
            selected.parent().unwrap().join("rustc"),
            trusted.parent().unwrap().join("rustc")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn executable_replacement_is_detected_while_pinned_inode_remains_exact() {
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let root = test_temp_directory("tool-replacement");
        fs::create_dir(&root).unwrap();
        let tool = root.join("cargo");
        let displaced = root.join("cargo.initial");
        fs::copy("/bin/true", &tool).unwrap();
        set_mode(&tool, 0o755).unwrap();
        let initial = capture_executable_identity(&tool, "test Cargo").unwrap();
        let pinned = File::open(&tool).unwrap();
        let pinned_path =
            PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd()));

        fs::rename(&tool, &displaced).unwrap();
        fs::copy("/bin/false", &tool).unwrap();
        set_mode(&tool, 0o755).unwrap();
        let replacement =
            capture_executable_identity(&tool, "test Cargo").unwrap();
        assert_ne!(replacement, initial);
        assert_ne!(replacement.inode, initial.inode);
        assert_ne!(replacement.sha256, initial.sha256);
        assert_eq!(hash_file(&pinned_path).unwrap(), initial.sha256);
        assert!(Command::new(&pinned_path).status().unwrap().success());
        assert!(!Command::new(&tool).status().unwrap().success());
        drop(pinned);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn external_cargo_config_audit_allows_captured_repo_config_only() {
        let directory = test_temp_directory("external-cargo-config");
        let repo = directory.join("ancestor/repo");
        let home = directory.join("home");
        fs::create_dir_all(repo.join(".cargo")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let captured = repo.join(".cargo/config.toml");
        let captured_legacy = repo.join(".cargo/config");
        fs::write(&captured, b"[build]\nrustflags=[]\n").unwrap();
        fs::write(&captured_legacy, b"[build]\nincremental=false\n").unwrap();

        let candidates = external_cargo_config_candidates(
            &repo,
            Some(home.clone().into_os_string()),
        )
        .unwrap();
        assert!(!candidates.contains(&captured));
        assert!(!candidates.contains(&captured_legacy));
        let ancestor_config = directory.join("ancestor/.cargo/config.toml");
        let home_config = home.join(".cargo/config");
        assert!(candidates.contains(&ancestor_config));
        assert!(candidates.contains(&home_config));
        let focused = vec![ancestor_config.clone(), home_config.clone()];
        validate_absent_external_cargo_configs(&focused).unwrap();

        fs::create_dir_all(ancestor_config.parent().unwrap()).unwrap();
        fs::write(&ancestor_config, b"[build]\nrustflags=['-Copt-level=0']\n")
            .unwrap();
        assert!(validate_absent_external_cargo_configs(&focused).is_err());
        fs::remove_file(&ancestor_config).unwrap();

        fs::create_dir_all(home_config.parent().unwrap()).unwrap();
        fs::write(&home_config, b"[build]\nrustc-wrapper='wrapper'\n").unwrap();
        assert!(validate_absent_external_cargo_configs(&focused).is_err());
        fs::remove_dir_all(directory).unwrap();

        assert!(external_cargo_config_candidates(
            Path::new("relative/repo"),
            Some(PathBuf::from("/test/home").into_os_string()),
        )
        .is_err());
        assert!(
            external_cargo_config_candidates(Path::new("/repo"), None).is_err()
        );
        assert!(external_cargo_config_candidates(
            Path::new("/repo"),
            Some(PathBuf::from("relative/home").into_os_string()),
        )
        .is_err());
    }

    #[test]
    fn cpu_set_parser_supports_ranges_and_deduplicates() {
        assert_eq!(parse_cpu_set("none").unwrap(), Vec::<usize>::new());
        assert_eq!(parse_cpu_set("3,1-3,8").unwrap(), vec![1, 2, 3, 8]);
        assert!(parse_cpu_set("3-1").is_err());
        assert!(parse_cpu_set("1,,2").is_err());
        assert!(parse_cpu_set(&format!("0-{}", usize::MAX)).is_err());
    }

    #[test]
    fn region_normalization_is_checked() {
        assert_eq!(normalize_power_of_two(1).unwrap(), 1);
        assert_eq!(normalize_power_of_two(16 << 20).unwrap(), 16 << 20);
        assert_eq!(normalize_power_of_two((16 << 20) + 1).unwrap(), 32 << 20);
        assert!(normalize_power_of_two(0).is_err());
        assert!(normalize_power_of_two(usize::MAX).is_err());
        let page = host_page_size().unwrap();
        assert_eq!(normalize_power_of_two(1).unwrap().max(page), page);
    }

    #[test]
    fn splitmix64_stream_is_stable_across_fill_boundaries() {
        let mut one = SplitMix64::new(0);
        assert_eq!(one.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(one.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        let mut chunked = SplitMix64::new(17);
        let mut first = [0_u8; 23];
        chunked.fill(&mut first[..7]);
        chunked.fill(&mut first[7..]);
        let mut whole = SplitMix64::new(17);
        let mut second = [0_u8; 23];
        whole.fill(&mut second);
        assert_eq!(first, second);
    }

    #[test]
    fn csv_and_excerpt_preserve_evidence_safely() {
        assert_eq!(csv_quote("a,\"b\""), "\"a,\"\"b\"\"\"");
        assert_eq!(excerpt(b" one\n\ttwo  three ", 100), "one two three");
    }

    #[test]
    fn matrix_contains_exactly_thirteen_unique_negative_cases() {
        let config = test_config();
        let cases = negative_cases(&config).unwrap();
        assert_eq!(cases.len(), 13);
        let names = cases.iter().map(|case| case.name).collect::<BTreeSet<_>>();
        assert_eq!(names.len(), 13);
        assert_eq!(
            cases
                .iter()
                .filter(|case| case.backing == Backing::Truncated)
                .count(),
            1
        );
        assert_eq!(
            cases
                .iter()
                .find(|case| case.name == "wait_budget_exceeded")
                .unwrap()
                .expected_kind,
            "PermissionDenied"
        );
    }

    #[test]
    fn ordinary_failure_excludes_timeout_and_signal() {
        assert!(ProcessOutcome {
            code: Some(1),
            signal: None,
            timed_out: false
        }
        .ordinary_failure());
        assert!(!ProcessOutcome {
            code: None,
            signal: Some(::libc::SIGTERM),
            timed_out: false
        }
        .ordinary_failure());
        assert!(!ProcessOutcome {
            code: Some(1),
            signal: None,
            timed_out: true
        }
        .ordinary_failure());
    }

    const SUPERVISOR_HELPER_MODE: &str = "EPIPE_SUPERVISOR_HELPER_MODE";
    const SUPERVISOR_PID_FILE: &str = "EPIPE_SUPERVISOR_PID_FILE";
    const INHERITED_FD_PATH: &str = "EPIPE_INHERITED_FD_PATH";
    const INHERITED_FD_SHA256: &str = "EPIPE_INHERITED_FD_SHA256";

    fn run_supervisor_helper_if_requested() -> bool {
        let Some(mode) =
            wasm_direct_example_base::setting_os(SUPERVISOR_HELPER_MODE)
        else {
            return false;
        };
        let mode = mode.to_string_lossy();
        let mut pipe = [0_i32; 2];
        assert_eq!(unsafe { ::libc::pipe(pipe.as_mut_ptr()) }, 0);
        let descendant = unsafe { ::libc::fork() };
        assert!(descendant >= 0);
        if descendant == 0 {
            unsafe {
                ::libc::close(pipe[0]);
                if mode == "escaped-session" {
                    assert!(::libc::setsid() >= 0);
                }
                if mode != "normal-descendant" {
                    ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN);
                }
                let ready = [1_u8; 1];
                let _ =
                    ::libc::write(pipe[1], ready.as_ptr().cast(), ready.len());
                ::libc::close(pipe[1]);
                if mode == "normal-descendant" {
                    ::libc::_exit(0);
                }
                loop {
                    ::libc::pause();
                }
            }
        }
        unsafe {
            ::libc::close(pipe[1]);
            let mut ready = [0_u8; 1];
            assert_eq!(
                ::libc::read(pipe[0], ready.as_mut_ptr().cast(), ready.len()),
                1
            );
            ::libc::close(pipe[0]);
        }
        if mode == "normal-descendant" {
            thread::sleep(Duration::from_millis(50));
        }
        let pid_file = PathBuf::from(
            wasm_direct_example_base::setting_os(SUPERVISOR_PID_FILE)
                .expect("supervisor helper PID file is missing"),
        );
        fs::write(
            pid_file,
            format!("LEADER_PID={}\nDESCENDANT_PID={descendant}\n", unsafe {
                ::libc::getpid()
            }),
        )
        .unwrap();
        if matches!(mode.as_ref(), "timeout" | "drop") {
            unsafe {
                ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN);
                loop {
                    ::libc::pause();
                }
            }
        }
        true
    }

    fn supervisor_command(
        test_name: &str,
        mode: &str,
        pid_file: &Path,
    ) -> Command {
        let mut command = Command::new(
            wasm_direct_example_base::current_executable().unwrap(),
        );
        command
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env(SUPERVISOR_HELPER_MODE, mode)
            .env(SUPERVISOR_PID_FILE, pid_file);
        command
    }

    fn wait_for_supervisor_pids(path: &Path) -> (i32, i32) {
        let deadline = checked_deadline(
            Duration::from_secs(5),
            "supervisor PID-file deadline",
        )
        .unwrap();
        loop {
            match fs::read_to_string(path) {
                Ok(contents) => {
                    let parse = |name: &str| {
                        contents.lines().find_map(|line| {
                            line.strip_prefix(name)?.parse::<i32>().ok()
                        })
                    };
                    if let (Some(leader), Some(descendant)) =
                        (parse("LEADER_PID="), parse("DESCENDANT_PID="))
                    {
                        return (leader, descendant);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!(
                    "cannot inspect supervisor helper PID file {}: {error}",
                    path.display()
                ),
            }
            assert!(
                Instant::now() < deadline,
                "supervisor helper did not publish its PIDs"
            );
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn assert_process_group_absent(leader: i32, descendant: i32) {
        assert!(
            !Path::new(&format!("/proc/{leader}")).exists(),
            "leader {leader} remains in /proc"
        );
        assert!(
            !Path::new(&format!("/proc/{descendant}")).exists(),
            "descendant {descendant} remains in /proc"
        );
        let population = process_group_population(leader).unwrap();
        assert_eq!(population.non_zombie, 0);
        assert_eq!(population.zombie, 0);
        assert!(!process_group_exists(leader).unwrap());
        assert!(adopted_direct_children().unwrap().is_empty());
    }

    fn run_supervisor_exit_case(test_name: &str, mode: &str) {
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let directory = test_temp_directory("supervisor-exit");
        fs::create_dir(&directory).unwrap();
        let pid_file = directory.join("pids");
        let mut command = supervisor_command(test_name, mode, &pid_file);
        let outcome = run_one_command(
            &mut command,
            &directory.join("stdout"),
            &directory.join("stderr"),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_millis(1),
            &[],
        )
        .unwrap();
        assert!(outcome.success());
        let (leader, descendant) = wait_for_supervisor_pids(&pid_file);
        assert_process_group_absent(leader, descendant);
        assert!(!SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn child_group_kills_term_ignoring_descendant_after_leader_exit() {
        if run_supervisor_helper_if_requested() {
            return;
        }
        run_supervisor_exit_case(
            "tests::child_group_kills_term_ignoring_descendant_after_leader_exit",
            "ignore-term-descendant",
        );
    }

    #[test]
    fn child_group_reaps_normal_exit_descendant_after_leader_exit() {
        if run_supervisor_helper_if_requested() {
            return;
        }
        run_supervisor_exit_case(
            "tests::child_group_reaps_normal_exit_descendant_after_leader_exit",
            "normal-descendant",
        );
    }

    #[test]
    fn child_group_kills_term_ignoring_descendant_that_escapes_with_setsid() {
        if run_supervisor_helper_if_requested() {
            return;
        }
        run_supervisor_exit_case(
            "tests::child_group_kills_term_ignoring_descendant_that_escapes_with_setsid",
            "escaped-session",
        );
    }

    #[test]
    fn child_group_timeout_kills_term_ignoring_leader_and_descendant() {
        if run_supervisor_helper_if_requested() {
            return;
        }
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let directory = test_temp_directory("supervisor-timeout");
        fs::create_dir(&directory).unwrap();
        let pid_file = directory.join("pids");
        let mut command = supervisor_command(
            "tests::child_group_timeout_kills_term_ignoring_leader_and_descendant",
            "timeout",
            &pid_file,
        );
        let outcome = run_one_command(
            &mut command,
            &directory.join("stdout"),
            &directory.join("stderr"),
            Duration::from_millis(100),
            Duration::from_millis(100),
            Duration::from_millis(1),
            &[],
        )
        .unwrap();
        assert!(outcome.timed_out);
        let (leader, descendant) = wait_for_supervisor_pids(&pid_file);
        assert_process_group_absent(leader, descendant);
        assert!(!SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn child_group_drop_kills_term_ignoring_leader_and_descendant() {
        if run_supervisor_helper_if_requested() {
            return;
        }
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let directory = test_temp_directory("supervisor-drop");
        fs::create_dir(&directory).unwrap();
        let pid_file = directory.join("pids");
        let mut command = supervisor_command(
            "tests::child_group_drop_kills_term_ignoring_leader_and_descendant",
            "drop",
            &pid_file,
        );
        command.stdout(Stdio::from(
            create_log(&directory.join("stdout")).unwrap(),
        ));
        command.stderr(Stdio::from(
            create_log(&directory.join("stderr")).unwrap(),
        ));
        let child = ChildGroup::spawn(&mut command, &[]).unwrap();
        let (leader, descendant) = wait_for_supervisor_pids(&pid_file);
        assert_eq!(child.pgid, leader);
        drop(child);
        assert_process_group_absent(leader, descendant);
        assert!(!SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pinned_rustc_descriptor_is_inherited_only_by_configured_cargo_child() {
        if let Some(path) =
            wasm_direct_example_base::setting_os(INHERITED_FD_PATH)
        {
            let expected =
                wasm_direct_example_base::setting(INHERITED_FD_SHA256).unwrap();
            assert_eq!(hash_file(Path::new(&path)).unwrap(), expected);
            return;
        }
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let directory = test_temp_directory("inherited-rustc-fd");
        fs::create_dir(&directory).unwrap();
        let rustc = File::open("/bin/true").unwrap();
        let descriptor = rustc.as_raw_fd();
        let descriptor_path =
            PathBuf::from(format!("/proc/self/fd/{descriptor}"));
        let expected = hash_file(&descriptor_path).unwrap();
        let flags_before =
            unsafe { ::libc::fcntl(descriptor, ::libc::F_GETFD) };
        assert_ne!(flags_before & ::libc::FD_CLOEXEC, 0);

        let mut command = Command::new(
            wasm_direct_example_base::current_executable().unwrap(),
        );
        command
            .arg("--exact")
            .arg("tests::pinned_rustc_descriptor_is_inherited_only_by_configured_cargo_child")
            .arg("--nocapture")
            .env(INHERITED_FD_PATH, &descriptor_path)
            .env(INHERITED_FD_SHA256, &expected);
        inherit_descriptor_for_command(&mut command, descriptor);
        let outcome = run_one_command(
            &mut command,
            &directory.join("stdout"),
            &directory.join("stderr"),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_millis(1),
            &[],
        )
        .unwrap();
        assert!(outcome.success());
        let flags_after = unsafe { ::libc::fcntl(descriptor, ::libc::F_GETFD) };
        assert_ne!(flags_after & ::libc::FD_CLOEXEC, 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn typed_oracle_requires_exact_runner_owned_record() {
        let expected = TypedRejection {
            kind: "NotFound".to_owned(),
            reason: "capability_not_found".to_owned(),
            stage: "capability_lookup".to_owned(),
        };
        assert_eq!(
            terminal_rejection(
                b"context\nEPIPE_REJECTION v=1 kind=NotFound reason=capability_not_found stage=capability_lookup\nError: Error { kind: NotFound }\n"
            ),
            Some(expected)
        );
        assert!(
            terminal_rejection(b"Error: Error { kind: NotFound }\n").is_none()
        );
        assert!(terminal_rejection(
            b"EPIPE_REJECTION v=1 kind=InvalidInput reason=capability_not_found stage=capability_lookup\nError: Error { kind: NotFound }\n"
        ).is_none());
        assert!(terminal_rejection(
            b"EPIPE_REJECTION v=1 kind=NotFound reason=capability_not_found stage=capability_lookup extra=x\nError: Error { kind: NotFound }\n"
        ).is_none());
        let noncanonical_spacing = b"EPIPE_REJECTION  v=1 kind=NotFound reason=capability_not_found stage=capability_lookup\nError: Error { kind: NotFound }\n";
        assert!(terminal_rejection(noncanonical_spacing).is_none());
        let scan = scan_rejections(noncanonical_spacing);
        assert_eq!(scan.marker_count, 1);
        assert_eq!(scan.malformed_count, 1);
    }

    #[test]
    fn negative_terminal_oracle_rejects_cross_channel_success_duplicate_and_forged_markers(
    ) {
        let expected = b"EPIPE_REJECTION v=1 kind=NotFound reason=capability_not_found stage=capability_lookup\nError: Error { kind: NotFound }\n";
        let passes = |stdout: &[u8], stderr: &[u8]| {
            negative_terminal_oracle(
                &scan_negative_terminal_evidence(stdout, stderr),
                "NotFound",
                "capability_not_found",
                "capability_lookup",
            )
        };
        assert!(passes(b"", expected));

        let success = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=9 observed_bytes=1 fold=crc32c fold_value=1 terminal=success\n";
        assert!(!passes(success, expected));
        let mut stderr_success = success.to_vec();
        stderr_success.extend_from_slice(expected);
        assert!(!passes(b"", &stderr_success));

        let rejection = b"EPIPE_REJECTION v=1 kind=NotFound reason=capability_not_found stage=capability_lookup\n";
        assert!(!passes(rejection, expected));
        let mut duplicate = rejection.to_vec();
        duplicate.extend_from_slice(expected);
        assert!(!passes(b"", &duplicate));

        let forged = b"diagnostic EPIPE_REJECTION v=1 kind=NotFound reason=capability_not_found stage=capability_lookup\n";
        let forged_scan = scan_rejections(forged);
        assert_eq!(forged_scan.marker_count, 1);
        assert_eq!(forged_scan.malformed_count, 1);
        assert!(!passes(forged, expected));
    }

    #[test]
    fn positive_terminal_oracle_rejects_duplicate_malformed_stale_and_truncated_records(
    ) {
        let producer = b"EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        let consumer = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        let evidence =
            |producer: &[u8], consumer: &[u8]| PositiveTerminalEvidence {
                producer: scan_success_terminals(producer),
                consumer: scan_success_terminals(consumer),
                producer_rejections: RejectionScan::default(),
                consumer_rejections: RejectionScan::default(),
                independent_bytes: 4096,
                independent_fold_value: 77,
            };
        assert!(positive_terminal_oracle(
            &evidence(producer, consumer),
            Fold::Crc32c
        ));
        for noncanonical in [
            "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=+41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success",
            "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=041 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success",
            "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=0004096 fold=crc32c fold_value=77 terminal=success",
            "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=4096 fold=crc32c fold_value=077 terminal=success",
        ] {
            assert!(parse_success_terminal_line(noncanonical).is_none());
            let scan = scan_success_terminals(noncanonical.as_bytes());
            assert_eq!(scan.marker_count, 1);
            assert_eq!(scan.malformed_count, 1);
        }

        let mut duplicate = producer.to_vec();
        duplicate.extend_from_slice(producer);
        assert!(!positive_terminal_oracle(
            &evidence(&duplicate, consumer),
            Fold::Crc32c
        ));
        let malformed = b"EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=4096 fold=crc32c terminal=success\n";
        assert!(!positive_terminal_oracle(
            &evidence(malformed, consumer),
            Fold::Crc32c
        ));
        let stale = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=40 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        assert!(!positive_terminal_oracle(
            &evidence(producer, stale),
            Fold::Crc32c
        ));
        let truncated = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=41 observed_bytes=4095 fold=crc32c fold_value=77 terminal=success\n";
        assert!(!positive_terminal_oracle(
            &evidence(producer, truncated),
            Fold::Crc32c
        ));
    }

    #[test]
    fn positive_terminal_oracle_scans_each_endpoints_stdout_stderr_union() {
        let producer = b"EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        let consumer = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        let malformed_consumer = b"EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=41 observed_bytes=4096 fold=crc32c terminal=success\n";
        let evidence =
            |producer_stdout: &[u8],
             producer_stderr: &[u8],
             consumer_stdout: &[u8],
             consumer_stderr: &[u8]| PositiveTerminalEvidence {
                producer: scan_success_terminal_channels(
                    producer_stdout,
                    producer_stderr,
                ),
                consumer: scan_success_terminal_channels(
                    consumer_stdout,
                    consumer_stderr,
                ),
                producer_rejections: scan_rejection_channels(
                    producer_stdout,
                    producer_stderr,
                ),
                consumer_rejections: scan_rejection_channels(
                    consumer_stdout,
                    consumer_stderr,
                ),
                independent_bytes: 4096,
                independent_fold_value: 77,
            };

        assert!(positive_terminal_oracle(
            &evidence(producer, b"", b"", consumer),
            Fold::Crc32c
        ));
        assert!(!positive_terminal_oracle(
            &evidence(producer, producer, consumer, b""),
            Fold::Crc32c
        ));
        assert!(!positive_terminal_oracle(
            &evidence(producer, b"", consumer, malformed_consumer),
            Fold::Crc32c
        ));
        assert!(!positive_terminal_oracle(
            &evidence(b"", producer, consumer, consumer),
            Fold::Crc32c
        ));
        assert!(!positive_terminal_oracle(
            &evidence(producer, b"EPIPE_TERMINAL malformed\n", b"", consumer,),
            Fold::Crc32c
        ));
        let rejection = b"EPIPE_REJECTION v=1 kind=InvalidInput reason=forged stage=terminal\n";
        assert!(!positive_terminal_oracle(
            &evidence(producer, rejection, b"", consumer),
            Fold::Crc32c
        ));

        let forged = b"diagnostic prefix EPIPE_TERMINAL v=1 role=producer origin=host run_tag=41 observed_bytes=4096 fold=crc32c fold_value=77 terminal=success\n";
        let forged_scan = scan_success_terminals(forged);
        assert_eq!(forged_scan.marker_count, 1);
        assert_eq!(forged_scan.malformed_count, 1);
        assert!(!positive_terminal_oracle(
            &evidence(producer, forged, b"", consumer),
            Fold::Crc32c
        ));

        let mut same_line_duplicate =
            producer.strip_suffix(b"\n").unwrap().to_vec();
        same_line_duplicate.extend_from_slice(b" EPIPE_TERMINAL forged\n");
        let duplicate_scan = scan_success_terminals(&same_line_duplicate);
        assert_eq!(duplicate_scan.marker_count, 2);
        assert_eq!(duplicate_scan.malformed_count, 1);
        assert!(!positive_terminal_oracle(
            &evidence(&same_line_duplicate, b"", b"", consumer),
            Fold::Crc32c
        ));
    }

    #[test]
    fn local_path_closure_reaches_build_dependencies() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .unwrap()
            .canonicalize()
            .unwrap();
        let manifest =
            |relative: &str| repo.join(relative).to_string_lossy().into_owned();
        let document = format!(
            concat!(
                r#"{{"packages":["#,
                r#"{{"id":"runner","name":"runner","source":null,"manifest_path":"{}","targets":[{{"src_path":"{}"}}]}},"#,
                r#"{{"id":"guest","name":"guest","source":null,"manifest_path":"{}","targets":[{{"src_path":"{}"}}]}},"#,
                r#"{{"id":"core","name":"wasm-direct-core","source":null,"manifest_path":"{}","targets":[{{"src_path":"{}"}},{{"src_path":"{}"}}]}},"#,
                r#"{{"id":"bindgen","name":"wasm-direct-bindgen","source":null,"manifest_path":"{}","readme":"../../README.md","targets":[{{"src_path":"{}"}}]}},"#,
                r#"{{"id":"vendored","name":"wasmtime-internal-core","source":null,"manifest_path":"{}","targets":[{{"src_path":"{}"}}]}},"#,
                r#"{{"id":"registry","name":"serde","source":"registry+https://example.invalid/index","manifest_path":"/registry/serde/Cargo.toml","targets":[{{"src_path":"/registry/serde/src/lib.rs"}}]}}"#,
                r#"],"resolve":{{"nodes":["#,
                r#"{{"id":"runner","deps":[{{"pkg":"core"}}]}},"#,
                r#"{{"id":"guest","deps":[{{"pkg":"core"}}]}},"#,
                r#"{{"id":"core","deps":[{{"pkg":"bindgen"}},{{"pkg":"vendored"}}]}},"#,
                r#"{{"id":"bindgen","deps":[{{"pkg":"registry"}}]}},"#,
                r#"{{"id":"vendored","deps":[]}},"#,
                r#"{{"id":"registry","deps":[]}}]}}}}"#,
            ),
            manifest("contrib/demo-cxl-guest-runner/Cargo.toml"),
            manifest("contrib/demo-cxl-guest-runner/src/main.rs"),
            manifest("contrib/demo-cxl-guest/Cargo.toml"),
            manifest("contrib/demo-cxl-guest/src/lib.rs"),
            manifest("crates/wasm-direct-core/Cargo.toml"),
            manifest("crates/wasm-direct-core/src/lib.rs"),
            manifest("crates/wasm-direct-core/build.rs"),
            manifest("crates/wasm-direct-bindgen/Cargo.toml"),
            manifest("crates/wasm-direct-bindgen/src/lib.rs"),
            manifest("3rd/wasmtime/crates/core/Cargo.toml"),
            manifest("3rd/wasmtime/crates/core/src/lib.rs"),
        );
        let runner = "runner".to_owned();
        let guest = "guest".to_owned();
        let closure = parse_local_path_closure(
            &repo,
            document.as_bytes(),
            &[&runner, &guest],
        )
        .unwrap();
        assert_eq!(closure.len(), 5);
        let names = closure
            .iter()
            .map(|package| package.name.as_str())
            .collect::<BTreeSet<_>>();
        assert!(names.contains("wasm-direct-bindgen"));
        assert!(!names.contains("serde"));
        let vendored = closure
            .iter()
            .find(|package| package.name == "wasmtime-internal-core")
            .unwrap();
        assert!(vendored
            .support_paths
            .contains(&PathBuf::from("3rd/wasmtime/Cargo.toml")));
        let bindgen = closure
            .iter()
            .find(|package| package.name == "wasm-direct-bindgen")
            .unwrap();
        assert!(bindgen.support_paths.contains(&PathBuf::from("README.md")));
    }

    #[test]
    fn campaign_direct_dependencies_are_exactly_local_dynstat_and_libc() {
        let manifest = fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        )
        .unwrap();
        let mut in_dependencies = false;
        let mut dependencies = BTreeSet::new();
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                in_dependencies = line == "[dependencies]";
            } else if in_dependencies
                && !line.is_empty()
                && !line.starts_with('#')
            {
                dependencies.insert(
                    line.split_once('=')
                        .expect("dependency must use key = value")
                        .0
                        .trim()
                        .to_owned(),
                );
            }
        }
        assert_eq!(
            dependencies,
            BTreeSet::from(["dynstat".to_owned(), "libc".to_owned()])
        );
    }

    #[test]
    fn campaign_process_inherits_no_inotify_watches() {
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        assert_eq!(self_inotify_watch_count().unwrap(), 0);
    }

    #[test]
    fn source_mutation_watch_detects_write_and_closes_cleanly() {
        let _guard = SUPERVISOR_TEST_LOCK.lock().unwrap();
        let root = test_temp_directory("source-watch");
        let repo = root.join("repo");
        let source = repo.join("src/lib.rs");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"initial\n").unwrap();
        let entries = vec![SourceEntry {
            relative: PathBuf::from("src/lib.rs"),
            bytes: 8,
            sha256: sha256_hex(b"initial\n"),
        }];
        let watch = SourceMutationWatch::start(&repo, &entries).unwrap();
        assert_eq!(watch.directory_count(), 1);
        assert!(self_inotify_watch_count().unwrap() >= 1);
        fs::write(&source, b"changed\n").unwrap();
        let report = watch.finish().unwrap();
        assert!(report.detected);
        assert!(!report.events.is_empty());
        assert!(report
            .events
            .iter()
            .any(|event| event.contains("src/lib.rs")));
        assert_eq!(self_inotify_watch_count().unwrap(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn owned_scripts_are_excluded_and_rejected() {
        let owned = SourceEntry {
            relative: "contrib/example/run.sh".into(),
            bytes: 1,
            sha256: "x".to_owned(),
        };
        let vendored = SourceEntry {
            relative: "3rd/example/build.py".into(),
            bytes: 1,
            sha256: "y".to_owned(),
        };
        assert!(assert_no_owned_scripts(&[owned]).is_err());
        assert!(assert_no_owned_scripts(&[vendored]).is_ok());
        assert!(!owned_source_file_selected(Path::new("run.sh")));
        assert!(!owned_source_file_selected(Path::new("tool.py")));
        assert!(owned_source_file_selected(Path::new("lib.rs")));
        assert!(owned_source_file_selected(Path::new("grammar.lalrpop")));
    }

    #[test]
    fn capability_identity_requires_scalar_guest_and_excludes_legacy_guest() {
        let scalar_package = LocalPackage {
            id: "scalar".to_owned(),
            name: REQUIRED_GUEST_PACKAGE.to_owned(),
            manifest_relative: REQUIRED_GUEST_MANIFEST.into(),
            root_relative: "contrib/demo-epipe-guest".into(),
            source_roots: vec!["contrib/demo-epipe-guest/src".into()],
            support_paths: vec![REQUIRED_GUEST_MANIFEST.into()],
        };
        assert!(validate_capability_package_identity(::std::slice::from_ref(
            &scalar_package
        ))
        .is_ok());
        let mut legacy_package = scalar_package.clone();
        legacy_package.id = "legacy".to_owned();
        legacy_package.name = "demo-cxl-guest".to_owned();
        legacy_package.root_relative = LEGACY_GUEST_ROOT.into();
        assert!(validate_capability_package_identity(&[
            scalar_package,
            legacy_package,
        ])
        .is_err());

        let scalar_entries = vec![
            SourceEntry {
                relative: REQUIRED_GUEST_MANIFEST.into(),
                bytes: 1,
                sha256: "manifest".to_owned(),
            },
            SourceEntry {
                relative: REQUIRED_GUEST_SOURCE.into(),
                bytes: 1,
                sha256: "source".to_owned(),
            },
        ];
        assert!(validate_capability_source_identity(&scalar_entries).is_ok());
        let mut with_legacy = scalar_entries;
        with_legacy.push(SourceEntry {
            relative: format!("{LEGACY_GUEST_ROOT}/src/lib.rs").into(),
            bytes: 1,
            sha256: "legacy".to_owned(),
        });
        assert!(validate_capability_source_identity(&with_legacy).is_err());
    }

    #[test]
    fn mutation_injection_fails_prebuild_and_postbuild_brackets() {
        let directory = test_temp_directory("bracket-mutation");
        let repo = directory.join("repo");
        let snapshot = directory.join("snapshot");
        fs::create_dir_all(repo.join("src")).unwrap();
        let source = repo.join("src/input.rs");
        fs::write(&source, b"pub const VALUE: u8 = 1;\n").unwrap();
        let roots = vec![PathBuf::from("src")];
        let entries = collect_source_entries(&repo, &roots).unwrap();
        let initial = render_source_manifest(&entries);
        snapshot_sources(&repo, &snapshot, &entries).unwrap();

        fs::write(&source, b"pub const VALUE: u8 = 2;\n").unwrap();
        let persistent_live = render_source_manifest(
            &collect_source_entries(&repo, &roots).unwrap(),
        );
        let frozen = render_source_manifest(
            &collect_snapshot_entries(&snapshot).unwrap(),
        );
        assert!(validate_pre_build_bracket(
            "injected-persistent",
            &initial,
            &persistent_live,
            &frozen,
        )
        .is_err());

        fs::write(&source, b"pub const VALUE: u8 = 1;\n").unwrap();
        let pre_live = render_source_manifest(
            &collect_source_entries(&repo, &roots).unwrap(),
        );
        let pre_snapshot = render_source_manifest(
            &collect_snapshot_entries(&snapshot).unwrap(),
        );
        validate_pre_build_bracket(
            "injected-during",
            &initial,
            &pre_live,
            &pre_snapshot,
        )
        .unwrap();
        fs::write(&source, b"pub const VALUE: u8 = 3;\n").unwrap();
        let post_live = render_source_manifest(
            &collect_source_entries(&repo, &roots).unwrap(),
        );
        let post_snapshot = render_source_manifest(
            &collect_snapshot_entries(&snapshot).unwrap(),
        );
        assert!(validate_post_build_bracket(
            "injected-during",
            &initial,
            &pre_live,
            &pre_snapshot,
            &post_live,
            &post_snapshot,
        )
        .is_err());

        thaw_snapshot(&snapshot);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dep_info_cross_check_hashes_files_and_rejects_unsnapshotted_inputs() {
        let directory = test_temp_directory("dep-info");
        let repo = directory.join("repo");
        let output = directory.join("output");
        let target = directory.join("target");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(target.join("deps")).unwrap();
        fs::create_dir(&output).unwrap();
        let source = repo.join("src/input.rs");
        let generated = target.join("deps/generated.rs");
        fs::write(&source, b"pub fn input() {}\n").unwrap();
        fs::write(&generated, b"generated\n").unwrap();
        let depfile = target.join("deps/input.d");
        fs::write(
            &depfile,
            format!(
                "{}: {} {}\n\n# env-dep:CARGO_PKG_NAME=fixture\n",
                target.join("deps/input.o").display(),
                source.display(),
                generated.display(),
            ),
        )
        .unwrap();
        let entries =
            collect_source_entries(&repo, &[PathBuf::from("src")]).unwrap();
        let mut config = test_config();
        config.repo = repo.clone();
        config.output = output.clone();
        config.target_dir = target.clone();
        let frozen =
            capture_dep_info_manifest(&config, "complete", &target, &entries)
                .unwrap();
        let manifest = fs::read_to_string(frozen.path).unwrap();
        assert!(manifest.contains("record\tsha256\tbytes\tpath"));
        assert!(manifest.contains("deps/input.d"));
        assert!(manifest.contains("src/input.rs"));
        assert!(!manifest.contains("generated.rs"));

        let missing = repo.join("src/not-snapshotted.rs");
        fs::write(&missing, b"pub fn missing() {}\n").unwrap();
        fs::write(
            &depfile,
            format!(
                "{}: {} {}\n",
                target.join("deps/input.o").display(),
                source.display(),
                missing.display(),
            ),
        )
        .unwrap();
        assert!(capture_dep_info_manifest(
            &config,
            "incomplete",
            &target,
            &entries,
        )
        .is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    fn test_temp_directory(label: &str) -> PathBuf {
        wasm_direct_example_base::temporary_root().join(format!(
            "epipe-capability-{label}-{}-{}",
            ::std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn thaw_snapshot(snapshot: &Path) {
        let mut directories = Vec::new();
        collect_directories(snapshot, &mut directories).unwrap();
        for directory in directories {
            set_mode(&directory, 0o755).unwrap();
        }
    }

    #[test]
    fn snapshot_containment_detects_output_recursion() {
        let source = Path::new("/repo/examples/cxl-experiments/runner");
        assert!(path_is_within(
            source,
            Path::new("/repo/examples/cxl-experiments/runner/results/run")
        ));
        assert!(path_is_within(source, source));
        assert!(!path_is_within(
            source,
            Path::new("/repo/target/experiments/run")
        ));
        assert!(!path_is_within(
            source,
            Path::new("/repo/examples/cxl-experiments/runner-other/run")
        ));
    }

    fn test_config() -> Config {
        let executable_identity =
            capture_executable_identity(Path::new("/bin/true"), "test tool")
                .unwrap();
        let cargo_executable = Arc::new(File::open("/bin/true").unwrap());
        let rustc_executable = Arc::new(File::open("/bin/true").unwrap());
        Config {
            repo: "/repo".into(),
            output: "/out".into(),
            work_dir: "/work".into(),
            target_dir: "/target".into(),
            runner_source: "/runner".into(),
            wasm_source: "/guest.wasm".into(),
            aot_source: None,
            cargo: PathBuf::from(format!(
                "/proc/self/fd/{}",
                cargo_executable.as_raw_fd()
            )),
            rustc: PathBuf::from(format!(
                "/proc/self/fd/{}",
                rustc_executable.as_raw_fd()
            )),
            cargo_identity: CargoIdentity {
                invocation: executable_identity.clone(),
                backend: executable_identity.clone(),
                rustc_invocation: executable_identity.clone(),
                rustc_backend: executable_identity,
                invocation_version: "test".to_owned(),
                backend_version: "test".to_owned(),
                rustc_invocation_version: "test".to_owned(),
                rustc_backend_version: "test".to_owned(),
            },
            cargo_executable,
            rustc_executable,
            runner_package: "runner".to_owned(),
            guest_package: REQUIRED_GUEST_PACKAGE.to_owned(),
            build: false,
            source_paths: Vec::new(),
            local_packages: Vec::new(),
            cargo_metadata_initial_sha256: "metadata-test".to_owned(),
            evidence_class: EvidenceClass::Smoke,
            stream_bytes: 1 << 20,
            payload_seed: 1,
            region_requested: 16 << 20,
            region_bytes: 16 << 20,
            chunk_bytes: 64 << 10,
            capacity: 16,
            pool_min_chunks: 8,
            capability: 24,
            unknown_capability: 25,
            fold: Fold::Crc32c,
            case_timeout: Duration::from_secs(1),
            peer_timeout_ms: 100,
            excess_wait_ms: 101,
            kill_grace: Duration::from_millis(20),
            poll: Duration::from_millis(1),
            build_timeout: Duration::from_secs(1),
            cpu_set: Vec::new(),
            host_page_bytes: 4096,
            inotify_watch_count_initial: 0,
            embedded_self_source_sha256: "test".to_owned(),
            external_cargo_config_candidates: Vec::new(),
        }
    }
}
