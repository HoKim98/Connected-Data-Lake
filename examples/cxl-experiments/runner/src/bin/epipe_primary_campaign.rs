//! Standalone, dependency-light driver for the WebAssembly-originated ePipe
//! primary campaign.
//!
//! The driver deliberately owns scheduling, process supervision, integrity
//! hashing, CSV emission, and inference. It invokes executables directly; it
//! never evaluates a shell command and never delegates analysis to Python.
//! Every failed or timed-out arm remains in the raw CSV and makes the campaign
//! incomplete. No retry or outlier-removal path exists.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    error::Error,
    ffi::{CString, OsStr, OsString},
    fmt::{self, Write as _},
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    mem,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{
            AtomicBool, AtomicI32, AtomicU64, Ordering as AtomicOrdering,
        },
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use dynstat::{
    clock_resolution_ns, embedded_source_bytes as linked_dynstat_source_bytes,
    TrialTimer, TrialTiming, CLOCK_ID as DYNSTAT_CLOCK_ID,
    TRIAL_SCHEMA as DYNSTAT_TRIAL_SCHEMA,
};

mod primary_cli_schema;
use primary_cli_schema::{
    PRIMARY_DELEGATED_PROVENANCE_SCHEMA,
    PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY,
    PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS, PRIMARY_FLAG_OPTIONS,
    PRIMARY_SOURCE_WATCH_MODE_FALLBACK, PRIMARY_SOURCE_WATCH_MODE_INOTIFY,
    PRIMARY_VALUE_OPTIONS,
};

type AppResult<T> = Result<T, Box<dyn Error>>;

const ARMS: [Arm; 5] =
    [Arm::Guest, Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp];
const FOLDS: [Fold; 2] = [Fold::Fnv, Fold::Crc32c];
const CONTROLS: [Arm; 4] = [Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp];
static TERMINATION_SIGNAL: AtomicI32 = AtomicI32::new(0);
static PROCESS_CLEANUP_FAILED: AtomicBool = AtomicBool::new(false);
static ADOPTED_CHILDREN_REAPED: AtomicU64 = AtomicU64::new(0);
static ACTIVE_DIRECT_CHILDREN: Mutex<BTreeSet<i32>> =
    Mutex::new(BTreeSet::new());
const DRIVER_SOURCE_RELATIVE: &str =
    "examples/cxl-experiments/runner/src/bin/epipe_primary_campaign.rs";
const EMBEDDED_DRIVER_SOURCE: &str = include_str!("epipe_primary_campaign.rs");
const FINAL_CONTRACT_RELATIVE: &str =
    "examples/cxl-experiments/runner/config/epipe-primary.conf";
const EMBEDDED_FINAL_CONTRACT: &str =
    include_str!("../../config/epipe-primary.conf");
const DYNSTAT_SOURCE_RELATIVE: &str = "crates/dynstat/src/lib.rs";
const RUSTC_VERSION_PROVENANCE_KEY: &str = "rustc_vv_sha256";
const CARGO_VERSION_PROVENANCE_KEY: &str = "cargo_vv_sha256";
const EMBEDDED_DYNSTAT_SOURCE: &[u8] =
    include_bytes!("../../../../../crates/dynstat/src/lib.rs");
const TRIAL_TIMING_BOUNDARY: &str =
    "prepared-before-first-peer-spawn-through-declared-peer-completion";
const TRIAL_TIMING_UNIT: &str = "integer-nanoseconds";
const TRIAL_TIMING_SECONDS: &str = "derived-from-elapsed-ns-after-stop";
const TRIAL_TIMING_ORACLE: &str = "outside";
const TRIAL_TIMING_FAILURE_POLICY: &str =
    "missing-or-zero-timing-is-retained-failure";
const TRIAL_CSV_HEADER: &str = "session,trial,warmup,fold,rotation,position,arm,timing_schema,timing_clock,timing_boundary,timing_status,start_ns,stop_ns,elapsed_ns,seconds_derived,bytes,status,rc,outer_trial,signal,oracle,expected_fold,buffer_requested_bytes,buffer_effective_bytes,log,run_tag";
const SCHEDULE_CSV_HEADER: &str =
    "session,outer_trial,warmup,trial,fold,rotation,arm_order";
const MAX_OBSERVATION_DURATION: Duration = Duration::from_secs(1740);
const MAX_OBSERVATION_WITH_CLEANUP: Duration = Duration::from_secs(1800);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Arm {
    Guest,
    Host,
    Window,
    Pipe,
    Tcp,
}

impl Arm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Guest => "guest",
            Self::Host => "host",
            Self::Window => "window",
            Self::Pipe => "pipe",
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for Arm {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Fold {
    Fnv,
    Crc32c,
}

impl Fold {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }

    fn initial(self) -> u64 {
        match self {
            Self::Fnv => 0xcbf2_9ce4_8422_2325,
            Self::Crc32c => 0xffff_ffff,
        }
    }

    fn update(self, state: u64, bytes: &[u8]) -> u64 {
        match self {
            Self::Fnv => fnv1a(state, bytes),
            Self::Crc32c => crc32c_software(state, bytes),
        }
    }
}

impl fmt::Display for Fold {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum EvidenceCriterion {
    TransportConfirmatory,
    IntegrityOnly,
}

#[derive(Clone, Debug)]
struct PinnedTool {
    label: &'static str,
    configured_path: PathBuf,
    canonical_path: PathBuf,
    expected_sha256: String,
    file: Arc<File>,
    executable_path: PathBuf,
}

#[derive(Clone, Debug)]
struct FinalToolIdentities {
    cargo: PinnedTool,
    rustc: PinnedTool,
    git: PinnedTool,
    sysroot: PathBuf,
}

fn cargo_profile_directory(profile: &str) -> &str {
    match profile {
        "dev" | "test" => "debug",
        "release" | "bench" => "release",
        custom => custom,
    }
}

impl EvidenceCriterion {
    fn parse(value: &str) -> AppResult<Self> {
        match value {
            "transport-confirmatory" => Ok(Self::TransportConfirmatory),
            "integrity-only" => Ok(Self::IntegrityOnly),
            _ => Err(format!(
                "--criterion must be transport-confirmatory or integrity-only, got {value:?}"
            )
            .into()),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::TransportConfirmatory => "transport-confirmatory",
            Self::IntegrityOnly => "integrity-only",
        }
    }
}

fn contract_value<'a>(
    contract: &'a BTreeMap<String, String>,
    key: &str,
) -> AppResult<&'a str> {
    contract
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("final contract lacks {key}").into())
}

fn require_sha256_text(value: &str, label: &str) -> AppResult<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(format!("{label} is not canonical SHA-256 text").into());
    }
    Ok(())
}

impl PinnedTool {
    /// Pins the tool that is on disk right now.
    ///
    /// The identity a run needs is that the binary it measured with is the
    /// one binary throughout: opened once, read through the open descriptor
    /// and through the path, and re-read the same way at every later bracket.
    /// Which build of the toolchain that is, is the disk's answer and not a
    /// number written down beside it — a written-down hash names one
    /// installation and turns every toolchain update into a failure that says
    /// nothing about the measurement.
    fn capture(label: &'static str, configured_path: &Path) -> AppResult<Self> {
        if !configured_path.is_absolute() {
            return Err(format!(
                "transport-confirmatory {label} path must be absolute: {}",
                configured_path.display()
            )
            .into());
        }
        let link_metadata =
            fs::symlink_metadata(configured_path).map_err(|error| {
                format!(
                    "cannot stat transport-confirmatory {label} {}: {error}",
                    configured_path.display()
                )
            })?;
        if !link_metadata.is_file()
            || link_metadata.file_type().is_symlink()
            || link_metadata.mode() & 0o111 == 0
        {
            return Err(format!(
                "transport-confirmatory {label} must be an executable regular non-symlink file: {}",
                configured_path.display()
            )
            .into());
        }
        let canonical_path = fs::canonicalize(configured_path)?;
        if canonical_path != configured_path {
            return Err(format!(
                "transport-confirmatory {label} path is not canonical: configured={} canonical={}",
                configured_path.display(),
                canonical_path.display()
            )
            .into());
        }
        let file = Arc::new(File::open(configured_path)?);
        let opened = file.metadata()?;
        let current = fs::metadata(configured_path)?;
        if opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(format!(
                "transport-confirmatory {label} changed while it was opened"
            )
            .into());
        }
        let executable_path = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            ::std::process::id(),
            file.as_raw_fd()
        ));
        let pinned_sha256 = sha256_file(&executable_path)?;
        let path_sha256 = sha256_file(configured_path)?;
        if pinned_sha256 != path_sha256 {
            return Err(format!(
                "transport-confirmatory {label} read two different files: pinned={pinned_sha256} path={path_sha256}"
            )
            .into());
        }
        require_sha256_text(&pinned_sha256, label)?;
        Ok(Self {
            label,
            configured_path: configured_path.to_owned(),
            canonical_path,
            expected_sha256: pinned_sha256,
            file,
            executable_path,
        })
    }

    fn validate(&self) -> AppResult<()> {
        let link_metadata = fs::symlink_metadata(&self.configured_path)
            .map_err(|error| {
                format!(
                    "cannot restat pinned {} {}: {error}",
                    self.label,
                    self.configured_path.display()
                )
            })?;
        if !link_metadata.is_file()
            || link_metadata.file_type().is_symlink()
            || link_metadata.mode() & 0o111 == 0
        {
            return Err(format!(
                "pinned {} path ceased to be an executable regular non-symlink file",
                self.label
            )
            .into());
        }
        let canonical = fs::canonicalize(&self.configured_path)?;
        let opened = self.file.metadata()?;
        let current = fs::metadata(&self.configured_path)?;
        let pinned_sha256 = sha256_file(&self.executable_path)?;
        let path_sha256 = sha256_file(&self.configured_path)?;
        if canonical != self.canonical_path
            || opened.dev() != current.dev()
            || opened.ino() != current.ino()
            || pinned_sha256 != self.expected_sha256
            || path_sha256 != self.expected_sha256
        {
            return Err(format!(
                "pinned {} identity changed: canonical={} dev_inode_path={}:{} dev_inode_pinned={}:{} path_sha256={} pinned_sha256={} expected_sha256={}",
                self.label,
                canonical.display(),
                current.dev(),
                current.ino(),
                opened.dev(),
                opened.ino(),
                path_sha256,
                pinned_sha256,
                self.expected_sha256
            )
            .into());
        }
        Ok(())
    }
}

impl FinalToolIdentities {
    fn capture(config: &Config) -> AppResult<Self> {
        let contract = parse_contract(EMBEDDED_FINAL_CONTRACT)?;
        for (key, configured) in [
            ("cargo_command", &config.cargo),
            ("rustc_command", &config.rustc),
            ("git_command", &config.git),
        ] {
            if configured != Path::new(contract_value(&contract, key)?) {
                return Err(format!(
                    "transport-confirmatory {key} differs from the source-frozen absolute path: {}",
                    configured.display()
                )
                .into());
            }
        }
        let sysroot =
            PathBuf::from(contract_value(&contract, "toolchain_sysroot")?);
        if !sysroot.is_absolute() || fs::canonicalize(&sysroot)? != sysroot {
            return Err(format!(
                "source-frozen toolchain sysroot is not an absolute canonical directory: {}",
                sysroot.display()
            )
            .into());
        }
        let cargo = PinnedTool::capture("cargo", &config.cargo)?;
        let rustc = PinnedTool::capture("rustc", &config.rustc)?;
        let git = PinnedTool::capture("git", &config.git)?;
        let expected_bin = sysroot.join("bin");
        if cargo.canonical_path.parent() != Some(expected_bin.as_path())
            || rustc.canonical_path.parent() != Some(expected_bin.as_path())
        {
            return Err(
                "source-frozen cargo and rustc are not regular binaries in the contracted sysroot/bin"
                    .into(),
            );
        }
        let tools = Self {
            cargo,
            rustc,
            git,
            sysroot,
        };
        tools.validate()?;
        Ok(tools)
    }

    fn validate(&self) -> AppResult<()> {
        self.cargo.validate()?;
        self.rustc.validate()?;
        self.git.validate()?;
        if fs::canonicalize(&self.sysroot)? != self.sysroot {
            return Err(
                "source-frozen toolchain sysroot identity changed".into()
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Config {
    repo: PathBuf,
    output: PathBuf,
    work_dir: PathBuf,
    target_dir: PathBuf,
    input: Option<PathBuf>,
    input_seed: u64,
    stream_bytes: u64,
    region_request: u64,
    region_bytes: u64,
    chunk_bytes: u64,
    credits: u64,
    ring_capacity: u64,
    pool_min_chunks: u64,
    window_slots: u64,
    blocks: usize,
    repetitions: usize,
    warmups: usize,
    seed: u64,
    max_sign_flips: usize,
    max_source_watch_directories: usize,
    criterion: EvidenceCriterion,
    cpus: String,
    cpu_ids: Vec<u32>,
    placement: String,
    producer_cpu_ids: Vec<u32>,
    consumer_cpu_ids: Vec<u32>,
    channel_credits: bool,
    arm_timeout: Duration,
    peer_timeout_ms: u64,
    poll_interval: Duration,
    kill_grace: Duration,
    build_timeout: Duration,
    capability: u64,
    profile: String,
    cargo: PathBuf,
    rustc: PathBuf,
    runner: PathBuf,
    foldpipe: PathBuf,
    foldwindow: PathBuf,
    wasm: PathBuf,
    aot: Option<PathBuf>,
    build_artifacts: bool,
    git: PathBuf,
    tcp_bind: Ipv4Addr,
    source_paths: Vec<PathBuf>,
    final_tools: Option<FinalToolIdentities>,
}

impl Config {
    fn parse<I>(arguments: I) -> AppResult<Self>
    where
        I: IntoIterator<Item = OsString>,
    {
        let mut args = arguments.into_iter();
        let _program = args.next();
        let mut values = HashMap::<String, OsString>::new();
        let mut source_paths = Vec::new();
        let mut build_artifacts = true;
        while let Some(raw) = args.next() {
            let flag = raw
                .to_str()
                .ok_or("CLI flags must be valid UTF-8")?
                .to_owned();
            match flag.as_str() {
                "--help" | "-h" => {
                    print_help();
                    return Err("help requested".into());
                }
                _ if PRIMARY_FLAG_OPTIONS.contains(&flag.as_str()) => {
                    build_artifacts = match flag.as_str() {
                        "--accept-artifacts" => false,
                        "--build-artifacts" => true,
                        _ => unreachable!("shared Primary flag schema"),
                    };
                }
                "--source-path" => {
                    source_paths.push(PathBuf::from(
                        args.next().ok_or("--source-path needs a value")?,
                    ));
                }
                _ if PRIMARY_VALUE_OPTIONS.contains(&flag.as_str()) => {
                    let value = args
                        .next()
                        .ok_or_else(|| format!("{flag} needs a value"))?;
                    if values.insert(flag.clone(), value).is_some() {
                        return Err(format!("duplicate option {flag}").into());
                    }
                }
                _ if flag.starts_with("--") => {
                    return Err(format!("unknown option {flag}").into());
                }
                _ => {
                    return Err(format!(
                        "unexpected positional argument {flag:?}"
                    )
                    .into());
                }
            }
        }

        let current = wasm_direct_example_base::working_directory()?;
        let repo = path_value(&mut values, "--repo")
            .unwrap_or(current)
            .canonicalize()
            .map_err(|error| format!("cannot canonicalize --repo: {error}"))?;
        let output = absolutize(
            &repo,
            path_value(&mut values, "--output")
                .ok_or("--output is required")?,
        );
        let target_dir = absolutize(
            &repo,
            path_value(&mut values, "--target-dir")
                .unwrap_or_else(|| PathBuf::from("target")),
        );
        let work_dir = absolutize(
            &repo,
            path_value(&mut values, "--work-dir")
                .unwrap_or_else(|| target_dir.join("epipe-primary-work")),
        );
        let profile = string_value(&mut values, "--profile")
            .unwrap_or_else(|| "production".to_owned());
        validate_component(&profile, "--profile")?;
        let profile_directory = cargo_profile_directory(&profile);
        let cpus =
            string_value(&mut values, "--cpus").ok_or("--cpus is required")?;
        let cpu_ids = parse_cpu_set(&cpus)?;
        let placement = string_value(&mut values, "--placement")
            .unwrap_or_else(|| "adjacent".to_owned());
        validate_component(&placement, "--placement")?;
        let producer_cpu_ids =
            match string_value(&mut values, "--producer-cpus") {
                Some(set) => parse_cpu_set(&set)?,
                None => cpu_ids.clone(),
            };
        let consumer_cpu_ids =
            match string_value(&mut values, "--consumer-cpus") {
                Some(set) => parse_cpu_set(&set)?,
                None => cpu_ids.clone(),
            };
        let channel_credits =
            match string_value(&mut values, "--channel-credits").as_deref() {
                None | Some("on") => true,
                Some("off") => false,
                Some(other) => {
                    return Err(format!(
                        "--channel-credits must be on or off, got {other:?}"
                    )
                    .into());
                }
            };

        let stream_bytes = bytes_value(&mut values, "--stream-bytes", "256M")?;
        let region_request = bytes_value(&mut values, "--region-bytes", "16M")?;
        if !region_request.is_power_of_two() {
            return Err("--region-bytes must be a power of two".into());
        }
        let region_bytes = region_request;
        let chunk_bytes = bytes_value(&mut values, "--chunk-bytes", "64K")?;
        let credits = u64_value(&mut values, "--credits", 16)?;
        let ring_capacity = u64_value(&mut values, "--ring-capacity", credits)?;
        let pool_min_chunks =
            u64_value(&mut values, "--pool-min-chunks", credits)?;
        let window_slots = u64_value(&mut values, "--window-slots", credits)?;
        let blocks = usize_value(&mut values, "--blocks", 12)?;
        let repetitions = usize_value(&mut values, "--repetitions", 5)?;
        let warmups = usize_value(&mut values, "--warmups", 1)?;
        let seed = u64_value(&mut values, "--seed", 2320)?;
        let input_seed = u64_value(
            &mut values,
            "--input-seed",
            seed ^ 0xd1b5_4a32_d192_ed03,
        )?;
        let max_sign_flips =
            usize_value(&mut values, "--max-sign-flips", 1_048_576)?;
        let max_source_watch_directories =
            usize_value(&mut values, "--max-source-watch-directories", 4096)?;
        let criterion = EvidenceCriterion::parse(
            &string_value(&mut values, "--criterion")
                .unwrap_or_else(|| "integrity-only".to_owned()),
        )?;
        let final_contract_defaults = (criterion
            == EvidenceCriterion::TransportConfirmatory)
            .then(|| parse_contract(EMBEDDED_FINAL_CONTRACT))
            .transpose()?;
        let arm_timeout_ms =
            u64_value(&mut values, "--arm-timeout-ms", 300_000)?;
        let peer_timeout_ms =
            u64_value(&mut values, "--peer-timeout-ms", 30_000)?;
        let poll_ms = u64_value(&mut values, "--poll-ms", 5)?;
        let kill_grace_ms = u64_value(&mut values, "--kill-grace-ms", 5_000)?;
        let build_timeout_ms =
            u64_value(&mut values, "--build-timeout-ms", 1_740_000)?;
        let capability = u64_value(&mut values, "--capability", 23)?;

        let runner = absolutize(
            &repo,
            path_value(&mut values, "--runner").unwrap_or_else(|| {
                target_dir.join(profile_directory).join("cxl-guest-runner")
            }),
        );
        let foldpipe = absolutize(
            &repo,
            path_value(&mut values, "--foldpipe").unwrap_or_else(|| {
                target_dir.join(profile_directory).join("exp-foldpipe")
            }),
        );
        let foldwindow = absolutize(
            &repo,
            path_value(&mut values, "--foldwindow").unwrap_or_else(|| {
                target_dir.join(profile_directory).join("exp-foldwindow")
            }),
        );
        let wasm = absolutize(
            &repo,
            path_value(&mut values, "--wasm").unwrap_or_else(|| {
                target_dir
                    .join("wasm32-unknown-unknown")
                    .join(profile_directory)
                    .join("demo_epipe_guest.wasm")
            }),
        );
        let aot = path_value(&mut values, "--aot")
            .map(|path| absolutize(&repo, path));
        let input = path_value(&mut values, "--input")
            .map(|path| absolutize(&repo, path));
        let cargo = path_value(&mut values, "--cargo").unwrap_or_else(|| {
            final_contract_defaults
                .as_ref()
                .and_then(|contract| contract.get("cargo_command"))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("cargo"))
        });
        let rustc = path_value(&mut values, "--rustc").unwrap_or_else(|| {
            final_contract_defaults
                .as_ref()
                .and_then(|contract| contract.get("rustc_command"))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("rustc"))
        });
        let git = path_value(&mut values, "--git").unwrap_or_else(|| {
            final_contract_defaults
                .as_ref()
                .and_then(|contract| contract.get("git_command"))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("git"))
        });
        let tcp_bind: IpAddr = string_value(&mut values, "--tcp-bind")
            .unwrap_or_else(|| "127.0.0.1".to_owned())
            .parse()
            .map_err(|error| format!("invalid --tcp-bind: {error}"))?;
        let tcp_bind = match tcp_bind {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return Err("--tcp-bind must be IPv4".into()),
        };

        if source_paths.is_empty() {
            source_paths = [
                "Cargo.toml",
                "Cargo.lock",
                "rust-toolchain.toml",
                ".cargo/config.toml",
                "crates/wasm-direct-core",
                "crates/dynstat",
                "contrib/demo-epipe-guest",
                "contrib/demo-cxl-guest-runner",
                "examples/cxl-experiments/runner",
                FINAL_CONTRACT_RELATIVE,
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        }
        if !source_paths
            .iter()
            .any(|path| path == Path::new(FINAL_CONTRACT_RELATIVE))
        {
            source_paths.push(PathBuf::from(FINAL_CONTRACT_RELATIVE));
        }
        if !values.is_empty() {
            let mut unknown: Vec<_> = values.keys().cloned().collect();
            unknown.sort();
            return Err(
                format!("unknown option(s): {}", unknown.join(", ")).into()
            );
        }

        let mut config = Self {
            repo,
            output,
            work_dir,
            target_dir,
            input,
            input_seed,
            stream_bytes,
            region_request,
            region_bytes,
            chunk_bytes,
            credits,
            ring_capacity,
            pool_min_chunks,
            window_slots,
            blocks,
            repetitions,
            warmups,
            seed,
            max_sign_flips,
            max_source_watch_directories,
            criterion,
            cpus,
            cpu_ids,
            placement,
            producer_cpu_ids,
            consumer_cpu_ids,
            channel_credits,
            arm_timeout: Duration::from_millis(arm_timeout_ms),
            peer_timeout_ms,
            poll_interval: Duration::from_millis(poll_ms),
            kill_grace: Duration::from_millis(kill_grace_ms),
            build_timeout: Duration::from_millis(build_timeout_ms),
            capability,
            profile,
            cargo,
            rustc,
            runner,
            foldpipe,
            foldwindow,
            wasm,
            aot,
            build_artifacts,
            git,
            tcp_bind,
            source_paths,
            final_tools: None,
        };
        if config.criterion == EvidenceCriterion::TransportConfirmatory {
            config.final_tools = Some(FinalToolIdentities::capture(&config)?);
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> AppResult<()> {
        if self.stream_bytes == 0
            || self.region_request == 0
            || self.chunk_bytes == 0
            || self.credits == 0
            || self.ring_capacity == 0
            || self.pool_min_chunks == 0
            || self.window_slots == 0
        {
            return Err(
                "stream and geometry quantities must be positive".into()
            );
        }
        for (name, duration) in [
            ("--arm-timeout-ms", self.arm_timeout),
            ("--poll-ms", self.poll_interval),
            ("--kill-grace-ms", self.kill_grace),
            ("--build-timeout-ms", self.build_timeout),
        ] {
            if duration > MAX_OBSERVATION_DURATION {
                return Err(format!(
                    "{name} must be at most {} seconds so every observation is checked before 30 minutes",
                    MAX_OBSERVATION_DURATION.as_secs()
                )
                .into());
            }
        }
        if self.peer_timeout_ms
            > u64::try_from(MAX_OBSERVATION_DURATION.as_millis())?
        {
            return Err(format!(
                "--peer-timeout-ms must be at most {} milliseconds",
                MAX_OBSERVATION_DURATION.as_millis()
            )
            .into());
        }
        for (name, timeout, cleanup_graces) in [
            ("arm", self.arm_timeout, 8usize),
            ("build", self.build_timeout, 4usize),
        ] {
            let mut total = timeout;
            for _ in 0..cleanup_graces {
                total = total.checked_add(self.kill_grace).ok_or_else(|| {
                    format!(
                        "{name} timeout plus {cleanup_graces} cleanup graces overflows"
                    )
                })?;
            }
            if total > MAX_OBSERVATION_WITH_CLEANUP {
                return Err(format!(
                    "{name} timeout plus {cleanup_graces} cleanup graces must be at most {} seconds",
                    MAX_OBSERVATION_WITH_CLEANUP.as_secs()
                )
                .into());
            }
        }
        if self.criterion == EvidenceCriterion::TransportConfirmatory
            && !self.build_artifacts
        {
            return Err(
                "--accept-artifacts is restricted to --criterion integrity-only; transport-confirmatory evidence requires fresh --build-artifacts"
                    .into(),
            );
        }
        if self.criterion == EvidenceCriterion::TransportConfirmatory {
            validate_final_build_environment(self)?;
            validate_final_tool_identity(self)?;
            if self.aot.is_some() {
                return Err(
                    "transport-confirmatory evidence requires fresh AOT compilation from the source-frozen WebAssembly artifact; --aot is diagnostic-only"
                        .into(),
                );
            }
            if self.input.is_some() {
                return Err(
                    "transport-confirmatory evidence requires the source-frozen seed-generated payload; --input is diagnostic-only"
                        .into(),
                );
            }
            validate_final_contract(self)?;
        }
        if !self.chunk_bytes.is_power_of_two() {
            return Err("--chunk-bytes must be a power of two".into());
        }
        if self.region_bytes < self.chunk_bytes {
            return Err("normalized region cannot hold one chunk".into());
        }
        if self.region_bytes != self.region_request
            || !self.region_bytes.is_power_of_two()
        {
            return Err(
                "region geometry must use the exact power-of-two value requested"
                    .into(),
            );
        }
        let chunks = self.region_bytes / self.chunk_bytes;
        if self.credits > chunks / 2 {
            return Err(
                "region cannot hold the credited ePipe pool plus metadata"
                    .into(),
            );
        }
        if self.window_slots > chunks {
            return Err("window geometry exceeds the normalized region".into());
        }
        if self.ring_capacity != self.credits
            || self.pool_min_chunks != self.credits
            || self.window_slots != self.credits
        {
            return Err(
                "matched primary campaign requires ring, pool, and window bounds equal --credits"
                    .into(),
            );
        }
        let requested_buffer = self
            .chunk_bytes
            .checked_mul(self.credits)
            .ok_or("chunk-bytes * credits overflows")?;
        if requested_buffer > i32::MAX as u64 {
            return Err(
                "chunk-bytes * credits exceeds the OS buffer-size argument domain".into(),
            );
        }
        if self.blocks < 2 {
            return Err("--blocks must be at least two".into());
        }
        if self.repetitions == 0 || !self.repetitions.is_multiple_of(ARMS.len())
        {
            return Err(
                "--repetitions must be a positive multiple of five".into()
            );
        }
        if self.max_sign_flips == 0 {
            return Err("--max-sign-flips must be positive".into());
        }
        if self.max_source_watch_directories == 0 {
            return Err(
                "--max-source-watch-directories must be positive".into()
            );
        }
        self.max_sign_flips
            .checked_add(1)
            .ok_or("--max-sign-flips + 1 overflows inference arithmetic")?;
        if self.arm_timeout.is_zero()
            || self.poll_interval.is_zero()
            || self.kill_grace.is_zero()
            || self.build_timeout.is_zero()
        {
            return Err("timeouts and poll interval must be positive".into());
        }
        if self.peer_timeout_ms > u64::try_from(self.arm_timeout.as_millis())? {
            return Err(
                "--peer-timeout-ms cannot exceed --arm-timeout-ms".into()
            );
        }
        let now = Instant::now();
        for (name, duration) in [
            ("--arm-timeout-ms", self.arm_timeout),
            ("--kill-grace-ms", self.kill_grace),
            ("--build-timeout-ms", self.build_timeout),
        ] {
            if now.checked_add(duration).is_none() {
                return Err(format!(
                    "{name} exceeds the monotonic-clock deadline domain"
                )
                .into());
            }
        }
        self.blocks
            .checked_mul(
                self.repetitions
                    .checked_add(self.warmups)
                    .ok_or("repetitions + warmups overflows")?,
            )
            .and_then(|value| value.checked_mul(FOLDS.len()))
            .and_then(|value| value.checked_mul(ARMS.len()))
            .ok_or("campaign schedule cardinality overflows")?;
        for (label, cpu_ids) in [
            ("--cpus", &self.cpu_ids),
            ("--producer-cpus", &self.producer_cpu_ids),
            ("--consumer-cpus", &self.consumer_cpu_ids),
        ] {
            if cpu_ids.is_empty() {
                return Err(format!(
                    "{label} must select at least one logical CPU"
                )
                .into());
            }
            let distinct: BTreeSet<_> = cpu_ids.iter().copied().collect();
            if distinct.len() != cpu_ids.len()
                || cpu_ids
                    .iter()
                    .any(|cpu| *cpu as usize >= ::libc::CPU_SETSIZE as usize)
            {
                return Err(format!(
                    "{label} must be a distinct in-range logical CPU set"
                )
                .into());
            }
        }
        if matches!(self.criterion, EvidenceCriterion::TransportConfirmatory)
            && !self.channel_credits
        {
            return Err(
                "--channel-credits off is diagnostic-only; transport-confirmatory campaigns require the credited channels"
                    .into(),
            );
        }
        let output = canonicalize_with_missing(&self.output)?;
        let work_dir = canonicalize_with_missing(&self.work_dir)?;
        for source in &self.source_paths {
            let (_, absolute) = resolve_source_path(self, source)?;
            if !absolute.is_dir() {
                continue;
            }
            for (kind, destination) in
                [("output", &output), ("work directory", &work_dir)]
            {
                if destination.starts_with(&absolute) {
                    return Err(format!(
                        "{kind} {} lies inside monitored source directory {}",
                        destination.display(),
                        absolute.display()
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    fn requested_buffer_bytes(&self) -> u64 {
        self.chunk_bytes * self.credits
    }

    fn cargo_program(&self) -> &Path {
        self.final_tools
            .as_ref()
            .map(|tools| tools.cargo.executable_path.as_path())
            .unwrap_or(&self.cargo)
    }

    fn rustc_program(&self) -> &Path {
        self.final_tools
            .as_ref()
            .map(|tools| tools.rustc.executable_path.as_path())
            .unwrap_or(&self.rustc)
    }

    fn git_program(&self) -> &Path {
        self.final_tools
            .as_ref()
            .map(|tools| tools.git.executable_path.as_path())
            .unwrap_or(&self.git)
    }

    fn configure_cargo_command(&self, command: &mut Command) {
        if self.criterion == EvidenceCriterion::TransportConfirmatory {
            command.env("RUSTC", self.rustc_program());
        }
    }
}

fn is_native_tool_override(key: &str) -> bool {
    if matches!(
        key,
        "CRATE_CC_NO_DEFAULTS"
            | "CC_ENABLE_DEBUG_OUTPUT"
            | "CC_KNOWN_WRAPPER_CUSTOM"
            | "CC_SHELL_ESCAPED_FLAGS"
    ) {
        return true;
    }
    [
        "CC",
        "CXX",
        "AR",
        "RANLIB",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "ARFLAGS",
        "RANLIBFLAGS",
    ]
    .iter()
    .any(|stem| {
        key == *stem
            || key
                .strip_prefix(stem)
                .is_some_and(|suffix| suffix.starts_with('_'))
            || key
                .strip_suffix(stem)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn is_final_build_override(key: &str) -> bool {
    matches!(
        key,
        "RUSTC"
            | "RUSTC_BOOTSTRAP"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTDOC"
            | "RUSTDOCFLAGS"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CARGO_ENCODED_RUSTDOCFLAGS"
            | "CARGO_INCREMENTAL"
    ) || key.starts_with("CARGO_BUILD_")
        || key.starts_with("CARGO_PROFILE_")
        || key.starts_with("CARGO_TARGET_")
        || is_native_tool_override(key)
}

fn validate_final_build_environment(config: &Config) -> AppResult<()> {
    let mut overrides: Vec<_> = wasm_direct_example_base::environment()
        .filter_map(|(key, value)| {
            let name = key.to_string_lossy();
            is_final_build_override(&name)
                .then(|| format!("{name}={:?}", value.to_string_lossy()))
        })
        .collect();
    overrides.sort();
    if !overrides.is_empty() {
        return Err(format!(
            "transport-confirmatory fresh builds reject inherited compiler/Cargo overrides: {}",
            overrides.join(", ")
        )
        .into());
    }

    let home = wasm_direct_example_base::setting_os("HOME")
        .map(PathBuf::from)
        .ok_or(
            "transport-confirmatory fresh builds require an absolute HOME",
        )?;
    if !home.is_absolute() {
        return Err(
            "transport-confirmatory fresh builds require an absolute HOME"
                .into(),
        );
    }
    let default_cargo_home = home.join(".cargo");
    if let Some(value) = wasm_direct_example_base::setting_os("CARGO_HOME") {
        let cargo_home = PathBuf::from(value);
        if !cargo_home.is_absolute()
            || canonicalize_with_missing(&cargo_home)?
                != canonicalize_with_missing(&default_cargo_home)?
        {
            return Err(format!(
                "transport-confirmatory fresh builds permit CARGO_HOME only at the absolute HOME default {}",
                default_cargo_home.display()
            )
            .into());
        }
    }

    let mut external_configs = BTreeSet::new();
    let mut ancestor = config.repo.parent();
    while let Some(directory) = ancestor {
        for name in ["config", "config.toml"] {
            let candidate = directory.join(".cargo").join(name);
            if candidate.is_file() {
                external_configs.insert(candidate);
            }
        }
        ancestor = directory.parent();
    }
    for name in ["config", "config.toml"] {
        let candidate = default_cargo_home.join(name);
        if candidate.is_file() && !candidate.starts_with(&config.repo) {
            external_configs.insert(candidate);
        }
    }
    if !external_configs.is_empty() {
        return Err(format!(
            "transport-confirmatory fresh builds reject Cargo configuration outside the source-frozen repository: {}",
            external_configs
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    }
    Ok(())
}

fn validate_final_tool_identity(config: &Config) -> AppResult<()> {
    if config.criterion != EvidenceCriterion::TransportConfirmatory {
        return Ok(());
    }
    config
        .final_tools
        .as_ref()
        .ok_or("transport-confirmatory tool executables were not pinned")?
        .validate()
}

fn with_final_tool_identity_bracket<T>(
    config: &Config,
    operation: impl FnOnce() -> AppResult<T>,
) -> AppResult<T> {
    validate_final_tool_identity(config)?;
    let outcome = operation();
    let post = validate_final_tool_identity(config);
    match (outcome, post) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(post_error)) => Err(format!(
            "{error}; final executable-identity post-check also failed: {post_error}"
        )
        .into()),
    }
}

fn with_final_build_environment_bracket<T>(
    config: &Config,
    operation: impl FnOnce() -> AppResult<T>,
) -> AppResult<T> {
    if config.criterion == EvidenceCriterion::TransportConfirmatory {
        validate_final_build_environment(config)?;
        validate_final_tool_identity(config)?;
    }
    let outcome = operation();
    let post = if config.criterion == EvidenceCriterion::TransportConfirmatory {
        validate_final_build_environment(config)
            .and_then(|()| validate_final_tool_identity(config))
    } else {
        Ok(())
    };
    match (outcome, post) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(post_error)) => Err(format!(
            "{error}; final build-environment post-check also failed: {post_error}"
        )
        .into()),
    }
}

fn parse_contract(text: &str) -> AppResult<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        if line.trim() != line {
            return Err(format!(
                "contract line {} has surrounding whitespace",
                index + 1
            )
            .into());
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("contract line {} lacks '='", index + 1))?;
        if key.is_empty()
            || value.is_empty()
            || !key.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'_'
            })
        {
            return Err(format!(
                "contract line {} has a noncanonical key/value",
                index + 1
            )
            .into());
        }
        let resolved;
        let value = if let Some(variable) =
            value.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
        {
            resolved = wasm_direct_example_base::setting(variable)
                .map_err(|e| e.to_string())?;
            resolved.as_str()
        } else {
            value
        };
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!("duplicate contract key {key:?}").into());
        }
    }
    if values.is_empty() {
        return Err("confirmatory contract is empty".into());
    }
    Ok(values)
}

fn canonical_cpu_ids(cpu_ids: &[u32]) -> String {
    cpu_ids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn observed_final_contract(config: &Config) -> BTreeMap<String, String> {
    [
        ("contract", "epipe-primary".to_owned()),
        ("stream_bytes", config.stream_bytes.to_string()),
        ("region_bytes", config.region_bytes.to_string()),
        ("chunk_bytes", config.chunk_bytes.to_string()),
        ("credits", config.credits.to_string()),
        ("ring_capacity", config.ring_capacity.to_string()),
        ("pool_min_chunks", config.pool_min_chunks.to_string()),
        ("window_slots", config.window_slots.to_string()),
        ("blocks", config.blocks.to_string()),
        ("repetitions", config.repetitions.to_string()),
        ("warmups", config.warmups.to_string()),
        ("max_sign_flips", config.max_sign_flips.to_string()),
        ("assigned_contrasts", "pipe,tcp".to_owned()),
        ("host_contrast", "descriptive".to_owned()),
        (
            "protocol_revision",
            "host-null-containment-removed-before-v2-data".to_owned(),
        ),
        (
            "seed_derivation",
            "unobserved-v1-pair-plus-v1-summary-sha256-be-u64".to_owned(),
        ),
        (
            "seed_derivation_sha256",
            "7debf36a67f3da1106640213af64e0e61cbb64f7de08805fdab4b6565e66ad74"
                .to_owned(),
        ),
        ("cpus", canonical_cpu_ids(&config.cpu_ids)),
        ("placement", config.placement.clone()),
        ("producer_cpus", canonical_cpu_ids(&config.producer_cpu_ids)),
        ("consumer_cpus", canonical_cpu_ids(&config.consumer_cpu_ids)),
        ("profile", config.profile.clone()),
        ("build_environment_overrides", "absent".to_owned()),
        ("external_cargo_config", "absent".to_owned()),
        ("input_mode", "seed-generated".to_owned()),
        ("aot_mode", "fresh".to_owned()),
        ("timing_authority", "dynstat".to_owned()),
        ("timing_schema", DYNSTAT_TRIAL_SCHEMA.to_owned()),
        ("timing_clock", DYNSTAT_CLOCK_ID.to_owned()),
        ("timing_boundary", TRIAL_TIMING_BOUNDARY.to_owned()),
        ("timing_unit", TRIAL_TIMING_UNIT.to_owned()),
        ("timing_seconds", TRIAL_TIMING_SECONDS.to_owned()),
        ("timing_oracle", TRIAL_TIMING_ORACLE.to_owned()),
        (
            "timing_failure_policy",
            TRIAL_TIMING_FAILURE_POLICY.to_owned(),
        ),
        (
            "timing_source_binding",
            "primary-linked-embedded-byte-exact-start-finish".to_owned(),
        ),
        (
            "source_watch_scope",
            "all-ancestors-through-repository-root".to_owned(),
        ),
        (
            "source_identity_scope",
            "files-plus-all-ancestors-through-repository-root".to_owned(),
        ),
        (
            "tcp_listener_preparation",
            "parent-bound-inherited-fd-before-timing".to_owned(),
        ),
        (
            "tcp_readiness",
            "kernel-listening-before-timing-no-polling".to_owned(),
        ),
        (
            "evidence_replay",
            "strict-canonical-raw-to-elapsed-ns-analysis".to_owned(),
        ),
        (
            "provenance_self_read",
            "strict-top-level-semantic-schema".to_owned(),
        ),
        (
            "eligibility_sealing",
            "semantic-replay-and-hash-recheck".to_owned(),
        ),
        ("cargo_command", config.cargo.to_string_lossy().into_owned()),
        (
            "cargo_sha256",
            config
                .final_tools
                .as_ref()
                .map(|tools| tools.cargo.expected_sha256.clone())
                .unwrap_or_default(),
        ),
        ("rustc_command", config.rustc.to_string_lossy().into_owned()),
        (
            "rustc_sha256",
            config
                .final_tools
                .as_ref()
                .map(|tools| tools.rustc.expected_sha256.clone())
                .unwrap_or_default(),
        ),
        ("git_command", config.git.to_string_lossy().into_owned()),
        (
            "git_sha256",
            config
                .final_tools
                .as_ref()
                .map(|tools| tools.git.expected_sha256.clone())
                .unwrap_or_default(),
        ),
        (
            "toolchain_sysroot",
            config
                .final_tools
                .as_ref()
                .map(|tools| tools.sysroot.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        ("tcp_bind", config.tcp_bind.to_string()),
        ("criterion", config.criterion.as_str().to_owned()),
        ("capability", config.capability.to_string()),
        ("arm_timeout_ms", config.arm_timeout.as_millis().to_string()),
        ("peer_timeout_ms", config.peer_timeout_ms.to_string()),
        ("poll_ms", config.poll_interval.as_millis().to_string()),
        ("kill_grace_ms", config.kill_grace.as_millis().to_string()),
        (
            "build_timeout_ms",
            config.build_timeout.as_millis().to_string(),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

fn final_contract_evidence(config: &Config) -> AppResult<(PathBuf, String)> {
    let path = config.repo.join(FINAL_CONTRACT_RELATIVE);
    let disk = fs::read_to_string(&path).map_err(|error| {
        format!(
            "cannot read final confirmatory contract {}: {error}",
            path.display()
        )
    })?;
    if disk != EMBEDDED_FINAL_CONTRACT {
        return Err(format!(
            "final confirmatory contract on disk differs from the contract embedded in this executable: {}",
            path.display()
        )
        .into());
    }
    Ok((path, sha256_bytes(EMBEDDED_FINAL_CONTRACT.as_bytes())))
}

fn contract_u64_list(
    contract: &BTreeMap<String, String>,
    key: &str,
) -> AppResult<Vec<u64>> {
    let value = contract
        .get(key)
        .ok_or_else(|| format!("final contract lacks {key}"))?;
    if value.is_empty() {
        return Err(format!("final contract {key} is empty").into());
    }
    let mut values = Vec::new();
    for component in value.split(',') {
        values.push(parse_u64(component, key)?);
    }
    if values.iter().copied().collect::<BTreeSet<_>>().len() != values.len() {
        return Err(format!("final contract {key} contains duplicates").into());
    }
    Ok(values)
}

fn final_seed_pair_index(config: &Config) -> AppResult<usize> {
    let contract = parse_contract(EMBEDDED_FINAL_CONTRACT)?;
    let schedule = contract_u64_list(&contract, "schedule_seeds")?;
    let input = contract_u64_list(&contract, "input_seeds")?;
    if schedule.len() != input.len() || schedule.is_empty() {
        return Err(
            "final contract seed lists must have the same nonzero length"
                .into(),
        );
    }
    schedule
        .iter()
        .zip(&input)
        .position(|(schedule, input)| {
            *schedule == config.seed && *input == config.input_seed
        })
        .ok_or_else(|| {
            format!(
                "schedule/input seed pair ({}, {}) is not source-frozen in the experiment contract",
                config.seed, config.input_seed
            )
            .into()
        })
}

fn validate_final_placement(
    config: &Config,
    placements: &str,
    placement_rows: &BTreeMap<String, String>,
) -> AppResult<()> {
    let label = config.placement.as_str();
    if !placements.split(',').any(|declared| declared == label) {
        return Err(format!(
            "placement {label:?} is not declared by the source-frozen experiment contract ({placements})"
        )
        .into());
    }
    let key = format!("placement_{label}");
    let row = placement_rows
        .get(&key)
        .ok_or_else(|| format!("final contract lacks {key}"))?;
    let observed_row = format!(
        "base:{};producer:{};consumer:{}",
        canonical_cpu_ids(&config.cpu_ids),
        canonical_cpu_ids(&config.producer_cpu_ids),
        canonical_cpu_ids(&config.consumer_cpu_ids),
    );
    if *row != observed_row {
        return Err(format!(
            "placement {label:?} CPU assignment does not match the source-frozen experiment contract: expected={row:?} observed={observed_row:?}"
        )
        .into());
    }
    Ok(())
}

fn validate_final_contract(config: &Config) -> AppResult<()> {
    final_contract_evidence(config)?;
    let mut expected = parse_contract(EMBEDDED_FINAL_CONTRACT)?;
    for key in [
        "schedule_seeds",
        "input_seeds",
        "host_triple",
        "rustc_release",
        "rustc_commit",
        "cargo_release",
        "cargo_commit",
    ] {
        expected
            .remove(key)
            .ok_or_else(|| format!("final contract lacks {key}"))?;
    }
    let placements = expected
        .remove("placements")
        .ok_or("final contract lacks placements")?;
    let placement_rows: BTreeMap<String, String> = {
        let keys: Vec<String> = expected
            .keys()
            .filter(|key| key.starts_with("placement_"))
            .cloned()
            .collect();
        keys.into_iter()
            .map(|key| {
                let value = expected.remove(&key).expect("key collected above");
                (key, value)
            })
            .collect()
    };
    validate_final_placement(config, &placements, &placement_rows)?;
    let mut observed = observed_final_contract(config);
    for key in [
        "cpus",
        "placement",
        "producer_cpus",
        "consumer_cpus",
        "cargo_sha256",
        "rustc_sha256",
        "git_sha256",
    ] {
        observed
            .remove(key)
            .ok_or_else(|| format!("observed contract lacks {key}"))?;
    }
    if expected != observed {
        let mut differences = Vec::new();
        let keys: BTreeSet<String> =
            expected.keys().chain(observed.keys()).cloned().collect();
        for key in keys {
            if expected.get(&key) != observed.get(&key) {
                differences.push(format!(
                    "{key}: expected={:?} observed={:?}",
                    expected.get(&key),
                    observed.get(&key)
                ));
            }
        }
        return Err(format!(
            "transport-confirmatory configuration does not match the source-frozen experiment contract: {}",
            differences.join("; ")
        )
        .into());
    }
    final_seed_pair_index(config)?;
    Ok(())
}

fn print_help() {
    println!(
        "epipe-primary-campaign --output PATH --cpus CPUSET [options]\n\
         geometry: --stream-bytes N --region-bytes N --chunk-bytes N --credits N\n\
                   --ring-capacity N --pool-min-chunks N --window-slots N\n\
         design:   --blocks N --repetitions N --warmups N --seed U64\n\
                   --max-sign-flips N --max-source-watch-directories N\n\
                   --criterion transport-confirmatory|integrity-only\n\
         timing:   --arm-timeout-ms N --peer-timeout-ms N --poll-ms N\n\
                   --kill-grace-ms N\n\
                   --build-timeout-ms N\n\
         paths:    --repo P --work-dir P --target-dir P --input P --runner P\n\
                   --foldpipe P --foldwindow P --wasm P --aot P --cargo P --rustc P\n\
                   --git P --source-path P (repeatable)\n\
         artifacts: --build-artifacts (default); --accept-artifacts is restricted\n\
                    to --criterion integrity-only nested validation\n\
         evidence:  transport-confirmatory must exactly match the source-frozen\n\
                    experiment contract; arbitrary run-time geometry uses integrity-only\n\
         other:    --input-seed U64 --capability U64 --profile NAME\n\
                   --tcp-bind IPv4\n\
         placement: --placement NAME --producer-cpus CPUSET --consumer-cpus CPUSET\n\
                    (role sets default to --cpus; peers are pinned per role)\n\
         channels:  --channel-credits on|off (off = diagnostic uncredited\n\
                    pipe/TCP, integrity-only)\n\
         Byte values accept plain bytes or K/KiB, M/MiB, G/GiB, T/TiB suffixes."
    );
}

fn path_value(
    values: &mut HashMap<String, OsString>,
    key: &str,
) -> Option<PathBuf> {
    values.remove(key).map(PathBuf::from)
}

fn string_value(
    values: &mut HashMap<String, OsString>,
    key: &str,
) -> Option<String> {
    values
        .remove(key)
        .map(|value| value.to_string_lossy().into_owned())
}

fn u64_value(
    values: &mut HashMap<String, OsString>,
    key: &str,
    default: u64,
) -> AppResult<u64> {
    match string_value(values, key) {
        Some(value) => parse_u64(&value, key),
        None => Ok(default),
    }
}

fn usize_value(
    values: &mut HashMap<String, OsString>,
    key: &str,
    default: usize,
) -> AppResult<usize> {
    let value = u64_value(values, key, default as u64)?;
    usize::try_from(value)
        .map_err(|_| format!("{key} does not fit usize").into())
}

fn bytes_value(
    values: &mut HashMap<String, OsString>,
    key: &str,
    default: &str,
) -> AppResult<u64> {
    parse_bytes(
        &string_value(values, key).unwrap_or_else(|| default.to_owned()),
        key,
    )
}

fn parse_u64(value: &str, name: &str) -> AppResult<u64> {
    if value.is_empty()
        || value.starts_with('+')
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "{name} must be a canonical unsigned decimal integer"
        )
        .into());
    }
    value
        .parse()
        .map_err(|error| format!("invalid {name}: {error}").into())
}

fn parse_bytes(value: &str, name: &str) -> AppResult<u64> {
    let upper = value.trim().to_ascii_uppercase();
    let suffixes = [
        ("KIB", 1u64 << 10),
        ("MIB", 1u64 << 20),
        ("GIB", 1u64 << 30),
        ("TIB", 1u64 << 40),
        ("K", 1u64 << 10),
        ("M", 1u64 << 20),
        ("G", 1u64 << 30),
        ("T", 1u64 << 40),
        ("B", 1),
    ];
    let (digits, multiplier) = suffixes
        .iter()
        .find_map(|(suffix, multiplier)| {
            upper
                .strip_suffix(suffix)
                .map(|digits| (digits, *multiplier))
        })
        .unwrap_or((&upper, 1));
    let base = parse_u64(digits, name)?;
    base.checked_mul(multiplier)
        .ok_or_else(|| format!("{name} overflows bytes").into())
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !path.is_absolute() {
                    normalized.push("..");
                }
            }
            Component::Normal(component) => normalized.push(component),
        }
    }
    normalized
}

/// Resolves symlinks in the longest existing prefix while retaining a
/// not-yet-created destination suffix. This makes the source/output exclusion
/// test meaningful before the campaign creates either directory.
fn canonicalize_with_missing(path: &Path) -> AppResult<PathBuf> {
    let normalized = normalize_lexically(path);
    let mut cursor = normalized.as_path();
    let mut missing = Vec::<OsString>::new();
    while !cursor.exists() {
        let name = cursor.file_name().ok_or_else(|| {
            format!(
                "cannot resolve a nonexistent path without an existing ancestor: {}",
                normalized.display()
            )
        })?;
        missing.push(name.to_os_string());
        cursor = cursor.parent().ok_or_else(|| {
            format!(
                "cannot find an existing ancestor for {}",
                normalized.display()
            )
        })?;
    }
    let mut resolved = fs::canonicalize(cursor)?;
    for component in missing.into_iter().rev() {
        resolved.push(component);
    }
    Ok(normalize_lexically(&resolved))
}

fn resolve_source_path(
    config: &Config,
    source: &Path,
) -> AppResult<(PathBuf, PathBuf)> {
    let candidate = absolutize(&config.repo, source.to_owned());
    let absolute = fs::canonicalize(&candidate).map_err(|error| {
        format!(
            "cannot canonicalize monitored source {}: {error}",
            candidate.display()
        )
    })?;
    let relative = absolute.strip_prefix(&config.repo).map_err(|_| {
        format!(
            "--source-path escapes the repository after resolving symlinks: {} -> {}",
            source.display(),
            absolute.display()
        )
    })?;
    Ok((relative.to_owned(), absolute))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonValue {
    Null,
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
    Other,
}

impl JsonValue {
    fn object(&self) -> AppResult<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(value) => Ok(value),
            _ => Err("JSON value is not an object".into()),
        }
    }

    fn array(&self) -> AppResult<&[JsonValue]> {
        match self {
            Self::Array(value) => Ok(value),
            _ => Err("JSON value is not an array".into()),
        }
    }

    fn string(&self) -> AppResult<&str> {
        match self {
            Self::String(value) => Ok(value),
            _ => Err("JSON value is not a string".into()),
        }
    }
}

struct JsonParser<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn parse(mut self) -> AppResult<JsonValue> {
        let value = self.value()?;
        self.whitespace();
        if self.offset != self.input.len() {
            return Err(format!(
                "trailing JSON bytes at offset {}",
                self.offset
            )
            .into());
        }
        Ok(value)
    }

    fn whitespace(&mut self) {
        while self
            .input
            .get(self.offset)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.offset += 1;
        }
    }

    fn value(&mut self) -> AppResult<JsonValue> {
        self.whitespace();
        match self.input.get(self.offset).copied() {
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(JsonValue::Other)
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(JsonValue::Other)
            }
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b'[') => self.array(),
            Some(b'{') => self.object(),
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Ok(JsonValue::Other)
            }
            Some(other) => Err(format!(
                "unexpected JSON byte {other:#x} at offset {}",
                self.offset
            )
            .into()),
            None => Err("unexpected end of JSON".into()),
        }
    }

    fn literal(&mut self, literal: &[u8]) -> AppResult<()> {
        if self.input.get(self.offset..self.offset + literal.len())
            != Some(literal)
        {
            return Err(format!(
                "invalid JSON literal at offset {}",
                self.offset
            )
            .into());
        }
        self.offset += literal.len();
        Ok(())
    }

    fn number(&mut self) -> AppResult<()> {
        let start = self.offset;
        while self.input.get(self.offset).is_some_and(|byte| {
            byte.is_ascii_digit() || b"-+.eE".contains(byte)
        }) {
            self.offset += 1;
        }
        let text = ::std::str::from_utf8(&self.input[start..self.offset])?;
        text.parse::<f64>().map_err(|error| {
            format!("invalid JSON number {text:?}: {error}")
        })?;
        Ok(())
    }

    fn string(&mut self) -> AppResult<String> {
        if self.input.get(self.offset) != Some(&b'"') {
            return Err("JSON string does not begin with a quote".into());
        }
        self.offset += 1;
        let mut output = String::new();
        let mut segment = self.offset;
        loop {
            let byte = *self
                .input
                .get(self.offset)
                .ok_or("unterminated JSON string")?;
            match byte {
                b'"' => {
                    output.push_str(::std::str::from_utf8(
                        &self.input[segment..self.offset],
                    )?);
                    self.offset += 1;
                    return Ok(output);
                }
                b'\\' => {
                    output.push_str(::std::str::from_utf8(
                        &self.input[segment..self.offset],
                    )?);
                    self.offset += 1;
                    let escaped = *self
                        .input
                        .get(self.offset)
                        .ok_or("unterminated JSON escape")?;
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
                        b'u' => {
                            let encoded = self
                                .input
                                .get(self.offset..self.offset + 4)
                                .ok_or("short JSON Unicode escape")?;
                            let encoded = ::std::str::from_utf8(encoded)?;
                            let scalar = u32::from_str_radix(encoded, 16)?;
                            let character = char::from_u32(scalar).ok_or(
                                "JSON surrogate escapes are not accepted in Cargo metadata",
                            )?;
                            output.push(character);
                            self.offset += 4;
                        }
                        _ => return Err("unknown JSON string escape".into()),
                    }
                    segment = self.offset;
                }
                0x00..=0x1f => {
                    return Err("unescaped control byte in JSON string".into());
                }
                _ => self.offset += 1,
            }
        }
    }

    fn array(&mut self) -> AppResult<JsonValue> {
        self.offset += 1;
        let mut values = Vec::new();
        loop {
            self.whitespace();
            if self.input.get(self.offset) == Some(&b']') {
                self.offset += 1;
                return Ok(JsonValue::Array(values));
            }
            values.push(self.value()?);
            self.whitespace();
            match self.input.get(self.offset) {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => {
                    return Err(
                        "JSON array needs comma or closing bracket".into()
                    );
                }
            }
        }
    }

    fn object(&mut self) -> AppResult<JsonValue> {
        self.offset += 1;
        let mut values = BTreeMap::new();
        loop {
            self.whitespace();
            if self.input.get(self.offset) == Some(&b'}') {
                self.offset += 1;
                return Ok(JsonValue::Object(values));
            }
            let key = self.string()?;
            self.whitespace();
            if self.input.get(self.offset) != Some(&b':') {
                return Err("JSON object key needs a colon".into());
            }
            self.offset += 1;
            let value = self.value()?;
            if values.insert(key, value).is_some() {
                return Err("duplicate JSON object key".into());
            }
            self.whitespace();
            match self.input.get(self.offset) {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(JsonValue::Object(values));
                }
                _ => {
                    return Err(
                        "JSON object needs comma or closing brace".into()
                    );
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CargoPackage {
    id: String,
    name: String,
    manifest: PathBuf,
    source_is_null: bool,
}

fn json_member<'a>(
    object: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> AppResult<&'a JsonValue> {
    object
        .get(key)
        .ok_or_else(|| format!("Cargo metadata lacks {key:?}").into())
}

fn reachable_cargo_packages(
    metadata: &[u8],
    root_names: &[&str],
) -> AppResult<Vec<CargoPackage>> {
    let root = JsonParser::new(metadata).parse()?;
    let root = root.object()?;
    let mut packages = BTreeMap::<String, CargoPackage>::new();
    for value in json_member(root, "packages")?.array()? {
        let package = value.object()?;
        let id = json_member(package, "id")?.string()?.to_owned();
        let name = json_member(package, "name")?.string()?.to_owned();
        let manifest =
            PathBuf::from(json_member(package, "manifest_path")?.string()?);
        let source_is_null =
            matches!(json_member(package, "source")?, JsonValue::Null);
        packages.insert(
            id.clone(),
            CargoPackage {
                id,
                name,
                manifest,
                source_is_null,
            },
        );
    }
    let resolve = json_member(root, "resolve")?.object()?;
    let mut dependencies = BTreeMap::<String, Vec<String>>::new();
    for value in json_member(resolve, "nodes")?.array()? {
        let node = value.object()?;
        let id = json_member(node, "id")?.string()?.to_owned();
        let edges = json_member(node, "dependencies")?
            .array()?
            .iter()
            .map(JsonValue::string)
            .collect::<AppResult<Vec<_>>>()?
            .into_iter()
            .map(str::to_owned)
            .collect();
        dependencies.insert(id, edges);
    }
    let mut queue = VecDeque::new();
    for name in root_names {
        let roots: Vec<_> = packages
            .values()
            .filter(|package| package.name == *name && package.source_is_null)
            .map(|package| package.id.clone())
            .collect();
        if roots.len() != 1 {
            return Err(format!(
                "Cargo metadata root {name:?} resolved {} local packages, expected one",
                roots.len()
            )
            .into());
        }
        queue.push_back(roots[0].clone());
    }
    let mut reached = BTreeSet::new();
    while let Some(id) = queue.pop_front() {
        if !reached.insert(id.clone()) {
            continue;
        }
        let edges = dependencies
            .get(&id)
            .ok_or_else(|| format!("resolve graph lacks node {id:?}"))?;
        queue.extend(edges.iter().cloned());
    }
    let mut closure = Vec::new();
    for id in reached {
        let package = packages.get(&id).ok_or_else(|| {
            format!("resolve graph refers to unknown package {id:?}")
        })?;
        closure.push(package.clone());
    }
    closure.sort();
    Ok(closure)
}

#[derive(Clone, Debug)]
struct CargoMetadataEvidence {
    files: BTreeMap<String, PathBuf>,
    hashes: BTreeMap<String, String>,
    packages: Vec<CargoPackage>,
}

fn cargo_metadata_path(config: &Config, label: &str, phase: &str) -> PathBuf {
    config
        .output
        .join(format!("epipe_primary.metadata.{label}.{phase}.json"))
}

fn capture_cargo_metadata(
    config: &Config,
    paths: &CampaignPaths,
    host_triple: &str,
    phase: &str,
) -> AppResult<CargoMetadataEvidence> {
    if !matches!(phase, "pre" | "post") {
        return Err(format!("invalid Cargo metadata phase {phase:?}").into());
    }
    let specifications = [
        (
            "runner",
            "contrib/demo-cxl-guest-runner/Cargo.toml",
            "demo-cxl-guest-runner",
            host_triple,
            false,
        ),
        (
            "guest",
            "contrib/demo-epipe-guest/Cargo.toml",
            "demo-epipe-guest",
            "wasm32-unknown-unknown",
            true,
        ),
        (
            "experiments",
            "examples/cxl-experiments/runner/Cargo.toml",
            "wasm-direct-example-cxl-experiments",
            host_triple,
            false,
        ),
    ];
    let mut files = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut packages = BTreeMap::<String, CargoPackage>::new();
    for (label, manifest, root_name, platform, no_default_features) in
        specifications
    {
        let destination = cargo_metadata_path(config, label, phase);
        let log = paths
            .logs
            .join(format!("cargo-metadata-{label}-{phase}.log"));
        let mut command = Command::new(config.cargo_program());
        config.configure_cargo_command(&mut command);
        command
            .current_dir(&config.repo)
            .args([
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
            ])
            .arg("--manifest-path")
            .arg(config.repo.join(manifest))
            .arg("--filter-platform")
            .arg(platform);
        if no_default_features {
            command.arg("--no-default-features");
        }
        let bytes = with_final_build_environment_bracket(config, || {
            run_capture_logged(
                &mut command,
                &destination,
                &log,
                config.build_timeout,
                config.poll_interval,
                config.kill_grace,
            )
        })?;
        if bytes.is_empty() {
            return Err(
                format!("Cargo metadata {label}/{phase} is empty").into()
            );
        }
        for package in reachable_cargo_packages(&bytes, &[root_name])? {
            if let Some(previous) =
                packages.insert(package.id.clone(), package.clone())
            {
                if previous != package {
                    return Err(format!(
                        "Cargo metadata disagrees about package {:?}",
                        package.id
                    )
                    .into());
                }
            }
        }
        hashes.insert(label.to_owned(), sha256_bytes(&bytes));
        files.insert(label.to_owned(), destination);
    }
    Ok(CargoMetadataEvidence {
        files,
        hashes,
        packages: packages.into_values().collect(),
    })
}

fn metadata_stable(
    pre: &CargoMetadataEvidence,
    post: &CargoMetadataEvidence,
) -> bool {
    pre.hashes == post.hashes && pre.packages == post.packages
}

fn parse_cpu_set(value: &str) -> AppResult<Vec<u32>> {
    let mut cpus = Vec::new();
    let mut observed = BTreeSet::new();
    for component in value.split(',') {
        if component.is_empty() {
            return Err("--cpus contains an empty component".into());
        }
        if let Some((start, end)) = component.split_once('-') {
            let start = parse_u64(start, "--cpus")?;
            let end = parse_u64(end, "--cpus")?;
            if end < start {
                return Err("--cpus range is descending".into());
            }
            if end >= ::libc::CPU_SETSIZE as u64 {
                return Err(format!(
                    "CPU {end} exceeds libc CPU_SETSIZE {}",
                    ::libc::CPU_SETSIZE
                )
                .into());
            }
            for cpu in start..=end {
                let cpu = u32::try_from(cpu)
                    .map_err(|_| "CPU identifier exceeds u32")?;
                if !observed.insert(cpu) {
                    return Err("--cpus contains a duplicate CPU".into());
                }
                cpus.push(cpu);
            }
        } else {
            let parsed = parse_u64(component, "--cpus")?;
            if parsed >= ::libc::CPU_SETSIZE as u64 {
                return Err(format!(
                    "CPU {parsed} exceeds libc CPU_SETSIZE {}",
                    ::libc::CPU_SETSIZE
                )
                .into());
            }
            let cpu = u32::try_from(parsed)
                .map_err(|_| "CPU identifier exceeds u32")?;
            if !observed.insert(cpu) {
                return Err("--cpus contains a duplicate CPU".into());
            }
            cpus.push(cpu);
        }
    }
    if cpus.is_empty() {
        return Err("--cpus must select at least one logical CPU".into());
    }
    cpus.sort_unstable();
    cpus.dedup();
    Ok(cpus)
}

fn validate_component(value: &str, name: &str) -> AppResult<()> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(format!("{name} is not a safe path component").into());
    }
    Ok(())
}

fn validate_host_cpu_set(cpus: &[u32]) -> AppResult<()> {
    if cpus.is_empty() {
        return Err("CPU set cannot be empty".into());
    }
    let mut allowed: ::libc::cpu_set_t = unsafe { mem::zeroed() };
    let rc = unsafe {
        ::libc::sched_getaffinity(
            0,
            mem::size_of::<::libc::cpu_set_t>(),
            &mut allowed,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    for &cpu in cpus {
        let cpu = usize::try_from(cpu)?;
        if cpu >= ::libc::CPU_SETSIZE as usize {
            return Err(format!(
                "CPU {cpu} exceeds libc CPU_SETSIZE {}",
                ::libc::CPU_SETSIZE
            )
            .into());
        }
        if !unsafe { ::libc::CPU_ISSET(cpu, &allowed) } {
            return Err(format!(
                "CPU {cpu} is outside the current affinity mask"
            )
            .into());
        }
    }
    Ok(())
}

fn absolutize(root: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduleRow {
    block: usize,
    outer_trial: usize,
    warmup: bool,
    trial: usize,
    fold: Fold,
    rotation: usize,
    arm_order: [Arm; 5],
}

#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn index(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        let zone = u64::MAX - u64::MAX % upper as u64;
        loop {
            let value = self.next_u64();
            if value < zone {
                return (value % upper as u64) as usize;
            }
        }
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let other = self.index(index + 1);
            values.swap(index, other);
        }
    }
}

fn generate_schedule(config: &Config) -> AppResult<Vec<ScheduleRow>> {
    let capacity = config
        .blocks
        .checked_mul(config.repetitions + config.warmups)
        .and_then(|value| value.checked_mul(FOLDS.len()))
        .ok_or("schedule allocation overflows")?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(capacity)
        .map_err(|_| "cannot reserve schedule")?;
    let mut rng = SplitMix64::new(config.seed);
    for block in 1..=config.blocks {
        let mut per_fold = BTreeMap::new();
        for fold in FOLDS {
            let mut order = ARMS;
            rng.shuffle(&mut order);
            let mut rotations = Vec::new();
            rotations
                .try_reserve_exact(config.warmups + config.repetitions)
                .map_err(|_| "cannot reserve rotations")?;
            for _ in 0..config.warmups {
                rotations.push(rng.index(ARMS.len()));
            }
            for _ in 0..(config.repetitions / ARMS.len()) {
                rotations.extend(0..ARMS.len());
            }
            rng.shuffle(&mut rotations[config.warmups..]);
            per_fold.insert(fold, (order, rotations));
        }
        for outer in 1..=config.warmups + config.repetitions {
            let warmup = outer <= config.warmups;
            let trial = if warmup {
                outer
            } else {
                outer - config.warmups
            };
            for fold in FOLDS {
                let (order, rotations) =
                    per_fold.get(&fold).expect("fold schedule");
                rows.push(ScheduleRow {
                    block,
                    outer_trial: outer,
                    warmup,
                    trial,
                    fold,
                    rotation: rotations[outer - 1],
                    arm_order: *order,
                });
            }
        }
    }
    Ok(rows)
}

fn scheduled_arm(row: &ScheduleRow, zero_based_position: usize) -> Arm {
    row.arm_order[(row.rotation + zero_based_position) % ARMS.len()]
}

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    bit_len: u64,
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
            bit_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let count = (64 - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + count]
                .copy_from_slice(&input[..count]);
            self.block_len += count;
            input = &input[count..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.bit_len = self.bit_len.wrapping_add(512);
                self.block_len = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.bit_len = self
            .bit_len
            .wrapping_add((self.block_len as u64).wrapping_mul(8));
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut digest = [0u8; 32];
        for (chunk, word) in digest.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        digest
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
        let mut words = [0u32; 64];
        for (index, bytes) in block.chunks_exact(4).enumerate() {
            words[index] =
                u32::from_be_bytes(bytes.try_into().expect("four bytes"));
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
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 =
                a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (state, value) in
            self.state.iter_mut().zip([a, b, c, d, e, f, g, h])
        {
            *state = state.wrapping_add(value);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("string write");
    }
    output
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn sha256_file(path: &Path) -> AppResult<String> {
    let mut input = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex(&hasher.finalize()))
}

fn fnv1a(mut state: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    state
}

fn crc32c_software(state: u64, bytes: &[u8]) -> u64 {
    let mut crc = state as u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    u64::from(crc)
}

#[derive(Clone, Debug)]
struct InputDigest {
    sha256: String,
    folds: BTreeMap<Fold, u64>,
    bytes: u64,
}

#[derive(Clone, Debug)]
struct DriverSourceBinding {
    path: PathBuf,
    embedded_sha256: String,
    disk_sha256: String,
    bytes: usize,
}

#[derive(Clone, Debug)]
struct DynstatSourceBinding {
    path: PathBuf,
    embedded_sha256: String,
    disk_sha256: String,
    linked_sha256: String,
    bytes: usize,
}

fn hash_and_fold_file(path: &Path) -> AppResult<InputDigest> {
    let mut input = BufReader::new(File::open(path)?);
    let mut sha = Sha256::new();
    let mut fnv = Fold::Fnv.initial();
    let mut crc = Fold::Crc32c.initial();
    let mut bytes = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or("input byte counter overflows")?;
        let body = &buffer[..count];
        sha.update(body);
        fnv = Fold::Fnv.update(fnv, body);
        crc = Fold::Crc32c.update(crc, body);
    }
    Ok(InputDigest {
        sha256: hex(&sha.finalize()),
        folds: [(Fold::Fnv, fnv), (Fold::Crc32c, crc)]
            .into_iter()
            .collect(),
        bytes,
    })
}

fn generate_input(path: &Path, bytes: u64, seed: u64) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create_new(true).write(true).open(path)?;
    let mut output = BufWriter::new(file);
    let mut rng = SplitMix64::new(seed);
    let mut remaining = bytes;
    let mut buffer = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64))?;
        for chunk in buffer[..count].chunks_mut(8) {
            let value = rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    output.flush()?;
    output.get_ref().sync_all()?;
    Ok(())
}

fn log_gamma(value: f64) -> f64 {
    const COEFF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if value < 0.5 {
        return ::std::f64::consts::PI.ln()
            - (::std::f64::consts::PI * value).sin().ln()
            - log_gamma(1.0 - value);
    }
    let z = value - 1.0;
    let mut sum = COEFF[0];
    for (index, coefficient) in COEFF[1..].iter().enumerate() {
        sum += coefficient / (z + index as f64 + 1.0);
    }
    let t = z + 7.5;
    0.5 * (2.0 * ::std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t
        + sum.ln()
}

fn beta_fraction(a: f64, b: f64, x: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < 1e-300 {
        d = 1e-300;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=10_000 {
        let step = f64::from(m);
        let twice = f64::from(2 * m);
        let mut aa = step * (b - step) * x / ((qam + twice) * (a + twice));
        d = 1.0 + aa * d;
        if d.abs() < 1e-300 {
            d = 1e-300;
        }
        c = 1.0 + aa / c;
        if c.abs() < 1e-300 {
            c = 1e-300;
        }
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + step) * (qab + step) * x / ((a + twice) * (qap + twice));
        d = 1.0 + aa * d;
        if d.abs() < 1e-300 {
            d = 1e-300;
        }
        c = 1.0 + aa / c;
        if c.abs() < 1e-300 {
            c = 1e-300;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 3e-14 {
            break;
        }
    }
    h
}

fn regularized_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let front = (log_gamma(a + b) - log_gamma(a) - log_gamma(b)
        + a * x.ln()
        + b * (-x).ln_1p())
    .exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        front * beta_fraction(a, b, x) / a
    } else {
        1.0 - front * beta_fraction(b, a, 1.0 - x) / b
    }
}

fn student_t_cdf(t: f64, degrees: f64) -> f64 {
    if t == 0.0 {
        return 0.5;
    }
    let x = degrees / (degrees + t * t);
    let tail = 0.5 * regularized_beta(x, degrees / 2.0, 0.5);
    if t > 0.0 {
        1.0 - tail
    } else {
        tail
    }
}

fn student_t_quantile(probability: f64, degrees: usize) -> AppResult<f64> {
    if !(0.5..1.0).contains(&probability) || degrees == 0 {
        return Err(
            "Student-t quantile needs p in [0.5,1) and positive df".into()
        );
    }
    if probability == 0.5 {
        return Ok(0.0);
    }
    let degrees = degrees as f64;
    let mut low = 0.0;
    let mut high = 1.0;
    while student_t_cdf(high, degrees) < probability {
        high *= 2.0;
        if !high.is_finite() {
            return Err("Student-t quantile bracket overflow".into());
        }
    }
    for _ in 0..160 {
        let middle = (low + high) / 2.0;
        if student_t_cdf(middle, degrees) < probability {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok((low + high) / 2.0)
}

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

fn sample_stdev(values: &[f64]) -> f64 {
    let center = mean(values);
    (values
        .iter()
        .map(|value| (value - center).powi(2))
        .sum::<f64>()
        / (values.len() - 1) as f64)
        .sqrt()
}

fn correlation(left: &[f64], right: &[f64]) -> f64 {
    if left.len() < 2 || right.len() < 2 || left.len() != right.len() {
        return f64::NAN;
    }
    let left_mean = mean(left);
    let right_mean = mean(right);
    let mut numerator = 0.0;
    let mut left_square = 0.0;
    let mut right_square = 0.0;
    for (&x, &y) in left.iter().zip(right) {
        let dx = x - left_mean;
        let dy = y - right_mean;
        numerator += dx * dy;
        left_square += dx * dx;
        right_square += dy * dy;
    }
    let denominator = (left_square * right_square).sqrt();
    if denominator == 0.0 {
        f64::NAN
    } else {
        numerator / denominator
    }
}

#[derive(Clone, Debug)]
struct SignFlip {
    p: f64,
    method: &'static str,
    draws: usize,
}

fn sign_flip_p(
    values: &[f64],
    limit: usize,
    seed: u64,
    hypothesis_index: usize,
) -> AppResult<SignFlip> {
    if values.is_empty() || values.iter().any(|value| !value.is_finite()) {
        return Err("sign-flip values must be finite and nonempty".into());
    }
    let observed = values.iter().sum::<f64>().abs();
    let combinations = u32::try_from(values.len())
        .ok()
        .and_then(|bits| 1usize.checked_shl(bits));
    if let Some(combinations) = combinations.filter(|count| *count <= limit) {
        let mut extreme = 0usize;
        for mask in 0..combinations {
            let candidate = values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    if mask & (1usize << index) == 0 {
                        -*value
                    } else {
                        *value
                    }
                })
                .sum::<f64>();
            if candidate.abs() >= observed - 1e-15 {
                extreme += 1;
            }
        }
        Ok(SignFlip {
            p: extreme as f64 / combinations as f64,
            method: "exact",
            draws: combinations,
        })
    } else {
        let derived = seed
            ^ (hypothesis_index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut rng = SplitMix64::new(derived);
        let mut extreme = 0usize;
        for _ in 0..limit {
            let candidate = values
                .iter()
                .map(|value| {
                    if rng.next_u64() & 1 == 0 {
                        -*value
                    } else {
                        *value
                    }
                })
                .sum::<f64>();
            if candidate.abs() >= observed - 1e-15 {
                extreme += 1;
            }
        }
        let numerator = extreme
            .checked_add(1)
            .ok_or("Monte-Carlo extreme counter overflows")?;
        let denominator = limit
            .checked_add(1)
            .ok_or("Monte-Carlo draw denominator overflows")?;
        Ok(SignFlip {
            p: numerator as f64 / denominator as f64,
            method: "monte_carlo",
            draws: limit,
        })
    }
}

fn holm_adjust(raw: &[f64]) -> Vec<f64> {
    let mut order: Vec<usize> = (0..raw.len()).collect();
    order.sort_by(|left, right| raw[*left].total_cmp(&raw[*right]));
    let mut adjusted = vec![0.0; raw.len()];
    let mut running: f64 = 0.0;
    for (rank, index) in order.into_iter().enumerate() {
        let candidate = (raw[index] * (raw.len() - rank) as f64).min(1.0);
        running = running.max(candidate);
        adjusted[index] = running;
    }
    adjusted
}

#[derive(Clone, Debug)]
struct CampaignPaths {
    trials: PathBuf,
    ratios: PathBuf,
    summary: PathBuf,
    schedule: PathBuf,
    provenance: PathBuf,
    source_manifest: PathBuf,
    source_manifest_finished: PathBuf,
    source_snapshot: PathBuf,
    source_snapshot_manifest: PathBuf,
    source_snapshot_manifest_finished: PathBuf,
    source_patch: PathBuf,
    cargo_graph: PathBuf,
    dependency_inputs: PathBuf,
    environment: PathBuf,
    git_revision: PathBuf,
    git_status: PathBuf,
    rustc_version: PathBuf,
    rustc_sysroot: PathBuf,
    cargo_version: PathBuf,
    artifacts: PathBuf,
    logs: PathBuf,
    eligible: PathBuf,
    integrity_eligible: PathBuf,
}

impl CampaignPaths {
    fn new(output: &Path) -> Self {
        Self {
            trials: output.join("epipe_primary_trials.csv"),
            ratios: output.join("epipe_primary_ratios.csv"),
            summary: output.join("epipe_primary_summary.csv"),
            schedule: output.join("epipe_primary_schedule.csv"),
            provenance: output.join("epipe_primary.provenance.txt"),
            source_manifest: output.join("epipe_primary.sources.sha256"),
            source_manifest_finished: output
                .join("epipe_primary.sources.finished.sha256"),
            source_snapshot: output.join("epipe_primary.sources"),
            source_snapshot_manifest: output
                .join("epipe_primary.sources.tree.sha256"),
            source_snapshot_manifest_finished: output
                .join("epipe_primary.sources.tree.finished.sha256"),
            source_patch: output.join("epipe_primary.source.patch"),
            cargo_graph: output.join("epipe_primary.cargo-graph.txt"),
            dependency_inputs: output
                .join("epipe_primary.dep-info-inputs.sha256"),
            environment: output.join("epipe_primary.environment.txt"),
            git_revision: output.join("epipe_primary.git-revision.txt"),
            git_status: output.join("epipe_primary.git-status.txt"),
            rustc_version: output.join("epipe_primary.rustc-vV.txt"),
            rustc_sysroot: output.join("epipe_primary.rustc-sysroot.txt"),
            cargo_version: output.join("epipe_primary.cargo-vV.txt"),
            artifacts: output.join("epipe_primary.artifacts"),
            logs: output.join("epipe_primary.logs"),
            eligible: output.join("ELIGIBLE"),
            integrity_eligible: output.join("INTEGRITY_ELIGIBLE"),
        }
    }
}

struct RunLock {
    path: PathBuf,
}

impl RunLock {
    fn acquire(output: &Path) -> AppResult<Self> {
        let path =
            PathBuf::from(format!("{}.epipe-primary.lock", output.display()));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|error| {
                format!(
                    "cannot acquire fresh campaign lock {}: {error}",
                    path.display()
                )
            })?;
        writeln!(file, "pid={}", ::std::process::id())?;
        file.sync_all()?;
        Ok(Self { path })
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

enum CleanupPathKind {
    File,
    Tree,
}

struct CleanupPath {
    path: PathBuf,
    kind: CleanupPathKind,
}

impl CleanupPath {
    fn file(path: PathBuf) -> Self {
        Self {
            path,
            kind: CleanupPathKind::File,
        }
    }

    fn tree(path: PathBuf) -> Self {
        Self {
            path,
            kind: CleanupPathKind::Tree,
        }
    }
}

impl Drop for CleanupPath {
    fn drop(&mut self) {
        match self.kind {
            CleanupPathKind::File => {
                let _ = fs::remove_file(&self.path);
            }
            CleanupPathKind::Tree => {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct FrozenArtifacts {
    driver: PathBuf,
    runner: PathBuf,
    foldpipe: PathBuf,
    foldwindow: PathBuf,
    wasm: PathBuf,
    aot: PathBuf,
    hashes: BTreeMap<&'static str, String>,
    fresh_locked_build: bool,
    fresh_aot_compile: bool,
    dep_info_files: usize,
    dep_info_inputs: usize,
}

fn executable_name(path: &Path) -> String {
    path.file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("artifact")
        .to_owned()
}

fn copy_preserving_mode(source: &Path, destination: &Path) -> AppResult<()> {
    if !source.is_file() {
        return Err(format!(
            "artifact is not a regular file: {}",
            source.display()
        )
        .into());
    }
    let mut input = File::open(source)?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(destination)?;
    io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    let mode = fs::metadata(source)?.permissions().mode();
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn command_string(command: &Command) -> String {
    let mut output = shell_quote(command.get_program());
    for argument in command.get_args() {
        output.push(' ');
        output.push_str(&shell_quote(argument));
    }
    output
}

fn shell_quote(value: &OsStr) -> String {
    let text = value.to_string_lossy();
    if text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._,:=+-".contains(&byte))
    {
        text.into_owned()
    } else {
        format!("{text:?}")
    }
}

fn open_log(path: &Path) -> AppResult<File> {
    Ok(OpenOptions::new().create_new(true).write(true).open(path)?)
}

extern "C" fn record_termination_signal(signal: i32) {
    TERMINATION_SIGNAL.store(signal, AtomicOrdering::SeqCst);
}

fn configure_campaign_process_supervision() -> AppResult<()> {
    let subreaper = unsafe { ::libc::prctl(::libc::PR_SET_CHILD_SUBREAPER, 1) };
    if subreaper != 0 {
        return Err(format!(
            "cannot become a child subreaper: {}",
            io::Error::last_os_error()
        )
        .into());
    }
    let active = active_direct_children()?;
    if !active.is_empty() {
        return Err(format!(
            "campaign starts with registered direct children: {active:?}"
        )
        .into());
    }
    TERMINATION_SIGNAL.store(0, AtomicOrdering::SeqCst);
    for signal in [::libc::SIGINT, ::libc::SIGTERM, ::libc::SIGHUP] {
        let mut action: ::libc::sigaction = unsafe { mem::zeroed() };
        action.sa_sigaction = record_termination_signal as *const () as usize;
        let mask_rc = unsafe { ::libc::sigemptyset(&mut action.sa_mask) };
        if mask_rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let rc = unsafe {
            ::libc::sigaction(signal, &action, ::std::ptr::null_mut())
        };
        if rc != 0 {
            return Err(format!(
                "cannot install termination handler for signal {signal}: {}",
                io::Error::last_os_error()
            )
            .into());
        }
    }
    Ok(())
}

fn verify_process_containment(
    grace: Duration,
    poll: Duration,
) -> AppResult<()> {
    let active = active_direct_children()?;
    if !active.is_empty() {
        PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
        return Err(format!(
            "campaign completion retains active direct children: {active:?}"
        )
        .into());
    }
    cleanup_adopted_children(grace, poll)?;
    let (residue, _) = adopted_child_census()?;
    if !residue.is_empty() {
        PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
        return Err(format!(
            "campaign completion retains adopted-child residue: {residue:?}"
        )
        .into());
    }
    Ok(())
}

fn termination_signal() -> Option<i32> {
    match TERMINATION_SIGNAL.load(AtomicOrdering::SeqCst) {
        0 => None,
        signal => Some(signal),
    }
}

fn check_termination() -> AppResult<()> {
    if let Some(signal) = termination_signal() {
        Err(format!("campaign interrupted by signal {signal}").into())
    } else {
        Ok(())
    }
}

fn active_direct_children() -> AppResult<BTreeSet<i32>> {
    ACTIVE_DIRECT_CHILDREN
        .lock()
        .map(|children| children.clone())
        .map_err(|_| "active direct-child registry is poisoned".into())
}

fn proc_parent_pid(pid: i32) -> AppResult<Option<i32>> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(
                format!("cannot read {}: {error}", path.display()).into()
            );
        }
    };
    let close = text.rfind(')').ok_or_else(|| {
        format!("malformed process stat without comm terminator: {path:?}")
    })?;
    let mut fields = text[close + 1..].split_ascii_whitespace();
    let _state = fields.next().ok_or_else(|| {
        format!("malformed process state in {}", path.display())
    })?;
    let parent = fields
        .next()
        .ok_or_else(|| format!("missing PPid in {}", path.display()))?
        .parse::<i32>()
        .map_err(|error| {
            format!("invalid PPid in {}: {error}", path.display())
        })?;
    Ok(Some(parent))
}

fn waitpid_nonblocking(pid: i32) -> AppResult<bool> {
    loop {
        let mut status = 0;
        let result =
            unsafe { ::libc::waitpid(pid, &mut status, ::libc::WNOHANG) };
        if result == pid {
            return Ok(true);
        }
        if result == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(::libc::EINTR) => continue,
            Some(::libc::ECHILD | ::libc::ESRCH) => return Ok(false),
            _ => return Err(error.into()),
        }
    }
}

fn adopted_child_census() -> AppResult<(BTreeSet<i32>, usize)> {
    let active = active_direct_children()?;
    let parent = i32::try_from(::std::process::id())?;
    let mut candidates = BTreeSet::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if pid <= 0 || pid == parent || active.contains(&pid) {
            continue;
        }
        if proc_parent_pid(pid)? == Some(parent) {
            candidates.insert(pid);
        }
    }
    let mut reaped = 0usize;
    let mut live = BTreeSet::new();
    for pid in candidates {
        if waitpid_nonblocking(pid)? {
            reaped += 1;
        } else if proc_parent_pid(pid)? == Some(parent) {
            live.insert(pid);
        }
    }
    Ok((live, reaped))
}

fn signal_pid(pid: i32, signal: i32) -> AppResult<()> {
    let result = unsafe { ::libc::kill(pid, signal) };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(::libc::ESRCH) {
        Ok(())
    } else {
        Err(error.into())
    }
}

fn cleanup_adopted_children(
    grace: Duration,
    poll: Duration,
) -> AppResult<usize> {
    let mut observed = BTreeSet::new();
    let mut reaped = 0usize;
    let term_deadline = Instant::now()
        .checked_add(grace)
        .ok_or("adopted-child TERM deadline overflows")?;
    loop {
        let (children, just_reaped) = adopted_child_census()?;
        reaped = reaped
            .checked_add(just_reaped)
            .ok_or("adopted-child reap count overflows")?;
        if children.is_empty() {
            let total = observed.len().max(reaped);
            ADOPTED_CHILDREN_REAPED
                .fetch_add(u64::try_from(total)?, AtomicOrdering::SeqCst);
            return Ok(total);
        }
        for pid in children {
            observed.insert(pid);
            signal_pid(pid, ::libc::SIGTERM)?;
        }
        if Instant::now() >= term_deadline {
            break;
        }
        thread::sleep(
            poll.min(term_deadline.saturating_duration_since(Instant::now())),
        );
    }

    let kill_deadline = Instant::now()
        .checked_add(grace)
        .ok_or("adopted-child KILL deadline overflows")?;
    loop {
        let (children, just_reaped) = adopted_child_census()?;
        reaped = reaped
            .checked_add(just_reaped)
            .ok_or("adopted-child reap count overflows")?;
        if children.is_empty() {
            let total = observed.len().max(reaped);
            ADOPTED_CHILDREN_REAPED
                .fetch_add(u64::try_from(total)?, AtomicOrdering::SeqCst);
            return Ok(total);
        }
        for pid in &children {
            observed.insert(*pid);
            signal_pid(*pid, ::libc::SIGKILL)?;
        }
        if Instant::now() >= kill_deadline {
            PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
            return Err(format!(
                "adopted children survived bounded TERM/KILL cleanup: {children:?}"
            )
            .into());
        }
        thread::sleep(
            poll.min(kill_deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[derive(Debug)]
struct DirectChildRegistration {
    pid: i32,
    grace: Duration,
    poll: Duration,
    armed: bool,
}

impl DirectChildRegistration {
    fn acquire(
        child: &Child,
        grace: Duration,
        poll: Duration,
    ) -> AppResult<Self> {
        let pid = process_group_id(child)?;
        let mut active = ACTIVE_DIRECT_CHILDREN
            .lock()
            .map_err(|_| "active direct-child registry is poisoned")?;
        if !active.insert(pid) {
            return Err(
                format!("direct child {pid} is already registered").into()
            );
        }
        Ok(Self {
            pid,
            grace,
            poll,
            armed: true,
        })
    }

    fn finish(&mut self) -> AppResult<usize> {
        if !self.armed {
            return Ok(0);
        }
        {
            let mut active = ACTIVE_DIRECT_CHILDREN
                .lock()
                .map_err(|_| "active direct-child registry is poisoned")?;
            if !active.remove(&self.pid) {
                PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
                return Err(format!(
                    "direct child {} disappeared from the active registry",
                    self.pid
                )
                .into());
            }
        }
        self.armed = false;
        cleanup_adopted_children(self.grace, self.poll)
    }
}

impl Drop for DirectChildRegistration {
    fn drop(&mut self) {
        if self.armed && self.finish().is_err() {
            PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
        }
    }
}

fn process_group_id(child: &Child) -> AppResult<i32> {
    i32::try_from(child.id()).map_err(|_| "child PID exceeds i32".into())
}

fn process_group_exists(group: i32) -> AppResult<bool> {
    let rc = unsafe { ::libc::kill(-group, 0) };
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

fn signal_process_group(group: i32, signal: i32) -> AppResult<()> {
    let rc = unsafe { ::libc::kill(-group, signal) };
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

fn reap_process_group(group: i32) -> AppResult<()> {
    loop {
        let mut raw_status = 0;
        let result = unsafe {
            ::libc::waitpid(-group, &mut raw_status, ::libc::WNOHANG)
        };
        if result > 0 {
            continue;
        }
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(::libc::ECHILD) {
            return Ok(());
        }
        return Err(error.into());
    }
}

fn terminate_child_group(
    child: &mut Child,
    grace: Duration,
    poll: Duration,
) -> AppResult<ExitStatus> {
    let group = process_group_id(child)?;
    let mut leader_status = child.try_wait()?;
    if leader_status.is_some() {
        reap_process_group(group)?;
    }
    if leader_status.is_none() || process_group_exists(group)? {
        signal_process_group(group, ::libc::SIGTERM)?;
    }
    let deadline = Instant::now()
        .checked_add(grace)
        .ok_or("kill-grace deadline overflows")?;
    loop {
        if leader_status.is_none() {
            leader_status = child.try_wait()?;
        }
        if leader_status.is_some() {
            reap_process_group(group)?;
        }
        if leader_status.is_some() && !process_group_exists(group)? {
            return leader_status
                .ok_or_else(|| "child status disappeared".into());
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(
            poll.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    signal_process_group(group, ::libc::SIGKILL)?;
    let status = match leader_status {
        Some(status) => status,
        None => child.wait()?,
    };
    let reap_deadline = Instant::now()
        .checked_add(grace)
        .ok_or("post-kill reap deadline overflows")?;
    loop {
        reap_process_group(group)?;
        if !process_group_exists(group)? {
            return Ok(status);
        }
        if Instant::now() >= reap_deadline {
            return Err(format!(
                "process group {group} survived SIGKILL or could not be reaped"
            )
            .into());
        }
        thread::sleep(
            poll.min(reap_deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn configure_child(command: &mut Command, cpus: Option<&[u32]>) {
    let cpus = cpus.map(<[u32]>::to_vec).unwrap_or_default();
    let expected_parent = unsafe { ::libc::getpid() };
    command.env("LC_ALL", "C").env("NO_COLOR", "1");
    unsafe {
        command.pre_exec(move || {
            if ::libc::prctl(::libc::PR_SET_PDEATHSIG, ::libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if ::libc::getppid() != expected_parent {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "campaign parent exited before child supervision was armed",
                ));
            }
            if ::libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !cpus.is_empty() {
                let mut set: ::libc::cpu_set_t = mem::zeroed();
                ::libc::CPU_ZERO(&mut set);
                for &cpu in &cpus {
                    ::libc::CPU_SET(cpu as usize, &mut set);
                }
                if ::libc::sched_setaffinity(
                    0,
                    mem::size_of::<::libc::cpu_set_t>(),
                    &set,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

fn inherit_fd_across_exec(command: &mut Command, fd: RawFd) -> AppResult<()> {
    if fd <= ::libc::STDERR_FILENO {
        return Err(format!(
            "refusing to inherit reserved standard descriptor {fd}"
        )
        .into());
    }
    let flags = unsafe { ::libc::fcntl(fd, ::libc::F_GETFD) };
    if flags < 0 {
        return Err(format!(
            "cannot inspect inherited descriptor {fd}: {}",
            io::Error::last_os_error()
        )
        .into());
    }
    unsafe {
        command.pre_exec(move || {
            let child_flags = ::libc::fcntl(fd, ::libc::F_GETFD);
            if child_flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if ::libc::fcntl(
                fd,
                ::libc::F_SETFD,
                child_flags & !::libc::FD_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

fn wait_single(
    child: &mut Child,
    timeout: Duration,
    poll: Duration,
    grace: Duration,
) -> AppResult<(ExitStatus, bool)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("timeout deadline overflows Instant")?;
    loop {
        if child.try_wait()?.is_some() {
            let status = terminate_child_group(child, grace, poll)?;
            return Ok((status, false));
        }
        if let Some(signal) = termination_signal() {
            let _ = terminate_child_group(child, grace, poll);
            return Err(format!(
                "utility command interrupted by signal {signal}"
            )
            .into());
        }
        if Instant::now() >= deadline {
            return Ok((terminate_child_group(child, grace, poll)?, true));
        }
        thread::sleep(poll.min(Duration::from_millis(100)));
    }
}

fn run_utility_logged(
    command: &mut Command,
    log_path: &Path,
    timeout: Duration,
    poll: Duration,
    grace: Duration,
) -> AppResult<()> {
    let mut log = open_log(log_path)?;
    writeln!(log, "command={}", command_string(command))?;
    log.flush()?;
    let stdout = log.try_clone()?;
    let stderr = log.try_clone()?;
    configure_child(command, None);
    let mut child = command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .map_err(|error| {
            format!(
                "cannot spawn utility command {}: {error}",
                command_string(command)
            )
        })?;
    let mut registration = match DirectChildRegistration::acquire(
        &child, grace, poll,
    ) {
        Ok(registration) => registration,
        Err(error) => {
            let cleanup = terminate_child_group(&mut child, grace, poll);
            return match cleanup {
                    Ok(_) => Err(error),
                    Err(cleanup_error) => Err(format!(
                        "{error}; unregistered utility cleanup also failed: {cleanup_error}"
                    )
                    .into()),
                };
        }
    };
    let (status, timed_out) = match wait_single(
        &mut child, timeout, poll, grace,
    ) {
        Ok(result) => result,
        Err(error) => {
            let cleanup = terminate_child_group(&mut child, grace, poll);
            let adopted = registration.finish();
            return match (cleanup, adopted) {
                (Ok(_), Ok(_)) => Err(error),
                (group, adopted) => Err(format!(
                    "{error}; cleanup results: group={group:?} adopted={adopted:?}"
                )
                .into()),
            };
        }
    };
    registration.finish()?;
    writeln!(
        log,
        "status={} signal={} timed_out={}",
        status.code().unwrap_or(-1),
        status.signal().unwrap_or(0),
        timed_out
    )?;
    if timed_out {
        return Err(format!(
            "utility command timed out: {}",
            command_string(command)
        )
        .into());
    }
    if !status.success() {
        return Err(format!(
            "utility command failed with {status}: {}",
            command_string(command)
        )
        .into());
    }
    Ok(())
}

fn run_capture_logged(
    command: &mut Command,
    destination: &Path,
    log_path: &Path,
    timeout: Duration,
    poll: Duration,
    grace: Duration,
) -> AppResult<Vec<u8>> {
    let mut log = open_log(log_path)?;
    writeln!(log, "command={}", command_string(command))?;
    log.flush()?;
    let output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(destination)?;
    configure_child(command, None);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(log.try_clone()?))
        .spawn()
        .map_err(|error| {
            format!(
                "cannot spawn captured utility command {}: {error}",
                command_string(command)
            )
        })?;
    let mut registration = match DirectChildRegistration::acquire(
        &child, grace, poll,
    ) {
        Ok(registration) => registration,
        Err(error) => {
            let cleanup = terminate_child_group(&mut child, grace, poll);
            return match cleanup {
                    Ok(_) => Err(error),
                    Err(cleanup_error) => Err(format!(
                        "{error}; unregistered capture cleanup also failed: {cleanup_error}"
                    )
                    .into()),
                };
        }
    };
    let (status, timed_out) = match wait_single(
        &mut child, timeout, poll, grace,
    ) {
        Ok(result) => result,
        Err(error) => {
            let cleanup = terminate_child_group(&mut child, grace, poll);
            let adopted = registration.finish();
            return match (cleanup, adopted) {
                (Ok(_), Ok(_)) => Err(error),
                (group, adopted) => Err(format!(
                    "{error}; cleanup results: group={group:?} adopted={adopted:?}"
                )
                .into()),
            };
        }
    };
    registration.finish()?;
    writeln!(
        log,
        "status={} signal={} timed_out={}",
        status.code().unwrap_or(-1),
        status.signal().unwrap_or(0),
        timed_out
    )?;
    log.sync_all()?;
    if timed_out {
        return Err(format!(
            "captured utility command timed out: {}",
            command_string(command)
        )
        .into());
    }
    if !status.success() {
        return Err(format!(
            "captured utility command failed with {status}: {}",
            command_string(command)
        )
        .into());
    }
    File::open(destination)?.sync_all()?;
    Ok(fs::read(destination)?)
}

#[derive(Clone, Debug)]
struct HostEvidence {
    host_triple: String,
    rustc_release: String,
    rustc_commit: String,
    cargo_release: String,
    cargo_commit: String,
    toolchain_contract_match: bool,
}

fn rustc_host_triple(bytes: &[u8]) -> AppResult<String> {
    let text = ::std::str::from_utf8(bytes)?;
    let hosts: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("host: "))
        .collect();
    if hosts.len() != 1 || hosts[0].is_empty() {
        return Err(format!(
            "rustc -vV must contain exactly one nonempty host line, got {hosts:?}"
        )
        .into());
    }
    Ok(hosts[0].to_owned())
}

fn version_field(bytes: &[u8], tool: &str, key: &str) -> AppResult<String> {
    let text = ::std::str::from_utf8(bytes)?;
    let prefix = format!("{key}: ");
    let values: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .collect();
    if values.len() != 1 || values[0].is_empty() {
        return Err(format!(
            "{tool} -vV must contain exactly one nonempty {key} field, got {values:?}"
        )
        .into());
    }
    Ok(values[0].to_owned())
}

fn toolchain_contract_differences(
    host_triple: &str,
    rustc_release: &str,
    rustc_commit: &str,
    cargo_release: &str,
    cargo_commit: &str,
) -> AppResult<Vec<String>> {
    let contract = parse_contract(EMBEDDED_FINAL_CONTRACT)?;
    let observed = [
        ("host_triple", host_triple),
        ("rustc_release", rustc_release),
        ("rustc_commit", rustc_commit),
        ("cargo_release", cargo_release),
        ("cargo_commit", cargo_commit),
    ];
    let mut differences = Vec::new();
    for (key, value) in observed {
        let expected = contract
            .get(key)
            .ok_or_else(|| format!("final contract lacks {key}"))?;
        if expected != value {
            differences.push(format!(
                "{key}: expected={expected:?} observed={value:?}"
            ));
        }
    }
    Ok(differences)
}

fn read_optional_system_file(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .unwrap_or_else(|error| format!("unavailable:{error}"))
}

fn capture_host_evidence(
    config: &Config,
    paths: &CampaignPaths,
) -> AppResult<HostEvidence> {
    let mut rustc = Command::new(config.rustc_program());
    rustc.current_dir(&config.repo).arg("-vV");
    let rustc_bytes = with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut rustc,
            &paths.rustc_version,
            &paths.logs.join("rustc-vV.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
    })?;
    let host_triple = rustc_host_triple(&rustc_bytes)?;

    let mut rustc_sysroot = Command::new(config.rustc_program());
    rustc_sysroot
        .current_dir(&config.repo)
        .args(["--print", "sysroot"]);
    let rustc_sysroot_bytes = with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut rustc_sysroot,
            &paths.rustc_sysroot,
            &paths.logs.join("rustc-sysroot.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
    })?;
    let rustc_sysroot_text = ::std::str::from_utf8(&rustc_sysroot_bytes)?;
    let rustc_sysroots: Vec<_> = rustc_sysroot_text.lines().collect();
    if rustc_sysroots.len() != 1 || rustc_sysroots[0].is_empty() {
        return Err(format!(
            "rustc --print sysroot must emit one nonempty line, got {rustc_sysroots:?}"
        )
        .into());
    }
    if let Some(tools) = &config.final_tools {
        if Path::new(rustc_sysroots[0]) != tools.sysroot {
            return Err(format!(
                "rustc sysroot differs from the source-frozen tool identity: observed={} expected={}",
                rustc_sysroots[0],
                tools.sysroot.display()
            )
            .into());
        }
    }

    let mut cargo = Command::new(config.cargo_program());
    config.configure_cargo_command(&mut cargo);
    cargo.current_dir(&config.repo).arg("-vV");
    let cargo_bytes = with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut cargo,
            &paths.cargo_version,
            &paths.logs.join("cargo-vV.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
    })?;

    let rustc_release = version_field(&rustc_bytes, "rustc", "release")?;
    let rustc_commit = version_field(&rustc_bytes, "rustc", "commit-hash")?;
    let cargo_release = version_field(&cargo_bytes, "cargo", "release")?;
    let cargo_commit = version_field(&cargo_bytes, "cargo", "commit-hash")?;
    let toolchain_differences = toolchain_contract_differences(
        &host_triple,
        &rustc_release,
        &rustc_commit,
        &cargo_release,
        &cargo_commit,
    )?;
    let toolchain_contract_match = toolchain_differences.is_empty();
    if config.criterion == EvidenceCriterion::TransportConfirmatory
        && !toolchain_contract_match
    {
        return Err(format!(
            "transport-confirmatory toolchain differs from the source-frozen contract: {}",
            toolchain_differences.join("; ")
        )
        .into());
    }

    let mut revision = Command::new(config.git_program());
    revision
        .current_dir(&config.repo)
        .args(["rev-parse", "HEAD"]);
    let revision_bytes = with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut revision,
            &paths.git_revision,
            &paths.logs.join("git-revision.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
    })?;
    let revision_text = ::std::str::from_utf8(&revision_bytes)?.trim();
    if revision_text.is_empty()
        || !revision_text.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(format!(
            "git revision is not canonical hex: {revision_text:?}"
        )
        .into());
    }

    let mut status = Command::new(config.git_program());
    status.current_dir(&config.repo).args([
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
    ]);
    with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut status,
            &paths.git_status,
            &paths.logs.join("git-status.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
        .map(|_| ())
    })?;

    let mut output = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&paths.environment)?,
    );
    writeln!(output, "host_triple={host_triple}")?;
    for (name, path) in [
        ("kernel_osrelease", "/proc/sys/kernel/osrelease"),
        ("kernel_version", "/proc/version"),
        ("kernel_cmdline", "/proc/cmdline"),
        ("cpu_online", "/sys/devices/system/cpu/online"),
        ("cpu_isolated", "/sys/devices/system/cpu/isolated"),
        ("cpu_nohz_full", "/sys/devices/system/cpu/nohz_full"),
        (
            "inotify_max_user_watches",
            "/proc/sys/fs/inotify/max_user_watches",
        ),
        (
            "inotify_max_user_instances",
            "/proc/sys/fs/inotify/max_user_instances",
        ),
        (
            "inotify_max_queued_events",
            "/proc/sys/fs/inotify/max_queued_events",
        ),
    ] {
        writeln!(
            output,
            "{name}={:?}",
            read_optional_system_file(Path::new(path))
        )?;
    }
    writeln!(
        output,
        "proc_cpuinfo_sha256={}",
        fs::read("/proc/cpuinfo")
            .map(|bytes| sha256_bytes(&bytes))
            .unwrap_or_else(|error| format!("unavailable:{error}"))
    )?;
    for cpu in &config.cpu_ids {
        let root = PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}"));
        for (name, relative) in [
            ("core_id", "topology/core_id"),
            ("package_id", "topology/physical_package_id"),
            ("thread_siblings", "topology/thread_siblings_list"),
            ("core_siblings", "topology/core_siblings_list"),
            ("scaling_governor", "cpufreq/scaling_governor"),
            ("scaling_driver", "cpufreq/scaling_driver"),
            (
                "energy_performance_preference",
                "cpufreq/energy_performance_preference",
            ),
        ] {
            writeln!(
                output,
                "cpu{cpu}_{name}={:?}",
                read_optional_system_file(&root.join(relative))
            )?;
        }
    }
    let mut build_environment: Vec<_> = wasm_direct_example_base::environment()
        .filter(|(key, _)| {
            let key = key.to_string_lossy();
            key == "RUSTFLAGS"
                || key == "CARGO_ENCODED_RUSTFLAGS"
                || key == "CARGO_BUILD_TARGET"
                || key == "CARGO_HOME"
                || key == "RUSTUP_HOME"
                || key == "RUSTUP_TOOLCHAIN"
                || key == "PATH"
                || key == "LD_LIBRARY_PATH"
                || key == "RUSTC_WRAPPER"
                || key == "RUSTC_WORKSPACE_WRAPPER"
                || key.starts_with("CARGO_PROFILE_")
                || key.starts_with("CARGO_TARGET_")
        })
        .collect();
    build_environment.sort_by(|left, right| left.0.cmp(&right.0));
    for (key, value) in build_environment {
        writeln!(
            output,
            "environment_{:?}={:?}",
            key.to_string_lossy(),
            value.to_string_lossy()
        )?;
    }
    output.flush()?;
    Ok(HostEvidence {
        host_triple,
        rustc_release,
        rustc_commit,
        cargo_release,
        cargo_commit,
        toolchain_contract_match,
    })
}

fn makefile_words(value: &str) -> AppResult<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            if character != '\n' {
                current.push(character);
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character.is_ascii_whitespace() {
            if !current.is_empty() {
                words.push(mem::take(&mut current));
            }
        } else {
            current.push(character);
        }
    }
    if escaped {
        return Err("dep-info ends with an incomplete escape".into());
    }
    if !current.is_empty() {
        words.push(current);
    }
    Ok(words)
}

fn dep_info_dependencies(bytes: &[u8]) -> AppResult<Vec<PathBuf>> {
    let text = ::std::str::from_utf8(bytes)?;
    let logical = text.replace("\\\n", "");
    let mut dependencies = Vec::new();
    for line in logical.lines() {
        let Some((_, right)) = line.split_once(": ") else {
            continue;
        };
        dependencies
            .extend(makefile_words(right)?.into_iter().map(PathBuf::from));
    }
    Ok(dependencies)
}

fn collect_dep_info_evidence(
    config: &Config,
    fresh_target: &Path,
    source_entries: &[(PathBuf, PathBuf)],
    destination: &Path,
) -> AppResult<(usize, usize)> {
    fn visit(current: &Path, output: &mut Vec<PathBuf>) -> AppResult<()> {
        let mut entries: Vec<_> =
            fs::read_dir(current)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let kind = entry.file_type()?;
            if kind.is_dir() {
                visit(&entry.path(), output)?;
            } else if kind.is_file()
                && entry.path().extension().and_then(OsStr::to_str) == Some("d")
            {
                output.push(entry.path());
            }
        }
        Ok(())
    }
    let mut dep_files = Vec::new();
    visit(fresh_target, &mut dep_files)?;
    dep_files.sort();
    if dep_files.is_empty() {
        return Err("fresh Cargo build produced no dep-info files".into());
    }
    let selected: BTreeSet<_> = source_entries
        .iter()
        .map(|(relative, _)| relative.clone())
        .collect();
    let canonical_target = fs::canonicalize(fresh_target)?;
    let mut repository_inputs = BTreeMap::<PathBuf, PathBuf>::new();
    for dep_file in &dep_files {
        for dependency in dep_info_dependencies(&fs::read(dep_file)?)? {
            let candidate = if dependency.is_absolute() {
                dependency
            } else {
                config.repo.join(dependency)
            };
            if !candidate.exists() {
                continue;
            }
            let absolute = fs::canonicalize(&candidate)?;
            if absolute.starts_with(&canonical_target)
                || !absolute.starts_with(&config.repo)
                || !absolute.is_file()
            {
                continue;
            }
            let relative = absolute.strip_prefix(&config.repo)?.to_owned();
            if !selected.contains(&relative) {
                return Err(format!(
                    "rustc dep-info input is absent from source snapshot: {} (from {})",
                    relative.display(),
                    dep_file.display()
                )
                .into());
            }
            repository_inputs.insert(relative, absolute);
        }
    }
    for required in [
        FINAL_CONTRACT_RELATIVE,
        DYNSTAT_SOURCE_RELATIVE,
        "examples/cxl-experiments/runner/src/bin/foldpipe.rs",
        "examples/cxl-experiments/runner/src/bin/foldwindow.rs",
        "contrib/demo-cxl-guest-runner/src/main.rs",
        "contrib/demo-epipe-guest/src/lib.rs",
    ] {
        if !repository_inputs.contains_key(Path::new(required)) {
            return Err(format!(
                "fresh build dep-info did not identify required input {required}"
            )
            .into());
        }
    }
    let entries: Vec<_> = repository_inputs.into_iter().collect();
    write_source_manifest_entries(&entries, destination)?;
    Ok((dep_files.len(), entries.len()))
}

fn ensure_unique_artifact_basenames(config: &Config) -> AppResult<()> {
    let names = [
        ("driver", "epipe-primary-campaign".to_owned()),
        ("runner", executable_name(&config.runner)),
        ("foldpipe", executable_name(&config.foldpipe)),
        ("foldwindow", executable_name(&config.foldwindow)),
        ("wasm", executable_name(&config.wasm)),
        ("aot", "demo_epipe_guest.cwasm".to_owned()),
    ];
    let mut observed = BTreeMap::<String, &str>::new();
    for (role, name) in names {
        if name.is_empty() || name == "." || name == ".." {
            return Err(
                format!("invalid {role} artifact basename {name:?}").into()
            );
        }
        if let Some(previous) = observed.insert(name.clone(), role) {
            return Err(format!(
                "artifact basename collision: {previous} and {role} both map to {name:?}"
            )
            .into());
        }
    }
    Ok(())
}

fn build_and_freeze(
    config: &Config,
    paths: &CampaignPaths,
    source_entries: &[(PathBuf, PathBuf)],
    host_triple: &str,
) -> AppResult<FrozenArtifacts> {
    ensure_unique_artifact_basenames(config)?;
    fs::create_dir(&paths.artifacts)?;
    let mut dep_info_files = 0;
    let mut dep_info_inputs = 0;
    let mut _fresh_target_guard = None;
    let (runner_source, foldpipe_source, foldwindow_source, wasm_source) =
        if config.build_artifacts {
            let nonce =
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let fresh_target = config
                .work_dir
                .join(format!("cargo-target.{}.{nonce}", ::std::process::id()));
            fs::create_dir(&fresh_target).map_err(|error| {
                format!(
                    "cannot create fresh Cargo target {}: {error}",
                    fresh_target.display()
                )
            })?;
            _fresh_target_guard = Some(CleanupPath::tree(fresh_target.clone()));

            let mut guest_build = Command::new(config.cargo_program());
            config.configure_cargo_command(&mut guest_build);
            guest_build
                .current_dir(&config.repo)
                .env("CARGO_TARGET_DIR", &fresh_target)
                .args(["build", "--locked", "--offline", "--profile"])
                .arg(&config.profile)
                .args([
                    "-p",
                    "demo-epipe-guest",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--no-default-features",
                ]);
            with_final_build_environment_bracket(config, || {
                run_utility_logged(
                    &mut guest_build,
                    &paths.logs.join("build-guest.log"),
                    config.build_timeout,
                    config.poll_interval,
                    config.kill_grace,
                )
            })?;

            let mut runner_build = Command::new(config.cargo_program());
            config.configure_cargo_command(&mut runner_build);
            runner_build
                .current_dir(&config.repo)
                .env("CARGO_TARGET_DIR", &fresh_target)
                .args(["build", "--locked", "--offline", "--profile"])
                .arg(&config.profile)
                .args(["-p", "demo-cxl-guest-runner", "--target"])
                .arg(host_triple);
            with_final_build_environment_bracket(config, || {
                run_utility_logged(
                    &mut runner_build,
                    &paths.logs.join("build-runner.log"),
                    config.build_timeout,
                    config.poll_interval,
                    config.kill_grace,
                )
            })?;

            let mut tools_build = Command::new(config.cargo_program());
            config.configure_cargo_command(&mut tools_build);
            tools_build
                .current_dir(&config.repo)
                .env("CARGO_TARGET_DIR", &fresh_target)
                .args(["build", "--locked", "--offline", "--profile"])
                .arg(&config.profile)
                .args([
                    "-p",
                    "wasm-direct-example-cxl-experiments",
                    "--bin",
                    "exp-foldpipe",
                    "--bin",
                    "exp-foldwindow",
                    "--bin",
                    "epipe-primary-campaign",
                    "--target",
                ])
                .arg(host_triple);
            with_final_build_environment_bracket(config, || {
                run_utility_logged(
                    &mut tools_build,
                    &paths.logs.join("build-tools.log"),
                    config.build_timeout,
                    config.poll_interval,
                    config.kill_grace,
                )
            })?;

            (dep_info_files, dep_info_inputs) = collect_dep_info_evidence(
                config,
                &fresh_target,
                source_entries,
                &paths.dependency_inputs,
            )?;
            let profile_directory = cargo_profile_directory(&config.profile);
            let host_profile =
                fresh_target.join(host_triple).join(profile_directory);
            let guest_profile = fresh_target
                .join("wasm32-unknown-unknown")
                .join(profile_directory);
            (
                host_profile.join(executable_name(&config.runner)),
                host_profile.join(executable_name(&config.foldpipe)),
                host_profile.join(executable_name(&config.foldwindow)),
                guest_profile.join(executable_name(&config.wasm)),
            )
        } else {
            File::create(&paths.dependency_inputs)?.sync_all()?;
            (
                config.runner.clone(),
                config.foldpipe.clone(),
                config.foldwindow.clone(),
                config.wasm.clone(),
            )
        };

    let runner = paths.artifacts.join(executable_name(&config.runner));
    let foldpipe = paths.artifacts.join(executable_name(&config.foldpipe));
    let foldwindow = paths.artifacts.join(executable_name(&config.foldwindow));
    let wasm = paths.artifacts.join(executable_name(&config.wasm));
    let driver = paths.artifacts.join("epipe-primary-campaign");
    let running_executable = Path::new("/proc/self/exe");
    copy_preserving_mode(running_executable, &driver)?;
    copy_preserving_mode(&runner_source, &runner)?;
    copy_preserving_mode(&foldpipe_source, &foldpipe)?;
    copy_preserving_mode(&foldwindow_source, &foldwindow)?;
    copy_preserving_mode(&wasm_source, &wasm)?;
    let aot = paths.artifacts.join("demo_epipe_guest.cwasm");
    let fresh_aot_compile = if let Some(source) = &config.aot {
        copy_preserving_mode(source, &aot)?;
        false
    } else {
        let mut compile = Command::new(&runner);
        compile
            .current_dir(&config.repo)
            .args(["compile-guest", "--guest"])
            .arg(&wasm)
            .arg("--output")
            .arg(&aot);
        run_utility_logged(
            &mut compile,
            &paths.logs.join("compile-aot.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )?;
        true
    };
    let mut hashes = BTreeMap::new();
    for (name, artifact) in [
        ("driver", &driver),
        ("runner", &runner),
        ("foldpipe", &foldpipe),
        ("foldwindow", &foldwindow),
        ("wasm", &wasm),
        ("aot", &aot),
    ] {
        hashes.insert(name, sha256_file(artifact)?);
    }
    Ok(FrozenArtifacts {
        driver,
        runner,
        foldpipe,
        foldwindow,
        wasm,
        aot,
        hashes,
        fresh_locked_build: config.build_artifacts,
        fresh_aot_compile,
        dep_info_files,
        dep_info_inputs,
    })
}

fn artifacts_stable(artifacts: &FrozenArtifacts) -> AppResult<bool> {
    for (name, path) in [
        ("driver", &artifacts.driver),
        ("runner", &artifacts.runner),
        ("foldpipe", &artifacts.foldpipe),
        ("foldwindow", &artifacts.foldwindow),
        ("wasm", &artifacts.wasm),
        ("aot", &artifacts.aot),
    ] {
        if artifacts.hashes.get(name) != Some(&sha256_file(path)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn monitored_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(OsStr::to_str),
        Some("rs" | "toml" | "lalrpop")
    )
}

fn ignored_source_directory(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(OsStr::to_str),
        Some("target" | ".git")
    )
}

fn collect_source_files(config: &Config) -> AppResult<Vec<(PathBuf, PathBuf)>> {
    fn visit(
        root: &Path,
        relative: &Path,
        output: &mut Vec<(PathBuf, PathBuf)>,
    ) -> AppResult<()> {
        let absolute = absolutize(root, relative.to_owned());
        let metadata = fs::symlink_metadata(&absolute).map_err(|error| {
            format!(
                "cannot inspect monitored source {}: {error}",
                absolute.display()
            )
        })?;
        if metadata.is_file() {
            output.push((relative.to_owned(), absolute));
        } else if metadata.is_dir() {
            let mut entries: Vec<_> =
                fs::read_dir(&absolute)?.collect::<Result<_, _>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let child_relative = relative.join(entry.file_name());
                let child_absolute = entry.path();
                let kind = entry.file_type()?;
                if kind.is_symlink() {
                    return Err(format!(
                        "symlink in monitored source selection: {}",
                        child_absolute.display()
                    )
                    .into());
                } else if kind.is_dir()
                    && !ignored_source_directory(&child_absolute)
                {
                    visit(root, &child_relative, output)?;
                } else if kind.is_file() && monitored_extension(&child_absolute)
                {
                    output.push((child_relative, child_absolute));
                }
            }
        } else {
            return Err(format!(
                "monitored source is neither regular file nor directory: {}",
                absolute.display()
            )
            .into());
        }
        Ok(())
    }

    let mut files = Vec::new();
    for source in &config.source_paths {
        let (relative, _) = resolve_source_path(config, source)?;
        visit(&config.repo, &relative, &mut files)?;
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files.dedup_by(|left, right| left.0 == right.0);
    Ok(files)
}

#[derive(Clone, Debug)]
struct SourceEvidence {
    entries: Vec<(PathBuf, PathBuf)>,
    metadata: CargoMetadataEvidence,
    watch_directories: usize,
    watch_mode: SourceWatchMode,
    watch_fallback_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceFileIdentity {
    device: u64,
    inode: u64,
    bytes: u64,
    mode: u32,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceDirectoryIdentity {
    device: u64,
    inode: u64,
    bytes: u64,
    mode: u32,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

fn source_file_identity(path: &Path) -> AppResult<SourceFileIdentity> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!(
            "source identity target is not a regular nonsymlink file: {}",
            path.display()
        )
        .into());
    }
    Ok(SourceFileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        bytes: metadata.len(),
        mode: metadata.mode(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

fn source_directory_identity(
    path: &Path,
) -> AppResult<SourceDirectoryIdentity> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "source parent identity target is not a nonsymlink directory: {}",
            path.display()
        )
        .into());
    }
    Ok(SourceDirectoryIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        bytes: metadata.len(),
        mode: metadata.mode(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

struct SourceIdentityGuard {
    entries: Vec<(PathBuf, PathBuf, SourceFileIdentity)>,
    directories: Vec<(PathBuf, SourceDirectoryIdentity)>,
}

impl SourceIdentityGuard {
    fn start(
        entries: &[(PathBuf, PathBuf)],
        watched_directories: &BTreeSet<PathBuf>,
    ) -> AppResult<Self> {
        let mut identities = Vec::new();
        identities.try_reserve_exact(entries.len())?;
        for (relative, absolute) in entries {
            identities.push((
                relative.clone(),
                absolute.clone(),
                source_file_identity(absolute)?,
            ));
        }
        let mut directory_identities = Vec::new();
        directory_identities.try_reserve_exact(watched_directories.len())?;
        for directory in watched_directories {
            directory_identities.push((
                directory.clone(),
                source_directory_identity(directory)?,
            ));
        }
        Ok(Self {
            entries: identities,
            directories: directory_identities,
        })
    }

    fn finish(self) -> AppResult<bool> {
        for (relative, absolute, initial) in self.entries {
            let finished = match source_file_identity(&absolute) {
                Ok(identity) => identity,
                Err(_) => return Ok(true),
            };
            if finished != initial {
                eprintln!(
                    "INCOMPLETE: source identity changed during campaign: {}",
                    relative.display()
                );
                return Ok(true);
            }
        }
        for (directory, initial) in self.directories {
            let finished = match source_directory_identity(&directory) {
                Ok(identity) => identity,
                Err(_) => return Ok(true),
            };
            if finished != initial {
                eprintln!(
                    "INCOMPLETE: source parent identity changed during campaign: {}",
                    directory.display()
                );
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn source_watch_directories(
    config: &Config,
    entries: &[(PathBuf, PathBuf)],
) -> AppResult<BTreeSet<PathBuf>> {
    let excluded = [
        canonicalize_with_missing(&config.output)?,
        canonicalize_with_missing(&config.target_dir)?,
        canonicalize_with_missing(&config.work_dir)?,
        canonicalize_with_missing(&config.repo.join(".git"))?,
    ];
    let mut directories = BTreeSet::new();
    for (relative, absolute) in entries {
        let parent = absolute.parent().ok_or_else(|| {
            format!(
                "source input has no parent for mutation watch: {}",
                absolute.display()
            )
        })?;
        let mut ancestor = Some(parent);
        while let Some(directory) = ancestor {
            if !directory.starts_with(&config.repo) {
                return Err(format!(
                    "source ancestor escapes repository mutation-watch closure: {} ({})",
                    relative.display(),
                    directory.display()
                )
                .into());
            }
            if excluded.iter().any(|root| directory.starts_with(root)) {
                return Err(format!(
                    "frozen source unexpectedly lies in excluded mutation-watch tree: {} ({})",
                    relative.display(),
                    directory.display()
                )
                .into());
            }
            directories.insert(directory.to_owned());
            if directory == config.repo {
                break;
            }
            ancestor = directory.parent();
        }
    }
    if directories.is_empty() {
        return Err("source mutation watch directory set is empty".into());
    }
    if directories.len() > config.max_source_watch_directories {
        return Err(format!(
            "source mutation watch requires {} directories, exceeds audited cap {}",
            directories.len(),
            config.max_source_watch_directories
        )
        .into());
    }
    Ok(directories)
}

fn validate_source_identity_fallback(config: &Config) -> AppResult<()> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = config.work_dir.join(format!(
        ".source-mutation-selftest.{}.{nonce}",
        ::std::process::id()
    ));
    fs::create_dir(&root)?;
    let _cleanup = CleanupPath::tree(root.clone());
    let source = root.join("source.rs");
    fs::write(&source, b"fn original() {}\n")?;
    let initial_file = source_file_identity(&source)?;
    let initial_parent = source_directory_identity(&root)?;
    thread::sleep(Duration::from_millis(2));
    fs::write(&source, b"fn changed() {}\n")?;
    fs::write(&source, b"fn original() {}\n")?;
    let restored_file = source_file_identity(&source)?;
    let transient = root.join("transient");
    fs::write(&transient, b"created then removed\n")?;
    fs::remove_file(&transient)?;
    let restored_parent = source_directory_identity(&root)?;
    if initial_file == restored_file {
        return Err("source identity fallback cannot detect write-and-restore on this filesystem".into());
    }
    if initial_parent == restored_parent {
        return Err("source identity fallback cannot detect create-and-delete parent mutation on this filesystem".into());
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SourceWatchMode {
    Inotify,
    IdentityCtimeFallback,
}

impl SourceWatchMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inotify => PRIMARY_SOURCE_WATCH_MODE_INOTIFY,
            Self::IdentityCtimeFallback => PRIMARY_SOURCE_WATCH_MODE_FALLBACK,
        }
    }
}

struct SourceMutationWatch {
    stop: Arc<AtomicBool>,
    mutated: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    identity: Option<SourceIdentityGuard>,
    directory_count: usize,
    mode: SourceWatchMode,
    fallback_reason: Option<String>,
}

impl SourceMutationWatch {
    fn start(
        config: &Config,
        entries: &[(PathBuf, PathBuf)],
    ) -> AppResult<Self> {
        validate_source_identity_fallback(config)?;
        let directories = source_watch_directories(config, entries)?;
        let identity = SourceIdentityGuard::start(entries, &directories)?;
        let directory_count = directories.len();
        let mut fd = unsafe {
            ::libc::inotify_init1(::libc::IN_CLOEXEC | ::libc::IN_NONBLOCK)
        };
        let mut fallback_reason = (fd < 0).then(|| {
            format!("inotify_init1 failed: {}", io::Error::last_os_error())
        });
        let mask = ::libc::IN_MODIFY
            | ::libc::IN_ATTRIB
            | ::libc::IN_CLOSE_WRITE
            | ::libc::IN_MOVED_FROM
            | ::libc::IN_MOVED_TO
            | ::libc::IN_CREATE
            | ::libc::IN_DELETE
            | ::libc::IN_DELETE_SELF
            | ::libc::IN_MOVE_SELF;
        if fd >= 0 {
            for directory in &directories {
                let encoded =
                    match CString::new(directory.as_os_str().as_bytes()) {
                        Ok(encoded) => encoded,
                        Err(_) => {
                            fallback_reason = Some(format!(
                                "mutation-watch path contains NUL: {}",
                                directory.display()
                            ));
                            break;
                        }
                    };
                if unsafe {
                    ::libc::inotify_add_watch(fd, encoded.as_ptr(), mask)
                } < 0
                {
                    fallback_reason = Some(format!(
                        "inotify_add_watch failed for {}: {}",
                        directory.display(),
                        io::Error::last_os_error()
                    ));
                    break;
                }
            }
        }
        if fallback_reason.is_some() && fd >= 0 {
            unsafe {
                ::libc::close(fd);
            }
            fd = -1;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let mutated = Arc::new(AtomicBool::new(false));
        let (handle, mode) = if fd >= 0 {
            let thread_stop = Arc::clone(&stop);
            let thread_mutated = Arc::clone(&mutated);
            let handle = thread::spawn(move || {
                let mut buffer = [0u8; 64 * 1024];
                loop {
                    let count = unsafe {
                        ::libc::read(
                            fd,
                            buffer.as_mut_ptr().cast::<::libc::c_void>(),
                            buffer.len(),
                        )
                    };
                    if count > 0 {
                        thread_mutated.store(true, AtomicOrdering::SeqCst);
                        continue;
                    }
                    if count < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if error.kind() != io::ErrorKind::WouldBlock {
                            thread_mutated.store(true, AtomicOrdering::SeqCst);
                        }
                    }
                    if thread_stop.load(AtomicOrdering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                unsafe {
                    ::libc::close(fd);
                }
            });
            (Some(handle), SourceWatchMode::Inotify)
        } else {
            eprintln!(
                "NOTICE: bounded inotify unavailable; using validated identity/ctime fallback: {}",
                fallback_reason.as_deref().unwrap_or("unknown error")
            );
            (None, SourceWatchMode::IdentityCtimeFallback)
        };
        Ok(Self {
            stop,
            mutated,
            handle,
            identity: Some(identity),
            directory_count,
            mode,
            fallback_reason,
        })
    }

    fn directory_count(&self) -> usize {
        self.directory_count
    }

    fn mode(&self) -> SourceWatchMode {
        self.mode
    }

    fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }

    fn finish(mut self) -> AppResult<bool> {
        self.stop.store(true, AtomicOrdering::SeqCst);
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| "source mutation watcher panicked")?;
        }
        let event_mutation = self.mutated.load(AtomicOrdering::SeqCst);
        let identity_mutation = self
            .identity
            .take()
            .ok_or("source identity guard disappeared")?
            .finish()?;
        Ok(event_mutation || identity_mutation)
    }
}

impl Drop for SourceMutationWatch {
    fn drop(&mut self) {
        self.stop.store(true, AtomicOrdering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn insert_repo_file(
    config: &Config,
    path: &Path,
    output: &mut BTreeMap<PathBuf, PathBuf>,
) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!("cannot inspect build input {}: {error}", path.display())
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "symlinked build input is not snapshot-safe: {}",
            path.display()
        )
        .into());
    }
    if !metadata.is_file() {
        return Err(format!(
            "build input is not a regular file: {}",
            path.display()
        )
        .into());
    }
    let absolute = fs::canonicalize(path)?;
    let relative = absolute.strip_prefix(&config.repo).map_err(|_| {
        format!(
            "repository build input escapes repository: {}",
            absolute.display()
        )
    })?;
    if let Some(previous) = output.insert(relative.to_owned(), absolute.clone())
    {
        if previous != absolute {
            return Err(format!(
                "two build inputs map to repository path {}",
                relative.display()
            )
            .into());
        }
    }
    Ok(())
}

fn visit_package_tree(
    config: &Config,
    root: &Path,
    current: &Path,
    output: &mut BTreeMap<PathBuf, PathBuf>,
) -> AppResult<()> {
    let mut entries: Vec<_> =
        fs::read_dir(current)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(format!(
                "symlink in reachable Cargo package {}: {}",
                root.display(),
                path.display()
            )
            .into());
        }
        if kind.is_dir() {
            if !ignored_source_directory(&path) {
                visit_package_tree(config, root, &path, output)?;
            }
        } else if kind.is_file() {
            insert_repo_file(config, &path, output)?;
        } else {
            return Err(format!(
                "non-regular entry in reachable Cargo package: {}",
                path.display()
            )
            .into());
        }
    }
    Ok(())
}

fn include_ancestor_cargo_inputs(
    config: &Config,
    package_root: &Path,
    output: &mut BTreeMap<PathBuf, PathBuf>,
) -> AppResult<()> {
    let mut current = Some(package_root);
    while let Some(directory) = current {
        if !directory.starts_with(&config.repo) {
            break;
        }
        for fixed in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain",
            "rust-toolchain.toml",
            "build.rs",
        ] {
            let path = directory.join(fixed);
            if path.exists() {
                insert_repo_file(config, &path, output)?;
            }
        }
        for config_name in ["config", "config.toml"] {
            let path = directory.join(".cargo").join(config_name);
            if path.exists() {
                insert_repo_file(config, &path, output)?;
            }
        }
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
            if name == "README"
                || name.starts_with("README.")
                || name == "LICENSE"
                || name.starts_with("LICENSE.")
                || name == "COPYING"
                || name.starts_with("COPYING.")
            {
                insert_repo_file(config, &entry.path(), output)?;
            }
        }
        if directory == config.repo {
            break;
        }
        current = directory.parent();
    }
    Ok(())
}

fn assert_owned_source_scope(entries: &[(PathBuf, PathBuf)]) -> AppResult<()> {
    for (relative, _) in entries {
        let owned_authored =
            relative.starts_with("contrib") || relative.starts_with("crates");
        let extension = relative
            .extension()
            .and_then(OsStr::to_str)
            .map(str::to_ascii_lowercase);
        if owned_authored && matches!(extension.as_deref(), Some("sh" | "py")) {
            return Err(format!(
                "legacy owned script entered Rust evidence scope: {}",
                relative.display()
            )
            .into());
        }
    }
    for required in [
        DRIVER_SOURCE_RELATIVE,
        FINAL_CONTRACT_RELATIVE,
        "crates/dynstat/Cargo.toml",
        DYNSTAT_SOURCE_RELATIVE,
        "examples/cxl-experiments/runner/src/bin/foldpipe.rs",
        "examples/cxl-experiments/runner/src/bin/foldwindow.rs",
    ] {
        if !entries
            .iter()
            .any(|(relative, _)| relative == Path::new(required))
        {
            return Err(format!(
                "required Rust evidence source is absent: {required}"
            )
            .into());
        }
    }
    Ok(())
}

fn collect_graph_source_files(
    config: &Config,
    metadata: &CargoMetadataEvidence,
) -> AppResult<Vec<(PathBuf, PathBuf)>> {
    let mut files: BTreeMap<PathBuf, PathBuf> =
        collect_source_files(config)?.into_iter().collect();
    let output = canonicalize_with_missing(&config.output)?;
    let work_dir = canonicalize_with_missing(&config.work_dir)?;
    for package in &metadata.packages {
        let manifest =
            fs::canonicalize(&package.manifest).map_err(|error| {
                format!(
                    "cannot canonicalize Cargo package manifest {}: {error}",
                    package.manifest.display()
                )
            })?;
        let in_repository = manifest.starts_with(&config.repo);
        if package.source_is_null && !in_repository {
            return Err(format!(
                "reachable local Cargo package lies outside repository snapshot: {} ({})",
                package.name,
                manifest.display()
            )
            .into());
        }
        if !in_repository {
            continue;
        }
        let package_root = manifest
            .parent()
            .ok_or("Cargo package manifest has no parent")?;
        for (kind, destination) in
            [("output", &output), ("work directory", &work_dir)]
        {
            if destination.starts_with(package_root) {
                return Err(format!(
                    "{kind} {} lies inside reachable Cargo package {}",
                    destination.display(),
                    package_root.display()
                )
                .into());
            }
        }
        let relative_manifest = manifest.strip_prefix(&config.repo)?;
        if relative_manifest
            == Path::new("examples/cxl-experiments/runner/Cargo.toml")
        {
            insert_repo_file(config, &manifest, &mut files)?;
            for source in [
                DRIVER_SOURCE_RELATIVE,
                "examples/cxl-experiments/runner/src/bin/foldpipe.rs",
                "examples/cxl-experiments/runner/src/bin/foldwindow.rs",
            ] {
                insert_repo_file(
                    config,
                    &config.repo.join(source),
                    &mut files,
                )?;
            }
        } else {
            visit_package_tree(config, package_root, package_root, &mut files)?;
        }
        include_ancestor_cargo_inputs(config, package_root, &mut files)?;
    }
    let entries: Vec<_> = files.into_iter().collect();
    assert_owned_source_scope(&entries)?;
    Ok(entries)
}

fn write_cargo_graph_evidence(
    config: &Config,
    paths: &CampaignPaths,
    evidence: &CargoMetadataEvidence,
    entries: &[(PathBuf, PathBuf)],
) -> AppResult<()> {
    let selected: BTreeSet<_> = entries
        .iter()
        .map(|(relative, _)| relative.clone())
        .collect();
    let mut output = BufWriter::new(File::create(&paths.cargo_graph)?);
    writeln!(output, "format=epipe-cargo-graph-v1")?;
    for (label, path) in &evidence.files {
        writeln!(
            output,
            "metadata label={label} sha256={} path={}",
            evidence.hashes[label],
            path.display()
        )?;
    }
    for package in &evidence.packages {
        let manifest = fs::canonicalize(&package.manifest)?;
        let repository_manifest = manifest
            .strip_prefix(&config.repo)
            .ok()
            .map(Path::to_path_buf);
        let bracketed = repository_manifest
            .as_ref()
            .is_some_and(|relative| selected.contains(relative));
        writeln!(
            output,
            "package id={:?} name={:?} source_null={} repository={} bracketed={} manifest={}",
            package.id,
            package.name,
            usize::from(package.source_is_null),
            usize::from(repository_manifest.is_some()),
            usize::from(bracketed),
            manifest.display()
        )?;
        if package.source_is_null && !bracketed {
            return Err(format!(
                "local Cargo package manifest was not bracketed: {}",
                manifest.display()
            )
            .into());
        }
    }
    writeln!(output, "snapshot_file_count={}", entries.len())?;
    output.flush()?;
    Ok(())
}

fn verify_embedded_source_binding(
    config: &Config,
    relative: &str,
    embedded: &[u8],
    label: &str,
) -> AppResult<(PathBuf, String, String, usize)> {
    let path =
        fs::canonicalize(config.repo.join(relative)).map_err(|error| {
            format!(
                "cannot resolve {label} source {}: {error}",
                config.repo.join(relative).display()
            )
        })?;
    let selected = collect_source_files(config)?;
    if !selected.iter().any(|(_, candidate)| candidate == &path) {
        return Err(format!(
            "{label} source {relative} must be present in --source-path selection"
        )
        .into());
    }
    let disk = fs::read(&path)?;
    let embedded_sha256 = sha256_bytes(embedded);
    let disk_sha256 = sha256_bytes(&disk);
    if disk != embedded {
        return Err(format!(
            "stale campaign executable: embedded {label} source {embedded_sha256} differs from repository source {disk_sha256}"
        )
        .into());
    }
    Ok((path, embedded_sha256, disk_sha256, disk.len()))
}

fn verify_driver_source_binding(
    config: &Config,
) -> AppResult<DriverSourceBinding> {
    let (path, embedded_sha256, disk_sha256, bytes) =
        verify_embedded_source_binding(
            config,
            DRIVER_SOURCE_RELATIVE,
            EMBEDDED_DRIVER_SOURCE.as_bytes(),
            "campaign driver",
        )?;
    Ok(DriverSourceBinding {
        path,
        embedded_sha256,
        disk_sha256,
        bytes,
    })
}

fn verify_dynstat_source_binding(
    config: &Config,
) -> AppResult<DynstatSourceBinding> {
    let (path, embedded_sha256, disk_sha256, bytes) =
        verify_embedded_source_binding(
            config,
            DYNSTAT_SOURCE_RELATIVE,
            EMBEDDED_DYNSTAT_SOURCE,
            "executed dynstat timing",
        )?;
    let linked = linked_dynstat_source_bytes();
    let linked_sha256 = sha256_bytes(linked);
    if linked != EMBEDDED_DYNSTAT_SOURCE {
        return Err(format!(
            "linked dynstat source {linked_sha256} differs from the primary-embedded timing source {embedded_sha256}"
        )
        .into());
    }
    Ok(DynstatSourceBinding {
        path,
        embedded_sha256,
        disk_sha256,
        linked_sha256,
        bytes,
    })
}

fn write_source_manifest_entries(
    entries: &[(PathBuf, PathBuf)],
    destination: &Path,
) -> AppResult<()> {
    let mut output = BufWriter::new(File::create(destination)?);
    for (relative, absolute) in entries {
        writeln!(output, "{}  {}", sha256_file(absolute)?, relative.display())?;
    }
    output.flush()?;
    Ok(())
}

#[cfg(test)]
fn write_source_snapshot(
    config: &Config,
    root: &Path,
    manifest: &Path,
) -> AppResult<()> {
    write_source_snapshot_entries(
        &collect_source_files(config)?,
        root,
        manifest,
    )
}

fn write_source_snapshot_entries(
    entries: &[(PathBuf, PathBuf)],
    root: &Path,
    manifest: &Path,
) -> AppResult<()> {
    fs::create_dir(root).map_err(|error| {
        format!(
            "cannot create fresh source snapshot {}: {error}",
            root.display()
        )
    })?;
    for (relative, source) in entries {
        let destination = root.join(relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, &destination)?;
        if sha256_file(source)? != sha256_file(&destination)? {
            return Err(format!(
                "source snapshot copy changed bytes: {}",
                relative.display()
            )
            .into());
        }
        let source_mode = fs::metadata(source)?.permissions().mode();
        let snapshot_mode = 0o444 | (source_mode & 0o111);
        fs::set_permissions(
            &destination,
            fs::Permissions::from_mode(snapshot_mode),
        )?;
    }
    write_tree_manifest(root, manifest)?;

    fn freeze_directories(current: &Path) -> AppResult<()> {
        let mut directories = Vec::new();
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                freeze_directories(&entry.path())?;
                directories.push(entry.path());
            }
        }
        for directory in directories {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o555))?;
        }
        Ok(())
    }
    freeze_directories(root)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o555))?;
    Ok(())
}

fn write_source_patch(config: &Config, paths: &CampaignPaths) -> AppResult<()> {
    let mut command = Command::new(config.git_program());
    command
        .current_dir(&config.repo)
        .args(["diff", "--binary", "HEAD", "--"]);
    for source in &config.source_paths {
        let (relative, _) = resolve_source_path(config, source)?;
        command.arg(relative);
    }
    with_final_tool_identity_bracket(config, || {
        run_capture_logged(
            &mut command,
            &paths.source_patch,
            &paths.logs.join("git-source-patch.log"),
            config.build_timeout,
            config.poll_interval,
            config.kill_grace,
        )
        .map(|_| ())
    })?;
    Ok(())
}

fn unix_timestamp() -> String {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            format!("{}.{:09}", duration.as_secs(), duration.subsec_nanos())
        }
        Err(_) => "before-unix-epoch".to_owned(),
    }
}

fn write_schedule(path: &Path, schedule: &[ScheduleRow]) -> AppResult<()> {
    let mut output = BufWriter::new(File::create(path)?);
    writeln!(output, "{SCHEDULE_CSV_HEADER}")?;
    for row in schedule {
        let order = row
            .arm_order
            .iter()
            .map(|arm| arm.as_str())
            .collect::<Vec<_>>()
            .join("|");
        writeln!(
            output,
            "{},{},{},{},{},{},{}",
            row.block,
            row.outer_trial,
            usize::from(row.warmup),
            row.trial,
            row.fold,
            row.rotation,
            order
        )?;
    }
    output.flush()?;
    Ok(())
}

struct CampaignEvidence<'a> {
    config: &'a Config,
    paths: &'a CampaignPaths,
    artifacts: &'a FrozenArtifacts,
    sources: &'a SourceEvidence,
    host: &'a HostEvidence,
    driver_source: &'a DriverSourceBinding,
    dynstat_source: &'a DynstatSourceBinding,
}

fn write_provenance_file_sha256(
    output: &mut impl Write,
    key: &str,
    path: &Path,
) -> AppResult<()> {
    if !canonical_provenance_key(key) {
        return Err(
            format!("refusing noncanonical provenance key {key:?}").into()
        );
    }
    writeln!(output, "{key}={}", sha256_file(path)?)?;
    Ok(())
}

fn write_initial_provenance(
    evidence: &CampaignEvidence<'_>,
    input: &Path,
    input_digest: &InputDigest,
) -> AppResult<()> {
    let CampaignEvidence {
        config,
        paths,
        artifacts,
        sources,
        host,
        driver_source,
        dynstat_source,
    } = evidence;
    let mut output = BufWriter::new(File::create(&paths.provenance)?);
    writeln!(
        output,
        "experiment=standalone Rust WebAssembly-originated ePipe primary"
    )?;
    writeln!(output, "changes_apply_to=next_invocation_only")?;
    writeln!(output, "unix_started={}", unix_timestamp())?;
    let git_revision = fs::read_to_string(&paths.git_revision)?;
    let git_status = fs::read_to_string(&paths.git_status)?;
    writeln!(output, "git_revision={}", git_revision.trim())?;
    writeln!(
        output,
        "git_status_porcelain_begin\n{}\ngit_status_porcelain_end",
        git_status.trim_end()
    )?;
    writeln!(output, "repo={}", config.repo.display())?;
    writeln!(output, "driver_source={}", driver_source.path.display())?;
    writeln!(
        output,
        "driver_source_embedded_sha256={}",
        driver_source.embedded_sha256
    )?;
    writeln!(
        output,
        "driver_source_disk_sha256={}",
        driver_source.disk_sha256
    )?;
    writeln!(output, "driver_source_bytes={}", driver_source.bytes)?;
    writeln!(output, "driver_source_byte_exact=1")?;
    writeln!(output, "dynstat_source={}", dynstat_source.path.display())?;
    writeln!(
        output,
        "dynstat_source_embedded_sha256={}",
        dynstat_source.embedded_sha256
    )?;
    writeln!(
        output,
        "dynstat_source_disk_sha256={}",
        dynstat_source.disk_sha256
    )?;
    writeln!(
        output,
        "dynstat_source_linked_sha256={}",
        dynstat_source.linked_sha256
    )?;
    writeln!(
        output,
        "dynstat_source_sha256={}",
        dynstat_source.disk_sha256
    )?;
    writeln!(output, "dynstat_source_bytes={}", dynstat_source.bytes)?;
    writeln!(output, "dynstat_source_byte_exact=1")?;
    writeln!(
        output,
        "dynstat_executed_source_binding=primary-independent-include-bytes-plus-linked-library-self-include-bytes-plus-static-path-dependency"
    )?;
    let (final_contract_path, final_contract_sha256) =
        final_contract_evidence(config)?;
    writeln!(output, "final_contract={}", final_contract_path.display())?;
    writeln!(output, "final_contract_sha256={final_contract_sha256}")?;
    writeln!(output, "final_contract_disk_matches_embedded=1")?;
    writeln!(
        output,
        "final_contract_selected={}",
        usize::from(
            config.criterion == EvidenceCriterion::TransportConfirmatory
        )
    )?;
    writeln!(
        output,
        "final_contract_configuration_match={}",
        usize::from(
            config.criterion != EvidenceCriterion::TransportConfirmatory
                || validate_final_contract(config).is_ok()
        )
    )?;
    writeln!(
        output,
        "final_contract_seed_pair_index={}",
        if config.criterion == EvidenceCriterion::TransportConfirmatory {
            final_seed_pair_index(config)?.to_string()
        } else {
            "not_selected".to_owned()
        }
    )?;
    writeln!(output, "output={}", config.output.display())?;
    writeln!(output, "work_dir={}", config.work_dir.display())?;
    writeln!(output, "target_dir={}", config.target_dir.display())?;
    writeln!(
        output,
        "artifact_mode={}",
        if config.build_artifacts {
            "build"
        } else {
            "accept"
        }
    )?;
    writeln!(output, "profile={}", config.profile)?;
    writeln!(output, "host_triple={}", host.host_triple)?;
    writeln!(output, "rustc_release={}", host.rustc_release)?;
    writeln!(output, "rustc_commit={}", host.rustc_commit)?;
    writeln!(output, "cargo_release={}", host.cargo_release)?;
    writeln!(output, "cargo_commit={}", host.cargo_commit)?;
    if let Some(tools) = &config.final_tools {
        for tool in [&tools.cargo, &tools.rustc, &tools.git] {
            writeln!(
                output,
                "{}_configured_path={}",
                tool.label,
                tool.configured_path.display()
            )?;
            writeln!(
                output,
                "{}_pinned_exec_path={}",
                tool.label,
                tool.executable_path.display()
            )?;
            writeln!(output, "{}_sha256={}", tool.label, tool.expected_sha256)?;
        }
        writeln!(output, "toolchain_sysroot={}", tools.sysroot.display())?;
        writeln!(output, "tool_identity_pinned_fd=1")?;
    }
    writeln!(
        output,
        "toolchain_contract_match={}",
        usize::from(host.toolchain_contract_match)
    )?;
    writeln!(
        output,
        "final_build_environment_overrides={}",
        if config.criterion == EvidenceCriterion::TransportConfirmatory {
            "absent"
        } else {
            "diagnostic-unconstrained"
        }
    )?;
    writeln!(
        output,
        "external_cargo_config={}",
        if config.criterion == EvidenceCriterion::TransportConfirmatory {
            "absent"
        } else {
            "diagnostic-unconstrained"
        }
    )?;
    writeln!(output, "input={}", input.display())?;
    writeln!(output, "input_seed={}", config.input_seed)?;
    writeln!(output, "input_sha256={}", input_digest.sha256)?;
    writeln!(output, "input_bytes={}", input_digest.bytes)?;
    for fold in FOLDS {
        writeln!(
            output,
            "input_{}_fold=0x{:016x}",
            fold, input_digest.folds[&fold]
        )?;
    }
    writeln!(output, "stream_bytes={}", config.stream_bytes)?;
    writeln!(output, "region_request_bytes={}", config.region_request)?;
    writeln!(output, "normalized_region_bytes={}", config.region_bytes)?;
    writeln!(output, "chunk_bytes={}", config.chunk_bytes)?;
    writeln!(output, "credits={}", config.credits)?;
    writeln!(output, "ring_capacity={}", config.ring_capacity)?;
    writeln!(output, "pool_min_chunks={}", config.pool_min_chunks)?;
    writeln!(output, "window_slots={}", config.window_slots)?;
    writeln!(
        output,
        "requested_transport_buffer_bytes={}",
        config.requested_buffer_bytes()
    )?;
    writeln!(output, "blocks={}", config.blocks)?;
    writeln!(output, "repetitions={}", config.repetitions)?;
    writeln!(output, "warmups={}", config.warmups)?;
    writeln!(output, "schedule_seed={}", config.seed)?;
    writeln!(output, "max_sign_flips={}", config.max_sign_flips)?;
    writeln!(output, "criterion={}", config.criterion.as_str())?;
    writeln!(output, "timing_authority=dynstat")?;
    writeln!(output, "timing_schema={DYNSTAT_TRIAL_SCHEMA}")?;
    writeln!(output, "timing_clock={DYNSTAT_CLOCK_ID}")?;
    writeln!(
        output,
        "timing_clock_resolution_ns={}",
        clock_resolution_ns()?
    )?;
    writeln!(output, "timing_boundary={TRIAL_TIMING_BOUNDARY}")?;
    writeln!(output, "timing_unit={TRIAL_TIMING_UNIT}")?;
    writeln!(output, "timing_seconds={TRIAL_TIMING_SECONDS}")?;
    writeln!(output, "timing_oracle={TRIAL_TIMING_ORACLE}")?;
    writeln!(
        output,
        "timing_failure_policy={TRIAL_TIMING_FAILURE_POLICY}"
    )?;
    writeln!(
        output,
        "timing_source_binding=primary-linked-embedded-byte-exact-start-finish"
    )?;
    writeln!(
        output,
        "source_watch_scope=all-ancestors-through-repository-root"
    )?;
    writeln!(
        output,
        "source_identity_scope=files-plus-all-ancestors-through-repository-root"
    )?;
    writeln!(
        output,
        "tcp_listener_preparation=parent-bound-inherited-fd-before-timing"
    )?;
    writeln!(
        output,
        "tcp_readiness=kernel-listening-before-timing-no-polling"
    )?;
    writeln!(
        output,
        "evidence_replay=strict-canonical-raw-to-elapsed-ns-analysis"
    )?;
    writeln!(
        output,
        "provenance_self_read=strict-top-level-semantic-schema"
    )?;
    writeln!(
        output,
        "eligibility_sealing=semantic-replay-and-hash-recheck"
    )?;
    writeln!(
        output,
        "transport_confirmatory_definition=Pipe/TCP x FNV/CRC32C; for the runtime-configured replicate-block count and resulting exact-or-Monte-Carlo sign-flip inference, each of four cells requires pointwise_95_lower>1.0 and Holm p<0.05; Host/Window are not superiority-gated"
    )?;
    writeln!(output, "schedule_sha256={}", sha256_file(&paths.schedule)?)?;
    writeln!(output, "cpus={}", config.cpus)?;
    writeln!(output, "cpu_ids={:?}", config.cpu_ids)?;
    writeln!(output, "placement={}", config.placement)?;
    writeln!(
        output,
        "channel_credits={}",
        if config.channel_credits { "on" } else { "off" }
    )?;
    writeln!(
        output,
        "producer_cpus={}",
        canonical_cpu_ids(&config.producer_cpu_ids)
    )?;
    writeln!(
        output,
        "consumer_cpus={}",
        canonical_cpu_ids(&config.consumer_cpu_ids)
    )?;
    writeln!(
        output,
        "{PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY}={PRIMARY_DELEGATED_PROVENANCE_SCHEMA}"
    )?;
    for (key, value) in PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS
        .iter()
        .copied()
        .zip([
            config.arm_timeout.as_millis().to_string(),
            config.peer_timeout_ms.to_string(),
            config.poll_interval.as_millis().to_string(),
            config.kill_grace.as_millis().to_string(),
        ])
    {
        writeln!(output, "{key}={value}")?;
    }
    writeln!(
        output,
        "process_containment_contract=Linux child-subreaper; each direct child owns an initial process group; active leaders are allowlisted; after leader/group completion, adopted PPid=self descendants including setsid/setpgid escapees receive bounded TERM then KILL and are reaped; final active/adopted residue must be zero"
    )?;
    writeln!(
        output,
        "observation_budget_contract=arm timeout plus at most eight kill-grace intervals (two simultaneous leaders times group TERM/KILL plus adopted TERM/KILL); build timeout plus at most four kill-grace intervals; each total is at most 1800 seconds"
    )?;
    writeln!(output, "capability={}", config.capability)?;
    writeln!(output, "tcp_bind={}", config.tcp_bind)?;
    writeln!(output, "source_patch={}", paths.source_patch.display())?;
    writeln!(
        output,
        "source_patch_sha256={}",
        sha256_file(&paths.source_patch)?
    )?;
    writeln!(
        output,
        "source_manifest={}",
        paths.source_manifest.display()
    )?;
    writeln!(
        output,
        "source_manifest_sha256={}",
        sha256_file(&paths.source_manifest)?
    )?;
    writeln!(
        output,
        "source_snapshot={}",
        paths.source_snapshot.display()
    )?;
    writeln!(
        output,
        "source_snapshot_tree_manifest={}",
        paths.source_snapshot_manifest.display()
    )?;
    writeln!(
        output,
        "source_snapshot_tree_sha256={}",
        sha256_file(&paths.source_snapshot_manifest)?
    )?;
    writeln!(output, "cargo_graph={}", paths.cargo_graph.display())?;
    writeln!(
        output,
        "cargo_graph_sha256={}",
        sha256_file(&paths.cargo_graph)?
    )?;
    for (label, metadata_path) in &sources.metadata.files {
        writeln!(
            output,
            "cargo_metadata_{label}_pre={}",
            metadata_path.display()
        )?;
        writeln!(
            output,
            "cargo_metadata_{label}_pre_sha256={}",
            sources.metadata.hashes[label]
        )?;
    }
    writeln!(
        output,
        "source_snapshot_file_count={}",
        sources.entries.len()
    )?;
    writeln!(
        output,
        "source_mutation_watch_directories={}",
        sources.watch_directories
    )?;
    writeln!(
        output,
        "source_mutation_watch_directory_cap={}",
        config.max_source_watch_directories
    )?;
    writeln!(
        output,
        "source_mutation_watch_mode={}",
        sources.watch_mode.as_str()
    )?;
    writeln!(output, "source_mutation_fallback_self_test=1")?;
    if let Some(reason) = &sources.watch_fallback_reason {
        writeln!(output, "source_mutation_watch_fallback_reason={:?}", reason)?;
    }
    writeln!(
        output,
        "source_transient_mutation_guard=bounded inotify over the unique all-ancestor closure from every frozen manifest file through the repository root (output/target/work/.git excluded), plus pre/post file and identical all-ancestor device,inode,size,mode,mtime_ns,ctime_ns identity and byte-exact four-way manifests"
    )?;
    writeln!(output, "environment={}", paths.environment.display())?;
    writeln!(
        output,
        "environment_sha256={}",
        sha256_file(&paths.environment)?
    )?;
    write_provenance_file_sha256(
        &mut output,
        RUSTC_VERSION_PROVENANCE_KEY,
        &paths.rustc_version,
    )?;
    writeln!(
        output,
        "rustc_sysroot_sha256={}",
        sha256_file(&paths.rustc_sysroot)?
    )?;
    write_provenance_file_sha256(
        &mut output,
        CARGO_VERSION_PROVENANCE_KEY,
        &paths.cargo_version,
    )?;
    writeln!(
        output,
        "dependency_inputs={}",
        paths.dependency_inputs.display()
    )?;
    writeln!(
        output,
        "dependency_inputs_sha256={}",
        sha256_file(&paths.dependency_inputs)?
    )?;
    writeln!(
        output,
        "fresh_locked_build={}",
        usize::from(artifacts.fresh_locked_build)
    )?;
    writeln!(
        output,
        "fresh_locked_offline_build={}",
        usize::from(artifacts.fresh_locked_build)
    )?;
    writeln!(
        output,
        "fresh_aot_compile={}",
        usize::from(artifacts.fresh_aot_compile)
    )?;
    writeln!(
        output,
        "cargo_execution_contract=all metadata uses --locked --offline; all campaign-owned Cargo builds use a unique empty CARGO_TARGET_DIR plus --locked --offline and explicit target triple"
    )?;
    writeln!(output, "dep_info_files={}", artifacts.dep_info_files)?;
    writeln!(output, "dep_info_inputs={}", artifacts.dep_info_inputs)?;
    for (name, hash) in &artifacts.hashes {
        writeln!(output, "{name}_sha256={hash}")?;
    }
    writeln!(output, "driver={}", artifacts.driver.display())?;
    writeln!(output, "runner={}", artifacts.runner.display())?;
    writeln!(output, "foldpipe={}", artifacts.foldpipe.display())?;
    writeln!(output, "foldwindow={}", artifacts.foldwindow.display())?;
    writeln!(output, "wasm={}", artifacts.wasm.display())?;
    writeln!(output, "aot={}", artifacts.aot.display())?;
    writeln!(
        output,
        "source_scope=cargo-resolve-closure including the statically linked dynstat timing crate, plus exact Rust campaign roots, package support inputs, ancestor workspace manifests/locks/configs/readmes, and rustc dep-info completeness"
    )?;
    writeln!(
        output,
        "scheduler_prng=SplitMix64; shuffle=unbiased rejection Fisher-Yates"
    )?;
    writeln!(output, "input_prng=SplitMix64 little-endian words")?;
    writeln!(
        output,
        "interval=exact arbitrary-df Student-t inversion via regularized beta"
    )?;
    writeln!(
        output,
        "input_oracle=driver independently computes and rechecks input SHA-256/FNV/CRC32C; exact structured terminal records are role-scoped and compared for run tag, observed bytes, fold kind, fold value, cardinality, and transport evidence"
    )?;
    writeln!(
        output,
        "semantic_error_policy=every nonzero exit, signal, timeout, missing success marker, or malformed transport evidence is a retained failure; no ErrorKind is reclassified as success"
    )?;
    output.flush()?;
    Ok(())
}

#[derive(Debug)]
struct ChildRecord {
    role: String,
    command: String,
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    status: Option<ExitStatus>,
    registration: Option<DirectChildRegistration>,
    cleanup_grace: Duration,
    cleanup_poll: Duration,
}

impl Drop for ChildRecord {
    fn drop(&mut self) {
        // `Child` deliberately does not kill on drop. Every command owns a
        // process group, so unwind/early-return cleanup covers descendants as
        // well as the direct child.
        let group_cleanup = terminate_child_group(
            &mut self.child,
            self.cleanup_grace,
            self.cleanup_poll,
        );
        let adopted_cleanup = self
            .registration
            .as_mut()
            .map(DirectChildRegistration::finish)
            .transpose();
        if group_cleanup.is_err() || adopted_cleanup.is_err() {
            PROCESS_CLEANUP_FAILED.store(true, AtomicOrdering::SeqCst);
        }
    }
}

#[derive(Debug)]
struct GroupResult {
    timed_out: bool,
    spawn_error: Option<String>,
    records: Vec<ChildRecord>,
}

impl GroupResult {
    fn success(&self) -> bool {
        !self.timed_out
            && self.spawn_error.is_none()
            && self.records.iter().all(|record| {
                record.status.is_some_and(|status| status.success())
            })
    }

    fn primary_rc(&self) -> i32 {
        if self.timed_out {
            return 124;
        }
        if self.spawn_error.is_some() {
            return 127;
        }
        self.records
            .iter()
            .filter_map(|record| record.status)
            .find(|status| !status.success())
            .map(exit_code)
            .unwrap_or(0)
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PeerRole {
    Producer,
    Consumer,
    Union,
}

fn role_cpu_ids(config: &Config, role: PeerRole) -> Vec<u32> {
    match role {
        PeerRole::Producer => config.producer_cpu_ids.clone(),
        PeerRole::Consumer => config.consumer_cpu_ids.clone(),
        PeerRole::Union => config
            .producer_cpu_ids
            .iter()
            .chain(&config.consumer_cpu_ids)
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

fn role_pinned_command(
    config: &Config,
    program: &Path,
    role: PeerRole,
) -> Command {
    let mut command = Command::new(program);
    command.current_dir(&config.repo);
    let cpu_ids = role_cpu_ids(config, role);
    configure_child(&mut command, Some(&cpu_ids));
    command
}

struct PreparedChildRecord {
    command: Command,
    role: String,
    rendered: String,
    stdout: PathBuf,
    stderr: PathBuf,
    cleanup_grace: Duration,
    cleanup_poll: Duration,
}

fn prepare_record(
    mut command: Command,
    role: &str,
    log_prefix: &Path,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    cleanup_grace: Duration,
    cleanup_poll: Duration,
) -> AppResult<PreparedChildRecord> {
    let stdout_path = log_prefix.with_extension(format!("{role}.stdout"));
    let stderr_path = log_prefix.with_extension(format!("{role}.stderr"));
    let stdout_stdio = match stdout {
        Some(stdout) => stdout,
        None => Stdio::from(open_log(&stdout_path)?),
    };
    let stderr_stdio = Stdio::from(open_log(&stderr_path)?);
    if let Some(stdin) = stdin {
        command.stdin(stdin);
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(stdout_stdio).stderr(stderr_stdio);
    let rendered = command_string(&command);
    Ok(PreparedChildRecord {
        command,
        role: role.to_owned(),
        rendered,
        stdout: stdout_path,
        stderr: stderr_path,
        cleanup_grace,
        cleanup_poll,
    })
}

fn spawn_prepared_record(
    mut prepared: PreparedChildRecord,
) -> AppResult<ChildRecord> {
    let mut child = prepared.command.spawn().map_err(|error| {
        format!(
            "cannot spawn {} command {}: {error}",
            prepared.role, prepared.rendered
        )
    })?;
    let registration = match DirectChildRegistration::acquire(
        &child,
        prepared.cleanup_grace,
        prepared.cleanup_poll,
    ) {
        Ok(registration) => registration,
        Err(error) => {
            let cleanup = terminate_child_group(
                &mut child,
                prepared.cleanup_grace,
                prepared.cleanup_poll,
            );
            return match cleanup {
                Ok(_) => Err(error),
                Err(cleanup_error) => Err(format!(
                    "{error}; unregistered {} cleanup also failed: {cleanup_error}",
                    prepared.role
                )
                .into()),
            };
        }
    };
    Ok(ChildRecord {
        role: prepared.role,
        command: prepared.rendered,
        child,
        stdout: prepared.stdout,
        stderr: prepared.stderr,
        status: None,
        registration: Some(registration),
        cleanup_grace: prepared.cleanup_grace,
        cleanup_poll: prepared.cleanup_poll,
    })
}

fn terminate_records(
    records: &mut [ChildRecord],
    grace: Duration,
    poll: Duration,
) -> AppResult<()> {
    let mut errors = Vec::new();
    for record in records {
        match terminate_child_group(&mut record.child, grace, poll) {
            Ok(status) => record.status = Some(status),
            Err(error) => errors.push(format!("{}: {error}", record.role)),
        }
        if let Some(registration) = record.registration.as_mut() {
            if let Err(error) = registration.finish() {
                errors.push(format!(
                    "{} adopted-child cleanup: {error}",
                    record.role
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(
            format!("process-group cleanup failed: {}", errors.join("; "))
                .into(),
        )
    }
}

fn supervise(
    mut records: Vec<ChildRecord>,
    started: Instant,
    timeout: Duration,
    poll: Duration,
    grace: Duration,
    spawn_error: Option<String>,
) -> AppResult<GroupResult> {
    if spawn_error.is_some() {
        terminate_records(&mut records, grace, poll)?;
        return Ok(GroupResult {
            timed_out: false,
            spawn_error,
            records,
        });
    }
    let deadline = started
        .checked_add(timeout)
        .ok_or("arm timeout deadline overflows Instant")?;
    let mut timed_out = false;
    loop {
        let mut all_finished = true;
        let mut failed = false;
        for record in
            records.iter_mut().filter(|record| record.status.is_none())
        {
            match record.child.try_wait()? {
                Some(_) => {
                    let status =
                        terminate_child_group(&mut record.child, grace, poll)?;
                    if let Some(registration) = record.registration.as_mut() {
                        registration.finish()?;
                    }
                    failed |= !status.success();
                    record.status = Some(status);
                }
                None => all_finished = false,
            }
        }
        if all_finished {
            break;
        }
        if failed {
            terminate_records(&mut records, grace, poll)?;
            break;
        }
        if let Some(signal) = termination_signal() {
            terminate_records(&mut records, grace, poll)?;
            return Err(
                format!("arm interrupted by campaign signal {signal}").into()
            );
        }
        if Instant::now() >= deadline {
            timed_out = true;
            terminate_records(&mut records, grace, poll)?;
            break;
        }
        thread::sleep(poll.min(Duration::from_millis(100)));
    }
    Ok(GroupResult {
        timed_out,
        spawn_error: None,
        records,
    })
}

fn combine_logs(
    destination: &Path,
    group: &GroupResult,
    expected_fold: u64,
) -> AppResult<String> {
    let mut output = BufWriter::new(File::create(destination)?);
    writeln!(output, "expected_fold=0x{expected_fold:016x}")?;
    writeln!(output, "timed_out={}", group.timed_out)?;
    if let Some(error) = &group.spawn_error {
        writeln!(output, "spawn_error={error}")?;
    }
    let mut combined = String::new();
    for record in &group.records {
        writeln!(output, "\n== role={} ==", record.role)?;
        writeln!(output, "command={}", record.command)?;
        if let Some(status) = record.status {
            writeln!(
                output,
                "exit_code={} signal={}",
                status.code().unwrap_or(-1),
                status.signal().unwrap_or(0)
            )?;
        }
        for (kind, path) in
            [("stdout", &record.stdout), ("stderr", &record.stderr)]
        {
            writeln!(output, "-- {kind} --")?;
            if path.exists() {
                let bytes = fs::read(path)?;
                output.write_all(&bytes)?;
                combined.push_str(&String::from_utf8_lossy(&bytes));
                if !bytes.ends_with(b"\n") {
                    writeln!(output)?;
                }
            } else {
                writeln!(output, "(redirected to transport)")?;
            }
        }
    }
    output.flush()?;
    Ok(combined)
}

#[derive(Clone, Debug)]
struct BufferEvidence {
    requested: Option<u64>,
    effective: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TerminalTransport {
    kind: String,
    endpoint: String,
    direction: String,
    requested: u64,
    effective: u64,
    set_ok: bool,
    nodelay: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TerminalRecord {
    role: String,
    origin: String,
    run_tag: u64,
    observed_bytes: u64,
    fold: Fold,
    fold_value: u64,
    transport: Option<TerminalTransport>,
}

#[derive(Clone, Debug)]
struct ObservedTerminal {
    process_role: String,
    terminal: TerminalRecord,
}

#[derive(Clone, Debug)]
struct OracleEvidence {
    description: String,
    observed_run_tag: u64,
    observed_bytes: u64,
    buffer: BufferEvidence,
}

fn terminal_field<'a>(token: &'a str, key: &str) -> AppResult<&'a str> {
    token
        .strip_prefix(key)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!("terminal field must be {key}<value>: {token:?}").into()
        })
}

fn terminal_u64(token: &str, key: &str, nonzero: bool) -> AppResult<u64> {
    let value = terminal_field(token, key)?;
    let parsed = parse_u64(value, key)?;
    if nonzero && parsed == 0 {
        return Err(format!("terminal {key} must be nonzero").into());
    }
    Ok(parsed)
}

fn parse_terminal_line(line: &str) -> AppResult<TerminalRecord> {
    if line.starts_with(char::is_whitespace)
        || line.ends_with(char::is_whitespace)
        || line.contains("  ")
        || line
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() && byte != b' ')
    {
        return Err(format!(
            "terminal record must use canonical single-space framing: {line:?}"
        )
        .into());
    }
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    if fields.len() != 9 && fields.len() != 16 {
        return Err(format!(
            "terminal record has {} fields, expected 9 or 16: {line:?}",
            fields.len()
        )
        .into());
    }
    if fields[0] != "EPIPE_TERMINAL" || fields[1] != "v=1" {
        return Err(format!("invalid terminal prefix/version: {line:?}").into());
    }
    let role = terminal_field(fields[2], "role=")?.to_owned();
    let origin = terminal_field(fields[3], "origin=")?.to_owned();
    let run_tag = terminal_u64(fields[4], "run_tag=", true)?;
    let observed_bytes = terminal_u64(fields[5], "observed_bytes=", false)?;
    let fold = match terminal_field(fields[6], "fold=")? {
        "fnv" => Fold::Fnv,
        "crc32c" => Fold::Crc32c,
        other => return Err(format!("unknown terminal fold {other:?}").into()),
    };
    let fold_value = terminal_u64(fields[7], "fold_value=", false)?;
    if fields[8] != "terminal=success" {
        return Err(format!(
            "terminal status is not exact success: {:?}",
            fields[8]
        )
        .into());
    }
    let transport = if fields.len() == 16 {
        let set_ok = match terminal_field(fields[14], "set_ok=")? {
            "true" => true,
            "false" => false,
            other => {
                return Err(format!("invalid set_ok value {other:?}").into());
            }
        };
        let nodelay = match terminal_field(fields[15], "nodelay=")? {
            "true" => Some(true),
            "false" => Some(false),
            "na" => None,
            other => {
                return Err(format!("invalid nodelay value {other:?}").into());
            }
        };
        Some(TerminalTransport {
            kind: terminal_field(fields[9], "transport=")?.to_owned(),
            endpoint: terminal_field(fields[10], "endpoint=")?.to_owned(),
            direction: terminal_field(fields[11], "direction=")?.to_owned(),
            requested: terminal_u64(fields[12], "requested=", true)?,
            effective: terminal_u64(fields[13], "effective=", true)?,
            set_ok,
            nodelay,
        })
    } else {
        None
    };
    Ok(TerminalRecord {
        role,
        origin,
        run_tag,
        observed_bytes,
        fold,
        fold_value,
        transport,
    })
}

fn parse_terminal_text(
    process_role: &str,
    text: &str,
) -> AppResult<Vec<ObservedTerminal>> {
    let mut terminals = Vec::new();
    for line in text.split('\n') {
        if !line.contains("EPIPE_TERMINAL") {
            continue;
        }
        if !line.starts_with("EPIPE_TERMINAL ") {
            return Err(format!(
                "malformed or forged terminal prefix for {process_role}: {line:?}"
            )
            .into());
        }
        terminals.push(ObservedTerminal {
            process_role: process_role.to_owned(),
            terminal: parse_terminal_line(line)?,
        });
    }
    Ok(terminals)
}

fn collect_terminal_records(
    group: &GroupResult,
) -> AppResult<Vec<ObservedTerminal>> {
    let mut terminals = Vec::new();
    for process in &group.records {
        for path in [&process.stdout, &process.stderr] {
            if !path.exists() {
                continue;
            }
            let text = String::from_utf8(fs::read(path)?).map_err(|error| {
                format!("non-UTF-8 role log {}: {error}", path.display())
            })?;
            terminals.extend(
                parse_terminal_text(&process.role, &text)
                    .map_err(|error| format!("{}: {error}", path.display()))?,
            );
        }
    }
    Ok(terminals)
}

fn terminal_key(observed: &ObservedTerminal) -> String {
    let terminal = &observed.terminal;
    match &terminal.transport {
        Some(transport) => format!(
            "{}|{}|{}|{}|{}|{}",
            observed.process_role,
            terminal.role,
            terminal.origin,
            transport.kind,
            transport.endpoint,
            transport.direction
        ),
        None => format!(
            "{}|{}|{}|none",
            observed.process_role, terminal.role, terminal.origin
        ),
    }
}

fn terminal_oracle(
    group: &GroupResult,
    config: &Config,
    arm: Arm,
    expected_run_tag: Option<u64>,
    fold: Fold,
    expected_fold: u64,
) -> AppResult<OracleEvidence> {
    let terminals = collect_terminal_records(group)?;
    validate_terminal_records(
        &terminals,
        config,
        arm,
        expected_run_tag,
        fold,
        expected_fold,
    )
}

fn validate_terminal_records(
    terminals: &[ObservedTerminal],
    config: &Config,
    arm: Arm,
    expected_run_tag: Option<u64>,
    fold: Fold,
    expected_fold: u64,
) -> AppResult<OracleEvidence> {
    let expected_keys: BTreeSet<String> = match arm {
        Arm::Guest => vec![
            "producer|producer|host|none",
            "consumer|consumer|guest|none",
        ],
        Arm::Host => {
            vec!["producer|producer|host|none", "consumer|consumer|host|none"]
        }
        Arm::Window => vec![
            "window|producer|window|window|producer|send",
            "window|consumer|window|window|consumer|receive",
        ],
        Arm::Pipe => vec![
            "stamp|stamp|pipe|pipe|stamp|send",
            "verify|verify|pipe|pipe|verify|receive",
        ],
        Arm::Tcp => vec![
            "connect|stamp|tcp|tcp|connect|send",
            "connect|stamp|tcp|tcp|connect|receive",
            "accept|verify|tcp|tcp|accept|send",
            "accept|verify|tcp|tcp|accept|receive",
        ],
    }
    .into_iter()
    .map(str::to_owned)
    .collect();
    if terminals.len() != expected_keys.len() {
        return Err(format!(
            "arm {arm} emitted {} terminal records, expected {}",
            terminals.len(),
            expected_keys.len()
        )
        .into());
    }
    let mut observed_keys = BTreeSet::new();
    let mut observed_run_tags = BTreeSet::new();
    let mut effective = Vec::new();
    for observed in terminals {
        let terminal = &observed.terminal;
        observed_run_tags.insert(terminal.run_tag);
        if expected_run_tag.is_some_and(|expected| terminal.run_tag != expected)
        {
            return Err(format!(
                "terminal run tag mismatch: got {}, expected {}",
                terminal.run_tag,
                expected_run_tag.expect("checked Some")
            )
            .into());
        }
        if terminal.observed_bytes != config.stream_bytes {
            return Err(format!(
                "terminal observed byte mismatch: got {}, expected {}",
                terminal.observed_bytes, config.stream_bytes
            )
            .into());
        }
        if terminal.fold != fold || terminal.fold_value != expected_fold {
            return Err(format!(
                "terminal fold mismatch: got {}={}, expected {}={expected_fold}",
                terminal.fold, terminal.fold_value, fold
            )
            .into());
        }
        let key = terminal_key(observed);
        if !observed_keys.insert(key.clone()) {
            return Err(
                format!("duplicate terminal role/endpoint key {key}").into()
            );
        }
        if let Some(transport) = &terminal.transport {
            let requested =
                match arm {
                    Arm::Window => config
                        .chunk_bytes
                        .checked_mul(config.window_slots)
                        .ok_or("window transport byte geometry overflows")?,
                    Arm::Pipe | Arm::Tcp => config.requested_buffer_bytes(),
                    Arm::Guest | Arm::Host => return Err(
                        "ePipe terminal unexpectedly contains transport fields"
                            .into(),
                    ),
                };
            if transport.requested != requested {
                return Err(format!(
                    "terminal requested transport bytes {} differ from expected {requested}",
                    transport.requested
                )
                .into());
            }
            if !transport.set_ok || transport.effective < requested {
                return Err(format!(
                    "transport configuration fallback rejected: set_ok={} effective={} requested={requested}",
                    transport.set_ok, transport.effective
                )
                .into());
            }
            match arm {
                Arm::Tcp if transport.nodelay != Some(true) => {
                    return Err(
                        "TCP_NODELAY terminal evidence is not true".into()
                    );
                }
                Arm::Window | Arm::Pipe if transport.nodelay.is_some() => {
                    return Err(
                        "non-TCP terminal has TCP_NODELAY evidence".into()
                    );
                }
                _ => {}
            }
            effective.push(transport.effective);
        }
    }
    if observed_keys != expected_keys {
        return Err(format!(
            "terminal role/endpoint set mismatch: got {observed_keys:?}, expected {expected_keys:?}"
        )
        .into());
    }
    if observed_run_tags.len() != 1 {
        return Err(format!(
            "terminal roles disagree on internal run tag: {observed_run_tags:?}"
        )
        .into());
    }
    let observed_run_tag = *observed_run_tags
        .first()
        .ok_or("terminal run tag set is empty")?;
    effective.sort_unstable();
    Ok(OracleEvidence {
        description: format!(
            "driver-compared-structured-terminals:run={observed_run_tag};bytes={};fold={}={expected_fold};records={}",
            config.stream_bytes,
            fold,
            terminals.len()
        ),
        observed_run_tag,
        observed_bytes: config.stream_bytes,
        buffer: BufferEvidence {
            requested: match arm {
                Arm::Window => Some(config.chunk_bytes * config.window_slots),
                Arm::Pipe | Arm::Tcp => Some(config.requested_buffer_bytes()),
                Arm::Guest | Arm::Host => None,
            },
            effective,
        },
    })
}

#[derive(Clone, Debug)]
struct ArmOutcome {
    timing: Option<TrialTiming>,
    timing_status: &'static str,
    observed_bytes: Option<u64>,
    observed_run_tag: Option<u64>,
    status: String,
    rc: i32,
    signal: i32,
    oracle: String,
    buffer: BufferEvidence,
    log: PathBuf,
}

fn group_signal(group: &GroupResult) -> i32 {
    group
        .records
        .iter()
        .filter_map(|record| record.status.and_then(|status| status.signal()))
        .next()
        .unwrap_or(0)
}

fn outcome_from_group(
    group: GroupResult,
    timing: TrialTiming,
    log: PathBuf,
    expected_fold: u64,
    oracle: AppResult<OracleEvidence>,
) -> AppResult<ArmOutcome> {
    let combined = combine_logs(&log, &group, expected_fold)?;
    let group_ok = group.success();
    let timed_out = group.timed_out;
    let signal = group_signal(&group);
    let mut rc = group.primary_rc();
    let (oracle_text, observed_run_tag, observed_bytes, buffer, oracle_ok) =
        match oracle {
            Ok(evidence) if group_ok => (
                evidence.description,
                Some(evidence.observed_run_tag),
                Some(evidence.observed_bytes),
                evidence.buffer,
                true,
            ),
            Ok(evidence) => (
                evidence.description,
                Some(evidence.observed_run_tag),
                Some(evidence.observed_bytes),
                evidence.buffer,
                false,
            ),
            Err(error) => (
                format!("oracle-failed:{error}"),
                None,
                None,
                BufferEvidence {
                    requested: None,
                    effective: Vec::new(),
                },
                false,
            ),
        };
    if group_ok && !oracle_ok {
        rc = 65;
    }
    let status = if timed_out {
        "timeout"
    } else if group_ok && oracle_ok {
        "ok"
    } else {
        "failed"
    };
    let mut append = OpenOptions::new().append(true).open(&log)?;
    writeln!(
        append,
        "\ncombined_text_sha256={}",
        sha256_bytes(combined.as_bytes())
    )?;
    writeln!(append, "oracle={oracle_text}")?;
    Ok(ArmOutcome {
        timing: Some(timing),
        timing_status: "complete",
        observed_bytes,
        observed_run_tag,
        status: status.to_owned(),
        rc,
        signal,
        oracle: oracle_text,
        buffer,
        log,
    })
}

fn complete_trial<T>(
    operation: AppResult<T>,
    timing: io::Result<TrialTiming>,
) -> AppResult<(AppResult<T>, TrialTiming)> {
    match timing {
        Ok(timing) => Ok((operation, timing)),
        Err(timing_error) => match operation {
            Ok(_) => Err(timing_error.into()),
            Err(error) => Err(format!(
                "{error}; dynstat trial stop also failed: {timing_error}"
            )
            .into()),
        },
    }
}

fn geometry_arguments(
    config: &Config,
    command: &mut Command,
    region: &Path,
    fold: Fold,
) {
    command
        .arg("--path")
        .arg(region)
        .arg("--size")
        .arg(config.region_bytes.to_string())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string())
        .arg("--ring-capacity")
        .arg(config.ring_capacity.to_string())
        .arg("--pool-min-chunks")
        .arg(config.pool_min_chunks.to_string())
        .arg("--timeout-ms")
        .arg(config.peer_timeout_ms.to_string())
        .arg("--fold")
        .arg(fold.as_str());
}

fn run_epipe_arm(
    config: &Config,
    artifacts: &FrozenArtifacts,
    input: &Path,
    fold: Fold,
    arm: Arm,
    prefix: &Path,
    expected_fold: u64,
) -> AppResult<ArmOutcome> {
    let region = config.work_dir.join(format!(
        "{}.{}.raw",
        prefix.file_name().and_then(OsStr::to_str).unwrap_or("arm"),
        ::std::process::id()
    ));
    let region_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&region)?;
    let _region_cleanup = CleanupPath::file(region.clone());
    region_file.set_len(config.region_bytes)?;
    drop(region_file);

    let mut producer =
        role_pinned_command(config, &artifacts.runner, PeerRole::Producer);
    producer.arg("produce").arg("--input").arg(input);
    geometry_arguments(config, &mut producer, &region, fold);
    let producer = prepare_record(
        producer,
        "producer",
        prefix,
        None,
        None,
        config.kill_grace,
        config.poll_interval,
    )?;
    let mut consumer =
        role_pinned_command(config, &artifacts.runner, PeerRole::Consumer);
    consumer.arg(match arm {
        Arm::Guest => "guest-consume",
        Arm::Host => "host-consume",
        _ => unreachable!("only ePipe arms"),
    });
    geometry_arguments(config, &mut consumer, &region, fold);
    consumer
        .arg("--capability")
        .arg(config.capability.to_string());
    if arm == Arm::Guest {
        consumer
            .arg("--guest")
            .arg(&artifacts.wasm)
            .arg("--guest-aot")
            .arg(&artifacts.aot);
    }
    let consumer = prepare_record(
        consumer,
        "consumer",
        prefix,
        None,
        None,
        config.kill_grace,
        config.poll_interval,
    )?;

    let mut records = Vec::with_capacity(2);
    let mut spawn_error = None;
    let timeout_started = Instant::now();
    let timer = TrialTimer::start()?;
    match spawn_prepared_record(producer) {
        Ok(record) => records.push(record),
        Err(error) => spawn_error = Some(error.to_string()),
    }
    if spawn_error.is_none() {
        match spawn_prepared_record(consumer) {
            Ok(record) => records.push(record),
            Err(error) => spawn_error = Some(error.to_string()),
        }
    }
    let group = supervise(
        records,
        timeout_started,
        config.arm_timeout,
        config.poll_interval,
        config.kill_grace,
        spawn_error,
    );
    let timing = timer.stop();
    let (group, timing) = complete_trial(group, timing)?;
    let group = match group {
        Ok(group) => group,
        Err(error) => {
            return Ok(failed_outcome(prefix, &error, Some(timing)));
        }
    };

    let log = prefix.with_extension("log");
    let oracle =
        terminal_oracle(&group, config, arm, None, fold, expected_fold);
    Ok(
        outcome_from_group(group, timing, log, expected_fold, oracle)
            .unwrap_or_else(|error| {
                failed_outcome(prefix, &error, Some(timing))
            }),
    )
}

fn run_window_arm(
    config: &Config,
    artifacts: &FrozenArtifacts,
    input: &Path,
    fold: Fold,
    prefix: &Path,
    run_tag: u64,
    expected_fold: u64,
) -> AppResult<ArmOutcome> {
    let mut command =
        role_pinned_command(config, &artifacts.foldwindow, PeerRole::Union);
    command
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string())
        .arg("--window-slots")
        .arg(config.window_slots.to_string())
        .arg("--run-tag")
        .arg(run_tag.to_string());
    let record = prepare_record(
        command,
        "window",
        prefix,
        Some(Stdio::from(File::open(input)?)),
        None,
        config.kill_grace,
        config.poll_interval,
    )?;

    let mut records = Vec::with_capacity(1);
    let mut spawn_error = None;
    let timeout_started = Instant::now();
    let timer = TrialTimer::start()?;
    match spawn_prepared_record(record) {
        Ok(record) => records.push(record),
        Err(error) => spawn_error = Some(error.to_string()),
    }
    let group = supervise(
        records,
        timeout_started,
        config.arm_timeout,
        config.poll_interval,
        config.kill_grace,
        spawn_error,
    );
    let timing = timer.stop();
    let (group, timing) = complete_trial(group, timing)?;
    let group = match group {
        Ok(group) => group,
        Err(error) => {
            return Ok(failed_outcome(prefix, &error, Some(timing)));
        }
    };

    let oracle = terminal_oracle(
        &group,
        config,
        Arm::Window,
        Some(run_tag),
        fold,
        expected_fold,
    );
    Ok(outcome_from_group(
        group,
        timing,
        prefix.with_extension("log"),
        expected_fold,
        oracle,
    )
    .unwrap_or_else(|error| failed_outcome(prefix, &error, Some(timing))))
}

fn make_fifos(paths: &[&Path]) -> AppResult<()> {
    for path in paths {
        let encoded =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                format!("FIFO path contains NUL: {}", path.display())
            })?;
        let rc = unsafe { ::libc::mkfifo(encoded.as_ptr(), 0o600) };
        if rc != 0 {
            return Err(format!(
                "mkfifo {} failed: {}",
                path.display(),
                io::Error::last_os_error()
            )
            .into());
        }
    }
    Ok(())
}

fn run_pipe_arm(
    config: &Config,
    artifacts: &FrozenArtifacts,
    input: &Path,
    fold: Fold,
    prefix: &Path,
    run_tag: u64,
    expected_fold: u64,
) -> AppResult<ArmOutcome> {
    let fifo_dir = config.work_dir.join(format!(
        "{}.{}.fifo",
        prefix.file_name().and_then(OsStr::to_str).unwrap_or("pipe"),
        ::std::process::id()
    ));
    fs::create_dir(&fifo_dir)?;
    let _fifo_cleanup = CleanupPath::tree(fifo_dir.clone());
    let data = fifo_dir.join("data");
    let acknowledgements = fifo_dir.join("ack");
    if config.channel_credits {
        make_fifos(&[&data, &acknowledgements])?;
    } else {
        make_fifos(&[&data])?;
    }
    // O_RDWR avoids parent-side FIFO open ordering deadlocks. The frame
    // protocol has an explicit EOS marker, so the parent's holder does not
    // participate in EOF detection.
    let data_holder = OpenOptions::new().read(true).write(true).open(&data)?;
    let mut verify =
        role_pinned_command(config, &artifacts.foldpipe, PeerRole::Consumer);
    verify
        .arg("verify")
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string());
    if config.channel_credits {
        verify
            .arg("--credit-chunks")
            .arg(config.credits.to_string())
            .arg("--ack-write")
            .arg(&acknowledgements);
    } else {
        verify
            .arg("--buffer-chunks")
            .arg(config.credits.to_string());
    }
    verify.arg("--run-tag").arg(run_tag.to_string());
    let verify = prepare_record(
        verify,
        "verify",
        prefix,
        Some(Stdio::from(data_holder.try_clone()?)),
        None,
        config.kill_grace,
        config.poll_interval,
    )?;
    let mut stamp =
        role_pinned_command(config, &artifacts.foldpipe, PeerRole::Producer);
    stamp
        .arg("stamp")
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string());
    if config.channel_credits {
        stamp
            .arg("--credit-chunks")
            .arg(config.credits.to_string())
            .arg("--ack-read")
            .arg(&acknowledgements);
    } else {
        stamp.arg("--buffer-chunks").arg(config.credits.to_string());
    }
    stamp.arg("--run-tag").arg(run_tag.to_string());
    let stamp = prepare_record(
        stamp,
        "stamp",
        prefix,
        Some(Stdio::from(File::open(input)?)),
        Some(Stdio::from(data_holder.try_clone()?)),
        config.kill_grace,
        config.poll_interval,
    )?;

    let mut records = Vec::with_capacity(2);
    let mut spawn_error = None;
    let timeout_started = Instant::now();
    let timer = TrialTimer::start()?;
    match spawn_prepared_record(verify) {
        Ok(record) => records.push(record),
        Err(error) => spawn_error = Some(error.to_string()),
    }
    if spawn_error.is_none() {
        match spawn_prepared_record(stamp) {
            Ok(record) => records.push(record),
            Err(error) => spawn_error = Some(error.to_string()),
        }
    }
    let group = supervise(
        records,
        timeout_started,
        config.arm_timeout,
        config.poll_interval,
        config.kill_grace,
        spawn_error,
    );
    let timing = timer.stop();
    let (group, timing) = complete_trial(group, timing)?;
    let group = match group {
        Ok(group) => group,
        Err(error) => {
            return Ok(failed_outcome(prefix, &error, Some(timing)));
        }
    };

    drop(data_holder);
    let oracle = terminal_oracle(
        &group,
        config,
        Arm::Pipe,
        Some(run_tag),
        fold,
        expected_fold,
    );
    Ok(outcome_from_group(
        group,
        timing,
        prefix.with_extension("log"),
        expected_fold,
        oracle,
    )
    .unwrap_or_else(|error| failed_outcome(prefix, &error, Some(timing))))
}

fn run_tcp_arm(
    config: &Config,
    artifacts: &FrozenArtifacts,
    input: &Path,
    fold: Fold,
    prefix: &Path,
    run_tag: u64,
    expected_fold: u64,
) -> AppResult<ArmOutcome> {
    // Match the FIFO arm's parent-side resource preparation: bind/listen and
    // all command/log/input setup precede the dynstat boundary.  The child
    // adopts this already-listening FD, so no TCP-specific readiness polling
    // or sleep can contaminate the measured interval.
    let listener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(config.tcp_bind), 0))?;
    let address = listener.local_addr()?.to_string();
    let listener_fd = listener.as_raw_fd();
    let mut verify =
        role_pinned_command(config, &artifacts.foldpipe, PeerRole::Consumer);
    verify
        .arg("verify")
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string())
        .arg(if config.channel_credits {
            "--credit-chunks"
        } else {
            "--buffer-chunks"
        })
        .arg(config.credits.to_string())
        .arg("--listen-fd")
        .arg(listener_fd.to_string())
        .arg("--run-tag")
        .arg(run_tag.to_string());
    inherit_fd_across_exec(&mut verify, listener_fd)?;
    let verify = prepare_record(
        verify,
        "accept",
        prefix,
        None,
        None,
        config.kill_grace,
        config.poll_interval,
    )?;
    let mut stamp =
        role_pinned_command(config, &artifacts.foldpipe, PeerRole::Producer);
    stamp
        .arg("stamp")
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(config.chunk_bytes.to_string())
        .arg(if config.channel_credits {
            "--credit-chunks"
        } else {
            "--buffer-chunks"
        })
        .arg(config.credits.to_string())
        .arg("--connect")
        .arg(&address)
        .arg("--run-tag")
        .arg(run_tag.to_string());
    let stamp = prepare_record(
        stamp,
        "connect",
        prefix,
        Some(Stdio::from(File::open(input)?)),
        None,
        config.kill_grace,
        config.poll_interval,
    )?;

    let mut records = Vec::with_capacity(2);
    let mut spawn_error = None;
    let timeout_started = Instant::now();
    let timer = TrialTimer::start()?;
    match spawn_prepared_record(verify) {
        Ok(record) => {
            records.push(record);
            // The child now owns the descriptor across exec.  Dropping the
            // parent's copy before connect proves the endpoint is inherited,
            // rather than accidentally serviced by the campaign process.
            drop(listener);
        }
        Err(error) => spawn_error = Some(error.to_string()),
    }
    if spawn_error.is_none() {
        match spawn_prepared_record(stamp) {
            Ok(record) => records.push(record),
            Err(error) => spawn_error = Some(error.to_string()),
        }
    }
    let group = supervise(
        records,
        timeout_started,
        config.arm_timeout,
        config.poll_interval,
        config.kill_grace,
        spawn_error,
    );
    let timing = timer.stop();
    let (group, timing) = complete_trial(group, timing)?;
    let group = match group {
        Ok(group) => group,
        Err(error) => {
            return Ok(failed_outcome(prefix, &error, Some(timing)));
        }
    };

    let oracle = terminal_oracle(
        &group,
        config,
        Arm::Tcp,
        Some(run_tag),
        fold,
        expected_fold,
    );
    Ok(outcome_from_group(
        group,
        timing,
        prefix.with_extension("log"),
        expected_fold,
        oracle,
    )
    .unwrap_or_else(|error| failed_outcome(prefix, &error, Some(timing))))
}

fn failed_outcome(
    prefix: &Path,
    error: &dyn fmt::Display,
    timing: Option<TrialTiming>,
) -> ArmOutcome {
    let log = prefix.with_extension("log");
    if let Ok(mut output) =
        OpenOptions::new().create(true).append(true).open(&log)
    {
        let _ = writeln!(output, "driver_error={error}");
    }
    ArmOutcome {
        timing,
        timing_status: if timing.is_some() {
            "complete"
        } else {
            "unavailable"
        },
        observed_bytes: None,
        observed_run_tag: None,
        status: "failed".to_owned(),
        rc: 70,
        signal: 0,
        oracle: format!("driver-error:{error}"),
        buffer: BufferEvidence {
            requested: None,
            effective: Vec::new(),
        },
        log,
    }
}

struct ArmInvocation<'a> {
    input: &'a Path,
    fold: Fold,
    arm: Arm,
    prefix: &'a Path,
    run_tag: u64,
    expected_fold: u64,
}

fn execute_arm(
    config: &Config,
    artifacts: &FrozenArtifacts,
    invocation: ArmInvocation<'_>,
) -> ArmOutcome {
    let ArmInvocation {
        input,
        fold,
        arm,
        prefix,
        run_tag,
        expected_fold,
    } = invocation;
    let result = match arm {
        Arm::Guest | Arm::Host => run_epipe_arm(
            config,
            artifacts,
            input,
            fold,
            arm,
            prefix,
            expected_fold,
        ),
        Arm::Window => run_window_arm(
            config,
            artifacts,
            input,
            fold,
            prefix,
            run_tag,
            expected_fold,
        ),
        Arm::Pipe => run_pipe_arm(
            config,
            artifacts,
            input,
            fold,
            prefix,
            run_tag,
            expected_fold,
        ),
        Arm::Tcp => run_tcp_arm(
            config,
            artifacts,
            input,
            fold,
            prefix,
            run_tag,
            expected_fold,
        ),
    };
    result.unwrap_or_else(|error| failed_outcome(prefix, &error, None))
}

#[derive(Clone, Debug)]
struct TrialRow {
    block: usize,
    outer_trial: usize,
    trial: usize,
    warmup: bool,
    fold: Fold,
    rotation: usize,
    position: usize,
    arm: Arm,
    run_tag: Option<u64>,
    timing: Option<TrialTiming>,
    timing_status: &'static str,
    bytes: Option<u64>,
    status: String,
    rc: i32,
    signal: i32,
    oracle: String,
    expected_fold: u64,
    buffer_requested: Option<u64>,
    buffer_effective: Vec<u64>,
    log: PathBuf,
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn write_trial_header(output: &mut impl Write) -> io::Result<()> {
    writeln!(output, "{TRIAL_CSV_HEADER}")
}

fn write_trial(output: &mut impl Write, row: &TrialRow) -> io::Result<()> {
    let effective = row
        .buffer_effective
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("|");
    let start_ns = row
        .timing
        .map(|timing| timing.start_ns.to_string())
        .unwrap_or_default();
    let stop_ns = row
        .timing
        .map(|timing| timing.stop_ns.to_string())
        .unwrap_or_default();
    let elapsed_ns = row
        .timing
        .map(|timing| timing.elapsed_ns.to_string())
        .unwrap_or_default();
    let seconds = row
        .timing
        .map(|timing| format!("{:.9}", seconds_from_ns(timing.elapsed_ns)))
        .unwrap_or_default();
    writeln!(
        output,
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},0x{:016x},{},{},{},{}",
        row.block,
        row.trial,
        usize::from(row.warmup),
        row.fold,
        row.rotation,
        row.position,
        row.arm,
        DYNSTAT_TRIAL_SCHEMA,
        DYNSTAT_CLOCK_ID,
        TRIAL_TIMING_BOUNDARY,
        row.timing_status,
        start_ns,
        stop_ns,
        elapsed_ns,
        seconds,
        row.bytes
            .map_or_else(String::new, |value| value.to_string()),
        row.status,
        row.rc,
        row.outer_trial,
        row.signal,
        csv_escape(&row.oracle),
        row.expected_fold,
        row.buffer_requested
            .map_or_else(String::new, |value| value.to_string()),
        effective,
        csv_escape(&row.log.display().to_string()),
        row.run_tag
            .map_or_else(String::new, |value| value.to_string()),
    )
}

fn parse_csv_records(bytes: &[u8], label: &str) -> AppResult<Vec<Vec<String>>> {
    if bytes.is_empty() {
        return Err(format!("{label} CSV is empty").into());
    }
    let mut records = Vec::new();
    let mut cursor = 0usize;
    'records: while cursor < bytes.len() {
        let mut record = Vec::new();
        loop {
            let mut field = Vec::new();
            if bytes.get(cursor) == Some(&b'"') {
                cursor += 1;
                loop {
                    let byte = *bytes.get(cursor).ok_or_else(|| {
                        format!("{label} CSV has an unterminated quoted field")
                    })?;
                    if byte == b'"' {
                        if bytes.get(cursor + 1) == Some(&b'"') {
                            field.push(b'"');
                            cursor += 2;
                        } else {
                            cursor += 1;
                            break;
                        }
                    } else {
                        if byte == b'\r' {
                            return Err(format!(
                                "{label} CSV uses a noncanonical carriage return"
                            )
                            .into());
                        }
                        field.push(byte);
                        cursor += 1;
                    }
                }
                if cursor < bytes.len()
                    && !matches!(bytes[cursor], b',' | b'\n')
                {
                    return Err(format!(
                        "{label} CSV has bytes after a closing quote"
                    )
                    .into());
                }
            } else {
                while cursor < bytes.len()
                    && !matches!(bytes[cursor], b',' | b'\n')
                {
                    if matches!(bytes[cursor], b'"' | b'\r') {
                        return Err(format!(
                            "{label} CSV has a noncanonical unquoted byte"
                        )
                        .into());
                    }
                    field.push(bytes[cursor]);
                    cursor += 1;
                }
            }
            record.push(String::from_utf8(field).map_err(|error| {
                format!("{label} CSV field is not UTF-8: {error}")
            })?);
            if cursor == bytes.len() {
                records.push(record);
                break 'records;
            }
            match bytes[cursor] {
                b',' => {
                    cursor += 1;
                    if cursor == bytes.len() {
                        record.push(String::new());
                        records.push(record);
                        break 'records;
                    }
                }
                b'\n' => {
                    cursor += 1;
                    records.push(record);
                    break;
                }
                _ => unreachable!("CSV delimiter was validated above"),
            }
        }
    }
    Ok(records)
}

fn parse_canonical_u64(value: &str, label: &str) -> AppResult<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{label} is not a canonical u64: {value:?}").into());
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|error| format!("invalid {label}: {error}"))?;
    if parsed.to_string() != value {
        return Err(format!("{label} is not canonical: {value:?}").into());
    }
    Ok(parsed)
}

fn parse_canonical_usize(value: &str, label: &str) -> AppResult<usize> {
    usize::try_from(parse_canonical_u64(value, label)?)
        .map_err(|_| format!("{label} exceeds usize: {value:?}").into())
}

fn parse_canonical_i32(value: &str, label: &str) -> AppResult<i32> {
    if value.is_empty()
        || value.starts_with('+')
        || value == "-0"
        || !value
            .strip_prefix('-')
            .unwrap_or(value)
            .bytes()
            .all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{label} is not a canonical i32: {value:?}").into());
    }
    let parsed = value
        .parse::<i32>()
        .map_err(|error| format!("invalid {label}: {error}"))?;
    if parsed.to_string() != value {
        return Err(format!("{label} is not canonical: {value:?}").into());
    }
    Ok(parsed)
}

fn parse_canonical_bool(value: &str, label: &str) -> AppResult<bool> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("{label} must be canonical 0 or 1").into()),
    }
}

fn parse_fold(value: &str, label: &str) -> AppResult<Fold> {
    match value {
        "fnv" => Ok(Fold::Fnv),
        "crc32c" => Ok(Fold::Crc32c),
        _ => Err(format!("invalid {label}: {value:?}").into()),
    }
}

fn parse_arm(value: &str, label: &str) -> AppResult<Arm> {
    match value {
        "guest" => Ok(Arm::Guest),
        "host" => Ok(Arm::Host),
        "window" => Ok(Arm::Window),
        "pipe" => Ok(Arm::Pipe),
        "tcp" => Ok(Arm::Tcp),
        _ => Err(format!("invalid {label}: {value:?}").into()),
    }
}

fn parse_optional_u64(value: &str, label: &str) -> AppResult<Option<u64>> {
    if value.is_empty() {
        Ok(None)
    } else {
        parse_canonical_u64(value, label).map(Some)
    }
}

fn parse_expected_fold(value: &str) -> AppResult<u64> {
    if value.len() != 18
        || !value.starts_with("0x")
        || !value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "expected_fold is not canonical 16-digit lowercase hex: {value:?}"
        )
        .into());
    }
    let parsed = u64::from_str_radix(&value[2..], 16)?;
    if format!("0x{parsed:016x}") != value {
        return Err("expected_fold is not canonical".into());
    }
    Ok(parsed)
}

fn parse_trial_csv(bytes: &[u8]) -> AppResult<Vec<TrialRow>> {
    let records = parse_csv_records(bytes, "trials")?;
    let expected_header: Vec<_> =
        TRIAL_CSV_HEADER.split(',').map(str::to_owned).collect();
    if records.first() != Some(&expected_header) {
        return Err("trial CSV header does not match the frozen schema".into());
    }
    let mut trials = Vec::new();
    trials
        .try_reserve_exact(records.len().saturating_sub(1))
        .map_err(|_| "cannot reserve replayed trial rows")?;
    for (row_index, fields) in records.into_iter().skip(1).enumerate() {
        let row_number = row_index + 2;
        if fields.len() != 26 {
            return Err(format!(
                "trial CSV row {row_number} has {} fields, expected 26",
                fields.len()
            )
            .into());
        }
        if fields[7] != DYNSTAT_TRIAL_SCHEMA
            || fields[8] != DYNSTAT_CLOCK_ID
            || fields[9] != TRIAL_TIMING_BOUNDARY
        {
            return Err(format!(
                "trial CSV row {row_number} violates the dynstat timing contract"
            )
            .into());
        }
        let (timing_status, timing) = match fields[10].as_str() {
            "complete" => {
                let start_ns = parse_canonical_u64(&fields[11], "start_ns")?;
                let stop_ns = parse_canonical_u64(&fields[12], "stop_ns")?;
                let elapsed_ns =
                    parse_canonical_u64(&fields[13], "elapsed_ns")?;
                if elapsed_ns == 0
                    || stop_ns.checked_sub(start_ns) != Some(elapsed_ns)
                    || fields[14]
                        != format!("{:.9}", seconds_from_ns(elapsed_ns))
                {
                    return Err(format!(
                        "trial CSV row {row_number} has inconsistent dynstat timing"
                    )
                    .into());
                }
                (
                    "complete",
                    Some(TrialTiming {
                        start_ns,
                        stop_ns,
                        elapsed_ns,
                    }),
                )
            }
            "unavailable" => {
                if fields[11..=14].iter().any(|field| !field.is_empty()) {
                    return Err(format!(
                        "trial CSV row {row_number} attaches timing to unavailable status"
                    )
                    .into());
                }
                ("unavailable", None)
            }
            other => {
                return Err(format!(
                    "trial CSV row {row_number} has invalid timing_status {other:?}"
                )
                .into());
            }
        };
        let buffer_effective = if fields[23].is_empty() {
            Vec::new()
        } else {
            fields[23]
                .split('|')
                .map(|value| {
                    parse_canonical_u64(value, "buffer_effective_bytes")
                })
                .collect::<AppResult<Vec<_>>>()?
        };
        let run_tag = parse_optional_u64(&fields[25], "run_tag")?;
        if run_tag == Some(0) {
            return Err(format!(
                "trial CSV row {row_number} has a zero run_tag"
            )
            .into());
        }
        trials.push(TrialRow {
            block: parse_canonical_usize(&fields[0], "session")?,
            trial: parse_canonical_usize(&fields[1], "trial")?,
            warmup: parse_canonical_bool(&fields[2], "warmup")?,
            fold: parse_fold(&fields[3], "fold")?,
            rotation: parse_canonical_usize(&fields[4], "rotation")?,
            position: parse_canonical_usize(&fields[5], "position")?,
            arm: parse_arm(&fields[6], "arm")?,
            timing_status,
            timing,
            bytes: parse_optional_u64(&fields[15], "bytes")?,
            status: fields[16].clone(),
            rc: parse_canonical_i32(&fields[17], "rc")?,
            outer_trial: parse_canonical_usize(&fields[18], "outer_trial")?,
            signal: parse_canonical_i32(&fields[19], "signal")?,
            oracle: fields[20].clone(),
            expected_fold: parse_expected_fold(&fields[21])?,
            buffer_requested: parse_optional_u64(
                &fields[22],
                "buffer_requested_bytes",
            )?,
            buffer_effective,
            log: PathBuf::from(&fields[24]),
            run_tag,
        });
    }
    Ok(trials)
}

fn canonical_schedule_csv(schedule: &[ScheduleRow]) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    writeln!(output, "{SCHEDULE_CSV_HEADER}")?;
    for row in schedule {
        let order = row
            .arm_order
            .iter()
            .map(|arm| arm.as_str())
            .collect::<Vec<_>>()
            .join("|");
        writeln!(
            output,
            "{},{},{},{},{},{},{}",
            row.block,
            row.outer_trial,
            usize::from(row.warmup),
            row.trial,
            row.fold,
            row.rotation,
            order
        )?;
    }
    Ok(output)
}

fn parse_schedule_csv(bytes: &[u8]) -> AppResult<Vec<ScheduleRow>> {
    let records = parse_csv_records(bytes, "schedule")?;
    let expected_header: Vec<_> =
        SCHEDULE_CSV_HEADER.split(',').map(str::to_owned).collect();
    if records.first() != Some(&expected_header) {
        return Err(
            "schedule CSV header does not match the frozen schema".into()
        );
    }
    let mut schedule = Vec::new();
    schedule
        .try_reserve_exact(records.len().saturating_sub(1))
        .map_err(|_| "cannot reserve replayed schedule rows")?;
    for (row_index, fields) in records.into_iter().skip(1).enumerate() {
        let row_number = row_index + 2;
        if fields.len() != 7 {
            return Err(format!(
                "schedule CSV row {row_number} has {} fields, expected 7",
                fields.len()
            )
            .into());
        }
        let arms = fields[6]
            .split('|')
            .map(|value| parse_arm(value, "arm_order"))
            .collect::<AppResult<Vec<_>>>()?;
        let arm_order: [Arm; 5] =
            arms.try_into().map_err(|arms: Vec<Arm>| {
                format!(
                    "schedule CSV row {row_number} has {} arms, expected 5",
                    arms.len()
                )
            })?;
        let observed: BTreeSet<_> = arm_order.into_iter().collect();
        let expected: BTreeSet<_> = ARMS.into_iter().collect();
        if observed != expected {
            return Err(format!(
                "schedule CSV row {row_number} does not contain each arm exactly once"
            )
            .into());
        }
        schedule.push(ScheduleRow {
            block: parse_canonical_usize(&fields[0], "session")?,
            outer_trial: parse_canonical_usize(&fields[1], "outer_trial")?,
            warmup: parse_canonical_bool(&fields[2], "warmup")?,
            trial: parse_canonical_usize(&fields[3], "trial")?,
            fold: parse_fold(&fields[4], "fold")?,
            rotation: parse_canonical_usize(&fields[5], "rotation")?,
            arm_order,
        });
    }
    Ok(schedule)
}

fn seconds_from_ns(elapsed_ns: u64) -> f64 {
    elapsed_ns as f64 / 1_000_000_000.0
}

#[derive(Clone, Debug)]
struct RatioRow {
    fold: Fold,
    control: Arm,
    block: usize,
    guest_mibps: f64,
    control_mibps: f64,
    ratio: f64,
    log_ratio: f64,
}

#[derive(Clone, Debug)]
struct SummaryRow {
    fold: Fold,
    control: Arm,
    blocks: usize,
    mean_ratio: f64,
    lower: f64,
    upper: f64,
    sign_flip: SignFlip,
    raw_p: f64,
    holm_p: f64,
    trend: f64,
    lag1: f64,
    min_ratio: f64,
    max_ratio: f64,
}

#[derive(Debug)]
struct Analysis {
    complete: bool,
    errors: Vec<String>,
    ratios: Vec<RatioRow>,
    summaries: Vec<SummaryRow>,
}

fn confirmatory_cell(row: &SummaryRow) -> bool {
    matches!(row.control, Arm::Pipe | Arm::Tcp)
}

fn summary_cells_complete(analysis: &Analysis) -> bool {
    let expected: BTreeSet<_> = FOLDS
        .into_iter()
        .flat_map(|fold| CONTROLS.map(|control| (fold, control)))
        .collect();
    let observed: BTreeSet<_> = analysis
        .summaries
        .iter()
        .map(|row| (row.fold, row.control))
        .collect();
    analysis.summaries.len() == expected.len() && observed == expected
}

fn confirmatory_cell_pass(row: &SummaryRow) -> bool {
    confirmatory_cell(row)
        && row.lower.is_finite()
        && row.lower > 1.0
        && row.holm_p.is_finite()
        && row.holm_p < 0.05
}

fn confirmatory_criterion_pass(analysis: &Analysis) -> bool {
    let expected: BTreeSet<_> = FOLDS
        .into_iter()
        .flat_map(|fold| [Arm::Pipe, Arm::Tcp].map(|control| (fold, control)))
        .collect();
    let mut observed = BTreeSet::new();
    for summary in analysis
        .summaries
        .iter()
        .filter(|row| confirmatory_cell(row))
    {
        if !observed.insert((summary.fold, summary.control))
            || !confirmatory_cell_pass(summary)
        {
            return false;
        }
    }
    observed == expected
}

fn host_intervals_all_contain_one(analysis: &Analysis) -> bool {
    let expected: BTreeSet<_> =
        FOLDS.into_iter().map(|fold| (fold, Arm::Host)).collect();
    let mut observed = BTreeSet::new();
    for summary in analysis
        .summaries
        .iter()
        .filter(|row| row.control == Arm::Host)
    {
        if !observed.insert((summary.fold, summary.control))
            || !summary.lower.is_finite()
            || !summary.upper.is_finite()
            || summary.lower > 1.0
            || summary.upper < 1.0
        {
            return false;
        }
    }
    observed == expected
}

fn final_assigned_outcomes_pass(analysis: &Analysis) -> bool {
    confirmatory_criterion_pass(analysis)
}

fn criterion_satisfied(
    criterion: EvidenceCriterion,
    analysis: &Analysis,
) -> bool {
    match criterion {
        EvidenceCriterion::TransportConfirmatory => {
            confirmatory_criterion_pass(analysis)
        }
        EvidenceCriterion::IntegrityOnly => true,
    }
}

fn validate_raw_schedule(
    config: &Config,
    schedule: &[ScheduleRow],
    trials: &[TrialRow],
) -> Vec<String> {
    let mut errors = Vec::new();
    let expected = schedule.len().checked_mul(ARMS.len());
    if expected != Some(trials.len()) {
        errors.push(format!(
            "raw cardinality {} does not equal schedule cardinality {:?}",
            trials.len(),
            expected
        ));
        return errors;
    }
    for (schedule_row, trial_group) in
        schedule.iter().zip(trials.chunks_exact(ARMS.len()))
    {
        for (position, trial) in trial_group.iter().enumerate() {
            let expected_arm = scheduled_arm(schedule_row, position);
            if trial.block != schedule_row.block
                || trial.outer_trial != schedule_row.outer_trial
                || trial.trial != schedule_row.trial
                || trial.warmup != schedule_row.warmup
                || trial.fold != schedule_row.fold
                || trial.rotation != schedule_row.rotation
                || trial.position != position + 1
                || trial.arm != expected_arm
            {
                errors.push(format!(
                    "raw/schedule key mismatch at block={} outer={} fold={} position={}",
                    schedule_row.block,
                    schedule_row.outer_trial,
                    schedule_row.fold,
                    position + 1
                ));
            }
            if trial.timing_status != "complete"
                || !trial.timing.is_some_and(|timing| {
                    timing.elapsed_ns > 0
                        && timing.stop_ns.checked_sub(timing.start_ns)
                            == Some(timing.elapsed_ns)
                })
            {
                errors.push(format!(
                    "missing, nonpositive, or internally inconsistent dynstat timing at block={} outer={} fold={} arm={}",
                    trial.block, trial.outer_trial, trial.fold, trial.arm
                ));
            }
            if trial.bytes != Some(config.stream_bytes) {
                errors.push(format!(
                    "observed byte count mismatch at block={} fold={} arm={}: {:?}",
                    trial.block, trial.fold, trial.arm, trial.bytes
                ));
            }
            if !trial.run_tag.is_some_and(|tag| tag != 0) {
                errors.push(format!(
                    "missing or zero observed run tag at block={} fold={} arm={}",
                    trial.block, trial.fold, trial.arm
                ));
            }
            if trial.status != "ok" || trial.rc != 0 || trial.signal != 0 {
                errors.push(format!(
                    "failed arm retained at block={} outer={} fold={} arm={} status={} rc={} signal={}",
                    trial.block,
                    trial.outer_trial,
                    trial.fold,
                    trial.arm,
                    trial.status,
                    trial.rc,
                    trial.signal
                ));
            }
        }
    }
    errors
}

fn analyze(
    config: &Config,
    schedule: &[ScheduleRow],
    trials: &[TrialRow],
) -> AppResult<Analysis> {
    let mut errors = validate_raw_schedule(config, schedule, trials);
    let mut throughput = BTreeMap::<(usize, Fold, Arm), f64>::new();
    for block in 1..=config.blocks {
        for fold in FOLDS {
            for arm in ARMS {
                let samples: Vec<_> = trials
                    .iter()
                    .filter(|trial| {
                        trial.block == block
                            && trial.fold == fold
                            && trial.arm == arm
                            && !trial.warmup
                            && trial.status == "ok"
                            && trial.rc == 0
                            && trial.signal == 0
                            && trial.timing_status == "complete"
                            && trial
                                .timing
                                .is_some_and(|timing| timing.elapsed_ns > 0)
                    })
                    .collect();
                if samples.len() != config.repetitions {
                    errors.push(format!(
                        "block={block} fold={fold} arm={arm} has {} valid measured rows, expected {}",
                        samples.len(),
                        config.repetitions
                    ));
                    continue;
                }
                for position in 1..=ARMS.len() {
                    let observed = samples
                        .iter()
                        .filter(|sample| sample.position == position)
                        .count();
                    if observed != config.repetitions / ARMS.len() {
                        errors.push(format!(
                            "position imbalance block={block} fold={fold} arm={arm} position={position}: {observed}"
                        ));
                    }
                }
                let elapsed_ns = samples.iter().try_fold(
                    0u128,
                    |sum, sample| -> AppResult<u128> {
                        let timing = sample
                            .timing
                            .ok_or("successful sample lacks dynstat timing")?;
                        sum.checked_add(u128::from(timing.elapsed_ns))
                            .ok_or_else(|| {
                                "throughput elapsed-nanosecond sum overflows"
                                    .into()
                            })
                    },
                )?;
                let bytes = samples.iter().try_fold(0u64, |sum, sample| {
                    let observed = sample
                        .bytes
                        .ok_or("successful sample lacks observed bytes")?;
                    sum.checked_add(observed)
                        .ok_or("throughput payload sum overflows")
                })?;
                let mibps = bytes as f64 * 1_000_000_000.0
                    / elapsed_ns as f64
                    / 1_048_576.0;
                if !mibps.is_finite() || mibps <= 0.0 {
                    errors.push(format!(
                        "invalid throughput block={block} fold={fold} arm={arm}: {mibps}"
                    ));
                } else {
                    throughput.insert((block, fold, arm), mibps);
                }
            }
        }
    }

    let mut ratios = Vec::new();
    let mut values = BTreeMap::<(Fold, Arm), Vec<f64>>::new();
    for fold in FOLDS {
        for control in CONTROLS {
            let mut logs = Vec::new();
            for block in 1..=config.blocks {
                let Some(&guest) = throughput.get(&(block, fold, Arm::Guest))
                else {
                    continue;
                };
                let Some(&control_value) =
                    throughput.get(&(block, fold, control))
                else {
                    continue;
                };
                let ratio = guest / control_value;
                let log_ratio = ratio.ln();
                if !ratio.is_finite() || ratio <= 0.0 || !log_ratio.is_finite()
                {
                    errors.push(format!(
                        "invalid ratio block={block} fold={fold} control={control}"
                    ));
                    continue;
                }
                logs.push(log_ratio);
                ratios.push(RatioRow {
                    fold,
                    control,
                    block,
                    guest_mibps: guest,
                    control_mibps: control_value,
                    ratio,
                    log_ratio,
                });
            }
            if logs.len() != config.blocks {
                errors.push(format!(
                    "hypothesis fold={fold} control={control} has {} blocks, expected {}",
                    logs.len(),
                    config.blocks
                ));
            }
            values.insert((fold, control), logs);
        }
    }

    let mut summaries = Vec::new();
    for (index, (fold, control)) in FOLDS
        .into_iter()
        .flat_map(|fold| {
            CONTROLS.into_iter().map(move |control| (fold, control))
        })
        .enumerate()
    {
        let logs = &values[&(fold, control)];
        if logs.len() < 2 {
            continue;
        }
        let center = mean(logs);
        let critical = student_t_quantile(0.975, logs.len() - 1)?;
        let half = critical * sample_stdev(logs) / (logs.len() as f64).sqrt();
        let sign_flip =
            sign_flip_p(logs, config.max_sign_flips, config.seed, index + 1)?;
        let linear: Vec<_> = logs.iter().map(|value| value.exp()).collect();
        let sequence: Vec<_> =
            (1..=logs.len()).map(|value| value as f64).collect();
        summaries.push(SummaryRow {
            fold,
            control,
            blocks: logs.len(),
            mean_ratio: center.exp(),
            lower: (center - half).exp(),
            upper: (center + half).exp(),
            raw_p: sign_flip.p,
            holm_p: f64::NAN,
            sign_flip,
            trend: correlation(&sequence, logs),
            lag1: correlation(&logs[..logs.len() - 1], &logs[1..]),
            min_ratio: linear.iter().copied().fold(f64::INFINITY, f64::min),
            max_ratio: linear.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        });
    }
    if summaries.len() != FOLDS.len() * CONTROLS.len() {
        errors.push(format!(
            "summary has {} hypotheses, expected {}",
            summaries.len(),
            FOLDS.len() * CONTROLS.len()
        ));
    }
    let adjusted = holm_adjust(
        &summaries
            .iter()
            .map(|summary| summary.raw_p)
            .collect::<Vec<_>>(),
    );
    for (summary, adjusted) in summaries.iter_mut().zip(adjusted) {
        summary.holm_p = adjusted;
    }
    Ok(Analysis {
        complete: errors.is_empty(),
        errors,
        ratios,
        summaries,
    })
}

fn format_float(value: f64, precision: usize) -> String {
    if value.is_nan() {
        "nan".to_owned()
    } else {
        format!("{value:.precision$}")
    }
}

fn write_ratio_csv(
    output: &mut impl Write,
    analysis: &Analysis,
) -> io::Result<()> {
    writeln!(
        output,
        "fold,control,replicate_block,guest_mibps,control_mibps,guest_control_ratio,log_ratio"
    )?;
    for row in &analysis.ratios {
        writeln!(
            output,
            "{},{},{},{:.6},{:.6},{:.9},{:.12}",
            row.fold,
            row.control,
            row.block,
            row.guest_mibps,
            row.control_mibps,
            row.ratio,
            row.log_ratio
        )?;
    }
    Ok(())
}

fn write_summary_csv(
    output: &mut impl Write,
    analysis: &Analysis,
) -> io::Result<()> {
    writeln!(
        output,
        "fold,control,replicate_blocks,geometric_mean_ratio,pointwise_95_lower,pointwise_95_upper,sign_flip_method,sign_flip_draws,raw_p,holm_p,session_trend_correlation,lag1_correlation,min_ratio,max_ratio,transport_confirmatory_cell,transport_confirmatory_cell_pass,confirmatory_criterion_pass"
    )?;
    let campaign_criterion_pass = confirmatory_criterion_pass(analysis);
    for row in &analysis.summaries {
        writeln!(
            output,
            "{},{},{},{:.9},{:.9},{:.9},{},{},{:.9},{:.9},{},{},{:.9},{:.9},{},{},{}",
            row.fold,
            row.control,
            row.blocks,
            row.mean_ratio,
            row.lower,
            row.upper,
            row.sign_flip.method,
            row.sign_flip.draws,
            row.raw_p,
            row.holm_p,
            format_float(row.trend, 9),
            format_float(row.lag1, 9),
            row.min_ratio,
            row.max_ratio,
            usize::from(confirmatory_cell(row)),
            usize::from(confirmatory_cell_pass(row)),
            usize::from(campaign_criterion_pass)
        )?;
    }
    Ok(())
}

fn canonical_trial_csv(trials: &[TrialRow]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    write_trial_header(&mut bytes)?;
    for trial in trials {
        write_trial(&mut bytes, trial)?;
    }
    Ok(bytes)
}

fn canonical_analysis_csv(
    analysis: &Analysis,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut ratios = Vec::new();
    write_ratio_csv(&mut ratios, analysis)?;
    let mut summary = Vec::new();
    write_summary_csv(&mut summary, analysis)?;
    Ok((ratios, summary))
}

fn write_exact_output(path: &Path, expected: &[u8]) -> AppResult<()> {
    let mut output = File::create(path)?;
    output.write_all(expected)?;
    output.sync_all()?;
    verify_exact_output(path, expected)
}

fn verify_exact_output(path: &Path, expected: &[u8]) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "canonical evidence output is not a regular file: {}",
            path.display()
        )
        .into());
    }
    let observed = fs::read(path)?;
    if observed != expected {
        return Err(format!(
            "canonical evidence self-read differs from in-memory serialization: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalOutputEvidence {
    schedule_sha256: String,
    trials_sha256: String,
    ratios_sha256: String,
    summary_sha256: String,
}

fn f64_bits_equal(left: f64, right: f64) -> bool {
    left.to_bits() == right.to_bits()
}

fn analyses_bit_exact(left: &Analysis, right: &Analysis) -> bool {
    left.complete == right.complete
        && left.errors == right.errors
        && left.ratios.len() == right.ratios.len()
        && left.ratios.iter().zip(&right.ratios).all(|(left, right)| {
            left.fold == right.fold
                && left.control == right.control
                && left.block == right.block
                && f64_bits_equal(left.guest_mibps, right.guest_mibps)
                && f64_bits_equal(left.control_mibps, right.control_mibps)
                && f64_bits_equal(left.ratio, right.ratio)
                && f64_bits_equal(left.log_ratio, right.log_ratio)
        })
        && left.summaries.len() == right.summaries.len()
        && left
            .summaries
            .iter()
            .zip(&right.summaries)
            .all(|(left, right)| {
                left.fold == right.fold
                    && left.control == right.control
                    && left.blocks == right.blocks
                    && f64_bits_equal(left.mean_ratio, right.mean_ratio)
                    && f64_bits_equal(left.lower, right.lower)
                    && f64_bits_equal(left.upper, right.upper)
                    && left.sign_flip.method == right.sign_flip.method
                    && left.sign_flip.draws == right.sign_flip.draws
                    && f64_bits_equal(left.sign_flip.p, right.sign_flip.p)
                    && f64_bits_equal(left.raw_p, right.raw_p)
                    && f64_bits_equal(left.holm_p, right.holm_p)
                    && f64_bits_equal(left.trend, right.trend)
                    && f64_bits_equal(left.lag1, right.lag1)
                    && f64_bits_equal(left.min_ratio, right.min_ratio)
                    && f64_bits_equal(left.max_ratio, right.max_ratio)
            })
}

fn verify_semantic_closure(
    config: &Config,
    paths: &CampaignPaths,
    schedule: &[ScheduleRow],
    trials: &[TrialRow],
    analysis: &Analysis,
) -> AppResult<CanonicalOutputEvidence> {
    if config.criterion == EvidenceCriterion::TransportConfirmatory {
        validate_final_contract(config)?;
    }

    let schedule_bytes = fs::read(&paths.schedule)?;
    let replayed_schedule = parse_schedule_csv(&schedule_bytes)?;
    let generated_schedule = generate_schedule(config)?;
    if replayed_schedule != generated_schedule || replayed_schedule != schedule
    {
        return Err(
            "disk schedule differs from the deterministic contract schedule"
                .into(),
        );
    }
    let canonical_schedule = canonical_schedule_csv(&replayed_schedule)?;
    verify_exact_output(&paths.schedule, &canonical_schedule)?;

    let trial_bytes = fs::read(&paths.trials)?;
    let replayed_trials = parse_trial_csv(&trial_bytes)?;
    let canonical_replayed_trials = canonical_trial_csv(&replayed_trials)?;
    let canonical_memory_trials = canonical_trial_csv(trials)?;
    if canonical_replayed_trials != canonical_memory_trials {
        return Err(
            "strictly parsed disk trials differ from in-memory trial rows"
                .into(),
        );
    }
    verify_exact_output(&paths.trials, &canonical_replayed_trials)?;

    let replayed_analysis =
        analyze(config, &replayed_schedule, &replayed_trials)?;
    if !analyses_bit_exact(analysis, &replayed_analysis) {
        return Err(
            "elapsed_ns replay does not reproduce the in-memory analysis"
                .into(),
        );
    }
    let (ratios_bytes, summary_bytes) =
        canonical_analysis_csv(&replayed_analysis)?;
    let (memory_ratios, memory_summary) = canonical_analysis_csv(analysis)?;
    if ratios_bytes != memory_ratios || summary_bytes != memory_summary {
        return Err(
            "elapsed_ns replay does not reproduce canonical analysis bytes"
                .into(),
        );
    }
    verify_exact_output(&paths.ratios, &ratios_bytes)?;
    verify_exact_output(&paths.summary, &summary_bytes)?;
    Ok(CanonicalOutputEvidence {
        schedule_sha256: sha256_bytes(&canonical_schedule),
        trials_sha256: sha256_bytes(&canonical_replayed_trials),
        ratios_sha256: sha256_bytes(&ratios_bytes),
        summary_sha256: sha256_bytes(&summary_bytes),
    })
}

fn write_analysis(paths: &CampaignPaths, analysis: &Analysis) -> AppResult<()> {
    let (ratios, summary) = canonical_analysis_csv(analysis)?;
    write_exact_output(&paths.ratios, &ratios)?;
    write_exact_output(&paths.summary, &summary)?;
    Ok(())
}

fn write_tree_manifest(root: &Path, destination: &Path) -> AppResult<()> {
    fn visit(
        root: &Path,
        current: &Path,
        files: &mut Vec<PathBuf>,
    ) -> AppResult<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                visit(root, &entry.path(), files)?;
            } else if entry.file_type()?.is_file() {
                files.push(entry.path().strip_prefix(root)?.to_owned());
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(root, root, &mut files)?;
    files.sort();
    let mut output = BufWriter::new(File::create(destination)?);
    for relative in files {
        writeln!(
            output,
            "{}  {}",
            sha256_file(&root.join(&relative))?,
            relative.display()
        )?;
    }
    output.flush()?;
    Ok(())
}

fn append_final_provenance(
    evidence: &CampaignEvidence<'_>,
    source_watch: SourceMutationWatch,
    input: (&Path, &InputDigest),
    initial_schedule_hash: &str,
    schedule: &[ScheduleRow],
    trials: &[TrialRow],
    analysis: &Analysis,
) -> AppResult<bool> {
    let CampaignEvidence {
        config,
        paths,
        artifacts,
        sources,
        host,
        driver_source,
        dynstat_source,
    } = evidence;
    let (input, initial_input) = input;
    let canonical_outputs =
        verify_semantic_closure(config, paths, schedule, trials, analysis)?;
    let metadata_post =
        capture_cargo_metadata(config, paths, &host.host_triple, "post")?;
    let metadata_stable = metadata_stable(&sources.metadata, &metadata_post);
    let finished_entries = collect_graph_source_files(config, &metadata_post)?;
    write_source_manifest_entries(
        &finished_entries,
        &paths.source_manifest_finished,
    )?;
    write_tree_manifest(
        &paths.source_snapshot,
        &paths.source_snapshot_manifest_finished,
    )?;
    let live_pre = fs::read(&paths.source_manifest)?;
    let snapshot_pre = fs::read(&paths.source_snapshot_manifest)?;
    let live_post = fs::read(&paths.source_manifest_finished)?;
    let snapshot_post = fs::read(&paths.source_snapshot_manifest_finished)?;
    let four_way_source_stable = live_pre == snapshot_pre
        && live_pre == live_post
        && live_pre == snapshot_post
        && sources.entries == finished_entries;
    let transient_source_mutation = source_watch.finish()?;
    let driver_source_finished_sha256 = sha256_file(&driver_source.path)?;
    let driver_source_stable =
        driver_source_finished_sha256 == driver_source.embedded_sha256;
    let dynstat_source_finished = fs::read(&dynstat_source.path)?;
    let dynstat_source_finished_sha256 = sha256_bytes(&dynstat_source_finished);
    let linked_dynstat_finished = linked_dynstat_source_bytes();
    let dynstat_source_stable = dynstat_source_finished.as_slice()
        == EMBEDDED_DYNSTAT_SOURCE
        && linked_dynstat_finished == EMBEDDED_DYNSTAT_SOURCE
        && dynstat_source_finished_sha256 == dynstat_source.embedded_sha256
        && sha256_bytes(linked_dynstat_finished)
            == dynstat_source.linked_sha256
        && dynstat_source_finished.len() == dynstat_source.bytes;
    let final_input = hash_and_fold_file(input)?;
    let input_stable = final_input.sha256 == initial_input.sha256
        && final_input.bytes == initial_input.bytes
        && final_input.folds == initial_input.folds;
    let artifacts_stable = artifacts_stable(artifacts)?;
    let final_build_environment_stable = config.criterion
        != EvidenceCriterion::TransportConfirmatory
        || validate_final_build_environment(config).is_ok();
    let final_tool_identity_stable =
        validate_final_tool_identity(config).is_ok();
    let final_schedule_hash = sha256_file(&paths.schedule)?;
    let schedule_stable = final_schedule_hash == initial_schedule_hash
        && final_schedule_hash == canonical_outputs.schedule_sha256;
    let log_manifest = config.output.join("epipe_primary.logs.sha256");
    write_tree_manifest(&paths.logs, &log_manifest)?;
    let process_containment_cleanup =
        verify_process_containment(config.kill_grace, config.poll_interval);
    let process_containment_error = process_containment_cleanup
        .as_ref()
        .err()
        .map(ToString::to_string);
    let active_direct_child_residue = active_direct_children()
        .map(|children| children.len())
        .unwrap_or(usize::MAX);
    let adopted_child_residue = adopted_child_census()
        .map(|(children, _)| children.len())
        .unwrap_or(usize::MAX);
    let process_containment_complete = process_containment_cleanup.is_ok()
        && active_direct_child_residue == 0
        && adopted_child_residue == 0
        && !PROCESS_CLEANUP_FAILED.load(AtomicOrdering::SeqCst);
    let integrity = four_way_source_stable
        && !transient_source_mutation
        && metadata_stable
        && driver_source_stable
        && dynstat_source_stable
        && host.toolchain_contract_match
        && input_stable
        && artifacts_stable
        && final_build_environment_stable
        && final_tool_identity_stable
        && schedule_stable
        && process_containment_complete
        && !PROCESS_CLEANUP_FAILED.load(AtomicOrdering::SeqCst);
    let mut output = OpenOptions::new().append(true).open(&paths.provenance)?;
    writeln!(output, "unix_finished={}", unix_timestamp())?;
    writeln!(
        output,
        "analysis_complete={}",
        usize::from(analysis.complete)
    )?;
    writeln!(
        output,
        "confirmatory_criterion_pass={}",
        usize::from(confirmatory_criterion_pass(analysis))
    )?;
    writeln!(
        output,
        "host_intervals_all_contain_one={}",
        usize::from(host_intervals_all_contain_one(analysis))
    )?;
    writeln!(
        output,
        "final_assigned_outcomes_pass={}",
        usize::from(final_assigned_outcomes_pass(analysis))
    )?;
    writeln!(
        output,
        "selected_criterion_satisfied={}",
        usize::from(criterion_satisfied(config.criterion, analysis))
    )?;
    writeln!(output, "analysis_error_count={}", analysis.errors.len())?;
    for (index, error) in analysis.errors.iter().enumerate() {
        writeln!(
            output,
            "analysis_error_{}={}",
            index + 1,
            error.replace('\n', " ")
        )?;
    }
    writeln!(
        output,
        "source_four_way_stable={}",
        usize::from(four_way_source_stable)
    )?;
    writeln!(
        output,
        "transient_source_mutation_detected={}",
        usize::from(transient_source_mutation)
    )?;
    writeln!(
        output,
        "source_manifest_finished_sha256={}",
        sha256_file(&paths.source_manifest_finished)?
    )?;
    writeln!(
        output,
        "source_snapshot_tree_finished_sha256={}",
        sha256_file(&paths.source_snapshot_manifest_finished)?
    )?;
    writeln!(
        output,
        "source_snapshot_stable={}",
        usize::from(four_way_source_stable)
    )?;
    writeln!(
        output,
        "cargo_metadata_pre_post_stable={}",
        usize::from(metadata_stable)
    )?;
    for (label, path) in &metadata_post.files {
        writeln!(output, "cargo_metadata_{label}_post={}", path.display())?;
        writeln!(
            output,
            "cargo_metadata_{label}_post_sha256={}",
            metadata_post.hashes[label]
        )?;
    }
    writeln!(
        output,
        "driver_source_finished_sha256={driver_source_finished_sha256}"
    )?;
    writeln!(
        output,
        "driver_source_stable={}",
        usize::from(driver_source_stable)
    )?;
    writeln!(
        output,
        "dynstat_source_finished_sha256={dynstat_source_finished_sha256}"
    )?;
    writeln!(
        output,
        "dynstat_source_finished_bytes={}",
        dynstat_source_finished.len()
    )?;
    writeln!(
        output,
        "dynstat_source_stable={}",
        usize::from(dynstat_source_stable)
    )?;
    writeln!(
        output,
        "dynstat_source_byte_exact_start_finish={}",
        usize::from(dynstat_source_stable)
    )?;
    writeln!(
        output,
        "toolchain_contract_match_finished={}",
        usize::from(host.toolchain_contract_match)
    )?;
    writeln!(output, "input_sha256_finished={}", final_input.sha256)?;
    writeln!(output, "input_stable={}", usize::from(input_stable))?;
    writeln!(output, "artifacts_stable={}", usize::from(artifacts_stable))?;
    writeln!(
        output,
        "final_build_environment_stable={}",
        usize::from(final_build_environment_stable)
    )?;
    writeln!(
        output,
        "final_tool_identity_stable={}",
        usize::from(final_tool_identity_stable)
    )?;
    writeln!(output, "schedule_sha256_finished={final_schedule_hash}")?;
    writeln!(output, "schedule_stable={}", usize::from(schedule_stable))?;
    writeln!(
        output,
        "process_cleanup_failed={}",
        usize::from(PROCESS_CLEANUP_FAILED.load(AtomicOrdering::SeqCst))
    )?;
    writeln!(
        output,
        "process_containment_complete={}",
        usize::from(process_containment_complete)
    )?;
    if let Some(error) = &process_containment_error {
        writeln!(
            output,
            "process_containment_error={}",
            error.replace('\n', " ")
        )?;
    }
    writeln!(
        output,
        "active_direct_child_residue={active_direct_child_residue}"
    )?;
    writeln!(output, "adopted_child_residue={adopted_child_residue}")?;
    writeln!(
        output,
        "adopted_children_reaped={}",
        ADOPTED_CHILDREN_REAPED.load(AtomicOrdering::SeqCst)
    )?;
    writeln!(output, "output_semantic_self_read=1")?;
    writeln!(output, "raw_to_summary_replay=1")?;
    writeln!(output, "schedule_canonical_self_read=1")?;
    writeln!(output, "trials_canonical_self_read=1")?;
    writeln!(output, "ratios_canonical_self_read=1")?;
    writeln!(output, "summary_canonical_self_read=1")?;
    writeln!(output, "trials_sha256={}", canonical_outputs.trials_sha256)?;
    writeln!(output, "ratios_sha256={}", canonical_outputs.ratios_sha256)?;
    writeln!(
        output,
        "summary_sha256={}",
        canonical_outputs.summary_sha256
    )?;
    writeln!(output, "logs_manifest={}", log_manifest.display())?;
    writeln!(
        output,
        "logs_manifest_sha256={}",
        sha256_file(&log_manifest)?
    )?;
    writeln!(output, "integrity_complete={}", usize::from(integrity))?;
    let evidence_complete = integrity
        && analysis.complete
        && analysis.errors.is_empty()
        && summary_cells_complete(analysis);
    let final_evidence_eligible = evidence_complete
        && config.build_artifacts
        && artifacts.fresh_aot_compile
        && config.criterion == EvidenceCriterion::TransportConfirmatory
        && validate_final_contract(config).is_ok()
        && final_assigned_outcomes_pass(analysis);
    let integrity_evidence_eligible = evidence_complete
        && config.criterion == EvidenceCriterion::IntegrityOnly;
    writeln!(
        output,
        "final_evidence_eligible={}",
        usize::from(final_evidence_eligible)
    )?;
    writeln!(
        output,
        "integrity_evidence_eligible={}",
        usize::from(integrity_evidence_eligible)
    )?;
    output.flush()?;
    drop(output);
    let sealed_outputs =
        verify_semantic_closure(config, paths, schedule, trials, analysis)?;
    if sealed_outputs != canonical_outputs {
        return Err(
            "canonical evidence hashes changed while final provenance was assembled"
                .into(),
        );
    }
    validate_final_provenance_semantics(
        config,
        paths,
        analysis,
        &sealed_outputs,
        integrity,
        artifacts.fresh_aot_compile,
    )?;
    Ok(integrity)
}

fn read_unique_provenance_keys(
    path: &Path,
) -> AppResult<BTreeMap<String, String>> {
    let text = fs::read_to_string(path)?;
    let mut values = BTreeMap::new();
    let mut opaque: Option<String> = None;
    for line in text.lines() {
        if let Some(section) = opaque.as_deref() {
            if line == format!("{section}_end") {
                opaque = None;
            }
            continue;
        }
        if let Some(section) = canonical_provenance_marker(line, "_begin") {
            opaque = Some(section.to_owned());
            continue;
        }
        if canonical_provenance_marker(line, "_end").is_some() {
            return Err(format!(
                "unmatched opaque provenance end in {}",
                path.display()
            )
            .into());
        }
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "non-key top-level provenance line in {}: {line:?}",
                path.display()
            )
            .into());
        };
        if !canonical_provenance_key(key) {
            return Err(format!(
                "noncanonical provenance key {key:?} in {}",
                path.display()
            )
            .into());
        }
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!(
                "duplicate provenance key {key:?} in {}",
                path.display()
            )
            .into());
        }
    }
    if opaque.is_some() {
        return Err(format!(
            "unterminated opaque provenance section in {}",
            path.display()
        )
        .into());
    }
    Ok(values)
}

fn canonical_provenance_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
        })
}

#[cfg(test)]
fn validate_unique_provenance_keys(path: &Path) -> AppResult<()> {
    read_unique_provenance_keys(path).map(|_| ())
}

fn require_provenance_value(
    values: &BTreeMap<String, String>,
    key: &str,
    expected: &str,
) -> AppResult<()> {
    match values.get(key).map(String::as_str) {
        Some(observed) if observed == expected => Ok(()),
        observed => Err(format!(
            "provenance semantic mismatch for {key}: expected={expected:?} observed={observed:?}"
        )
        .into()),
    }
}

fn validate_final_provenance_semantics(
    config: &Config,
    paths: &CampaignPaths,
    analysis: &Analysis,
    outputs: &CanonicalOutputEvidence,
    integrity: bool,
    fresh_aot_compile: bool,
) -> AppResult<()> {
    let values = read_unique_provenance_keys(&paths.provenance)?;
    let expected_pairs = [
        ("criterion", config.criterion.as_str().to_owned()),
        ("timing_authority", "dynstat".to_owned()),
        ("timing_schema", DYNSTAT_TRIAL_SCHEMA.to_owned()),
        ("timing_clock", DYNSTAT_CLOCK_ID.to_owned()),
        ("timing_boundary", TRIAL_TIMING_BOUNDARY.to_owned()),
        ("timing_unit", TRIAL_TIMING_UNIT.to_owned()),
        ("timing_seconds", TRIAL_TIMING_SECONDS.to_owned()),
        ("timing_oracle", TRIAL_TIMING_ORACLE.to_owned()),
        (
            "timing_failure_policy",
            TRIAL_TIMING_FAILURE_POLICY.to_owned(),
        ),
        (
            "timing_source_binding",
            "primary-linked-embedded-byte-exact-start-finish".to_owned(),
        ),
        (
            "source_watch_scope",
            "all-ancestors-through-repository-root".to_owned(),
        ),
        (
            "source_identity_scope",
            "files-plus-all-ancestors-through-repository-root".to_owned(),
        ),
        (
            "tcp_listener_preparation",
            "parent-bound-inherited-fd-before-timing".to_owned(),
        ),
        (
            "tcp_readiness",
            "kernel-listening-before-timing-no-polling".to_owned(),
        ),
        (
            "evidence_replay",
            "strict-canonical-raw-to-elapsed-ns-analysis".to_owned(),
        ),
        (
            "provenance_self_read",
            "strict-top-level-semantic-schema".to_owned(),
        ),
        (
            "eligibility_sealing",
            "semantic-replay-and-hash-recheck".to_owned(),
        ),
        (
            PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY,
            PRIMARY_DELEGATED_PROVENANCE_SCHEMA.to_owned(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[0],
            config.arm_timeout.as_millis().to_string(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[1],
            config.peer_timeout_ms.to_string(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[2],
            config.poll_interval.as_millis().to_string(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[3],
            config.kill_grace.as_millis().to_string(),
        ),
        ("output_semantic_self_read", "1".to_owned()),
        ("raw_to_summary_replay", "1".to_owned()),
        ("schedule_canonical_self_read", "1".to_owned()),
        ("trials_canonical_self_read", "1".to_owned()),
        ("ratios_canonical_self_read", "1".to_owned()),
        ("summary_canonical_self_read", "1".to_owned()),
        ("schedule_sha256", outputs.schedule_sha256.clone()),
        ("schedule_sha256_finished", outputs.schedule_sha256.clone()),
        ("trials_sha256", outputs.trials_sha256.clone()),
        ("ratios_sha256", outputs.ratios_sha256.clone()),
        ("summary_sha256", outputs.summary_sha256.clone()),
        (
            "analysis_complete",
            usize::from(analysis.complete).to_string(),
        ),
        (
            "confirmatory_criterion_pass",
            usize::from(confirmatory_criterion_pass(analysis)).to_string(),
        ),
        (
            "host_intervals_all_contain_one",
            usize::from(host_intervals_all_contain_one(analysis)).to_string(),
        ),
        (
            "final_assigned_outcomes_pass",
            usize::from(final_assigned_outcomes_pass(analysis)).to_string(),
        ),
        (
            "selected_criterion_satisfied",
            usize::from(criterion_satisfied(config.criterion, analysis))
                .to_string(),
        ),
        ("analysis_error_count", analysis.errors.len().to_string()),
        ("integrity_complete", usize::from(integrity).to_string()),
    ];
    for (key, expected) in expected_pairs {
        require_provenance_value(&values, key, &expected)?;
    }
    for (index, error) in analysis.errors.iter().enumerate() {
        require_provenance_value(
            &values,
            &format!("analysis_error_{}", index + 1),
            &error.replace('\n', " "),
        )?;
    }
    if values
        .keys()
        .filter(|key| {
            key.starts_with("analysis_error_")
                && key.as_str() != "analysis_error_count"
        })
        .count()
        != analysis.errors.len()
    {
        return Err(
            "provenance analysis error rows are not cardinality exact".into()
        );
    }

    let evidence_complete = integrity
        && analysis.complete
        && analysis.errors.is_empty()
        && summary_cells_complete(analysis);
    let final_evidence_eligible = evidence_complete
        && config.build_artifacts
        && fresh_aot_compile
        && config.criterion == EvidenceCriterion::TransportConfirmatory
        && validate_final_contract(config).is_ok()
        && final_assigned_outcomes_pass(analysis);
    let integrity_evidence_eligible = evidence_complete
        && config.criterion == EvidenceCriterion::IntegrityOnly;
    require_provenance_value(
        &values,
        "final_evidence_eligible",
        &usize::from(final_evidence_eligible).to_string(),
    )?;
    require_provenance_value(
        &values,
        "integrity_evidence_eligible",
        &usize::from(integrity_evidence_eligible).to_string(),
    )?;

    if integrity {
        for (key, expected) in [
            ("source_four_way_stable", "1"),
            ("transient_source_mutation_detected", "0"),
            ("source_snapshot_stable", "1"),
            ("cargo_metadata_pre_post_stable", "1"),
            ("driver_source_stable", "1"),
            ("dynstat_source_stable", "1"),
            ("dynstat_source_byte_exact_start_finish", "1"),
            ("toolchain_contract_match_finished", "1"),
            ("input_stable", "1"),
            ("artifacts_stable", "1"),
            ("final_build_environment_stable", "1"),
            ("final_tool_identity_stable", "1"),
            ("schedule_stable", "1"),
            ("process_cleanup_failed", "0"),
            ("process_containment_complete", "1"),
            ("active_direct_child_residue", "0"),
            ("adopted_child_residue", "0"),
        ] {
            require_provenance_value(&values, key, expected)?;
        }
    }
    Ok(())
}

fn canonical_provenance_marker<'a>(
    line: &'a str,
    suffix: &str,
) -> Option<&'a str> {
    let section = line.strip_suffix(suffix)?;
    (!section.is_empty()
        && section.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
        }))
    .then_some(section)
}

fn write_eligibility_sentinel(
    paths: &CampaignPaths,
    schedule: &[ScheduleRow],
    trials: &[TrialRow],
    analysis: &Analysis,
    integrity: bool,
    config: &Config,
    fresh_aot_compile: bool,
) -> AppResult<()> {
    let complete_summaries = summary_cells_complete(analysis);
    if !integrity
        || !analysis.complete
        || !analysis.errors.is_empty()
        || !complete_summaries
        || !criterion_satisfied(config.criterion, analysis)
    {
        return Err(
            "cannot mark incomplete analysis or integrity evidence eligible"
                .into(),
        );
    }
    let (path, header, scope) = match config.criterion {
        EvidenceCriterion::TransportConfirmatory => {
            if !config.build_artifacts {
                return Err(
                    "final eligibility requires freshly built artifacts".into(),
                );
            }
            if !fresh_aot_compile {
                return Err(
                    "final eligibility requires fresh AOT compilation from the frozen WebAssembly artifact"
                        .into(),
                );
            }
            validate_final_contract(config)?;
            if !final_assigned_outcomes_pass(analysis) {
                return Err(
                    "final eligibility requires every assigned pipe/TCP confirmatory outcome"
                        .into(),
                );
            }
            (
                &paths.eligible,
                "EPIPE_PRIMARY_ELIGIBLE_V3",
                "fresh-build-transport-confirmatory",
            )
        }
        EvidenceCriterion::IntegrityOnly => (
            &paths.integrity_eligible,
            "EPIPE_PRIMARY_INTEGRITY_ELIGIBLE_V1",
            "nested-integrity-only",
        ),
    };
    // Rebuild every reported statistic from the strict disk raw rows at the
    // last possible point before eligibility.  The provenance must describe
    // that exact replay, not merely hash whichever bytes happen to be present.
    let canonical_outputs =
        verify_semantic_closure(config, paths, schedule, trials, analysis)?;
    validate_final_provenance_semantics(
        config,
        paths,
        analysis,
        &canonical_outputs,
        integrity,
        fresh_aot_compile,
    )?;
    let dynstat_source = verify_dynstat_source_binding(config)?;
    let sealed_outputs =
        verify_semantic_closure(config, paths, schedule, trials, analysis)?;
    if sealed_outputs != canonical_outputs {
        return Err(
            "canonical evidence hashes changed before eligibility sealing"
                .into(),
        );
    }
    validate_final_provenance_semantics(
        config,
        paths,
        analysis,
        &sealed_outputs,
        integrity,
        fresh_aot_compile,
    )?;
    let mut sentinel =
        OpenOptions::new().create_new(true).write(true).open(path)?;
    writeln!(sentinel, "{header}")?;
    writeln!(sentinel, "evidence_scope={scope}")?;
    writeln!(sentinel, "criterion={}", config.criterion.as_str())?;
    writeln!(sentinel, "timing_authority=dynstat")?;
    writeln!(sentinel, "timing_schema={DYNSTAT_TRIAL_SCHEMA}")?;
    writeln!(sentinel, "timing_clock={DYNSTAT_CLOCK_ID}")?;
    writeln!(sentinel, "timing_boundary={TRIAL_TIMING_BOUNDARY}")?;
    writeln!(sentinel, "elapsed_ns_authority=1")?;
    writeln!(sentinel, "seconds_derived=1")?;
    writeln!(sentinel, "oracle_outside_timing=1")?;
    writeln!(sentinel, "output_semantic_self_read=1")?;
    writeln!(sentinel, "raw_to_summary_replay=1")?;
    writeln!(
        sentinel,
        "evidence_replay=strict-canonical-raw-to-elapsed-ns-analysis"
    )?;
    writeln!(
        sentinel,
        "provenance_self_read=strict-top-level-semantic-schema"
    )?;
    writeln!(
        sentinel,
        "eligibility_sealing=semantic-replay-and-hash-recheck"
    )?;
    writeln!(
        sentinel,
        "dynstat_source_embedded_sha256={}",
        dynstat_source.embedded_sha256
    )?;
    writeln!(sentinel, "dynstat_source_byte_exact_start_finish=1")?;
    writeln!(
        sentinel,
        "timing_source_binding=primary-linked-embedded-byte-exact-start-finish"
    )?;
    writeln!(
        sentinel,
        "tcp_listener_preparation=parent-bound-inherited-fd-before-timing"
    )?;
    writeln!(
        sentinel,
        "tcp_readiness=kernel-listening-before-timing-no-polling"
    )?;
    writeln!(
        sentinel,
        "artifact_mode={}",
        if config.build_artifacts {
            "build"
        } else {
            "accept"
        }
    )?;
    if config.criterion == EvidenceCriterion::TransportConfirmatory {
        let (contract_path, contract_sha256) = final_contract_evidence(config)?;
        writeln!(sentinel, "contract={}", contract_path.display())?;
        writeln!(sentinel, "contract_sha256={contract_sha256}")?;
        writeln!(sentinel, "contract_configuration_match=1")?;
        writeln!(sentinel, "fresh_aot_compile=1")?;
        writeln!(
            sentinel,
            "contract_seed_pair_index={}",
            final_seed_pair_index(config)?
        )?;
        writeln!(sentinel, "assigned_contrasts=pipe,tcp")?;
        writeln!(sentinel, "host_contrast=descriptive")?;
        writeln!(
            sentinel,
            "host_intervals_all_contain_one={}",
            usize::from(host_intervals_all_contain_one(analysis))
        )?;
        writeln!(
            sentinel,
            "final_assigned_outcomes_pass={}",
            usize::from(final_assigned_outcomes_pass(analysis))
        )?;
    }
    writeln!(
        sentinel,
        "confirmatory_criterion_pass={}",
        usize::from(confirmatory_criterion_pass(analysis))
    )?;
    writeln!(
        sentinel,
        "schedule_sha256={}",
        canonical_outputs.schedule_sha256
    )?;
    writeln!(
        sentinel,
        "summary_sha256={}",
        canonical_outputs.summary_sha256
    )?;
    writeln!(
        sentinel,
        "ratios_sha256={}",
        canonical_outputs.ratios_sha256
    )?;
    writeln!(
        sentinel,
        "trials_sha256={}",
        canonical_outputs.trials_sha256
    )?;
    writeln!(
        sentinel,
        "provenance_sha256={}",
        sha256_file(&paths.provenance)?
    )?;
    sentinel.sync_all()?;
    Ok(())
}

fn prepare_output(
    config: &Config,
    paths: &CampaignPaths,
) -> AppResult<RunLock> {
    let lock = RunLock::acquire(&config.output)?;
    if config.output.exists() && fs::read_dir(&config.output)?.next().is_some()
    {
        return Err(format!(
            "refusing nonempty output directory {}",
            config.output.display()
        )
        .into());
    }
    fs::create_dir_all(&config.output)?;
    fs::create_dir_all(&config.work_dir)?;
    fs::create_dir_all(&paths.logs)?;
    Ok(lock)
}

fn prepare_input(config: &Config) -> AppResult<(PathBuf, InputDigest)> {
    let path = config
        .input
        .clone()
        .unwrap_or_else(|| config.output.join("epipe_primary_payload.bin"));
    if path.exists() {
        if !path.is_file() {
            return Err(format!(
                "input is not a regular file: {}",
                path.display()
            )
            .into());
        }
        let size = fs::metadata(&path)?.len();
        if size != config.stream_bytes {
            return Err(format!(
                "input size {size} differs from --stream-bytes {}",
                config.stream_bytes
            )
            .into());
        }
    } else {
        generate_input(&path, config.stream_bytes, config.input_seed)?;
    }
    let digest = hash_and_fold_file(&path)?;
    if digest.bytes != config.stream_bytes {
        return Err("input changed during initial hash/warm pass".into());
    }
    Ok((path, digest))
}

fn derive_run_tag(config: &Config, input: &InputDigest, label: &str) -> u64 {
    let material = format!(
        "epipe-primary-v1\nseed={}\ninput={}\nlabel={label}\n",
        config.seed, input.sha256
    );
    let digest = sha256_bytes(material.as_bytes());
    let tag = u64::from_str_radix(&digest[..16], 16)
        .expect("SHA-256 hex prefix is a u64");
    if tag == 0 {
        1
    } else {
        tag
    }
}

fn run_campaign(config: Config) -> AppResult<bool> {
    // This must precede lock/output creation: a stale executable must leave no
    // campaign directory that could be mistaken for an attempted run.
    PROCESS_CLEANUP_FAILED.store(false, AtomicOrdering::SeqCst);
    ADOPTED_CHILDREN_REAPED.store(0, AtomicOrdering::SeqCst);
    let driver_source = verify_driver_source_binding(&config)?;
    let dynstat_source = verify_dynstat_source_binding(&config)?;
    configure_campaign_process_supervision()?;
    validate_host_cpu_set(&config.cpu_ids)?;
    validate_host_cpu_set(&config.producer_cpu_ids)?;
    validate_host_cpu_set(&config.consumer_cpu_ids)?;
    let paths = CampaignPaths::new(&config.output);
    let _lock = prepare_output(&config, &paths)?;
    let host = capture_host_evidence(&config, &paths)?;
    let metadata =
        capture_cargo_metadata(&config, &paths, &host.host_triple, "pre")?;
    let entries = collect_graph_source_files(&config, &metadata)?;
    let source_watch = SourceMutationWatch::start(&config, &entries)?;
    let watch_directories = source_watch.directory_count();
    let watch_mode = source_watch.mode();
    let watch_fallback_reason =
        source_watch.fallback_reason().map(str::to_owned);
    write_cargo_graph_evidence(&config, &paths, &metadata, &entries)?;
    let sources = SourceEvidence {
        entries,
        metadata,
        watch_directories,
        watch_mode,
        watch_fallback_reason,
    };
    write_source_manifest_entries(&sources.entries, &paths.source_manifest)?;
    write_source_snapshot_entries(
        &sources.entries,
        &paths.source_snapshot,
        &paths.source_snapshot_manifest,
    )?;
    if fs::read(&paths.source_manifest)?
        != fs::read(&paths.source_snapshot_manifest)?
    {
        return Err("live-pre and snapshot-pre source manifests differ".into());
    }
    write_source_patch(&config, &paths)?;
    let schedule = generate_schedule(&config)?;
    write_schedule(&paths.schedule, &schedule)?;
    let initial_schedule_hash = sha256_file(&paths.schedule)?;
    let artifacts =
        build_and_freeze(&config, &paths, &sources.entries, &host.host_triple)?;
    let evidence = CampaignEvidence {
        config: &config,
        paths: &paths,
        artifacts: &artifacts,
        sources: &sources,
        host: &host,
        driver_source: &driver_source,
        dynstat_source: &dynstat_source,
    };
    let (input, input_digest) = prepare_input(&config)?;
    write_initial_provenance(&evidence, &input, &input_digest)?;

    let mut raw = BufWriter::new(File::create(&paths.trials)?);
    write_trial_header(&mut raw)?;
    raw.flush()?;
    let mut trials = Vec::new();
    trials
        .try_reserve_exact(schedule.len() * ARMS.len())
        .map_err(|_| "cannot reserve raw trial rows")?;
    println!(
        "ePipe primary: blocks={} repetitions={} warmups={} stream={} bytes criterion={}",
        config.blocks,
        config.repetitions,
        config.warmups,
        config.stream_bytes,
        config.criterion.as_str()
    );
    let mut run_tags = BTreeSet::new();
    for row in &schedule {
        for position in 0..ARMS.len() {
            check_termination()?;
            let arm = scheduled_arm(row, position);
            let label = format!(
                "b{}.o{}.t{}.w{}.{}.p{}.{}",
                row.block,
                row.outer_trial,
                row.trial,
                usize::from(row.warmup),
                row.fold,
                position + 1,
                arm
            );
            let prefix = paths.logs.join(&label);
            let run_tag = derive_run_tag(&config, &input_digest, &label);
            if !run_tags.insert(run_tag) {
                return Err(format!(
                    "derived run-tag collision for label {label}: {run_tag}"
                )
                .into());
            }
            println!(
                "[{}] start block={} trial={} warmup={} fold={} position={} arm={}",
                unix_timestamp(),
                row.block,
                row.trial,
                row.warmup,
                row.fold,
                position + 1,
                arm
            );
            let expected_fold = input_digest.folds[&row.fold];
            let outcome = execute_arm(
                &config,
                &artifacts,
                ArmInvocation {
                    input: &input,
                    fold: row.fold,
                    arm,
                    prefix: &prefix,
                    run_tag,
                    expected_fold,
                },
            );
            let trial = TrialRow {
                block: row.block,
                outer_trial: row.outer_trial,
                trial: row.trial,
                warmup: row.warmup,
                fold: row.fold,
                rotation: row.rotation,
                position: position + 1,
                arm,
                run_tag: outcome.observed_run_tag,
                timing: outcome.timing,
                timing_status: outcome.timing_status,
                bytes: outcome.observed_bytes,
                status: outcome.status,
                rc: outcome.rc,
                signal: outcome.signal,
                oracle: outcome.oracle,
                expected_fold,
                buffer_requested: outcome.buffer.requested,
                buffer_effective: outcome.buffer.effective,
                log: outcome.log,
            };
            write_trial(&mut raw, &trial)?;
            raw.flush()?;
            println!(
                "[{}] done block={} fold={} arm={} status={} seconds_derived={:.6}",
                unix_timestamp(),
                row.block,
                row.fold,
                arm,
                trial.status,
                trial
                    .timing
                    .map(|timing| seconds_from_ns(timing.elapsed_ns))
                    .unwrap_or(f64::NAN)
            );
            trials.push(trial);
        }
        if row.fold == Fold::Crc32c
            && row.outer_trial == config.warmups + config.repetitions
        {
            println!("block {}/{} complete", row.block, config.blocks);
        }
    }
    drop(raw);
    let analysis = analyze(&config, &schedule, &trials)?;
    write_analysis(&paths, &analysis)?;
    let _initial_semantic_closure = verify_semantic_closure(
        &config, &paths, &schedule, &trials, &analysis,
    )?;
    for summary in &analysis.summaries {
        println!(
            "guest/{} [{}]: {:.4} [{:.4}, {:.4}], n={}, Holm p={:.6}",
            summary.control,
            summary.fold,
            summary.mean_ratio,
            summary.lower,
            summary.upper,
            summary.blocks,
            summary.holm_p
        );
    }
    for error in &analysis.errors {
        eprintln!("INCOMPLETE: {error}");
    }
    let integrity = append_final_provenance(
        &evidence,
        source_watch,
        (&input, &input_digest),
        &initial_schedule_hash,
        &schedule,
        &trials,
        &analysis,
    )?;
    if !integrity {
        eprintln!(
            "INCOMPLETE: source, input, artifact, or schedule integrity changed"
        );
    }
    let confirmatory_pass = confirmatory_criterion_pass(&analysis);
    let selected_criterion = criterion_satisfied(config.criterion, &analysis);
    if !selected_criterion {
        eprintln!(
            "INCOMPLETE: criterion={} is not satisfied (confirmatory_criterion_pass={})",
            config.criterion.as_str(),
            usize::from(confirmatory_pass)
        );
    }
    let assigned_outcomes = config.criterion
        == EvidenceCriterion::IntegrityOnly
        || final_assigned_outcomes_pass(&analysis);
    if !assigned_outcomes {
        eprintln!(
            "INCOMPLETE: one or more source-frozen pipe/TCP assigned outcomes is not satisfied"
        );
    }
    let evidence_eligible = analysis.complete
        && analysis.errors.is_empty()
        && summary_cells_complete(&analysis)
        && integrity
        && selected_criterion
        && assigned_outcomes;
    if evidence_eligible {
        write_eligibility_sentinel(
            &paths,
            &schedule,
            &trials,
            &analysis,
            integrity,
            &config,
            artifacts.fresh_aot_compile,
        )?;
    }
    Ok(evidence_eligible)
}

fn real_main() -> AppResult<bool> {
    Config::parse(wasm_direct_example_base::arguments_os())
        .and_then(run_campaign)
}

fn main() {
    if wasm_direct_example_base::arguments_os()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        print_help();
        return;
    }
    match real_main() {
        Ok(true) => {}
        Ok(false) => ::std::process::exit(1),
        Err(error) => {
            eprintln!("epipe-primary-campaign: {error}");
            ::std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    static PROCESS_OWNING_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_process_owning_test() -> ::std::sync::MutexGuard<'static, ()> {
        PROCESS_OWNING_TEST_LOCK
            .lock()
            .unwrap_or_else(::std::sync::PoisonError::into_inner)
    }

    fn temporary_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = wasm_direct_example_base::temporary_root().join(format!(
            "epipe-primary-{label}-{}-{nonce}",
            ::std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn thaw_directories(path: &Path) {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    thaw_directories(&entry.path());
                }
            }
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn test_config() -> Config {
        Config {
            repo: PathBuf::from("/tmp/repo"),
            output: PathBuf::from("/tmp/output"),
            work_dir: PathBuf::from("/tmp/work"),
            target_dir: PathBuf::from("/tmp/target"),
            input: None,
            input_seed: 7,
            stream_bytes: 1 << 20,
            region_request: 16 << 20,
            region_bytes: 16 << 20,
            chunk_bytes: 65_536,
            credits: 16,
            ring_capacity: 16,
            pool_min_chunks: 16,
            window_slots: 16,
            blocks: 3,
            repetitions: 10,
            warmups: 2,
            seed: 2320,
            max_sign_flips: 1 << 20,
            max_source_watch_directories: 4096,
            criterion: EvidenceCriterion::IntegrityOnly,
            cpus: "0,1".to_owned(),
            cpu_ids: vec![0, 1],
            placement: "adjacent".to_owned(),
            producer_cpu_ids: vec![0],
            consumer_cpu_ids: vec![1],
            channel_credits: true,
            arm_timeout: Duration::from_secs(30),
            peer_timeout_ms: 1_000,
            poll_interval: Duration::from_millis(1),
            kill_grace: Duration::from_millis(10),
            build_timeout: Duration::from_secs(60),
            capability: 23,
            profile: "production".to_owned(),
            cargo: PathBuf::from("cargo"),
            rustc: PathBuf::from("rustc"),
            runner: PathBuf::from("runner"),
            foldpipe: PathBuf::from("foldpipe"),
            foldwindow: PathBuf::from("foldwindow"),
            wasm: PathBuf::from("guest.wasm"),
            aot: None,
            build_artifacts: false,
            git: PathBuf::from("git"),
            tcp_bind: Ipv4Addr::LOCALHOST,
            source_paths: Vec::new(),
            final_tools: None,
        }
    }

    fn apply_embedded_final_contract(config: &mut Config) {
        let values = parse_contract(EMBEDDED_FINAL_CONTRACT).unwrap();
        let u64_value = |key: &str| values[key].parse::<u64>().unwrap();
        let usize_value = |key: &str| values[key].parse::<usize>().unwrap();
        config.stream_bytes = u64_value("stream_bytes");
        config.region_request = u64_value("region_bytes");
        config.region_bytes = u64_value("region_bytes");
        config.chunk_bytes = u64_value("chunk_bytes");
        config.credits = u64_value("credits");
        config.ring_capacity = u64_value("ring_capacity");
        config.pool_min_chunks = u64_value("pool_min_chunks");
        config.window_slots = u64_value("window_slots");
        config.blocks = usize_value("blocks");
        config.repetitions = usize_value("repetitions");
        config.warmups = usize_value("warmups");
        config.max_sign_flips = usize_value("max_sign_flips");
        config.seed = contract_u64_list(&values, "schedule_seeds").unwrap()[0];
        config.input_seed =
            contract_u64_list(&values, "input_seeds").unwrap()[0];
        let placement = values["placements"]
            .split(',')
            .next()
            .expect("contract declares at least one placement")
            .to_owned();
        let row = values[&format!("placement_{placement}")].clone();
        let mut base = None;
        let mut producer = None;
        let mut consumer = None;
        for part in row.split(';') {
            let (key, value) =
                part.split_once(':').expect("placement row part has ':'");
            match key {
                "base" => base = Some(value.to_owned()),
                "producer" => producer = Some(value.to_owned()),
                "consumer" => consumer = Some(value.to_owned()),
                other => panic!("unknown placement row key {other:?}"),
            }
        }
        config.placement = placement;
        config.cpus = base.expect("placement row lacks base");
        config.cpu_ids = parse_cpu_set(&config.cpus).unwrap();
        config.producer_cpu_ids =
            parse_cpu_set(&producer.expect("placement row lacks producer"))
                .unwrap();
        config.consumer_cpu_ids =
            parse_cpu_set(&consumer.expect("placement row lacks consumer"))
                .unwrap();
        config.profile = values["profile"].clone();
        config.tcp_bind = values["tcp_bind"].parse().unwrap();
        config.criterion =
            EvidenceCriterion::parse(&values["criterion"]).unwrap();
        config.capability = u64_value("capability");
        config.arm_timeout = Duration::from_millis(u64_value("arm_timeout_ms"));
        config.peer_timeout_ms = u64_value("peer_timeout_ms");
        config.poll_interval = Duration::from_millis(u64_value("poll_ms"));
        config.kill_grace = Duration::from_millis(u64_value("kill_grace_ms"));
        config.build_timeout =
            Duration::from_millis(u64_value("build_timeout_ms"));
        config.build_artifacts = true;
        config.repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .unwrap()
            .to_path_buf();
        config.source_paths = vec![PathBuf::from(DYNSTAT_SOURCE_RELATIVE)];
        config.cargo = PathBuf::from(&values["cargo_command"]);
        config.rustc = PathBuf::from(&values["rustc_command"]);
        config.git = PathBuf::from(&values["git_command"]);
        config.final_tools =
            Some(FinalToolIdentities::capture(config).unwrap());
    }

    #[test]
    fn placement_validation_matches_only_the_declared_assignment() {
        let mut config = test_config();
        config.placement = "adjacent".to_owned();
        config.cpus = "10,11".to_owned();
        config.cpu_ids = vec![10, 11];
        config.producer_cpu_ids = vec![10];
        config.consumer_cpu_ids = vec![11];
        let rows: BTreeMap<String, String> = [
            (
                "placement_adjacent".to_owned(),
                "base:10,11;producer:10;consumer:11".to_owned(),
            ),
            (
                "placement_fabric".to_owned(),
                "base:10,22;producer:10;consumer:22".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        validate_final_placement(&config, "adjacent,fabric", &rows).unwrap();
        config.placement = "fabric".to_owned();
        assert!(validate_final_placement(&config, "adjacent,fabric", &rows)
            .is_err());
        config.cpus = "10,22".to_owned();
        config.cpu_ids = vec![10, 22];
        config.consumer_cpu_ids = vec![22];
        validate_final_placement(&config, "adjacent,fabric", &rows).unwrap();
        config.placement = "remote".to_owned();
        assert!(validate_final_placement(&config, "adjacent,fabric", &rows)
            .is_err());
        config.placement = "fabric".to_owned();
        config.consumer_cpu_ids = vec![23];
        assert!(validate_final_placement(&config, "adjacent,fabric", &rows)
            .is_err());
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn provenance_schema_rejects_duplicate_keys_and_preserves_opaque_text() {
        let root = temporary_root("provenance-schema");
        let path = root.join("provenance.txt");
        fs::write(
            &path,
            concat!(
                "alpha=1\n",
                "raw_begin\n",
                "alpha=opaque-duplicate\n",
                "nested_begin\n",
                "raw_end\n",
                "beta=2\n",
            ),
        )
        .unwrap();
        assert!(validate_unique_provenance_keys(&path).is_ok());
        fs::write(&path, "alpha=1\nbeta=2\nalpha=3\n").unwrap();
        assert!(validate_unique_provenance_keys(&path).is_err());
        fs::write(&path, "orphan_end\n").unwrap();
        assert!(validate_unique_provenance_keys(&path).is_err());
        fs::write(&path, "rustc_vV_sha256=bad\n").unwrap();
        assert!(validate_unique_provenance_keys(&path).is_err());
        let version = root.join("version.txt");
        fs::write(&version, "version\n").unwrap();
        assert!(write_provenance_file_sha256(
            &mut Vec::new(),
            "rustc_vV_sha256",
            &version,
        )
        .is_err());
        let mut output = BufWriter::new(File::create(&path).unwrap());
        write_provenance_file_sha256(
            &mut output,
            RUSTC_VERSION_PROVENANCE_KEY,
            &version,
        )
        .unwrap();
        write_provenance_file_sha256(
            &mut output,
            CARGO_VERSION_PROVENANCE_KEY,
            &version,
        )
        .unwrap();
        output.flush().unwrap();
        drop(output);
        let values = read_unique_provenance_keys(&path).unwrap();
        assert_eq!(values.len(), 2);
        assert!(values.contains_key(RUSTC_VERSION_PROVENANCE_KEY));
        assert!(values.contains_key(CARGO_VERSION_PROVENANCE_KEY));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_tool_detects_path_replacement_and_retains_open_inode() {
        let root = temporary_root("pinned-tool-replacement");
        let tool_path = root.join("tool");
        fs::copy("/usr/bin/true", &tool_path).unwrap();
        fs::set_permissions(&tool_path, fs::Permissions::from_mode(0o755))
            .unwrap();
        let expected = sha256_file(&tool_path).unwrap();
        let tool = PinnedTool::capture("test-tool", &tool_path).unwrap();
        assert_eq!(tool.expected_sha256, expected);
        assert!(Command::new(&tool.executable_path)
            .status()
            .unwrap()
            .success());
        fs::rename(&tool_path, root.join("tool.original")).unwrap();
        fs::copy("/usr/bin/false", &tool_path).unwrap();
        fs::set_permissions(&tool_path, fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(tool.validate().is_err());
        assert!(Command::new(&tool.executable_path)
            .status()
            .unwrap()
            .success());
        drop(tool);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn final_tool_programs_are_absolute_contract_pinned_backends() {
        let mut config = test_config();
        apply_embedded_final_contract(&mut config);
        let tools = config.final_tools.as_ref().unwrap();
        assert!(config.cargo.is_absolute());
        assert!(config.rustc.is_absolute());
        assert!(config.git.is_absolute());
        for program in [
            config.cargo_program(),
            config.rustc_program(),
            config.git_program(),
        ] {
            assert!(program
                .starts_with(format!("/proc/{}/fd", ::std::process::id())));
        }
        tools.validate().unwrap();
        let output = Command::new(config.rustc_program())
            .args(["--print", "sysroot"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            tools.sysroot.to_string_lossy()
        );
        let output = Command::new(config.cargo_program())
            .current_dir(&config.repo)
            .env("RUSTC", config.rustc_program())
            .args([
                "metadata",
                "--locked",
                "--offline",
                "--no-deps",
                "--format-version",
                "1",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "pinned Cargo failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn byte_parser_checks_overflow_and_suffixes() {
        assert_eq!(parse_bytes("64K", "x").unwrap(), 65_536);
        assert_eq!(parse_bytes("16MiB", "x").unwrap(), 16 << 20);
        assert!(parse_bytes("18446744073709551615T", "x").is_err());
        assert!(parse_bytes("01", "x").is_err());
    }

    #[test]
    fn cargo_standard_profile_directories_are_resolved() {
        assert_eq!(cargo_profile_directory("dev"), "debug");
        assert_eq!(cargo_profile_directory("test"), "debug");
        assert_eq!(cargo_profile_directory("release"), "release");
        assert_eq!(cargo_profile_directory("bench"), "release");
        assert_eq!(cargo_profile_directory("production"), "production");
    }

    #[test]
    fn toolchain_version_fields_are_exact_and_contract_bound() {
        let sample =
            b"tool 1.0\nrelease: nightly\ncommit-hash: abc123\nhost: x86_64\n";
        assert_eq!(
            version_field(sample, "tool", "release").unwrap(),
            "nightly"
        );
        assert!(
            version_field(b"release: a\nrelease: b\n", "tool", "release")
                .is_err()
        );
        assert!(toolchain_contract_differences(
            "x86_64-unknown-linux-gnu",
            "1.98.0-nightly",
            "bd08c9e71874a81670fe3938dbf85148e42c2b96",
            "1.98.0-nightly",
            "a595d0da21f228b7fdae64d3d5c0e527ea66bb59",
        )
        .unwrap()
        .is_empty());
        assert!(!toolchain_contract_differences(
            "x86_64-unknown-linux-gnu",
            "0.0.0",
            "bd08c9e71874a81670fe3938dbf85148e42c2b96",
            "1.98.0-nightly",
            "a595d0da21f228b7fdae64d3d5c0e527ea66bb59",
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn final_build_environment_rejects_codegen_overrides_only() {
        for key in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_PROFILE_PRODUCTION_OPT_LEVEL",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "RUSTC_WORKSPACE_WRAPPER",
            "TARGET_CFLAGS",
            "CFLAGS_x86_64_unknown_linux_gnu",
            "CC_x86_64-unknown-linux-gnu",
            "HOST_CC",
            "TARGET_AR",
            "CRATE_CC_NO_DEFAULTS",
        ] {
            assert!(is_final_build_override(key), "{key}");
        }
        for key in [
            "PATH",
            "RUST_LOG",
            "RUST_MIN_STACK",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "CARGO_HOME",
        ] {
            assert!(!is_final_build_override(key), "{key}");
        }
    }

    #[test]
    fn final_build_environment_brackets_external_cargo_configuration() {
        let root = temporary_root("external-cargo-config");
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        let cargo_directory = root.join(".cargo");
        let cargo_config = cargo_directory.join("config.toml");
        let mut config = test_config();
        config.repo = repo;
        config.criterion = EvidenceCriterion::TransportConfirmatory;
        assert!(validate_final_build_environment(&config).is_ok());
        let result: AppResult<()> =
            with_final_build_environment_bracket(&config, || {
                fs::create_dir(&cargo_directory)?;
                fs::write(&cargo_config, b"[build]\nrustflags=[]\n")?;
                Ok(())
            });
        assert!(result.is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cpu_parser_accepts_arbitrary_distinct_bounded_sets() {
        assert_eq!(parse_cpu_set("1-4").unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(parse_cpu_set("7").unwrap(), vec![7]);
        assert!(parse_cpu_set("1,1").is_err());
        assert!(parse_cpu_set("0-18446744073709551615").is_err());
        assert!(parse_cpu_set(&format!("0,{}", ::libc::CPU_SETSIZE)).is_err());
        assert_eq!(parse_cpu_set("0,1,2").unwrap(), vec![0, 1, 2]);
        assert!(parse_cpu_set("").is_err());
    }

    #[test]
    fn config_rejects_unmatched_and_impossible_geometry() {
        let mut config = test_config();
        assert!(config.validate().is_ok());
        config.chunk_bytes = 65_535;
        assert!(config.validate().is_err());
        config = test_config();
        config.window_slots = 15;
        assert!(config.validate().is_err());
        config = test_config();
        config.credits = 1_000_000;
        config.ring_capacity = config.credits;
        config.pool_min_chunks = config.credits;
        config.window_slots = config.credits;
        assert!(config.validate().is_err());
        config = test_config();
        config.region_request -= 1;
        assert!(config.validate().is_err());
        config = test_config();
        config.max_sign_flips = usize::MAX;
        assert!(config.validate().is_err());
        config = test_config();
        config.criterion = EvidenceCriterion::TransportConfirmatory;
        config.build_artifacts = true;
        assert!(config.validate().is_err());
        apply_embedded_final_contract(&mut config);
        let validation = config.validate();
        assert!(validation.is_ok(), "{validation:?}");
        config.cargo = PathBuf::from("/tmp/cargo-wrapper");
        assert!(config.validate().is_err());
        config.cargo = PathBuf::from(
            parse_contract(EMBEDDED_FINAL_CONTRACT).unwrap()["cargo_command"]
                .clone(),
        );
        config.aot = Some(PathBuf::from("/tmp/external.cwasm"));
        assert!(config.validate().is_err());
        config.aot = None;
        config.input = Some(PathBuf::from("/tmp/arbitrary-payload"));
        assert!(config.validate().is_err());
        config.input = None;
        let contract = parse_contract(EMBEDDED_FINAL_CONTRACT).unwrap();
        let schedule_seeds =
            contract_u64_list(&contract, "schedule_seeds").unwrap();
        let input_seeds = contract_u64_list(&contract, "input_seeds").unwrap();
        config.seed = schedule_seeds[1];
        config.input_seed = input_seeds[1];
        assert!(config.validate().is_ok());
        config.input_seed = input_seeds[0];
        assert!(config.validate().is_err());
        config.seed = schedule_seeds[0];
        config.input_seed = input_seeds[0];
        config.build_artifacts = false;
        assert!(config.validate().is_err());
        config.criterion = EvidenceCriterion::IntegrityOnly;
        assert!(config.validate().is_ok());
        config.build_artifacts = true;
        config.cpu_ids = vec![0, 1, 2, 3];
        config.cpus = "0-3".to_owned();
        assert!(config.validate().is_ok());
        config.cpu_ids = vec![0, 1, 1];
        assert!(config.validate().is_err());
        config = test_config();
        config.max_source_watch_directories = 0;
        assert!(config.validate().is_err());
        config = test_config();
        config.arm_timeout = Duration::from_secs(1740);
        assert!(config.validate().is_ok());
        config.kill_grace = Duration::from_secs(7);
        assert!(config.validate().is_ok());
        config.kill_grace = Duration::from_secs(8);
        assert!(config.validate().is_err());
        config.kill_grace = Duration::from_millis(10);
        config.arm_timeout = Duration::from_secs(1741);
        assert!(config.validate().is_err());
        config = test_config();
        config.build_timeout = Duration::from_secs(1740);
        config.kill_grace = Duration::from_secs(15);
        assert!(config.validate().is_ok());
        config.kill_grace = Duration::from_secs(16);
        assert!(config.validate().is_err());
    }

    #[test]
    fn cargo_metadata_parser_follows_the_selected_root_closure() {
        let metadata = br#"{
          "packages":[
            {"id":"root 0.1.0 (path+file:///root)","name":"root","manifest_path":"/repo/root/Cargo.toml","source":null},
            {"id":"local 0.1.0 (path+file:///local)","name":"local","manifest_path":"/repo/local/Cargo.toml","source":null},
            {"id":"registry 1.0.0 (registry+index)","name":"registry","manifest_path":"/cargo/registry/Cargo.toml","source":"registry+index"},
            {"id":"unused 0.1.0 (path+file:///unused)","name":"unused","manifest_path":"/repo/unused/Cargo.toml","source":null}
          ],
          "resolve":{"nodes":[
            {"id":"root 0.1.0 (path+file:///root)","dependencies":["local 0.1.0 (path+file:///local)"]},
            {"id":"local 0.1.0 (path+file:///local)","dependencies":["registry 1.0.0 (registry+index)"]},
            {"id":"registry 1.0.0 (registry+index)","dependencies":[]},
            {"id":"unused 0.1.0 (path+file:///unused)","dependencies":[]}
          ]}
        }"#;
        let closure = reachable_cargo_packages(metadata, &["root"]).unwrap();
        let names: Vec<_> = closure
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, vec!["local", "registry", "root"]);
        assert!(reachable_cargo_packages(metadata, &["missing"]).is_err());
    }

    #[test]
    fn metadata_pre_post_bracket_rejects_mutation() {
        let package = CargoPackage {
            id: "root".to_owned(),
            name: "root".to_owned(),
            manifest: PathBuf::from("/repo/Cargo.toml"),
            source_is_null: true,
        };
        let mut pre_hashes = BTreeMap::new();
        pre_hashes.insert("root".to_owned(), "a".repeat(64));
        let pre = CargoMetadataEvidence {
            files: BTreeMap::new(),
            hashes: pre_hashes,
            packages: vec![package.clone()],
        };
        let mut post = pre.clone();
        assert!(metadata_stable(&pre, &post));
        post.hashes.insert("root".to_owned(), "b".repeat(64));
        assert!(!metadata_stable(&pre, &post));
        post = pre.clone();
        post.packages[0].manifest = PathBuf::from("/repo/changed/Cargo.toml");
        assert!(!metadata_stable(&pre, &post));
    }

    #[test]
    fn dep_info_parser_handles_continuations_and_escaped_spaces() {
        let input = [
            b"target: /repo/src/lib.rs /repo/data\\ file.bin \\".as_slice(),
            b"/repo/src/more.rs".as_slice(),
        ]
        .join(&b'\n');
        let parsed = dep_info_dependencies(&input).unwrap();
        assert_eq!(
            parsed,
            vec![
                PathBuf::from("/repo/src/lib.rs"),
                PathBuf::from("/repo/data file.bin"),
                PathBuf::from("/repo/src/more.rs"),
            ]
        );
    }

    #[test]
    fn owned_scope_excludes_legacy_scripts_and_requires_rust_roots() {
        let required = [
            DRIVER_SOURCE_RELATIVE,
            FINAL_CONTRACT_RELATIVE,
            "crates/dynstat/Cargo.toml",
            DYNSTAT_SOURCE_RELATIVE,
            "examples/cxl-experiments/runner/src/bin/foldpipe.rs",
            "examples/cxl-experiments/runner/src/bin/foldwindow.rs",
        ];
        let mut entries: Vec<_> = required
            .iter()
            .map(|path| (PathBuf::from(path), PathBuf::from("/tmp/file")))
            .collect();
        assert!(assert_owned_source_scope(&entries).is_ok());
        entries.push((
            PathBuf::from("hack/cxl-experiments/scripts/legacy.py"),
            PathBuf::from("/tmp/file"),
        ));
        assert!(assert_owned_source_scope(&entries).is_err());
        entries.pop();
        entries.pop();
        assert!(assert_owned_source_scope(&entries).is_err());
    }

    #[test]
    fn artifact_basenames_must_be_injective() {
        let mut config = test_config();
        assert!(ensure_unique_artifact_basenames(&config).is_ok());
        config.foldpipe = config.runner.clone();
        assert!(ensure_unique_artifact_basenames(&config).is_err());
    }

    #[test]
    fn source_selection_is_narrow_and_skips_build_trees() {
        let root = temporary_root("sources");
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("src/nested")).unwrap();
        fs::create_dir_all(repo.join("src/target")).unwrap();
        fs::create_dir_all(repo.join("src/.git")).unwrap();
        for (path, body) in [
            ("Cargo.lock", "lock"),
            ("src/lib.rs", "fn source() {}"),
            ("src/options.toml", "answer = 42"),
            ("src/nested/parser.lalrpop", "grammar;"),
            ("src/script.sh", "exit 0"),
            ("src/model.py", "pass"),
            ("src/native.c", "int x;"),
            ("src/target/generated.rs", "fn generated() {}"),
            ("src/.git/hidden.rs", "fn hidden() {}"),
        ] {
            fs::write(repo.join(path), body).unwrap();
        }
        let mut config = test_config();
        config.repo = fs::canonicalize(&repo).unwrap();
        config.output = root.join("output");
        config.work_dir = root.join("work");
        config.source_paths =
            vec![PathBuf::from("Cargo.lock"), PathBuf::from("src")];
        assert!(config.validate().is_ok());
        let observed = collect_source_files(&config)
            .unwrap()
            .into_iter()
            .map(|(relative, _)| relative)
            .collect::<Vec<_>>();
        assert_eq!(
            observed,
            vec![
                PathBuf::from("Cargo.lock"),
                PathBuf::from("src/lib.rs"),
                PathBuf::from("src/nested/parser.lalrpop"),
                PathBuf::from("src/options.toml"),
            ]
        );
        let snapshot = root.join("snapshot");
        let snapshot_manifest = root.join("snapshot.sha256");
        write_source_snapshot(&config, &snapshot, &snapshot_manifest).unwrap();
        assert_eq!(
            fs::read(snapshot.join("src/lib.rs")).unwrap(),
            b"fn source() {}"
        );
        assert_eq!(
            fs::metadata(snapshot.join("src/lib.rs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o222,
            0
        );
        let snapshot_index = fs::read_to_string(snapshot_manifest).unwrap();
        assert!(snapshot_index.contains("  Cargo.lock\n"));
        assert!(snapshot_index.contains("  src/lib.rs\n"));
        assert!(!snapshot_index.contains("script.sh"));
        thaw_directories(&snapshot);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn executable_embeds_exact_selected_driver_source() {
        let mut config = test_config();
        config.repo = fs::canonicalize(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
        )
        .unwrap();
        config.source_paths = vec![PathBuf::from(DRIVER_SOURCE_RELATIVE)];
        let binding = verify_driver_source_binding(&config).unwrap();
        assert_eq!(binding.embedded_sha256, binding.disk_sha256);
        assert_eq!(binding.bytes, EMBEDDED_DRIVER_SOURCE.len());

        let root = temporary_root("stale-driver");
        let source = root.join(DRIVER_SOURCE_RELATIVE);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, "stale source").unwrap();
        config.repo = fs::canonicalize(&root).unwrap();
        config.source_paths = vec![PathBuf::from(DRIVER_SOURCE_RELATIVE)];
        config.output = root.join("must-not-exist");
        config.work_dir = root.join("work-must-not-exist");
        assert!(verify_driver_source_binding(&config).is_err());
        assert!(run_campaign(config).is_err());
        assert!(!root.join("must-not-exist").exists());
        assert!(!root.join("work-must-not-exist").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_disk_dynstat_source_is_rejected_before_campaign_output() {
        let mut config = test_config();
        config.repo = fs::canonicalize(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
        )
        .unwrap();
        config.source_paths = vec![PathBuf::from(DYNSTAT_SOURCE_RELATIVE)];
        let binding = verify_dynstat_source_binding(&config).unwrap();
        assert_eq!(binding.embedded_sha256, binding.disk_sha256);
        assert_eq!(binding.bytes, EMBEDDED_DYNSTAT_SOURCE.len());

        let root = temporary_root("stale-dynstat");
        let source = root.join(DYNSTAT_SOURCE_RELATIVE);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, EMBEDDED_DYNSTAT_SOURCE).unwrap();
        config.repo = fs::canonicalize(&root).unwrap();
        config.source_paths = vec![PathBuf::from(DYNSTAT_SOURCE_RELATIVE)];
        config.output = root.join("must-not-exist");
        assert!(verify_dynstat_source_binding(&config).is_ok());
        fs::write(&source, b"substituted dynstat timing source\n").unwrap();
        assert!(verify_dynstat_source_binding(&config).is_err());
        assert!(!config.output.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_paths_and_destinations_cannot_escape_or_alias() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("containment");
        let repo = root.join("repo");
        let source = repo.join("source");
        let outside = root.join("outside");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(source.join("lib.rs"), "fn source() {}").unwrap();
        fs::write(outside.join("external.rs"), "fn external() {}").unwrap();
        symlink(&source, repo.join("source-alias")).unwrap();
        symlink(&outside, repo.join("outside-alias")).unwrap();

        let mut config = test_config();
        config.repo = fs::canonicalize(&repo).unwrap();
        config.source_paths = vec![PathBuf::from("source")];
        config.output = repo.join("source/../source/results");
        config.work_dir = root.join("work");
        assert!(config.validate().is_err());

        config.output = root.join("results");
        config.work_dir = repo.join("source-alias/work");
        assert!(config.validate().is_err());

        config.work_dir = root.join("work");
        config.source_paths = vec![PathBuf::from("../outside")];
        assert!(config.validate().is_err());

        config.source_paths = vec![PathBuf::from("outside-alias")];
        assert!(config.validate().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_four_way_bracket_detects_live_mutation() {
        let root = temporary_root("source-mutation");
        let live = root.join("live.rs");
        fs::write(&live, "fn before() {}\n").unwrap();
        let entries = vec![(PathBuf::from("live.rs"), live.clone())];
        let live_pre = root.join("live-pre.sha256");
        let snapshot = root.join("snapshot");
        let snapshot_pre = root.join("snapshot-pre.sha256");
        let live_post = root.join("live-post.sha256");
        let snapshot_post = root.join("snapshot-post.sha256");
        write_source_manifest_entries(&entries, &live_pre).unwrap();
        write_source_snapshot_entries(&entries, &snapshot, &snapshot_pre)
            .unwrap();
        assert_eq!(
            fs::read(&live_pre).unwrap(),
            fs::read(&snapshot_pre).unwrap()
        );
        fs::write(&live, "fn after() {}\n").unwrap();
        write_source_manifest_entries(&entries, &live_post).unwrap();
        write_tree_manifest(&snapshot, &snapshot_post).unwrap();
        assert_ne!(fs::read(&live_pre).unwrap(), fs::read(&live_post).unwrap());
        assert_eq!(
            fs::read(&snapshot_pre).unwrap(),
            fs::read(&snapshot_post).unwrap()
        );
        thaw_directories(&snapshot);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_identity_guard_detects_transient_write_and_restore() {
        let root = temporary_root("mutation-watch");
        let source = root.join("source.rs");
        fs::write(&source, "fn original() {}\n").unwrap();
        let entries = vec![(PathBuf::from("source.rs"), source.clone())];
        let directories = BTreeSet::from([root.clone()]);
        assert!(!SourceIdentityGuard::start(&entries, &directories)
            .unwrap()
            .finish()
            .unwrap());
        let watch = SourceIdentityGuard::start(&entries, &directories).unwrap();
        fs::write(&source, "fn changed() {}\n").unwrap();
        fs::write(&source, "fn original() {}\n").unwrap();
        thread::sleep(Duration::from_millis(10));
        assert!(watch.finish().unwrap());

        let mut config = test_config();
        config.repo = root.clone();
        config.output = root.join("output");
        config.target_dir = root.join("target");
        config.work_dir = root.join("work");
        fs::create_dir(&config.output).unwrap();
        fs::create_dir(&config.target_dir).unwrap();
        fs::create_dir(&config.work_dir).unwrap();
        let watch = SourceMutationWatch::start(&config, &entries).unwrap();
        assert!(matches!(
            watch.mode(),
            SourceWatchMode::Inotify | SourceWatchMode::IdentityCtimeFallback
        ));
        fs::write(&source, "fn changed_again() {}\n").unwrap();
        fs::write(&source, "fn original() {}\n").unwrap();
        assert!(watch.finish().unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_watch_detects_ancestor_rename_substitute_and_restore() {
        let root = temporary_root("ancestor-mutation-watch");
        let source_root = root.join("src");
        let nested = source_root.join("nested");
        let source = nested.join("source.rs");
        fs::create_dir_all(&nested).unwrap();
        fs::write(&source, "fn original() {}\n").unwrap();
        let entries =
            vec![(PathBuf::from("src/nested/source.rs"), source.clone())];

        let mut config = test_config();
        config.repo = root.clone();
        config.output = root.join("excluded-output");
        config.target_dir = root.join("excluded-target");
        config.work_dir = root.join("excluded-work");
        fs::create_dir(&config.output).unwrap();
        fs::create_dir(&config.target_dir).unwrap();
        fs::create_dir(&config.work_dir).unwrap();

        let watch = SourceMutationWatch::start(&config, &entries).unwrap();
        assert_eq!(watch.directory_count(), 3);
        let original_root = root.join("src.original");
        fs::rename(&source_root, &original_root).unwrap();
        fs::create_dir_all(&nested).unwrap();
        fs::write(&source, "fn original() {}\n").unwrap();
        fs::remove_dir_all(&source_root).unwrap();
        fs::rename(&original_root, &source_root).unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "fn original() {}\n");
        assert!(watch.finish().unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_watch_set_is_ancestor_complete_and_bounded() {
        let root = temporary_root("watch-set");
        let mut config = test_config();
        config.repo = root.clone();
        config.output = root.join("excluded-output");
        config.target_dir = root.join("excluded-target");
        config.work_dir = root.join("excluded-work");
        let entries = vec![
            (PathBuf::from("a/one.rs"), root.join("a/one.rs")),
            (PathBuf::from("a/two.rs"), root.join("a/two.rs")),
            (PathBuf::from("b/three.rs"), root.join("b/three.rs")),
        ];
        let directories = source_watch_directories(&config, &entries).unwrap();
        assert_eq!(directories.len(), 3);
        assert!(directories.contains(&root));
        assert!(directories.contains(&root.join("a")));
        assert!(directories.contains(&root.join("b")));

        let excessive: Vec<_> = (0..=config.max_source_watch_directories)
            .map(|index| {
                (
                    PathBuf::from(format!("d{index}/source.rs")),
                    root.join(format!("d{index}/source.rs")),
                )
            })
            .collect();
        assert!(source_watch_directories(&config, &excessive).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    fn observed(process_role: &str, line: &str) -> ObservedTerminal {
        ObservedTerminal {
            process_role: process_role.to_owned(),
            terminal: parse_terminal_line(line).unwrap(),
        }
    }

    #[test]
    fn terminal_oracle_requires_exact_guest_records_and_internal_nonce() {
        let config = test_config();
        let producer = format!(
            "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=77 observed_bytes={} fold=fnv fold_value=123 terminal=success",
            config.stream_bytes
        );
        let consumer = format!(
            "EPIPE_TERMINAL v=1 role=consumer origin=guest run_tag=77 observed_bytes={} fold=fnv fold_value=123 terminal=success",
            config.stream_bytes
        );
        let valid = vec![
            observed("producer", &producer),
            observed("consumer", &consumer),
        ];
        let evidence = validate_terminal_records(
            &valid,
            &config,
            Arm::Guest,
            None,
            Fold::Fnv,
            123,
        )
        .unwrap();
        assert_eq!(evidence.observed_run_tag, 77);

        assert!(validate_terminal_records(
            &valid[..1],
            &config,
            Arm::Guest,
            None,
            Fold::Fnv,
            123,
        )
        .is_err());
        let mut duplicate = valid.clone();
        duplicate[1] = duplicate[0].clone();
        assert!(validate_terminal_records(
            &duplicate,
            &config,
            Arm::Guest,
            None,
            Fold::Fnv,
            123,
        )
        .is_err());
        let wrong_tag = consumer.replace("run_tag=77", "run_tag=78");
        let mismatched = vec![
            observed("producer", &producer),
            observed("consumer", &wrong_tag),
        ];
        assert!(validate_terminal_records(
            &mismatched,
            &config,
            Arm::Guest,
            None,
            Fold::Fnv,
            123,
        )
        .is_err());
        let short = consumer.replace(
            &format!("observed_bytes={}", config.stream_bytes),
            "observed_bytes=1",
        );
        let truncated = vec![valid[0].clone(), observed("consumer", &short)];
        assert!(validate_terminal_records(
            &truncated,
            &config,
            Arm::Guest,
            None,
            Fold::Fnv,
            123,
        )
        .is_err());
    }

    #[test]
    fn terminal_parser_rejects_forgery_truncation_and_noncanonical_fields() {
        let base = "EPIPE_TERMINAL v=1 role=producer origin=host run_tag=7 observed_bytes=8 fold=fnv fold_value=9 terminal=success";
        assert!(parse_terminal_line(base).is_ok());
        assert!(parse_terminal_line(&format!("{base} extra=true")).is_err());
        assert!(
            parse_terminal_line(&base.replace("run_tag=7", "run_tag=07"))
                .is_err()
        );
        assert!(parse_terminal_line(&base.replace(" terminal=success", ""))
            .is_err());
        assert!(parse_terminal_line(&format!("{base} ")).is_err());
        assert!(parse_terminal_text("producer", &format!("prefix {base}\n"))
            .is_err());
        assert!(parse_terminal_text("producer", "success\n")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn tcp_terminal_oracle_rejects_nodelay_or_buffer_fallback() {
        let config = test_config();
        let requested = config.requested_buffer_bytes();
        let make = |process: &str,
                    role: &str,
                    endpoint: &str,
                    direction: &str,
                    set_ok: bool,
                    nodelay: bool| {
            observed(
                process,
                &format!(
                    "EPIPE_TERMINAL v=1 role={role} origin=tcp run_tag=91 observed_bytes={} fold=crc32c fold_value=456 terminal=success transport=tcp endpoint={endpoint} direction={direction} requested={requested} effective={} set_ok={set_ok} nodelay={nodelay}",
                    config.stream_bytes,
                    requested * 2
                ),
            )
        };
        let valid = vec![
            make("connect", "stamp", "connect", "send", true, true),
            make("connect", "stamp", "connect", "receive", true, true),
            make("accept", "verify", "accept", "send", true, true),
            make("accept", "verify", "accept", "receive", true, true),
        ];
        assert!(validate_terminal_records(
            &valid,
            &config,
            Arm::Tcp,
            Some(91),
            Fold::Crc32c,
            456,
        )
        .is_ok());
        let mut fallback = valid.clone();
        fallback[2] = make("accept", "verify", "accept", "send", false, true);
        assert!(validate_terminal_records(
            &fallback,
            &config,
            Arm::Tcp,
            Some(91),
            Fold::Crc32c,
            456,
        )
        .is_err());
        let mut nagle = valid;
        nagle[3] = make("accept", "verify", "accept", "receive", true, false);
        assert!(validate_terminal_records(
            &nagle,
            &config,
            Arm::Tcp,
            Some(91),
            Fold::Crc32c,
            456,
        )
        .is_err());
    }

    #[test]
    fn dynstat_timing_is_fixed_before_terminal_validation_and_logs() {
        let root = temporary_root("dynstat-boundary");
        let log = root.join("arm.log");
        let timer = TrialTimer::start().unwrap();
        thread::sleep(Duration::from_millis(2));
        let captured = timer.stop().unwrap();
        thread::sleep(Duration::from_millis(20));
        let oracle: AppResult<OracleEvidence> =
            Err("delayed parser failure".into());
        let outcome = outcome_from_group(
            GroupResult {
                timed_out: false,
                spawn_error: None,
                records: Vec::new(),
            },
            captured,
            log,
            0,
            oracle,
        )
        .unwrap();
        assert_eq!(outcome.timing, Some(captured));
        assert_eq!(outcome.timing_status, "complete");
        assert_eq!(outcome.status, "failed");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "the helper leaves the tree standing so the parent can \
                  observe it, and the test reaps it through the marker"
    )]
    fn process_tree_helper() {
        let Some(marker) =
            wasm_direct_example_base::setting_os("EPIPE_PRIMARY_TREE_HELPER")
        else {
            return;
        };
        let escape_session = wasm_direct_example_base::setting_os(
            "EPIPE_PRIMARY_ESCAPE_SESSION",
        )
        .is_some();
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        if escape_session {
            unsafe {
                command.pre_exec(|| {
                    if ::libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN)
                        == ::libc::SIG_ERR
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().unwrap();
        fs::write(marker, child.id().to_string()).unwrap();
        if escape_session {
            return;
        }
        thread::sleep(Duration::from_secs(30));
        let _ = child.wait();
    }

    #[test]
    fn inherited_listener_fd_exec_helper() {
        let Some(raw_fd) = wasm_direct_example_base::setting_os(
            "EPIPE_PRIMARY_INHERITED_LISTENER_HELPER",
        ) else {
            return;
        };
        let fd = raw_fd
            .to_str()
            .and_then(|value| value.parse::<RawFd>().ok())
            .filter(|fd| *fd > ::libc::STDERR_FILENO)
            .expect("helper received a canonical inherited listener FD");
        // SAFETY: the spawning test transfers its listener descriptor to this
        // exact helper across exec and drops the parent's copy after spawning.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        let (mut stream, _) = listener.accept().unwrap();
        let mut marker = [0u8; 8];
        stream.read_exact(&mut marker).unwrap();
        assert_eq!(&marker, b"dynstat!");
    }

    #[test]
    fn listener_fd_is_inherited_across_real_exec_without_rebind() {
        let _serial = lock_process_owning_test();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let fd = listener.as_raw_fd();
        assert!(fd > ::libc::STDERR_FILENO);

        let mut command = Command::new(
            wasm_direct_example_base::current_executable().unwrap(),
        );
        command
            .arg("--exact")
            .arg("tests::inherited_listener_fd_exec_helper")
            .arg("--nocapture")
            .env("EPIPE_PRIMARY_INHERITED_LISTENER_HELPER", fd.to_string());
        configure_child(&mut command, None);
        inherit_fd_across_exec(&mut command, fd).unwrap();
        let mut child = command.spawn().unwrap();
        let mut registration = DirectChildRegistration::acquire(
            &child,
            Duration::from_millis(100),
            Duration::from_millis(1),
        )
        .unwrap();
        drop(listener);

        let mut stream = match ::std::net::TcpStream::connect(address) {
            Ok(stream) => stream,
            Err(error) => {
                let _ = terminate_child_group(
                    &mut child,
                    Duration::from_millis(100),
                    Duration::from_millis(1),
                );
                let _ = registration.finish();
                panic!("inherited listener was not connectable: {error}");
            }
        };
        stream.write_all(b"dynstat!").unwrap();
        drop(stream);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                registration.finish().unwrap();
                assert!(status.success(), "exec helper failed: {status}");
                break;
            }
            if Instant::now() >= deadline {
                let _ = terminate_child_group(
                    &mut child,
                    Duration::from_millis(100),
                    Duration::from_millis(1),
                );
                let _ = registration.finish();
                panic!("exec helper did not finish after inherited accept");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn process_group_cleanup_kills_and_reaps_descendants() {
        let _serial = lock_process_owning_test();
        let subreaper =
            unsafe { ::libc::prctl(::libc::PR_SET_CHILD_SUBREAPER, 1) };
        assert_eq!(subreaper, 0);
        let root = temporary_root("process-tree");
        let marker = root.join("descendant.pid");
        let mut command = Command::new(
            wasm_direct_example_base::current_executable().unwrap(),
        );
        command
            .args(["--exact", "tests::process_tree_helper", "--nocapture"])
            .env("EPIPE_PRIMARY_TREE_HELPER", &marker)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_child(&mut command, None);
        let mut leader = command.spawn().unwrap();
        let mut registration = DirectChildRegistration::acquire(
            &leader,
            Duration::from_millis(200),
            Duration::from_millis(2),
        )
        .unwrap();
        let group = process_group_id(&leader).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(marker.exists(), "process-tree helper did not become ready");
        let descendant: i32 =
            fs::read_to_string(&marker).unwrap().parse().unwrap();
        let status = terminate_child_group(
            &mut leader,
            Duration::from_millis(200),
            Duration::from_millis(2),
        )
        .unwrap();
        registration.finish().unwrap();
        assert!(!status.success());
        assert!(!process_group_exists(group).unwrap());
        let descendant_probe = unsafe { ::libc::kill(descendant, 0) };
        assert_eq!(descendant_probe, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(::libc::ESRCH)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adopted_cleanup_reaps_term_ignoring_setsid_escapee() {
        let _serial = lock_process_owning_test();
        let subreaper =
            unsafe { ::libc::prctl(::libc::PR_SET_CHILD_SUBREAPER, 1) };
        assert_eq!(subreaper, 0);
        let root = temporary_root("escaped-session");
        let marker = root.join("escapee.pid");
        let mut command = Command::new(
            wasm_direct_example_base::current_executable().unwrap(),
        );
        command
            .args(["--exact", "tests::process_tree_helper", "--nocapture"])
            .env("EPIPE_PRIMARY_TREE_HELPER", &marker)
            .env("EPIPE_PRIMARY_ESCAPE_SESSION", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_child(&mut command, None);
        let mut leader = command.spawn().unwrap();
        let mut registration = DirectChildRegistration::acquire(
            &leader,
            Duration::from_millis(300),
            Duration::from_millis(2),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            marker.exists(),
            "escaped-session helper did not become ready"
        );
        let escapee: i32 =
            fs::read_to_string(&marker).unwrap().parse().unwrap();
        let status = terminate_child_group(
            &mut leader,
            Duration::from_millis(300),
            Duration::from_millis(2),
        )
        .unwrap();
        assert!(status.success());
        let cleaned = registration.finish().unwrap();
        assert!(cleaned >= 1, "escaped descendant was not observed");
        let probe = unsafe { ::libc::kill(escapee, 0) };
        assert_eq!(probe, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(::libc::ESRCH)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn schedule_is_deterministic_and_position_balanced() {
        let config = test_config();
        let first = generate_schedule(&config).unwrap();
        let second = generate_schedule(&config).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.len(),
            config.blocks * (config.repetitions + config.warmups) * FOLDS.len()
        );
        for block in 1..=config.blocks {
            for fold in FOLDS {
                for arm in ARMS {
                    for position in 0..ARMS.len() {
                        let count = first
                            .iter()
                            .filter(|row| {
                                row.block == block
                                    && row.fold == fold
                                    && !row.warmup
                            })
                            .filter(|row| scheduled_arm(row, position) == arm)
                            .count();
                        assert_eq!(count, config.repetitions / ARMS.len());
                    }
                }
            }
        }
    }

    #[test]
    fn raw_rows_must_match_schedule_cardinality_and_keys() {
        let config = test_config();
        let schedule = generate_schedule(&config).unwrap();
        let mut trials = Vec::new();
        for row in &schedule {
            for position in 0..ARMS.len() {
                trials.push(TrialRow {
                    block: row.block,
                    outer_trial: row.outer_trial,
                    trial: row.trial,
                    warmup: row.warmup,
                    fold: row.fold,
                    rotation: row.rotation,
                    position: position + 1,
                    arm: scheduled_arm(row, position),
                    run_tag: Some(1),
                    timing: Some(TrialTiming {
                        start_ns: 10,
                        stop_ns: 1_000_000_010,
                        elapsed_ns: 1_000_000_000,
                    }),
                    timing_status: "complete",
                    bytes: Some(config.stream_bytes),
                    status: "ok".to_owned(),
                    rc: 0,
                    signal: 0,
                    oracle: "test".to_owned(),
                    expected_fold: 0,
                    buffer_requested: None,
                    buffer_effective: Vec::new(),
                    log: PathBuf::from("test.log"),
                });
            }
        }
        assert!(validate_raw_schedule(&config, &schedule, &trials).is_empty());
        let timing = trials[0].timing.take();
        assert!(!validate_raw_schedule(&config, &schedule, &trials).is_empty());
        trials[0].timing = timing;
        let removed = trials.pop().unwrap();
        assert!(!validate_raw_schedule(&config, &schedule, &trials).is_empty());
        trials.push(removed);
        trials[0].arm = if trials[0].arm == Arm::Guest {
            Arm::Host
        } else {
            Arm::Guest
        };
        assert!(!validate_raw_schedule(&config, &schedule, &trials).is_empty());
    }

    #[test]
    fn raw_csv_carries_versioned_integer_timing_and_derived_seconds() {
        let row = TrialRow {
            block: 1,
            outer_trial: 2,
            trial: 3,
            warmup: false,
            fold: Fold::Fnv,
            rotation: 4,
            position: 5,
            arm: Arm::Guest,
            run_tag: Some(9),
            timing: Some(TrialTiming {
                start_ns: 100,
                stop_ns: 1_500_000_100,
                elapsed_ns: 1_500_000_000,
            }),
            timing_status: "complete",
            bytes: Some(1024),
            status: "ok".to_owned(),
            rc: 0,
            signal: 0,
            oracle: "test".to_owned(),
            expected_fold: 7,
            buffer_requested: None,
            buffer_effective: Vec::new(),
            log: PathBuf::from("test.log"),
        };
        let mut csv = Vec::new();
        write_trial_header(&mut csv).unwrap();
        write_trial(&mut csv, &row).unwrap();
        let text = String::from_utf8(csv).unwrap();
        let mut lines = text.lines();
        let header: Vec<_> = lines.next().unwrap().split(',').collect();
        let values: Vec<_> = lines.next().unwrap().split(',').collect();
        assert_eq!(header.len(), 26);
        assert_eq!(values.len(), header.len());
        assert_eq!(header[7], "timing_schema");
        assert_eq!(values[7], DYNSTAT_TRIAL_SCHEMA);
        assert_eq!(values[8], DYNSTAT_CLOCK_ID);
        assert_eq!(values[9], TRIAL_TIMING_BOUNDARY);
        assert_eq!(values[10], "complete");
        assert_eq!(values[11], "100");
        assert_eq!(values[12], "1500000100");
        assert_eq!(values[13], "1500000000");
        assert_eq!(header[14], "seconds_derived");
        assert_eq!(values[14], "1.500000000");
        assert!(lines.next().is_none());
    }

    #[test]
    fn selected_contract_pins_the_dynstat_timing_authority() {
        let contract = parse_contract(EMBEDDED_FINAL_CONTRACT).unwrap();
        assert_eq!(contract["timing_authority"], "dynstat");
        assert_eq!(contract["timing_schema"], DYNSTAT_TRIAL_SCHEMA);
        assert_eq!(contract["timing_clock"], DYNSTAT_CLOCK_ID);
        assert_eq!(contract["timing_boundary"], TRIAL_TIMING_BOUNDARY);
        assert_eq!(contract["timing_unit"], TRIAL_TIMING_UNIT);
        assert_eq!(contract["timing_seconds"], TRIAL_TIMING_SECONDS);
        assert_eq!(contract["timing_oracle"], TRIAL_TIMING_ORACLE);
        assert_eq!(
            contract["timing_failure_policy"],
            TRIAL_TIMING_FAILURE_POLICY
        );
        assert_eq!(
            contract["timing_source_binding"],
            "primary-linked-embedded-byte-exact-start-finish"
        );
        assert_eq!(
            contract["source_watch_scope"],
            "all-ancestors-through-repository-root"
        );
        assert_eq!(
            contract["source_identity_scope"],
            "files-plus-all-ancestors-through-repository-root"
        );
        assert_eq!(
            contract["tcp_listener_preparation"],
            "parent-bound-inherited-fd-before-timing"
        );
        assert_eq!(
            contract["tcp_readiness"],
            "kernel-listening-before-timing-no-polling"
        );
        assert_eq!(
            contract["evidence_replay"],
            "strict-canonical-raw-to-elapsed-ns-analysis"
        );
        assert_eq!(
            contract["provenance_self_read"],
            "strict-top-level-semantic-schema"
        );
        assert_eq!(
            contract["eligibility_sealing"],
            "semantic-replay-and-hash-recheck"
        );
        assert!(clock_resolution_ns().unwrap() > 0);
    }

    #[test]
    fn student_t_quantiles_cover_arbitrary_degrees() {
        for (df, expected) in [
            (1, 12.706_204_736),
            (11, 2.200_985_160),
            (31, 2.039_513_446),
            (120, 1.979_930_405),
            (1000, 1.962_339_081),
        ] {
            let observed = student_t_quantile(0.975, df).unwrap();
            assert!(
                (observed - expected).abs() < 2e-8,
                "df={df}: {observed} vs {expected}"
            );
        }
    }

    #[test]
    fn exact_sign_flip_and_threshold_semantics() {
        let result = sign_flip_p(&[1.0, 2.0], 4, 1, 1).unwrap();
        assert_eq!(result.method, "exact");
        assert_eq!(result.draws, 4);
        assert!((result.p - 0.5).abs() < 1e-15);
        let zero = sign_flip_p(&[1.0, -1.0], 4, 1, 1).unwrap();
        assert_eq!(zero.p, 1.0);
        let monte = sign_flip_p(&[1.0, 2.0, 4.0], 4, 2320, 1).unwrap();
        assert_eq!(monte.method, "monte_carlo");
        assert_eq!(monte.draws, 4);
        assert!(monte.p > 0.0 && monte.p <= 1.0);
        assert!(sign_flip_p(&[f64::NAN], 2, 1, 1).is_err());
    }

    #[test]
    fn holm_is_monotone_in_sorted_order() {
        let adjusted = holm_adjust(&[0.01, 0.04, 0.03]);
        assert_eq!(adjusted, vec![0.03, 0.06, 0.06]);
        let tied = holm_adjust(&[0.02, 0.02, 1.0]);
        assert_eq!(tied, vec![0.06, 0.06, 1.0]);
    }

    fn criterion_summary(
        fold: Fold,
        control: Arm,
        lower: f64,
        holm_p: f64,
    ) -> SummaryRow {
        SummaryRow {
            fold,
            control,
            blocks: 12,
            mean_ratio: 1.2,
            lower,
            upper: 1.3,
            sign_flip: SignFlip {
                p: 0.001,
                method: "exact",
                draws: 1 << 12,
            },
            raw_p: 0.001,
            holm_p,
            trend: f64::NAN,
            lag1: f64::NAN,
            min_ratio: 1.1,
            max_ratio: 1.4,
        }
    }

    fn passing_confirmatory_analysis() -> Analysis {
        let mut summaries = Vec::new();
        for fold in FOLDS {
            for control in CONTROLS {
                let (lower, p) = if matches!(control, Arm::Pipe | Arm::Tcp) {
                    (1.01, 0.049)
                } else {
                    (0.1, 1.0)
                };
                summaries.push(criterion_summary(fold, control, lower, p));
            }
        }
        Analysis {
            complete: true,
            errors: Vec::new(),
            ratios: Vec::new(),
            summaries,
        }
    }

    fn synthetic_trials(
        config: &Config,
        schedule: &[ScheduleRow],
    ) -> Vec<TrialRow> {
        let mut trials = Vec::with_capacity(schedule.len() * ARMS.len());
        for row in schedule {
            for position in 0..ARMS.len() {
                let arm = scheduled_arm(row, position);
                let elapsed_ns = match arm {
                    Arm::Guest | Arm::Host => 100,
                    Arm::Window => 150,
                    Arm::Pipe => 200,
                    Arm::Tcp => 250,
                };
                let ordinal = u64::try_from(trials.len()).unwrap() + 1;
                let start_ns = ordinal * 1_000;
                trials.push(TrialRow {
                    block: row.block,
                    outer_trial: row.outer_trial,
                    trial: row.trial,
                    warmup: row.warmup,
                    fold: row.fold,
                    rotation: row.rotation,
                    position: position + 1,
                    arm,
                    run_tag: Some(ordinal),
                    timing: Some(TrialTiming {
                        start_ns,
                        stop_ns: start_ns + elapsed_ns,
                        elapsed_ns,
                    }),
                    timing_status: "complete",
                    bytes: Some(config.stream_bytes),
                    status: "ok".to_owned(),
                    rc: 0,
                    signal: 0,
                    oracle: "synthetic-test-oracle".to_owned(),
                    expected_fold: row.fold.initial(),
                    buffer_requested: Some(config.chunk_bytes * config.credits),
                    buffer_effective: vec![config.chunk_bytes * config.credits],
                    log: PathBuf::from(format!("synthetic-{ordinal}.log")),
                });
            }
        }
        trials
    }

    fn write_test_provenance(
        paths: &CampaignPaths,
        config: &Config,
        analysis: &Analysis,
        outputs: &CanonicalOutputEvidence,
        fresh_aot_compile: bool,
    ) {
        let evidence_complete = analysis.complete
            && analysis.errors.is_empty()
            && summary_cells_complete(analysis);
        let final_eligible = evidence_complete
            && config.build_artifacts
            && fresh_aot_compile
            && config.criterion == EvidenceCriterion::TransportConfirmatory
            && final_assigned_outcomes_pass(analysis);
        let integrity_eligible = evidence_complete
            && config.criterion == EvidenceCriterion::IntegrityOnly;
        let mut output =
            BufWriter::new(File::create(&paths.provenance).unwrap());
        for (key, value) in [
            ("criterion", config.criterion.as_str().to_owned()),
            ("timing_authority", "dynstat".to_owned()),
            ("timing_schema", DYNSTAT_TRIAL_SCHEMA.to_owned()),
            ("timing_clock", DYNSTAT_CLOCK_ID.to_owned()),
            ("timing_boundary", TRIAL_TIMING_BOUNDARY.to_owned()),
            ("timing_unit", TRIAL_TIMING_UNIT.to_owned()),
            ("timing_seconds", TRIAL_TIMING_SECONDS.to_owned()),
            ("timing_oracle", TRIAL_TIMING_ORACLE.to_owned()),
            (
                "timing_failure_policy",
                TRIAL_TIMING_FAILURE_POLICY.to_owned(),
            ),
            (
                "timing_source_binding",
                "primary-linked-embedded-byte-exact-start-finish".to_owned(),
            ),
            (
                "source_watch_scope",
                "all-ancestors-through-repository-root".to_owned(),
            ),
            (
                "source_identity_scope",
                "files-plus-all-ancestors-through-repository-root".to_owned(),
            ),
            (
                "tcp_listener_preparation",
                "parent-bound-inherited-fd-before-timing".to_owned(),
            ),
            (
                "tcp_readiness",
                "kernel-listening-before-timing-no-polling".to_owned(),
            ),
            (
                "evidence_replay",
                "strict-canonical-raw-to-elapsed-ns-analysis".to_owned(),
            ),
            (
                "provenance_self_read",
                "strict-top-level-semantic-schema".to_owned(),
            ),
            (
                "eligibility_sealing",
                "semantic-replay-and-hash-recheck".to_owned(),
            ),
            (
                PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY,
                PRIMARY_DELEGATED_PROVENANCE_SCHEMA.to_owned(),
            ),
            (
                PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[0],
                config.arm_timeout.as_millis().to_string(),
            ),
            (
                PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[1],
                config.peer_timeout_ms.to_string(),
            ),
            (
                PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[2],
                config.poll_interval.as_millis().to_string(),
            ),
            (
                PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[3],
                config.kill_grace.as_millis().to_string(),
            ),
            ("output_semantic_self_read", "1".to_owned()),
            ("raw_to_summary_replay", "1".to_owned()),
            ("schedule_canonical_self_read", "1".to_owned()),
            ("trials_canonical_self_read", "1".to_owned()),
            ("ratios_canonical_self_read", "1".to_owned()),
            ("summary_canonical_self_read", "1".to_owned()),
            ("schedule_sha256", outputs.schedule_sha256.clone()),
            ("schedule_sha256_finished", outputs.schedule_sha256.clone()),
            ("trials_sha256", outputs.trials_sha256.clone()),
            ("ratios_sha256", outputs.ratios_sha256.clone()),
            ("summary_sha256", outputs.summary_sha256.clone()),
            (
                "analysis_complete",
                usize::from(analysis.complete).to_string(),
            ),
            (
                "confirmatory_criterion_pass",
                usize::from(confirmatory_criterion_pass(analysis)).to_string(),
            ),
            (
                "host_intervals_all_contain_one",
                usize::from(host_intervals_all_contain_one(analysis))
                    .to_string(),
            ),
            (
                "final_assigned_outcomes_pass",
                usize::from(final_assigned_outcomes_pass(analysis)).to_string(),
            ),
            (
                "selected_criterion_satisfied",
                usize::from(criterion_satisfied(config.criterion, analysis))
                    .to_string(),
            ),
            ("analysis_error_count", analysis.errors.len().to_string()),
            ("integrity_complete", "1".to_owned()),
            (
                "final_evidence_eligible",
                usize::from(final_eligible).to_string(),
            ),
            (
                "integrity_evidence_eligible",
                usize::from(integrity_eligible).to_string(),
            ),
            ("source_four_way_stable", "1".to_owned()),
            ("transient_source_mutation_detected", "0".to_owned()),
            ("source_snapshot_stable", "1".to_owned()),
            ("cargo_metadata_pre_post_stable", "1".to_owned()),
            ("driver_source_stable", "1".to_owned()),
            ("dynstat_source_stable", "1".to_owned()),
            ("dynstat_source_byte_exact_start_finish", "1".to_owned()),
            ("toolchain_contract_match_finished", "1".to_owned()),
            ("input_stable", "1".to_owned()),
            ("artifacts_stable", "1".to_owned()),
            ("final_build_environment_stable", "1".to_owned()),
            ("final_tool_identity_stable", "1".to_owned()),
            ("schedule_stable", "1".to_owned()),
            ("process_cleanup_failed", "0".to_owned()),
            ("process_containment_complete", "1".to_owned()),
            ("active_direct_child_residue", "0".to_owned()),
            ("adopted_child_residue", "0".to_owned()),
        ] {
            writeln!(output, "{key}={value}").unwrap();
        }
        for (index, error) in analysis.errors.iter().enumerate() {
            writeln!(
                output,
                "analysis_error_{}={}",
                index + 1,
                error.replace('\n', " ")
            )
            .unwrap();
        }
        output.flush().unwrap();
    }

    fn write_synthetic_semantic_evidence(
        paths: &CampaignPaths,
        config: &Config,
        fresh_aot_compile: bool,
    ) -> (Vec<ScheduleRow>, Vec<TrialRow>, Analysis) {
        let schedule = generate_schedule(config).unwrap();
        let trials = synthetic_trials(config, &schedule);
        let analysis = analyze(config, &schedule, &trials).unwrap();
        write_schedule(&paths.schedule, &schedule).unwrap();
        write_exact_output(
            &paths.trials,
            &canonical_trial_csv(&trials).unwrap(),
        )
        .unwrap();
        write_analysis(paths, &analysis).unwrap();
        let outputs = verify_semantic_closure(
            config, paths, &schedule, &trials, &analysis,
        )
        .unwrap();
        write_test_provenance(
            paths,
            config,
            &analysis,
            &outputs,
            fresh_aot_compile,
        );
        (schedule, trials, analysis)
    }

    #[test]
    fn transport_confirmatory_gate_is_strict_and_complete() {
        let mut analysis = passing_confirmatory_analysis();
        assert!(summary_cells_complete(&analysis));
        assert!(confirmatory_criterion_pass(&analysis));
        for row in analysis
            .summaries
            .iter_mut()
            .filter(|row| confirmatory_cell(row))
        {
            row.blocks = 3;
            row.sign_flip.method = "monte_carlo";
            row.sign_flip.draws = 777;
        }
        assert!(confirmatory_criterion_pass(&analysis));
        let cell = analysis
            .summaries
            .iter()
            .position(|row| row.fold == Fold::Fnv && row.control == Arm::Pipe)
            .unwrap();
        analysis.summaries[cell].lower = 1.0;
        assert!(!confirmatory_criterion_pass(&analysis));
        analysis.summaries[cell].lower = 1.01;
        analysis.summaries[cell].holm_p = 0.05;
        assert!(!confirmatory_criterion_pass(&analysis));
        analysis.summaries[cell].holm_p = 0.049;
        assert!(confirmatory_criterion_pass(&analysis));
        analysis.summaries.retain(|row| {
            !(row.fold == Fold::Crc32c && row.control == Arm::Tcp)
        });
        assert!(!confirmatory_criterion_pass(&analysis));
        assert!(!summary_cells_complete(&analysis));
    }

    #[test]
    fn host_intervals_are_descriptive_not_assigned_outcomes() {
        let mut analysis = passing_confirmatory_analysis();
        assert!(host_intervals_all_contain_one(&analysis));
        assert!(final_assigned_outcomes_pass(&analysis));
        analysis
            .summaries
            .iter_mut()
            .find(|row| row.fold == Fold::Fnv && row.control == Arm::Host)
            .unwrap()
            .lower = 1.000_001;
        assert!(!host_intervals_all_contain_one(&analysis));
        assert!(final_assigned_outcomes_pass(&analysis));
        assert!(confirmatory_criterion_pass(&analysis));
    }

    #[test]
    fn eligibility_requires_integrity_and_the_selected_contract() {
        let root = temporary_root("eligibility");
        let paths = CampaignPaths::new(&root);
        let mut analysis = passing_confirmatory_analysis();
        let mut config = test_config();
        assert!(write_eligibility_sentinel(
            &paths,
            &[],
            &[],
            &analysis,
            false,
            &config,
            true
        )
        .is_err());
        assert!(!paths.eligible.exists());
        apply_embedded_final_contract(&mut config);
        config.build_artifacts = false;
        assert!(write_eligibility_sentinel(
            &paths,
            &[],
            &[],
            &analysis,
            true,
            &config,
            true
        )
        .is_err());
        assert!(!paths.eligible.exists());
        config.build_artifacts = true;
        assert!(write_eligibility_sentinel(
            &paths,
            &[],
            &[],
            &analysis,
            true,
            &config,
            false
        )
        .is_err());
        assert!(!paths.eligible.exists());
        let (schedule, trials, replayed_analysis) =
            write_synthetic_semantic_evidence(&paths, &config, true);
        analysis = replayed_analysis;
        assert!(write_eligibility_sentinel(
            &paths, &schedule, &trials, &analysis, true, &config, true
        )
        .is_ok());
        let final_sentinel = fs::read_to_string(&paths.eligible).unwrap();
        assert!(final_sentinel.contains("EPIPE_PRIMARY_ELIGIBLE_V3"));
        assert!(final_sentinel
            .contains("evidence_scope=fresh-build-transport-confirmatory"));
        assert!(final_sentinel.contains("criterion=transport-confirmatory"));
        assert!(final_sentinel.contains("artifact_mode=build"));
        assert!(final_sentinel.contains("contract_sha256="));
        assert!(final_sentinel.contains("contract_configuration_match=1"));
        assert!(final_sentinel.contains("contract_seed_pair_index=0"));
        assert!(final_sentinel.contains("assigned_contrasts=pipe,tcp"));
        assert!(final_sentinel.contains("host_contrast=descriptive"));
        assert!(final_sentinel.contains("host_intervals_all_contain_one=1"));
        assert!(final_sentinel.contains("final_assigned_outcomes_pass=1"));
        analysis
            .summaries
            .iter_mut()
            .find(|row| row.fold == Fold::Fnv && row.control == Arm::Tcp)
            .unwrap()
            .lower = 1.0;
        config.criterion = EvidenceCriterion::TransportConfirmatory;
        config.build_artifacts = true;
        assert!(write_eligibility_sentinel(
            &paths, &schedule, &trials, &analysis, true, &config, true
        )
        .is_err());
        config.criterion = EvidenceCriterion::IntegrityOnly;
        config.build_artifacts = false;
        let (schedule, trials, analysis) =
            write_synthetic_semantic_evidence(&paths, &config, false);
        assert!(write_eligibility_sentinel(
            &paths, &schedule, &trials, &analysis, true, &config, false
        )
        .is_ok());
        assert_eq!(
            fs::read_to_string(&paths.eligible).unwrap(),
            final_sentinel
        );
        let sentinel = fs::read_to_string(&paths.integrity_eligible).unwrap();
        assert!(sentinel.contains("EPIPE_PRIMARY_INTEGRITY_ELIGIBLE_V1"));
        assert!(sentinel.contains("evidence_scope=nested-integrity-only"));
        assert!(sentinel.contains("criterion=integrity-only"));
        assert!(sentinel.contains("artifact_mode=accept"));
        assert!(sentinel.contains("confirmatory_criterion_pass=1"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn semantic_closure_rejects_raw_summary_and_provenance_mutation() {
        let root = temporary_root("semantic-closure");
        let paths = CampaignPaths::new(&root);
        let config = test_config();
        let (schedule, trials, analysis) =
            write_synthetic_semantic_evidence(&paths, &config, false);
        let outputs = verify_semantic_closure(
            &config, &paths, &schedule, &trials, &analysis,
        )
        .unwrap();
        validate_final_provenance_semantics(
            &config, &paths, &analysis, &outputs, true, false,
        )
        .unwrap();

        let mut altered_trials = trials.clone();
        let timing = altered_trials[0].timing.as_mut().unwrap();
        timing.stop_ns += 1;
        timing.elapsed_ns += 1;
        fs::write(&paths.trials, canonical_trial_csv(&altered_trials).unwrap())
            .unwrap();
        assert!(verify_semantic_closure(
            &config, &paths, &schedule, &trials, &analysis
        )
        .is_err());
        fs::write(&paths.trials, canonical_trial_csv(&trials).unwrap())
            .unwrap();

        let mut summary = fs::read(&paths.summary).unwrap();
        summary.extend_from_slice(b"forged\n");
        fs::write(&paths.summary, summary).unwrap();
        assert!(verify_semantic_closure(
            &config, &paths, &schedule, &trials, &analysis
        )
        .is_err());
        write_analysis(&paths, &analysis).unwrap();

        let provenance =
            fs::read_to_string(&paths.provenance).unwrap().replace(
                "tcp_readiness=kernel-listening-before-timing-no-polling",
                "tcp_readiness=forged",
            );
        fs::write(&paths.provenance, provenance).unwrap();
        assert!(validate_final_provenance_semantics(
            &config, &paths, &analysis, &outputs, true, false,
        )
        .is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn correlation_is_undefined_for_zero_variance() {
        assert!(correlation(&[1.0, 1.0], &[2.0, 3.0]).is_nan());
        assert!(correlation(&[1.0, 2.0], &[3.0, 3.0]).is_nan());
    }

    #[test]
    fn crc_and_fnv_oracles_are_stable() {
        assert_eq!(fnv1a(Fold::Fnv.initial(), b"abc"), 0xe71f_a219_0541_574b);
        assert_eq!(
            crc32c_software(Fold::Crc32c.initial(), b"123456789"),
            0x1cf9_6d7c
        );
    }
}
