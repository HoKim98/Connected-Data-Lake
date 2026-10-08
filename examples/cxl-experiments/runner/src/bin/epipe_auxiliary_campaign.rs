//! Reproducible auxiliary campaign for WebAssembly-originated ePipe.
//!
//! This driver replaces the project-owned V25 shell/Python orchestration.
//! GNU time and strace remain measurement tools; scheduling, process lifetime,
//! parsing, validation, statistics, provenance, and CSV emission are Rust.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr, OsString},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand, ValueEnum};
use dynstat::{
    CLOCK_ID as PRIMARY_DYNSTAT_CLOCK_ID,
    TRIAL_SCHEMA as PRIMARY_DYNSTAT_TRIAL_SCHEMA,
};
use sha2::{Digest, Sha256};
use wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};
use wasm_direct_example_cxl_experiments::{
    Arm, Fold, build_variable_names,
    consts::{
        ARMS, NATIVE_TOOLS, PRIMARY_DELEGATED_PROVENANCE_SCHEMA,
        PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY,
        PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS,
        PRIMARY_DYNSTAT_EXECUTED_SOURCE_BINDING, PRIMARY_FLAG_OPTIONS,
        PRIMARY_SOURCE_WATCH_MODE_FALLBACK, PRIMARY_SOURCE_WATCH_MODE_INOTIFY,
        PRIMARY_VALUE_OPTIONS,
        auxiliary::{
            ACTIVE_PROCESS_GROUP_SLOTS, AUXILIARY_ELIGIBILITY_HEADER,
            AUXILIARY_ELIGIBILITY_LINES, AUXILIARY_ELIGIBILITY_SENTINEL,
            AUXILIARY_EVIDENCE_MANIFEST, CGROUP2_SUPER_MAGIC,
            CODEGEN_VARIABLES, DEFAULT_PRIMARY_ARGS, FINAL_CONTRACT_RELATIVE,
            FUTEX_HEADER, GEOMETRY_ROBUSTNESS_ARTIFACT,
            LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_CREATE_RULESET_VERSION,
            LANDLOCK_MIN_ABI, LANDLOCK_RULE_PATH_BENEATH, LANDLOCK_RULE_SCHEMA,
            PRIMARY_CONTRACT_PROVENANCE_KEYS, PRIMARY_DYNSTAT_SOURCE_RELATIVE,
            PRIMARY_ELIGIBILITY_SEALING, PRIMARY_EVIDENCE_REPLAY,
            PRIMARY_INTEGRITY_SENTINEL, PRIMARY_INTEGRITY_SENTINEL_HEADER,
            PRIMARY_INTEGRITY_SENTINEL_LINES, PRIMARY_PROVENANCE_SELF_READ,
            PRIMARY_SUMMARY_HEADER, PRIMARY_TCP_LISTENER_PREPARATION,
            PRIMARY_TCP_READINESS, PRIMARY_TRIAL_HEADER,
            PRIMARY_TRIAL_TIMING_BOUNDARY, PRIMARY_TRIAL_TIMING_SOURCE_BINDING,
            PROCESS_CLEANUP_POLL, PROCESS_KILL_GRACE, PROCESS_TERM_GRACE,
            PROFILE_CGROUP_MEMORY_HEADER, PROFILE_CGROUP_PROPOSITION_HEADER,
            PROFILE_HEADER, PROFILE_INPUT_RESIDENCY_HEADER,
            PROFILE_LANDLOCK_CONTROL_HEADER, PROFILE_MEMORY_CONTROL_HEADER,
            PROFILE_PROPOSITION_HEADER, PROFILE_SCHEDULE_HEADER,
            PROFILE_TERMINAL_HEADER, SIZE_CONTRACT_PROVENANCE_KEYS,
            SIZE_CROSSOVER_ARTIFACT, SIZE_CROSSOVER_COMMON_ARTIFACT,
            SIZE_HOST_BLOCK_HEADER, SIZE_HOST_CONVERGENCE_ARTIFACT,
            SIZE_HOST_CONVERGENCE_HEADER, SWEEP_RUN_HEADER,
        },
    },
    hex, sha256_hex, sha256_read,
};

type AppResult<T> = Result<T, String>;

/// Removes `path` if it is still there, answering nothing either way.
///
/// Every caller cleans up after the observation the file served has completed
/// or failed. A file another arm removed first and a file absent from the
/// start leave the campaign in the state the caller wants, so the removal
/// goes through unchecked, and this is the one place that decision lives.
fn discard_file(path: impl AsRef<Path>) {
    drop(fs::remove_file(path));
}

/// Ends `child` without reaping it, answering nothing.
///
/// The caller reads the child's status itself immediately after, so a child
/// that has already exited leaves nothing to signal and nothing to report.
fn end_child(child: &mut Child) {
    drop(child.kill());
}

/// Reaps `child` without reading its status.
///
/// The caller has already left the child's observation outside the campaign;
/// reaping keeps a zombie out of the process table.
fn reap_child(child: &mut Child) {
    drop(child.wait());
}

/// Ends `child` and reaps it, answering nothing.
///
/// This is the teardown for a child whose arm failed ahead of its
/// observation: the caller wants zero live processes and zero zombies, and a
/// child that already exited is already in that state.
fn discard_child(child: &mut Child) {
    end_child(child);
    reap_child(child);
}

static ACTIVE_PROCESS_GROUPS: [AtomicI32; ACTIVE_PROCESS_GROUP_SLOTS] =
    [const { AtomicI32::new(0) }; ACTIVE_PROCESS_GROUP_SLOTS];
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static SUPERVISOR_CLEANUP_FAILED: AtomicBool = AtomicBool::new(false);
static ADOPTED_DESCENDANT_CLEANUP_DETECTED: AtomicBool = AtomicBool::new(false);
static PROCESS_REGISTRATION_LOCK: Mutex<()> = Mutex::new(());

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Profile,
    Futex,
    Size,
    Geometry,
}

impl Phase {
    /// Every phase of a final campaign.
    const ALL: [Self; 4] =
        [Self::Profile, Self::Futex, Self::Size, Self::Geometry];

    fn parse(value: &str) -> AppResult<Self> {
        match value {
            "profile" => Ok(Self::Profile),
            "futex" => Ok(Self::Futex),
            "size" => Ok(Self::Size),
            "geometry" => Ok(Self::Geometry),
            _ => Err(format!(
                "unknown phase {value:?}; expected profile,futex,size,geometry"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Futex => "futex",
            Self::Size => "size",
            Self::Geometry => "geometry",
        }
    }
}

fn has_complete_final_phase_set(phases: &[Phase]) -> bool {
    phases.len() == Phase::ALL.len()
        && phases.iter().copied().collect::<BTreeSet<_>>()
            == Phase::ALL.into_iter().collect()
}

fn overall_evidence_class(
    dry_run: bool,
    phases: &[Phase],
    contract_configuration_match: bool,
) -> &'static str {
    if dry_run {
        "dry_run"
    } else if has_complete_final_phase_set(phases)
        && contract_configuration_match
    {
        "final"
    } else if has_complete_final_phase_set(phases) {
        "diagnostic_contract_mismatch"
    } else {
        "diagnostic_subset"
    }
}

/// Command line of the auxiliary campaign and of its own child processes.
#[derive(Parser)]
#[command(
    name = "exp-epipe-auxiliary",
    about = "Rust-only V25 auxiliary campaign",
    long_about = "Rust-only V25 auxiliary campaign. Results are immutable: DIR is \
fresh or empty. Every spawned command is placed in its own process group and \
is terminated as a tree on timeout or interruption."
)]
struct Arguments {
    #[command(subcommand)]
    internal: Option<Internal>,
    #[command(flatten)]
    campaign: CampaignOptions,
    #[command(flatten)]
    settings: Settings,
}

/// Steps the campaign runs in its own child processes.
#[derive(Subcommand)]
enum Internal {
    /// One profile arm inside its measured scope.
    #[command(name = "__profile-arm", hide = true)]
    ProfileArm(ProfileArmOptions),
    /// One guest ePipe pair under strace.
    #[command(name = "__epipe-pair", hide = true)]
    EpipePair(ArmOptions),
    /// The futex positive control.
    #[command(name = "__futex-positive", hide = true)]
    FutexPositive,
    /// One sampler positive-control allocation.
    #[command(name = "__memory-control", hide = true)]
    MemoryControl(MemoryControlOptions),
    /// The sampler positive control split over two processes.
    #[command(name = "__memory-control-split", hide = true)]
    MemoryControlSplit(MemoryControlOptions),
    /// The live Landlock control inside its scope.
    #[command(name = "__landlock-live-control", hide = true)]
    LandlockLiveControl(LandlockControlOptions),
    /// One supervisor probe process.
    #[command(name = "__supervisor-probe", hide = true)]
    SupervisorProbe {
        #[arg(value_enum)]
        probe: SupervisorProbe,
    },
    /// The supervisor cleanup self-test.
    #[command(name = "__supervisor-self-test", hide = true)]
    SupervisorSelfTest,
}

/// Process shapes the supervisor self-test probes.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum SupervisorProbe {
    /// A leader that ignores SIGTERM.
    TermIgnore,
    /// A leader that exits while its child ignores SIGTERM.
    LeaderExitGrandchild,
    /// A leader that exits while its child leaves the session.
    LeaderExitEscapedSession,
}

/// Inputs every internal arm process receives.
#[derive(Debug, ::clap::Args)]
struct ArmOptions {
    #[arg(long)]
    runner: PathBuf,
    #[arg(long)]
    foldpipe: PathBuf,
    #[arg(long)]
    foldwindow: PathBuf,
    #[arg(long)]
    guest_wasm: PathBuf,
    #[arg(long)]
    guest_aot: PathBuf,
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    region: PathBuf,
    #[arg(long)]
    region_bytes: String,
    #[arg(long)]
    chunk_bytes: String,
    #[arg(long)]
    capacity: String,
    #[arg(long)]
    capability: String,
    #[arg(long)]
    peer_timeout_ms: String,
    #[arg(long)]
    readiness_timeout_ms: String,
    #[arg(long)]
    fold: String,
    #[arg(long)]
    cpus: String,
}

/// Inputs of one internal profile arm.
#[derive(Debug, ::clap::Args)]
struct ProfileArmOptions {
    #[command(flatten)]
    common: ArmOptions,
    #[arg(long)]
    arm: String,
    #[arg(long)]
    run_tag: String,
    #[command(flatten)]
    barrier: BarrierOptions,
}

/// Inputs of one sampler positive control.
#[derive(Debug, ::clap::Args)]
struct MemoryControlOptions {
    #[arg(long)]
    bytes: String,
    #[arg(long)]
    hold_ms: String,
    #[command(flatten)]
    barrier: BarrierOptions,
}

/// Inputs of the live Landlock control.
#[derive(Debug, ::clap::Args)]
struct LandlockControlOptions {
    #[arg(long)]
    expected_scope: PathBuf,
    #[arg(long)]
    allowed_probe: PathBuf,
    #[command(flatten)]
    barrier: BarrierOptions,
}

/// The cgroup completion barrier, supplied as a complete set or left out
/// whole.
#[derive(Debug, ::clap::Args)]
struct BarrierOptions {
    #[arg(long)]
    completion_barrier: Option<String>,
    #[arg(long)]
    release_barrier: Option<String>,
    #[arg(long)]
    barrier_token: Option<String>,
    #[arg(long)]
    barrier_timeout_ms: Option<String>,
}

/// Options of the campaign itself.
#[derive(Debug, ::clap::Args)]
struct CampaignOptions {
    /// Primary provenance root (default: nearest Cargo workspace).
    #[arg(long, help_heading = "Core options")]
    repo: Option<String>,
    /// Fresh or empty result directory (required).
    #[arg(long, help_heading = "Core options")]
    out: Option<String>,
    /// Phases: profile,futex,size,geometry.
    #[arg(
        long,
        default_value = "profile,futex,size,geometry",
        help_heading = "Core options"
    )]
    phases: String,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    runner: Option<String>,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    foldpipe: Option<String>,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    foldwindow: Option<String>,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    guest_wasm: Option<String>,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    guest_aot: Option<String>,
    /// Legacy input; every non-dry run owns fresh locked/offline production
    /// artifacts.
    #[arg(long, help_heading = "Core options")]
    primary: Option<String>,
    /// GNU time (pinned: /usr/bin/time).
    #[arg(long, help_heading = "Core options")]
    time_tool: Option<String>,
    /// strace (pinned: /usr/bin/strace).
    #[arg(long, help_heading = "Core options")]
    strace_tool: Option<String>,
    /// Transient cgroup-v2 scope launcher (pinned: /usr/bin/systemd-run).
    #[arg(long, help_heading = "Core options")]
    systemd_run_tool: Option<String>,
    /// Nonempty distinct allowed CPUs; auto-selects two otherwise.
    #[arg(long, help_heading = "Core options")]
    cpus: Option<String>,
    /// Per profile/futex arm, 1..1740.
    #[arg(long, default_value = "300", help_heading = "Core options")]
    arm_timeout_seconds: String,
    /// Per primary sweep cell, 1..1740.
    #[arg(long, default_value = "1740", help_heading = "Core options")]
    campaign_timeout_seconds: String,
    /// Runner peer timeout.
    #[arg(long, default_value = "30000", help_heading = "Core options")]
    peer_timeout_ms: String,
    /// TCP readiness bound; defaults to min(10000, arm timeout).
    #[arg(long, help_heading = "Core options")]
    readiness_timeout_ms: Option<String>,
    /// Region SIZE.
    #[arg(long, default_value = "64M", help_heading = "Core options")]
    region_bytes: String,
    /// Power-of-two chunk SIZE.
    #[arg(long, default_value = "64K", help_heading = "Core options")]
    chunk_bytes: String,
    /// Bounded credits.
    #[arg(long, default_value = "16", help_heading = "Core options")]
    capacity: String,
    /// Guest capability.
    #[arg(long, default_value = "25", help_heading = "Core options")]
    capability: String,
    /// Ascending guest payload sizes (default: 1M,64M,1G).
    #[arg(long, help_heading = "Profile/futex")]
    profile_streams: Option<String>,
    /// Legacy single-size diagnostic alias.
    #[arg(long, help_heading = "Profile/futex")]
    profile_stream_bytes: Option<String>,
    /// Max conservative delta-RSS/delta-stream.
    #[arg(long, default_value = "0.1", help_heading = "Profile/futex")]
    profile_max_rss_slope: String,
    /// Max largest-size RSS/stream ratio.
    #[arg(long, default_value = "0.1", help_heading = "Profile/futex")]
    profile_max_largest_rss_ratio: String,
    /// Max conservative cgroup memory.peak/stream slope.
    #[arg(long, default_value = "0.1", help_heading = "Profile/futex")]
    profile_max_cgroup_slope: String,
    /// Max largest-size cgroup memory.peak/stream ratio.
    #[arg(long, default_value = "0.1", help_heading = "Profile/futex")]
    profile_max_largest_cgroup_ratio: String,
    /// Live cgroup-v2 snapshot cadence.
    #[arg(long, default_value = "2", help_heading = "Profile/futex")]
    profile_memory_sample_interval_ms: String,
    /// Sampler positive-control allocation.
    #[arg(long, default_value = "32M", help_heading = "Profile/futex")]
    profile_memory_control_bytes: String,
    /// Sampler positive-control hold time.
    #[arg(long, default_value = "250", help_heading = "Profile/futex")]
    profile_memory_control_hold_ms: String,
    /// Minimum baseline-adjusted recovered allocation fraction.
    #[arg(long, default_value = "0.75", help_heading = "Profile/futex")]
    profile_memory_control_min_delta_ratio: String,
    /// Minimum split-control cgroup process HWM.
    #[arg(long, default_value = "3", help_heading = "Profile/futex")]
    profile_memory_control_min_split_members: String,
    /// Bound for transient scope removal.
    #[arg(long, default_value = "1000", help_heading = "Profile/futex")]
    profile_cgroup_cleanup_timeout_ms: String,
    /// Profile blocks.
    #[arg(long, default_value = "2", help_heading = "Profile/futex")]
    profile_blocks: String,
    /// Profile folds.
    #[arg(long, default_value = "fnv,crc32c", help_heading = "Profile/futex")]
    profile_folds: String,
    /// Profile seed.
    #[arg(long, default_value = "2501", help_heading = "Profile/futex")]
    profile_seed: String,
    /// Futex stream SIZE (default: 256M).
    #[arg(long, help_heading = "Profile/futex")]
    futex_stream_bytes: Option<String>,
    /// Futex fold, fnv or crc32c.
    #[arg(long, default_value = "crc32c", help_heading = "Profile/futex")]
    futex_fold: String,
    /// Size sweep streams.
    #[arg(
        long,
        default_value = "1M,16M,64M,256M,1G",
        help_heading = "Primary sweeps"
    )]
    size_streams: String,
    /// Size sweep blocks.
    #[arg(long, default_value = "12", help_heading = "Primary sweeps")]
    size_blocks: String,
    /// Configured sign-change lower endpoint.
    #[arg(long, default_value = "1M", help_heading = "Primary sweeps")]
    size_crossover_lower: String,
    /// Configured sign-change upper endpoint.
    #[arg(long, default_value = "1G", help_heading = "Primary sweeps")]
    size_crossover_upper: String,
    /// Strict endpoint Holm bound, 0 < X <= 1.
    #[arg(long, default_value = "0.05", help_heading = "Primary sweeps")]
    size_crossover_max_holm_p: String,
    /// Assigned fast tail.
    #[arg(long, default_value = "1G", help_heading = "Primary sweeps")]
    size_max_stream: String,
    /// Assigned controls.
    #[arg(long, default_value = "pipe,tcp", help_heading = "Primary sweeps")]
    size_controls: String,
    /// Max 1GiB guest/host |ln ratio|.
    #[arg(long, default_value = "0.02", help_heading = "Primary sweeps")]
    size_max_host_abs_log_ratio: String,
    /// Max |delta guest-host seconds|/delta-byte in ns/B.
    #[arg(long, default_value = "0.05", help_heading = "Primary sweeps")]
    size_max_guest_host_slope_ns_per_byte: String,
    /// Geometry stream SIZE.
    #[arg(long, default_value = "256M", help_heading = "Primary sweeps")]
    geometry_stream_bytes: String,
    /// Chunks at most this size gate the >1 direction; larger chunks are
    /// recorded descriptively.
    #[arg(long, default_value = "64K", help_heading = "Primary sweeps")]
    geometry_direction_scope_chunk_bytes: String,
    /// Geometry chunks.
    #[arg(
        long,
        default_value = "16K,64K,256K",
        help_heading = "Primary sweeps"
    )]
    geometry_chunks: String,
    /// Geometry capacities.
    #[arg(long, default_value = "4,16,64", help_heading = "Primary sweeps")]
    geometry_capacities: String,
    /// Geometry blocks.
    #[arg(long, default_value = "2", help_heading = "Primary sweeps")]
    geometry_blocks: String,
    /// Fair envelope ceiling (default: pipe-max-size).
    #[arg(long, help_heading = "Primary sweeps")]
    geometry_max_transport_bytes: Option<String>,
    /// fair or diagnostic: exclude or separately classify cells above the
    /// ceiling.
    #[arg(long, default_value = "fair", help_heading = "Primary sweeps")]
    geometry_outside_envelope: String,
    /// Primary rotations.
    #[arg(long, default_value = "5", help_heading = "Primary sweeps")]
    primary_rotations: String,
    /// Primary warmups.
    #[arg(long, default_value = "1", help_heading = "Primary sweeps")]
    primary_warmups: String,
    /// Sweep seed.
    #[arg(long, default_value = "2525", help_heading = "Primary sweeps")]
    sweep_seed: String,
    /// Payload seed (decimal input).
    #[arg(long, default_value = "9495", help_heading = "Primary sweeps")]
    payload_seed: String,
    /// Primary summary name (default: epipe_primary_summary.csv).
    #[arg(long, help_heading = "Primary sweeps")]
    primary_summary_name: Option<String>,
    /// Source scope added to the mandatory closure; repeatable.
    #[arg(long, help_heading = "Core options")]
    source_scope: Vec<PathBuf>,
    /// Futex lock-audit scope added to the mandatory protocol scopes;
    /// repeatable.
    #[arg(long, help_heading = "Core options")]
    lock_scope: Vec<PathBuf>,
    /// Forbidden: delegated cell identity and evidence paths are canonical.
    #[arg(long, hide = true)]
    primary_arg: Vec<String>,
    /// Commit schedules and config alone, spawning zero commands and payloads.
    #[arg(long, help_heading = "Primary sweeps")]
    dry_run: bool,
}

/// Values the campaign reads from its environment.
#[derive(Clone, Debug, ::clap::Args)]
struct Settings {
    /// Directory of transient files.
    #[arg(long, env = "TMPDIR", default_value = "/tmp")]
    temporary_root: PathBuf,
    /// Executable search path.
    #[arg(long, env = "PATH", hide_env_values = true)]
    search_path: Option<OsString>,
    /// Cargo home directory.
    #[arg(long, env = "CARGO_HOME", hide_env_values = true)]
    cargo_home: Option<PathBuf>,
    /// Home directory holding the default Cargo home.
    #[arg(long, env = "HOME", hide_env_values = true)]
    home: Option<PathBuf>,
    #[command(flatten)]
    contract: ContractVariables,
    #[command(flatten)]
    build_variables: BuildVariables,
}

/// Values of the `${NAME}` placeholders in the source-frozen contract.
#[derive(Clone, Debug, ::clap::Args)]
#[command(next_help_heading = "Contract variables")]
struct ContractVariables {
    /// Contract `cpus`.
    #[arg(long, env = "CXL_AUXILIARY_CPUS")]
    contract_cpus: Option<String>,
    /// Contract `toolchain_sysroot`.
    #[arg(long, env = "CXL_AUXILIARY_TOOLCHAIN_SYSROOT")]
    contract_toolchain_sysroot: Option<String>,
    /// Contract `toolchain_cargo`.
    #[arg(long, env = "CXL_AUXILIARY_TOOLCHAIN_CARGO")]
    contract_toolchain_cargo: Option<String>,
    /// Contract `toolchain_rustc`.
    #[arg(long, env = "CXL_AUXILIARY_TOOLCHAIN_RUSTC")]
    contract_toolchain_rustc: Option<String>,
}

impl ContractVariables {
    /// Answers the value of the contract placeholder `variable`.
    fn value(&self, variable: &str) -> AppResult<String> {
        let value = match variable {
            "CXL_AUXILIARY_CPUS" => &self.contract_cpus,
            "CXL_AUXILIARY_TOOLCHAIN_SYSROOT" => {
                &self.contract_toolchain_sysroot
            }
            "CXL_AUXILIARY_TOOLCHAIN_CARGO" => &self.contract_toolchain_cargo,
            "CXL_AUXILIARY_TOOLCHAIN_RUSTC" => &self.contract_toolchain_rustc,
            _ => {
                return Err(format!(
                    "contract placeholder {variable} names no runner option"
                ));
            }
        };
        value
            .clone()
            .ok_or_else(|| format!("set {variable} in .env"))
    }
}

/// Build variables the audit reads that are set, each one a hidden option
/// with its `env` name.
#[derive(Clone, Debug, Default)]
struct BuildVariables(Vec<(OsString, OsString)>);

impl ::clap::FromArgMatches for BuildVariables {
    fn from_arg_matches(
        matches: &::clap::ArgMatches,
    ) -> Result<Self, ::clap::Error> {
        Ok(Self(
            build_variable_names()
                .into_iter()
                .filter_map(|name| {
                    let value = matches.get_one::<OsString>(&name)?.clone();
                    Some((OsString::from(name), value))
                })
                .collect(),
        ))
    }

    fn update_from_arg_matches(
        &mut self,
        matches: &::clap::ArgMatches,
    ) -> Result<(), ::clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl ::clap::Args for BuildVariables {
    fn augment_args(command: ::clap::Command) -> ::clap::Command {
        command.args(build_variable_names().into_iter().map(|name| {
            ::clap::Arg::new(name.clone())
                .long(name.clone())
                .env(name)
                .hide(true)
                .hide_env_values(true)
                .value_parser(::clap::value_parser!(OsString))
        }))
    }

    fn augment_args_for_update(command: ::clap::Command) -> ::clap::Command {
        Self::augment_args(command)
    }
}

#[derive(Clone, Debug)]
struct Config {
    repo: PathBuf,
    out: PathBuf,
    self_executable: PathBuf,
    phases: Vec<Phase>,
    runner: Option<PathBuf>,
    foldpipe: Option<PathBuf>,
    foldwindow: Option<PathBuf>,
    guest_wasm: Option<PathBuf>,
    guest_aot: Option<PathBuf>,
    primary: Option<PathBuf>,
    time_tool: PathBuf,
    strace_tool: PathBuf,
    systemd_run_tool: PathBuf,
    cpus: Vec<usize>,
    arm_timeout: Duration,
    campaign_timeout: Duration,
    peer_timeout_ms: u64,
    readiness_timeout_ms: u64,
    region_bytes: u64,
    chunk_bytes: u64,
    capacity: u64,
    capability: u64,
    profile_streams: Vec<u64>,
    profile_max_rss_slope: f64,
    profile_max_largest_rss_ratio: f64,
    profile_max_cgroup_slope: f64,
    profile_max_largest_cgroup_ratio: f64,
    profile_memory_sample_interval: Duration,
    profile_memory_control_bytes: u64,
    profile_memory_control_hold: Duration,
    profile_memory_control_min_delta_ratio: f64,
    profile_memory_control_min_split_members: usize,
    profile_cgroup_cleanup_timeout: Duration,
    profile_landlock_abi: i32,
    profile_blocks: usize,
    profile_folds: Vec<Fold>,
    profile_seed: u64,
    futex_stream_bytes: u64,
    futex_fold: Fold,
    size_streams: Vec<u64>,
    size_blocks: usize,
    size_crossover_lower_bytes: u64,
    size_crossover_upper_bytes: u64,
    size_crossover_max_holm_p: f64,
    size_max_stream_bytes: u64,
    size_controls: Vec<Arm>,
    size_max_host_abs_log_ratio: f64,
    size_max_guest_host_slope_ns_per_byte: f64,
    geometry_stream_bytes: u64,
    geometry_direction_scope_chunk_bytes: u64,
    geometry_chunks: Vec<u64>,
    geometry_capacities: Vec<u64>,
    geometry_max_transport_bytes: u64,
    geometry_diagnostic_outside_envelope: bool,
    geometry_blocks: usize,
    primary_rotations: usize,
    primary_warmups: usize,
    sweep_seed: u64,
    payload_seed: u64,
    primary_args: Vec<String>,
    primary_summary_name: String,
    source_scopes: Vec<PathBuf>,
    lock_scopes: Vec<PathBuf>,
    cargo_metadata: Vec<u8>,
    cargo_metadata_sha256: String,
    closure_packages: Vec<String>,
    toolchain: ToolchainIdentity,
    time_tool_identity: PinnedToolIdentity,
    strace_tool_identity: PinnedToolIdentity,
    systemd_run_tool_identity: PinnedToolIdentity,
    dry_run: bool,
    invocation: String,
    settings: Settings,
}

#[derive(Clone, Debug)]
struct ToolchainIdentity {
    sysroot: PathBuf,
    cargo: PathBuf,
    rustc: PathBuf,
    cargo_sha256: String,
    rustc_sha256: String,
    cargo_release: String,
    cargo_commit: String,
    rustc_release: String,
    rustc_commit: String,
    cargo_verbose_version: String,
    rustc_verbose_version: String,
    cargo_pinned: PinnedExecutable,
    rustc_pinned: PinnedExecutable,
}

#[derive(Clone, Debug)]
struct PinnedToolIdentity {
    path: PathBuf,
    sha256: String,
    version: String,
    pinned: PinnedExecutable,
}

#[derive(Clone, Debug)]
struct PinnedExecutable {
    label: String,
    configured_path: PathBuf,
    canonical_path: PathBuf,
    expected_sha256: String,
    file: Arc<File>,
    executable_path: PathBuf,
    device: u64,
    inode: u64,
}

fn parse_final_contract(
    text: &str,
    variables: &ContractVariables,
) -> AppResult<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        if line.trim() != line {
            return Err(format!(
                "contract line {} has surrounding whitespace",
                index + 1
            ));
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
            ));
        }
        let resolved;
        let value = if let Some(variable) =
            value.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
        {
            resolved = variables.value(variable)?;
            resolved.as_str()
        } else {
            value
        };
        if values.insert(key.into(), value.into()).is_some() {
            return Err(format!("duplicate contract key {key:?}"));
        }
    }
    if values.is_empty() {
        return Err("auxiliary final contract is empty".into());
    }
    Ok(values)
}

fn geometry_contract_cells(
    config: &Config,
    assigned: bool,
) -> AppResult<String> {
    let mut cells = Vec::new();
    for &chunk in &config.geometry_chunks {
        for &capacity in &config.geometry_capacities {
            let bytes = chunk
                .checked_mul(capacity)
                .ok_or("geometry contract cell overflows u64")?;
            if (bytes <= config.geometry_max_transport_bytes) == assigned {
                cells.push(format!("{chunk}:{capacity}"));
            }
        }
    }
    Ok(if cells.is_empty() {
        "none".into()
    } else {
        cells.join(",")
    })
}

fn observed_final_contract(
    config: &Config,
) -> AppResult<BTreeMap<String, String>> {
    let phases = config
        .phases
        .iter()
        .map(|phase| phase.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let folds = config
        .profile_folds
        .iter()
        .map(|fold| fold.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let size_controls = config
        .size_controls
        .iter()
        .map(|control| control.as_str())
        .collect::<Vec<_>>()
        .join(",");
    Ok([
        ("contract", "epipe-auxiliary".into()),
        ("phases", phases),
        ("profile_streams", join_numbers(&config.profile_streams)),
        ("profile_folds", folds),
        ("profile_blocks", config.profile_blocks.to_string()),
        (
            "profile_max_rss_slope",
            format!("{:.9}", config.profile_max_rss_slope),
        ),
        (
            "profile_max_largest_rss_ratio",
            format!("{:.9}", config.profile_max_largest_rss_ratio),
        ),
        (
            "profile_max_cgroup_slope",
            format!("{:.9}", config.profile_max_cgroup_slope),
        ),
        (
            "profile_max_largest_cgroup_ratio",
            format!("{:.9}", config.profile_max_largest_cgroup_ratio),
        ),
        (
            "profile_memory_sample_interval_ms",
            config
                .profile_memory_sample_interval
                .as_millis()
                .to_string(),
        ),
        (
            "profile_memory_control_bytes",
            config.profile_memory_control_bytes.to_string(),
        ),
        (
            "profile_memory_control_hold_ms",
            config.profile_memory_control_hold.as_millis().to_string(),
        ),
        (
            "profile_memory_control_min_delta_ratio",
            format!("{:.9}", config.profile_memory_control_min_delta_ratio),
        ),
        (
            "profile_memory_control_min_split_members",
            config.profile_memory_control_min_split_members.to_string(),
        ),
        (
            "profile_cgroup_cleanup_timeout_ms",
            config
                .profile_cgroup_cleanup_timeout
                .as_millis()
                .to_string(),
        ),
        (
            "profile_cgroup_metric",
            "aggregate-cgroup-accounted-memory-hwm".into(),
        ),
        ("profile_cgroup_scope_slice", "app.slice".into()),
        ("profile_cgroup_pids_peak", "required".into()),
        (
            "profile_cgroup_membership",
            "direct-cgroup-procs-equals-bracketed-live-pgid-pid-start-ticks"
                .into(),
        ),
        (
            "profile_cgroup_lifecycle",
            "completion-post-completion-snapshot-release-removal".into(),
        ),
        ("profile_cgroup_memory_events", "zero".into()),
        ("profile_cgroup_swap_peak_events", "zero".into()),
        (
            "profile_cgroup_major_faults",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "profile_cgroup_membership_write_guard",
            "landlock-inherited-write-file-deny-by-default".into(),
        ),
        (
            "profile_cgroup_guard_scope",
            "direct-cgroup-file-write-open".into(),
        ),
        (
            "profile_cgroup_control_channel_assumption",
            "source-frozen-trusted-workload".into(),
        ),
        ("profile_landlock_min_abi", LANDLOCK_MIN_ABI.to_string()),
        ("profile_landlock_handled_access", "write-file".into()),
        (
            "profile_landlock_write_allowlist",
            "evidence-work-subtree,/dev/null".into(),
        ),
        (
            "profile_landlock_inherited_fd_gate",
            "zero-writable-cgroup-fds".into(),
        ),
        (
            "profile_landlock_live_control",
            "allowlisted-write-success;app-slice-and-own-scope-cgroup-procs-write-open-eacces"
                .into(),
        ),
        (
            "profile_landlock_rule_schema_sha256",
            sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes()),
        ),
        (
            "profile_input_preparation",
            "sha256-and-both-fold-full-read-before-scope".into(),
        ),
        (
            "profile_input_residency_claim",
            "supervisor-pinned-same-inode-all-pages-resident-before-and-after"
                .into(),
        ),
        (
            "profile_measured_scope_major_faults",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "profile_measured_scope_block_inputs",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "eligibility_authority",
            "root-eligible-sentinel-plus-exact-evidence-manifest-replay"
                .into(),
        ),
        (
            "eligibility_sentinel_schema",
            AUXILIARY_ELIGIBILITY_HEADER.into(),
        ),
        (
            "evidence_manifest_scope",
            "exact-regular-file-tree-excluding-root-manifest-and-sentinel"
                .into(),
        ),
        (
            "evidence_manifest_replay",
            "required-path-set-and-sha256".into(),
        ),
        (
            "eligibility_sentinel_order",
            "manifest-seal-replay-then-atomic-sentinel".into(),
        ),
        (
            "auxiliary_provenance_semantic_replay",
            "all-eligibility-critical-fields".into(),
        ),
        (
            "auxiliary_profile_semantic_replay",
            "exact-schedule-pinned-input-time-terminal-scope-memory-and-landlock-controls"
                .into(),
        ),
        (
            "auxiliary_futex_semantic_replay",
            "exact-lifecycle-trace-terminal-and-seeded-input".into(),
        ),
        (
            "auxiliary_sweep_semantic_replay",
            "exact-full-run-header-and-nested-evidence".into(),
        ),
        ("profile_seed", config.profile_seed.to_string()),
        ("build_environment_overrides", "absent".into()),
        (
            "external_cargo_config",
            if external_cargo_config_absent(&config.repo, &config.settings)? {
                "absent".into()
            } else {
                "present".into()
            },
        ),
        ("aot_mode", "fresh".into()),
        ("input_mode", "seed-generated".into()),
        ("primary_nested_trial_columns", PRIMARY_TRIAL_HEADER.len().to_string()),
        ("primary_timing_authority", "dynstat".into()),
        (
            "primary_timing_schema",
            PRIMARY_DYNSTAT_TRIAL_SCHEMA.into(),
        ),
        ("primary_timing_clock", PRIMARY_DYNSTAT_CLOCK_ID.into()),
        (
            "primary_timing_boundary",
            PRIMARY_TRIAL_TIMING_BOUNDARY.into(),
        ),
        ("primary_timing_unit", "integer-nanoseconds".into()),
        ("primary_timing_status", "complete".into()),
        ("primary_timing_oracle", "outside".into()),
        (
            "primary_timing_seconds",
            "derived-from-elapsed-ns-after-stop".into(),
        ),
        (
            "primary_timing_source_binding",
            PRIMARY_TRIAL_TIMING_SOURCE_BINDING.into(),
        ),
        (
            "primary_output_semantic_self_read",
            "required".into(),
        ),
        ("primary_raw_to_summary_replay", "required".into()),
        ("primary_evidence_replay", PRIMARY_EVIDENCE_REPLAY.into()),
        (
            "primary_provenance_self_read",
            PRIMARY_PROVENANCE_SELF_READ.into(),
        ),
        (
            "primary_eligibility_sealing",
            PRIMARY_ELIGIBILITY_SEALING.into(),
        ),
        (
            "primary_dynstat_source_stability",
            "byte-exact-start-finish".into(),
        ),
        (
            "primary_tcp_listener_preparation",
            PRIMARY_TCP_LISTENER_PREPARATION.into(),
        ),
        ("primary_tcp_readiness", PRIMARY_TCP_READINESS.into()),
        (
            "primary_integrity_sentinel",
            PRIMARY_INTEGRITY_SENTINEL_HEADER.into(),
        ),
        (
            "primary_integrity_sentinel_lines",
            PRIMARY_INTEGRITY_SENTINEL_LINES.to_string(),
        ),
        (
            "primary_integrity_hashes",
            "schedule,summary,ratios,trials,provenance".into(),
        ),
        ("futex_stream_bytes", config.futex_stream_bytes.to_string()),
        ("futex_fold", config.futex_fold.as_str().into()),
        ("futex_positive_control", "required".into()),
        ("size_streams", join_numbers(&config.size_streams)),
        ("size_blocks", config.size_blocks.to_string()),
        (
            "size_crossover_lower_bytes",
            config.size_crossover_lower_bytes.to_string(),
        ),
        (
            "size_crossover_upper_bytes",
            config.size_crossover_upper_bytes.to_string(),
        ),
        (
            "size_crossover_max_holm_p",
            format!("{:.9}", config.size_crossover_max_holm_p),
        ),
        (
            "size_max_stream_bytes",
            config.size_max_stream_bytes.to_string(),
        ),
        ("size_controls", size_controls),
        ("size_host_convergence", "absolute-log-band-and-slope".into()),
        ("size_host_ci_role", "descriptive".into()),
        (
            "size_max_host_abs_log_ratio",
            format!("{:.9}", config.size_max_host_abs_log_ratio),
        ),
        (
            "size_max_guest_host_slope_ns_per_byte",
            format!("{:.9}", config.size_max_guest_host_slope_ns_per_byte),
        ),
        (
            "geometry_stream_bytes",
            config.geometry_stream_bytes.to_string(),
        ),
        (
            "geometry_direction_scope_chunk_bytes",
            config.geometry_direction_scope_chunk_bytes.to_string(),
        ),
        ("geometry_chunks", join_numbers(&config.geometry_chunks)),
        (
            "geometry_capacities",
            join_numbers(&config.geometry_capacities),
        ),
        (
            "geometry_fair_envelope_bytes",
            config.geometry_max_transport_bytes.to_string(),
        ),
        (
            "geometry_outside_envelope",
            if config.geometry_diagnostic_outside_envelope {
                "diagnostic".into()
            } else {
                "fair".into()
            },
        ),
        (
            "geometry_assigned_fair_cells",
            geometry_contract_cells(config, true)?,
        ),
        (
            "geometry_excluded_diagnostic_cells",
            geometry_contract_cells(config, false)?,
        ),
        ("geometry_blocks", config.geometry_blocks.to_string()),
        ("primary_rotations", config.primary_rotations.to_string()),
        ("primary_warmups", config.primary_warmups.to_string()),
        ("cpus", join_numbers(&config.cpus)),
        ("region_bytes", config.region_bytes.to_string()),
        ("chunk_bytes", config.chunk_bytes.to_string()),
        ("capacity", config.capacity.to_string()),
        ("capability", config.capability.to_string()),
        (
            "arm_timeout_seconds",
            config.arm_timeout.as_secs().to_string(),
        ),
        (
            "campaign_timeout_seconds",
            config.campaign_timeout.as_secs().to_string(),
        ),
        ("peer_timeout_ms", config.peer_timeout_ms.to_string()),
        (
            "readiness_timeout_ms",
            config.readiness_timeout_ms.to_string(),
        ),
        ("sweep_seed", config.sweep_seed.to_string()),
        ("payload_seed", config.payload_seed.to_string()),
        ("time_tool", path_arg(&config.time_tool_identity.path)?),
        ("time_tool_sha256", config.time_tool_identity.sha256.clone()),
        (
            "time_tool_version",
            config.time_tool_identity.version.clone(),
        ),
        ("strace_tool", path_arg(&config.strace_tool_identity.path)?),
        (
            "strace_tool_sha256",
            config.strace_tool_identity.sha256.clone(),
        ),
        (
            "strace_tool_version",
            config.strace_tool_identity.version.clone(),
        ),
        (
            "systemd_run_tool",
            path_arg(&config.systemd_run_tool_identity.path)?,
        ),
        (
            "systemd_run_tool_sha256",
            config.systemd_run_tool_identity.sha256.clone(),
        ),
        (
            "systemd_run_tool_version",
            config.systemd_run_tool_identity.version.clone(),
        ),
        ("toolchain_sysroot", path_arg(&config.toolchain.sysroot)?),
        ("toolchain_cargo", path_arg(&config.toolchain.cargo)?),
        (
            "toolchain_cargo_sha256",
            config.toolchain.cargo_sha256.clone(),
        ),
        (
            "toolchain_cargo_release",
            config.toolchain.cargo_release.clone(),
        ),
        (
            "toolchain_cargo_commit",
            config.toolchain.cargo_commit.clone(),
        ),
        ("toolchain_rustc", path_arg(&config.toolchain.rustc)?),
        (
            "toolchain_rustc_sha256",
            config.toolchain.rustc_sha256.clone(),
        ),
        (
            "toolchain_rustc_release",
            config.toolchain.rustc_release.clone(),
        ),
        (
            "toolchain_rustc_commit",
            config.toolchain.rustc_commit.clone(),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value))
    .collect())
}

fn final_contract_evidence(config: &Config) -> AppResult<(PathBuf, String)> {
    let path = config.repo.join(FINAL_CONTRACT_RELATIVE);
    let disk = final_contract_text(&config.repo)?;
    parse_final_contract(&disk, &config.settings.contract)?;
    Ok((path, sha256_hex(disk.as_bytes())))
}

/// Reads the auxiliary final contract of the repository at `repo`.
fn final_contract_text(repo: &Path) -> AppResult<String> {
    let path = repo.join(FINAL_CONTRACT_RELATIVE);
    let metadata = fs::symlink_metadata(&path).map_err(|e| {
        format!("stat auxiliary final contract {}: {e}", path.display())
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "auxiliary final contract is not a regular non-symlink file: {}",
            path.display()
        ));
    }
    fs::read_to_string(&path).map_err(|e| {
        format!("read auxiliary final contract {}: {e}", path.display())
    })
}

/// The identities a run reads off the machine it ran on rather than off the
/// frozen configuration.
///
/// A tool's build and its version string are the disk's answer at the moment
/// of the run. The record keeps them for its reader, and the frozen
/// configuration leaves them open, because a pinned build names one
/// installation and turns every toolchain or distribution update into a
/// stopped run that says nothing about the measurement. The frozen
/// configuration pins which program runs, by absolute path.
fn observed_only_contract_keys() -> &'static [&'static str] {
    &[
        "time_tool_sha256",
        "time_tool_version",
        "strace_tool_sha256",
        "strace_tool_version",
        "systemd_run_tool_sha256",
        "systemd_run_tool_version",
        "toolchain_cargo_sha256",
        "toolchain_cargo_release",
        "toolchain_cargo_commit",
        "toolchain_rustc_sha256",
        "toolchain_rustc_release",
        "toolchain_rustc_commit",
    ]
}

fn final_contract_configuration_match(config: &Config) -> AppResult<bool> {
    Ok(final_contract_differences(config)?.is_empty())
}

fn final_contract_differences(config: &Config) -> AppResult<String> {
    final_contract_evidence(config)?;
    let expected = parse_final_contract(
        &final_contract_text(&config.repo)?,
        &config.settings.contract,
    )?;
    let mut observed = observed_final_contract(config)?;
    for key in observed_only_contract_keys() {
        observed.remove(*key);
    }
    Ok(expected
        .keys()
        .chain(observed.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|key| expected.get(*key) != observed.get(*key))
        .map(|key| {
            format!(
                "{key}:expected={:?}:observed={:?}",
                expected.get(key),
                observed.get(key)
            )
        })
        .collect::<Vec<_>>()
        .join(";"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduleRow {
    block: usize,
    fold: Fold,
    rotation: usize,
    position: usize,
    arm: Arm,
    stream_bytes: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegularFileIdentity {
    device: u64,
    inode: u64,
    length: u64,
}

#[derive(Debug)]
struct ProfileInputResidencyEvidence {
    payload_path: String,
    identity: RegularFileIdentity,
    page_size: u64,
    page_count: u64,
    mapped_bytes: u64,
    locked_bytes: u64,
    vmlck_baseline_bytes: u64,
    vmlck_pinned_bytes: u64,
    vmlck_restored_bytes: u64,
    resident_pages_before: u64,
    resident_pages_after: u64,
    payload_sha256_before: String,
    payload_sha256_after: String,
    expected_fold_value: u64,
    observed_fold_value_after: u64,
}

struct PinnedProfilePayload {
    file: File,
    path: PathBuf,
    address: *mut ::libc::c_void,
    mapped_length: usize,
    identity: RegularFileIdentity,
    page_size: u64,
    page_count: u64,
    locked_bytes: u64,
    vmlck_baseline_bytes: u64,
    vmlck_pinned_bytes: u64,
    resident_pages_before: u64,
    payload_sha256_before: String,
    expected_fold_value: u64,
    fold: Fold,
    active: bool,
}

#[derive(Clone, Debug)]
struct SweepCell {
    kind: &'static str,
    label: String,
    stream_bytes: u64,
    region_bytes: u64,
    chunk_bytes: u64,
    capacity: u64,
    blocks: usize,
    seed: u64,
}

#[derive(Debug)]
struct RunResult {
    status: ExitStatus,
    timed_out: bool,
    descendants_cleaned: bool,
    wall: Duration,
    memory_peak: Option<ProcessGroupMemoryPeak>,
}

#[derive(Clone, Debug, Default)]
struct ProcessGroupMemoryPeak {
    sample_attempts: u64,
    complete_samples: u64,
    sample_errors: u64,
    cgroup_unit: String,
    cgroup_path: String,
    cgroup_pre_scope_observations: u64,
    cgroup_lifecycle_incomplete: u64,
    cgroup_integrity_errors: u64,
    first_integrity_error: String,
    cgroup_parent_write_open_control: bool,
    cgroup_peak_bytes: u64,
    cgroup_max_current_bytes: u64,
    cgroup_swap_peak_bytes: u64,
    cgroup_max_members: usize,
    cgroup_pids_peak: u64,
    cgroup_major_faults: u64,
    cgroup_low_events: u64,
    cgroup_high_events: u64,
    cgroup_max_events: u64,
    cgroup_oom_events: u64,
    cgroup_oom_kill_events: u64,
    cgroup_oom_group_kill_events: u64,
    cgroup_swap_high_events: u64,
    cgroup_swap_max_events: u64,
    cgroup_observed: bool,
    completion_observed: bool,
    completion_sample_floor: u64,
    release_written: bool,
    cgroup_removed: bool,
}

#[derive(Clone, Debug)]
struct CgroupScopeSpec {
    unit: String,
    expected_relative_path: PathBuf,
    completion_path: PathBuf,
    release_path: PathBuf,
    expected_completion: String,
    expected_release: String,
    cleanup_timeout: Duration,
    write_root: PathBuf,
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

struct CgroupMemorySnapshot {
    current_bytes: u64,
    peak_bytes: u64,
    swap_peak_bytes: u64,
    pids_peak: u64,
    major_faults: u64,
    events: BTreeMap<String, u64>,
    swap_events: BTreeMap<String, u64>,
    members: BTreeSet<i32>,
}

struct ProcessGroupGuard {
    slot: usize,
    pgid: i32,
    armed: bool,
}

struct SourceMutationWatch {
    stop: Arc<AtomicBool>,
    mutated: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    fallback_initial: Option<BTreeMap<PathBuf, SourceMutationStamp>>,
    mode: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceMutationStamp {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

struct SourceWatchPlan {
    directories: BTreeSet<PathBuf>,
    system_max_watches: usize,
    watch_budget: usize,
}

fn source_watch_plan(
    repo: &Path,
    manifest: &BTreeMap<String, String>,
) -> AppResult<SourceWatchPlan> {
    let mut directories = BTreeSet::new();
    for relative in manifest.keys() {
        let relative_path = Path::new(relative);
        let parent = relative_path.parent().ok_or_else(|| {
            format!("source has no parent for mutation watch: {relative}")
        })?;
        if parent.components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some("target" | ".git" | "__pycache__")
            )
        }) {
            return Err(format!(
                "forbidden build/cache directory entered source watch plan: {relative}"
            ));
        }
        let mut ancestor = Some(parent);
        while let Some(directory) = ancestor {
            directories.insert(repo.join(directory));
            if directory.as_os_str().is_empty() {
                break;
            }
            ancestor = directory.parent();
        }
    }
    let system_max_watches =
        fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
            .map_err(|e| format!("read inotify watch ceiling: {e}"))?
            .trim()
            .parse::<usize>()
            .map_err(|_| {
                "inotify watch ceiling is not an integer".to_string()
            })?;
    let watch_budget = (system_max_watches / 8).max(1);
    if directories.len() > watch_budget {
        return Err(format!(
            "recursive source watch plan is too broad: directories={} budget={} system_max_watches={system_max_watches}",
            directories.len(),
            watch_budget
        ));
    }
    Ok(SourceWatchPlan {
        directories,
        system_max_watches,
        watch_budget,
    })
}

fn source_mutation_stamps(
    repo: &Path,
    manifest: &BTreeMap<String, String>,
) -> AppResult<BTreeMap<PathBuf, SourceMutationStamp>> {
    let mut paths = BTreeSet::new();
    for relative in manifest.keys() {
        let source = repo.join(relative);
        paths.insert(source.clone());
        let mut ancestor = source.parent();
        while let Some(directory) = ancestor {
            if !directory.starts_with(repo) {
                break;
            }
            paths.insert(directory.to_path_buf());
            if directory == repo {
                break;
            }
            ancestor = directory.parent();
        }
    }
    let mut stamps = BTreeMap::new();
    for path in paths {
        let metadata = fs::symlink_metadata(&path).map_err(|e| {
            format!("stat source mutation stamp {}: {e}", path.display())
        })?;
        stamps.insert(
            path,
            SourceMutationStamp {
                device: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                size: metadata.size(),
                modified_seconds: metadata.mtime(),
                modified_nanoseconds: metadata.mtime_nsec(),
                changed_seconds: metadata.ctime(),
                changed_nanoseconds: metadata.ctime_nsec(),
            },
        );
    }
    Ok(stamps)
}

fn inotify_resource_exhausted(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(::libc::ENOSPC | ::libc::EMFILE | ::libc::ENFILE)
    )
}

fn validate_metadata_fallback_detector(out: &Path) -> AppResult<()> {
    let directory = out.join("mutation-detector-self-test");
    fs::create_dir(&directory).map_err(|e| {
        format!(
            "create mutation detector self-test {}: {e}",
            directory.display()
        )
    })?;
    let source = directory.join("source.rs");
    let original = b"fn mutation_detector_original() {}\n";
    fs::write(&source, original).map_err(|e| {
        format!("write mutation detector self-test source: {e}")
    })?;
    let manifest =
        BTreeMap::from([("source.rs".to_string(), sha256_hex(original))]);
    let detector =
        SourceMutationWatch::metadata_fallback(&directory, &manifest)?;
    fs::write(&source, b"fn mutation_detector_injected() {}\n")
        .map_err(|e| format!("inject mutation detector self-test: {e}"))?;
    fs::write(&source, original)
        .map_err(|e| format!("restore mutation detector self-test: {e}"))?;
    let bytes_restored = sha256_file(&source)? == manifest["source.rs"];
    let transient_detected = detector.finish()?;
    fs::remove_dir_all(&directory).map_err(|e| {
        format!("remove mutation detector self-test directory: {e}")
    })?;
    let mut evidence = CsvWriter::create(
        &out.join(
            "validate_v25_guest_auxiliary.mutation-detector-self-test.csv",
        ),
        &[
            "detector",
            "injected",
            "bytes_restored",
            "transient_detected",
            "pass",
        ],
    )?;
    let passed = bytes_restored && transient_detected;
    evidence.record([
        "inode-ctime-parent-stamp",
        "1",
        if bytes_restored { "1" } else { "0" },
        if transient_detected { "1" } else { "0" },
        if passed { "1" } else { "0" },
    ])?;
    if !passed {
        return Err(
            "metadata fallback failed transient mutation/restore self-test"
                .into(),
        );
    }
    Ok(())
}

impl SourceMutationWatch {
    fn start_with_plan(
        repo: &Path,
        manifest: &BTreeMap<String, String>,
        plan: &SourceWatchPlan,
    ) -> AppResult<Self> {
        let fd = unsafe {
            ::libc::inotify_init1(::libc::IN_CLOEXEC | ::libc::IN_NONBLOCK)
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if inotify_resource_exhausted(&error) {
                return Self::metadata_fallback(repo, manifest);
            }
            return Err(format!("create source mutation watcher: {error}"));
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
        for directory in &plan.directories {
            let path = CString::new(directory.as_os_str().as_bytes()).map_err(
                |_| {
                    format!(
                        "source mutation watch path contains NUL: {}",
                        directory.display()
                    )
                },
            )?;
            if unsafe { ::libc::inotify_add_watch(fd, path.as_ptr(), mask) } < 0
            {
                let error = io::Error::last_os_error();
                unsafe {
                    ::libc::close(fd);
                }
                if inotify_resource_exhausted(&error) {
                    return Self::metadata_fallback(repo, manifest);
                }
                return Err(format!(
                    "watch source directory {}: {error}",
                    directory.display()
                ));
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let mutated = Arc::new(AtomicBool::new(false));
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
                    thread_mutated.store(true, Ordering::SeqCst);
                    continue;
                }
                if count < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if error.kind() != io::ErrorKind::WouldBlock {
                        thread_mutated.store(true, Ordering::SeqCst);
                    }
                }
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            unsafe {
                ::libc::close(fd);
            }
        });
        Ok(Self {
            stop,
            mutated,
            handle: Some(handle),
            fallback_initial: None,
            mode: "inotify",
        })
    }

    fn metadata_fallback(
        repo: &Path,
        manifest: &BTreeMap<String, String>,
    ) -> AppResult<Self> {
        Ok(Self {
            stop: Arc::new(AtomicBool::new(false)),
            mutated: Arc::new(AtomicBool::new(false)),
            handle: None,
            fallback_initial: Some(source_mutation_stamps(repo, manifest)?),
            mode: "inode-ctime-fallback",
        })
    }

    fn mode(&self) -> &'static str {
        self.mode
    }

    fn finish(mut self) -> AppResult<bool> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| "source mutation watcher panicked".to_string())?;
        }
        let fallback_mutated = if let Some(initial) = &self.fallback_initial {
            let mut current = BTreeMap::new();
            for path in initial.keys() {
                let metadata = fs::symlink_metadata(path).map_err(|e| {
                    format!(
                        "stat final source mutation stamp {}: {e}",
                        path.display()
                    )
                })?;
                current.insert(
                    path.clone(),
                    SourceMutationStamp {
                        device: metadata.dev(),
                        inode: metadata.ino(),
                        mode: metadata.mode(),
                        size: metadata.size(),
                        modified_seconds: metadata.mtime(),
                        modified_nanoseconds: metadata.mtime_nsec(),
                        changed_seconds: metadata.ctime(),
                        changed_nanoseconds: metadata.ctime_nsec(),
                    },
                );
            }
            current != *initial
        } else {
            false
        };
        Ok(self.mutated.load(Ordering::SeqCst) || fallback_mutated)
    }
}

impl Drop for SourceMutationWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl ProcessGroupGuard {
    fn acquire(pgid: i32) -> AppResult<Self> {
        for (slot, active) in ACTIVE_PROCESS_GROUPS.iter().enumerate() {
            if active
                .compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok(Self {
                    slot,
                    pgid,
                    armed: true,
                });
            }
        }
        Err(format!(
            "cannot supervise process group {pgid}; all {ACTIVE_PROCESS_GROUP_SLOTS} cleanup slots are active"
        ))
    }

    fn disarm(&mut self) {
        let _ = ACTIVE_PROCESS_GROUPS[self.slot].compare_exchange(
            self.pgid,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        self.armed = false;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            let group_cleanup = terminate_and_verify_process_group(
                self.pgid,
                PROCESS_TERM_GRACE,
                PROCESS_KILL_GRACE,
            );
            let adopted_cleanup = cleanup_adopted_descendants(
                PROCESS_TERM_GRACE,
                PROCESS_KILL_GRACE,
            );
            if adopted_cleanup.as_ref().is_ok_and(|count| *count != 0) {
                ADOPTED_DESCENDANT_CLEANUP_DETECTED
                    .store(true, Ordering::SeqCst);
            }
            if group_cleanup.is_err() || adopted_cleanup.is_err() {
                SUPERVISOR_CLEANUP_FAILED.store(true, Ordering::SeqCst);
            }
            self.disarm();
        }
    }
}

#[derive(Clone, Debug)]
struct TimeRecord {
    user_seconds: f64,
    system_seconds: f64,
    max_rss_kib: u64,
    major_faults: u64,
    minor_faults: u64,
    voluntary_switches: u64,
    involuntary_switches: u64,
    fs_inputs: u64,
    fs_outputs: u64,
    exit_status: i32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct FutexCounts {
    waits: u64,
    successful_waits: u64,
    wakes: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum FutexSyscall {
    Futex,
    FutexWaitv,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PendingFutex {
    syscall: FutexSyscall,
    wait: bool,
}

struct OutputLock {
    path: PathBuf,
}

impl Drop for OutputLock {
    fn drop(&mut self) {
        discard_file(&self.path);
    }
}

struct CsvWriter {
    inner: BufWriter<File>,
}

impl CsvWriter {
    fn create(path: &Path, header: &[&str]) -> AppResult<Self> {
        let file = File::create(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        let mut writer = Self {
            inner: BufWriter::new(file),
        };
        writer.record(header.iter().copied())?;
        Ok(writer)
    }

    fn create_new(path: &Path, header: &[&str]) -> AppResult<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create new {}: {e}", path.display()))?;
        let mut writer = Self {
            inner: BufWriter::new(file),
        };
        writer.record(header.iter().copied())?;
        Ok(writer)
    }

    fn record<I, S>(&mut self, fields: I) -> AppResult<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut first = true;
        for field in fields {
            if !first {
                self.inner.write_all(b",").map_err(|e| e.to_string())?;
            }
            first = false;
            write_csv_field(&mut self.inner, field.as_ref())
                .map_err(|e| e.to_string())?;
        }
        self.inner.write_all(b"\n").map_err(|e| e.to_string())?;
        self.inner.flush().map_err(|e| e.to_string())
    }

    fn finish_sync(mut self) -> AppResult<()> {
        self.inner.flush().map_err(|e| e.to_string())?;
        self.inner
            .get_ref()
            .sync_all()
            .map_err(|e| format!("sync CSV: {e}"))
    }
}

fn write_csv_field(mut out: impl Write, value: &str) -> io::Result<()> {
    if value
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'))
    {
        out.write_all(b"\"")?;
        for byte in value.bytes() {
            if byte == b'"' {
                out.write_all(b"\"\"")?;
            } else {
                out.write_all(&[byte])?;
            }
        }
        out.write_all(b"\"")
    } else {
        out.write_all(value.as_bytes())
    }
}

fn parse_csv_line(line: &str) -> AppResult<Vec<String>> {
    let bytes = line.trim_end_matches(['\r', '\n']).as_bytes();
    let mut fields = Vec::new();
    let mut current = Vec::new();
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' if quoted && i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                current.push(b'"');
                i += 2;
            }
            b'"' => {
                quoted = !quoted;
                i += 1;
            }
            b',' if !quoted => {
                fields.push(
                    String::from_utf8(current)
                        .map_err(|_| "CSV is not UTF-8".to_string())?,
                );
                current = Vec::new();
                i += 1;
            }
            byte => {
                current.push(byte);
                i += 1;
            }
        }
    }
    if quoted {
        return Err("unterminated quoted CSV field".into());
    }
    fields.push(
        String::from_utf8(current)
            .map_err(|_| "CSV is not UTF-8".to_string())?,
    );
    Ok(fields)
}

#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for i in (1..values.len()).rev() {
            let j = bounded_random(self, i + 1);
            values.swap(i, j);
        }
    }
}

fn bounded_random(rng: &mut SplitMix64, upper: usize) -> usize {
    debug_assert!(upper > 0);
    let bound = upper.to_u64();
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let value = rng.next();
        if value >= threshold {
            return (value % bound).to_usize();
        }
    }
}

fn profile_schedule(
    blocks: usize,
    folds: &[Fold],
    streams: &[u64],
    seed: u64,
) -> Vec<ScheduleRow> {
    let mut rng = SplitMix64::new(seed);
    let mut rows = Vec::with_capacity(blocks * folds.len() * streams.len());
    for block in 1..=blocks {
        for &fold in folds {
            let mut order = streams.to_vec();
            rng.shuffle(&mut order);
            for (position, stream_bytes) in order.into_iter().enumerate() {
                rows.push(ScheduleRow {
                    block,
                    fold,
                    rotation: 0,
                    position: position + 1,
                    arm: Arm::Guest,
                    stream_bytes,
                });
            }
        }
    }
    rows
}

fn parse_bytes(value: &str) -> AppResult<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("byte count is empty".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    let (digits, multiplier) = if let Some(prefix) = upper.strip_suffix("KIB") {
        (prefix, 1u64 << 10)
    } else if let Some(prefix) = upper.strip_suffix("MIB") {
        (prefix, 1u64 << 20)
    } else if let Some(prefix) = upper.strip_suffix("GIB") {
        (prefix, 1u64 << 30)
    } else if let Some(prefix) = upper.strip_suffix("TIB") {
        (prefix, 1u64 << 40)
    } else if let Some(prefix) = upper.strip_suffix('K') {
        (prefix, 1u64 << 10)
    } else if let Some(prefix) = upper.strip_suffix('M') {
        (prefix, 1u64 << 20)
    } else if let Some(prefix) = upper.strip_suffix('G') {
        (prefix, 1u64 << 30)
    } else if let Some(prefix) = upper.strip_suffix('T') {
        (prefix, 1u64 << 40)
    } else if let Some(prefix) = upper.strip_suffix('B') {
        (prefix, 1)
    } else {
        (upper.as_str(), 1)
    };
    let number = digits
        .replace('_', "")
        .parse::<u64>()
        .map_err(|_| format!("invalid byte count {value:?}"))?;
    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("byte count overflows u64: {value:?}"))
}

fn parse_positive_usize(name: &str, value: &str) -> AppResult<usize> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("{name} must be a positive integer"))?;
    if parsed == 0 {
        Err(format!("{name} must be positive"))
    } else {
        Ok(parsed)
    }
}

fn parse_u64(name: &str, value: &str) -> AppResult<u64> {
    value
        .parse::<u64>()
        .map_err(|_| format!("{name} must be a canonical non-negative integer"))
}

fn parse_positive_f64(name: &str, value: &str) -> AppResult<f64> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| format!("{name} must be a finite positive number"))?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return Err(format!("{name} must be a finite positive number"));
    }
    Ok(parsed)
}

fn parse_list<T>(
    name: &str,
    value: &str,
    mut parser: impl FnMut(&str) -> AppResult<T>,
) -> AppResult<Vec<T>>
where
    T: Clone + Ord,
{
    if value.is_empty()
        || value.starts_with(',')
        || value.ends_with(',')
        || value.contains(",,")
    {
        return Err(format!("{name} contains an empty item"));
    }
    let mut output = Vec::new();
    let mut unique = BTreeSet::new();
    for item in value.split(',') {
        let parsed = parser(item)?;
        if !unique.insert(parsed.clone()) {
            return Err(format!("{name} contains duplicate item {item:?}"));
        }
        output.push(parsed);
    }
    Ok(output)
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
    fn object(&self) -> AppResult<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not an object".into()),
        }
    }

    fn array(&self) -> AppResult<&[JsonValue]> {
        match self {
            Self::Array(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not an array".into()),
        }
    }

    fn string(&self) -> AppResult<&str> {
        match self {
            Self::String(value) => Ok(value),
            _ => Err("Cargo metadata JSON value is not a string".into()),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(bytes: &'a [u8]) -> AppResult<JsonValue> {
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

    fn value(&mut self, depth: usize) -> AppResult<JsonValue> {
        if depth > 256 {
            return Err("Cargo metadata JSON nesting exceeds 256".into());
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

    fn literal(&mut self, literal: &[u8]) -> AppResult<()> {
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

    fn string_value(&mut self) -> AppResult<String> {
        if self.bytes.get(self.offset) != Some(&b'"') {
            return Err(format!("expected JSON string at {}", self.offset));
        }
        self.offset += 1;
        let mut output = String::new();
        let mut plain_start = self.offset;
        loop {
            let byte = *self
                .bytes
                .get(self.offset)
                .ok_or("unterminated Cargo metadata JSON string")?;
            match byte {
                b'"' => {
                    output.push_str(
                        ::std::str::from_utf8(
                            &self.bytes[plain_start..self.offset],
                        )
                        .map_err(
                            |_| "Cargo metadata JSON string is not UTF-8",
                        )?,
                    );
                    self.offset += 1;
                    return Ok(output);
                }
                b'\\' => {
                    output.push_str(
                        ::std::str::from_utf8(
                            &self.bytes[plain_start..self.offset],
                        )
                        .map_err(
                            |_| "Cargo metadata JSON string is not UTF-8",
                        )?,
                    );
                    self.offset += 1;
                    let escaped = *self
                        .bytes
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
                        b'u' => output.push(self.unicode_escape()?),
                        _ => {
                            return Err(format!(
                                "invalid JSON escape {escaped}"
                            ));
                        }
                    }
                    plain_start = self.offset;
                }
                0..=31 => return Err("control byte in JSON string".into()),
                _ => self.offset += 1,
            }
        }
    }

    fn unicode_escape(&mut self) -> AppResult<char> {
        let first = self.hex_quad()?;
        let scalar = if (0xd800..=0xdbff).contains(&first) {
            if self.bytes.get(self.offset..self.offset + 2) != Some(b"\\u") {
                return Err("unpaired high surrogate in JSON string".into());
            }
            self.offset += 2;
            let second = self.hex_quad()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err("invalid low surrogate in JSON string".into());
            }
            0x1_0000
                + (u32::from(first - 0xd800) << 10)
                + u32::from(second - 0xdc00)
        } else {
            u32::from(first)
        };
        char::from_u32(scalar)
            .ok_or_else(|| "invalid JSON Unicode scalar".into())
    }

    fn hex_quad(&mut self) -> AppResult<u16> {
        let bytes = self
            .bytes
            .get(self.offset..self.offset + 4)
            .ok_or("short JSON Unicode escape")?;
        let mut value = 0u16;
        for &byte in bytes {
            value = value
                .checked_mul(16)
                .and_then(|value| {
                    char::from(byte)
                        .to_digit(16)
                        .and_then(|digit| u16::try_from(digit).ok())
                        .map(|digit| value + digit)
                })
                .ok_or("invalid JSON Unicode escape")?;
        }
        self.offset += 4;
        Ok(value)
    }

    fn array_value(&mut self, depth: usize) -> AppResult<JsonValue> {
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

    fn object_value(&mut self, depth: usize) -> AppResult<JsonValue> {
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

    fn number(&mut self) -> AppResult<()> {
        let start = self.offset;
        while self.bytes.get(self.offset).is_some_and(|byte| {
            matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        }) {
            self.offset += 1;
        }
        let token = ::std::str::from_utf8(&self.bytes[start..self.offset])
            .map_err(|_| "JSON number is not ASCII")?;
        token
            .parse::<f64>()
            .map(|_| ())
            .map_err(|_| format!("invalid JSON number {token:?}"))
    }
}

struct MetadataClosure {
    raw: Vec<u8>,
    scopes: Vec<PathBuf>,
    packages: Vec<String>,
}

fn canonical_command_stdout(
    repo: &Path,
    settings: &Settings,
    program: &Path,
    arguments: &[&str],
    label: &str,
) -> AppResult<String> {
    let nonce = format!("{}-{}", ::std::process::id(), utc_unix_ns());
    let stdout = settings
        .temporary_root
        .join(format!("epipe-{label}-{nonce}.stdout"));
    let stderr = settings
        .temporary_root
        .join(format!("epipe-{label}-{nonce}.stderr"));
    let mut command = Command::new(program);
    command
        .current_dir(repo)
        .args(arguments)
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1");
    clear_codegen_override_environment(&mut command, settings);
    let result =
        run_command_group(command, Duration::from_secs(30), &stdout, &stderr)?;
    let stdout_bytes = fs::read(&stdout).map_err(|e| {
        format!("read {label} stdout {}: {e}", stdout.display())
    })?;
    let stderr_bytes = fs::read(&stderr).map_err(|e| {
        format!("read {label} stderr {}: {e}", stderr.display())
    })?;
    discard_file(&stdout);
    discard_file(&stderr);
    if result.timed_out
        || result.descendants_cleaned
        || !result.status.success()
        || !stderr_bytes.is_empty()
    {
        return Err(format!(
            "canonical toolchain query {label} failed: rc={} timed_out={} descendants_cleaned={} stderr={:?}",
            status_code(result.status),
            result.timed_out,
            result.descendants_cleaned,
            String::from_utf8_lossy(&stderr_bytes),
        ));
    }
    let text = String::from_utf8(stdout_bytes)
        .map_err(|_| format!("{label} stdout is not UTF-8"))?;
    if text.is_empty() || !text.ends_with('\n') {
        return Err(format!("{label} stdout is empty or lacks final newline"));
    }
    Ok(text)
}

fn verbose_version_field(text: &str, key: &str) -> AppResult<String> {
    let prefix = format!("{key}: ");
    let values: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .collect();
    if values.len() != 1 || values[0].is_empty() {
        return Err(format!(
            "verbose tool version has {} canonical {key} fields",
            values.len()
        ));
    }
    Ok(values[0].into())
}

fn require_regular_nonsymlink(path: &Path, label: &str) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!(
            "{label} is not a regular non-symlink file: {}",
            path.display()
        ));
    }
    Ok(())
}

impl PartialEq for PinnedExecutable {
    fn eq(&self, other: &Self) -> bool {
        self.configured_path == other.configured_path
            && self.canonical_path == other.canonical_path
            && self.expected_sha256 == other.expected_sha256
            && self.device == other.device
            && self.inode == other.inode
    }
}

impl Eq for PinnedExecutable {}

impl PinnedExecutable {
    /// Pins the executable that is on disk right now.
    ///
    /// What a run needs is that the binary it measured with is one binary
    /// throughout: opened once, read through the open descriptor and through
    /// the path, and re-read the same way at every later bracket. Which build
    /// of it that is, is the disk's answer; a number written down beside it
    /// names one installation and turns every update into a failure that says
    /// nothing about the measurement.
    fn capture(label: &str, path: &Path) -> AppResult<Self> {
        require_regular_nonsymlink(path, label)?;
        let canonical_path = path.canonicalize().map_err(|e| {
            format!("canonicalize pinned {label} {}: {e}", path.display())
        })?;
        if canonical_path != path {
            return Err(format!(
                "pinned {label} path is not canonical: configured={} canonical={}",
                path.display(),
                canonical_path.display()
            ));
        }
        let file = Arc::new(File::open(path).map_err(|e| {
            format!("open pinned {label} {}: {e}", path.display())
        })?);
        let opened = file
            .metadata()
            .map_err(|e| format!("stat opened pinned {label}: {e}"))?;
        let current = fs::metadata(path).map_err(|e| {
            format!("restat pinned {label} {}: {e}", path.display())
        })?;
        if opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(format!("pinned {label} changed while it was opened"));
        }
        let executable_path = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            ::std::process::id(),
            file.as_raw_fd()
        ));
        let pinned_sha256 = sha256_file(&executable_path)?;
        let path_sha256 = sha256_file(path)?;
        if pinned_sha256 != path_sha256 {
            return Err(format!(
                "pinned {label} read two different files: pinned={pinned_sha256} path={path_sha256}"
            ));
        }
        if pinned_sha256.len() != 64
            || !pinned_sha256.bytes().all(|byte| {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            })
        {
            return Err(format!(
                "pinned {label} hash is not canonical SHA-256 text"
            ));
        }
        Ok(Self {
            label: label.into(),
            configured_path: path.to_path_buf(),
            canonical_path,
            expected_sha256: pinned_sha256,
            file,
            executable_path,
            device: opened.dev(),
            inode: opened.ino(),
        })
    }

    fn validate(&self) -> AppResult<()> {
        require_regular_nonsymlink(&self.configured_path, &self.label)?;
        let canonical = self
            .configured_path
            .canonicalize()
            .map_err(|e| format!("canonicalize pinned {}: {e}", self.label))?;
        let opened = self
            .file
            .metadata()
            .map_err(|e| format!("stat opened pinned {}: {e}", self.label))?;
        let current = fs::metadata(&self.configured_path)
            .map_err(|e| format!("restat pinned {}: {e}", self.label))?;
        let pinned_sha256 = sha256_file(&self.executable_path)?;
        let path_sha256 = sha256_file(&self.configured_path)?;
        if canonical != self.canonical_path
            || opened.dev() != self.device
            || opened.ino() != self.inode
            || current.dev() != self.device
            || current.ino() != self.inode
            || pinned_sha256 != self.expected_sha256
            || path_sha256 != self.expected_sha256
        {
            return Err(format!(
                "pinned {} identity changed: canonical={} path_dev_inode={}:{} pinned_dev_inode={}:{} path_sha256={} pinned_sha256={} expected_sha256={}",
                self.label,
                canonical.display(),
                current.dev(),
                current.ino(),
                opened.dev(),
                opened.ino(),
                path_sha256,
                pinned_sha256,
                self.expected_sha256
            ));
        }
        Ok(())
    }
}

impl PartialEq for ToolchainIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.sysroot == other.sysroot
            && self.cargo == other.cargo
            && self.rustc == other.rustc
            && self.cargo_sha256 == other.cargo_sha256
            && self.rustc_sha256 == other.rustc_sha256
            && self.cargo_release == other.cargo_release
            && self.cargo_commit == other.cargo_commit
            && self.rustc_release == other.rustc_release
            && self.rustc_commit == other.rustc_commit
            && self.cargo_verbose_version == other.cargo_verbose_version
            && self.rustc_verbose_version == other.rustc_verbose_version
            && self.cargo_pinned == other.cargo_pinned
            && self.rustc_pinned == other.rustc_pinned
    }
}

impl Eq for ToolchainIdentity {}

impl PartialEq for PinnedToolIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.sha256 == other.sha256
            && self.version == other.version
            && self.pinned == other.pinned
    }
}

impl Eq for PinnedToolIdentity {}

impl ToolchainIdentity {
    fn capture(repo: &Path, settings: &Settings) -> AppResult<Self> {
        if !external_cargo_config_absent(repo, settings)? {
            return Err(
                "external Cargo config is present during toolchain capture"
                    .into(),
            );
        }
        let contract = parse_final_contract(
            &final_contract_text(repo)?,
            &settings.contract,
        )?;
        let contract_value = |key: &str| {
            contract
                .get(key)
                .cloned()
                .ok_or_else(|| format!("final contract lacks {key}"))
        };
        let declared_sysroot =
            PathBuf::from(contract_value("toolchain_sysroot")?);
        if !declared_sysroot.is_absolute() {
            return Err("contract toolchain sysroot is not absolute".into());
        }
        let sysroot = declared_sysroot.canonicalize().map_err(|e| {
            format!(
                "canonicalize contract toolchain sysroot {}: {e}",
                declared_sysroot.display()
            )
        })?;
        if sysroot != declared_sysroot {
            return Err(format!(
                "contract toolchain sysroot is not canonical: declared={} canonical={}",
                declared_sysroot.display(),
                sysroot.display()
            ));
        }
        let cargo = PathBuf::from(contract_value("toolchain_cargo")?);
        let rustc = PathBuf::from(contract_value("toolchain_rustc")?);
        if cargo != sysroot.join("bin/cargo")
            || rustc != sysroot.join("bin/rustc")
        {
            return Err(
                "contract Cargo/rustc paths are not the declared sysroot binaries"
                    .into(),
            );
        }
        let cargo_pinned =
            PinnedExecutable::capture("toolchain cargo", &cargo)?;
        let rustc_pinned =
            PinnedExecutable::capture("toolchain rustc", &rustc)?;
        let cargo_verbose_version = canonical_command_stdout(
            repo,
            settings,
            &cargo_pinned.executable_path,
            &["-vV"],
            "cargo-version",
        )?;
        let rustc_verbose_version = canonical_command_stdout(
            repo,
            settings,
            &rustc_pinned.executable_path,
            &["-vV"],
            "rustc-version",
        )?;
        let cargo_release =
            verbose_version_field(&cargo_verbose_version, "release")?;
        let cargo_commit =
            verbose_version_field(&cargo_verbose_version, "commit-hash")?;
        let rustc_release =
            verbose_version_field(&rustc_verbose_version, "release")?;
        let rustc_commit =
            verbose_version_field(&rustc_verbose_version, "commit-hash")?;
        for (label, commit) in [
            ("cargo", cargo_commit.as_str()),
            ("rustc", rustc_commit.as_str()),
        ] {
            if commit.len() != 40
                || !commit.bytes().all(|byte| {
                    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
                })
            {
                return Err(format!(
                    "{label} commit hash is not canonical SHA-1 text"
                ));
            }
        }
        if !external_cargo_config_absent(repo, settings)? {
            return Err(
                "external Cargo config appeared during toolchain capture"
                    .into(),
            );
        }
        let identity = Self {
            sysroot,
            cargo_sha256: cargo_pinned.expected_sha256.clone(),
            rustc_sha256: rustc_pinned.expected_sha256.clone(),
            cargo,
            rustc,
            cargo_release,
            cargo_commit,
            rustc_release,
            rustc_commit,
            cargo_verbose_version,
            rustc_verbose_version,
            cargo_pinned,
            rustc_pinned,
        };
        for (key, observed) in [
            ("toolchain_sysroot", path_arg(&identity.sysroot)?),
            ("toolchain_cargo", path_arg(&identity.cargo)?),
            ("toolchain_rustc", path_arg(&identity.rustc)?),
        ] {
            if contract.get(key) != Some(&observed) {
                return Err(format!(
                    "toolchain contract mismatch for {key}: expected={:?} observed={observed:?}",
                    contract.get(key)
                ));
            }
        }
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> AppResult<()> {
        self.cargo_pinned.validate()?;
        self.rustc_pinned.validate()?;
        Ok(())
    }
}

impl PinnedToolIdentity {
    fn capture(
        repo: &Path,
        settings: &Settings,
        path: &Path,
        version_arguments: &[&str],
        label: &str,
    ) -> AppResult<Self> {
        if !path.is_absolute() {
            return Err(format!("pinned {label} path is not absolute"));
        }
        let canonical = path.canonicalize().map_err(|e| {
            format!("canonicalize pinned {label} {}: {e}", path.display())
        })?;
        if canonical != path {
            return Err(format!(
                "pinned {label} path is not canonical: configured={} canonical={}",
                path.display(),
                canonical.display()
            ));
        }
        let metadata = fs::symlink_metadata(path).map_err(|e| {
            format!("stat pinned {label} {}: {e}", path.display())
        })?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(format!(
                "pinned {label} must be root-owned, executable, regular, non-symlink, and not group/world writable: {}",
                path.display()
            ));
        }
        let pinned = PinnedExecutable::capture(label, path)?;
        let verbose = canonical_command_stdout(
            repo,
            settings,
            &pinned.executable_path,
            version_arguments,
            &format!("{label}-version"),
        )?;
        let version = verbose
            .lines()
            .next()
            .ok_or_else(|| format!("pinned {label} emitted no version line"))?
            .to_string();
        Ok(Self {
            path: path.to_path_buf(),
            sha256: pinned.expected_sha256.clone(),
            version,
            pinned,
        })
    }

    fn validate(&self) -> AppResult<()> {
        self.pinned.validate()
    }
}

fn validate_pinned_tool_contract(
    repo: &Path,
    time: &PinnedToolIdentity,
    strace: &PinnedToolIdentity,
    systemd_run: &PinnedToolIdentity,
    contract: &ContractVariables,
) -> AppResult<()> {
    let expected = parse_final_contract(&final_contract_text(repo)?, contract)?;
    for (key, observed) in [
        ("time_tool", path_arg(&time.path)?),
        ("strace_tool", path_arg(&strace.path)?),
        ("systemd_run_tool", path_arg(&systemd_run.path)?),
    ] {
        if expected.get(key) != Some(&observed) {
            return Err(format!(
                "pinned tool contract mismatch for {key}: expected={:?} observed={observed:?}",
                expected.get(key)
            ));
        }
    }
    Ok(())
}

fn configure_canonical_toolchain_environment(
    command: &mut Command,
    toolchain: &ToolchainIdentity,
    settings: &Settings,
) -> AppResult<()> {
    clear_codegen_override_environment(command, settings);
    let mut paths = vec![toolchain.sysroot.join("bin")];
    paths.extend(wasm_direct_example_base::split_paths(
        settings.search_path.as_deref().ok_or("PATH is unset")?,
    ));
    let path = wasm_direct_example_base::join_paths(paths)
        .map_err(|e| format!("construct canonical toolchain PATH: {e}"))?;
    command
        .env("PATH", path)
        .env("RUSTC", &toolchain.rustc_pinned.executable_path)
        .env("LC_ALL", "C")
        .env("NO_COLOR", "1");
    Ok(())
}

fn locked_cargo_metadata(
    repo: &Path,
    toolchain: &ToolchainIdentity,
    settings: &Settings,
) -> AppResult<Vec<u8>> {
    if !external_cargo_config_absent(repo, settings)? {
        return Err(
            "external Cargo config is present; only the source-frozen repository .cargo/config.toml is permitted"
            .into(),
        );
    }
    toolchain.validate()?;
    if ToolchainIdentity::capture(repo, settings)? != *toolchain {
        return Err(
            "canonical Cargo/rustc identity differs before locked metadata"
                .into(),
        );
    }
    toolchain.validate()?;
    let nonce = format!("{}-{}", ::std::process::id(), utc_unix_ns());
    let stdout = settings
        .temporary_root
        .join(format!("epipe-metadata-{nonce}.json"));
    let stderr = settings
        .temporary_root
        .join(format!("epipe-metadata-{nonce}.stderr"));
    let mut command = Command::new(&toolchain.cargo_pinned.executable_path);
    command
        .current_dir(repo)
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .arg("--manifest-path")
        .arg(repo.join("Cargo.toml"));
    configure_canonical_toolchain_environment(
        &mut command,
        toolchain,
        settings,
    )?;
    let result =
        run_command_group(command, Duration::from_secs(120), &stdout, &stderr)?;
    if !external_cargo_config_absent(repo, settings)? {
        discard_file(&stdout);
        discard_file(&stderr);
        return Err("external Cargo config appeared while running locked Cargo metadata".into());
    }
    if ToolchainIdentity::capture(repo, settings)? != *toolchain {
        discard_file(&stdout);
        discard_file(&stderr);
        return Err(
            "canonical Cargo/rustc identity changed during locked metadata"
                .into(),
        );
    }
    toolchain.validate()?;
    if result.timed_out
        || result.descendants_cleaned
        || !result.status.success()
    {
        let diagnostic = fs::read_to_string(&stderr).unwrap_or_default();
        discard_file(&stdout);
        discard_file(&stderr);
        return Err(format!(
            "locked offline cargo metadata failed: rc={} timed_out={} descendants_cleaned={}: {}",
            status_code(result.status),
            result.timed_out,
            result.descendants_cleaned,
            diagnostic.trim()
        ));
    }
    let raw = fs::read(&stdout).map_err(|e| {
        format!("read locked Cargo metadata {}: {e}", stdout.display())
    })?;
    discard_file(&stdout);
    discard_file(&stderr);
    Ok(raw)
}

fn locked_metadata_closure(
    repo: &Path,
    toolchain: &ToolchainIdentity,
    settings: &Settings,
) -> AppResult<MetadataClosure> {
    let raw = locked_cargo_metadata(repo, toolchain, settings)?;
    let root = JsonParser::parse(&raw)?;
    let root = root.object()?;
    let packages = root
        .get("packages")
        .ok_or("Cargo metadata lacks packages")?
        .array()?;
    let resolve = root
        .get("resolve")
        .ok_or("Cargo metadata lacks resolve")?
        .object()?;
    let nodes = resolve
        .get("nodes")
        .ok_or("Cargo metadata resolve lacks nodes")?
        .array()?;
    let mut package_paths = BTreeMap::new();
    let mut local = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let root_manifests = [
        "examples/cxl-experiments/runner/Cargo.toml",
        "contrib/demo-cxl-guest-runner/Cargo.toml",
        "contrib/demo-epipe-guest/Cargo.toml",
    ];
    for package in packages {
        let package = package.object()?;
        let id = package
            .get("id")
            .ok_or("Cargo package lacks id")?
            .string()?
            .to_string();
        let manifest = PathBuf::from(
            package
                .get("manifest_path")
                .ok_or("Cargo package lacks manifest_path")?
                .string()?,
        );
        if package
            .get("source")
            .is_some_and(|value| matches!(value, JsonValue::Null))
        {
            local.insert(id.clone());
        }
        let canonical = manifest.canonicalize().map_err(|e| {
            format!(
                "canonicalize Cargo package manifest {}: {e}",
                manifest.display()
            )
        })?;
        if let Ok(relative) = canonical.strip_prefix(repo)
            && root_manifests
                .iter()
                .any(|candidate| relative == Path::new(candidate))
        {
            roots.insert(id.clone());
        }
        package_paths.insert(id, canonical);
    }
    if roots.len() != root_manifests.len() {
        return Err(format!(
            "Cargo metadata did not resolve all owned roots: found {} expected {}",
            roots.len(),
            root_manifests.len()
        ));
    }
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes {
        let node = node.object()?;
        let id = node
            .get("id")
            .ok_or("Cargo resolve node lacks id")?
            .string()?
            .to_string();
        let dependencies = node
            .get("deps")
            .ok_or("Cargo resolve node lacks deps")?
            .array()?
            .iter()
            .map(|dependency| {
                dependency
                    .object()?
                    .get("pkg")
                    .ok_or_else(|| "Cargo dependency lacks pkg".to_string())?
                    .string()
                    .map(str::to_string)
            })
            .collect::<AppResult<Vec<_>>>()?;
        edges.insert(id, dependencies);
    }
    let mut reachable = roots.clone();
    let mut pending: Vec<String> = roots.into_iter().collect();
    while let Some(id) = pending.pop() {
        for dependency in edges.get(&id).into_iter().flatten() {
            if reachable.insert(dependency.clone()) {
                pending.push(dependency.clone());
            }
        }
    }
    let mut scopes = BTreeSet::new();
    let mut selected = Vec::new();
    for id in reachable.intersection(&local) {
        let manifest = package_paths
            .get(id)
            .ok_or_else(|| format!("reachable package {id} lacks manifest"))?;
        if !manifest.starts_with(repo) {
            return Err(format!(
                "reachable source:null package escapes repository: {}",
                manifest.display()
            ));
        }
        let package_dir = manifest.parent().ok_or_else(|| {
            format!("package manifest lacks parent: {}", manifest.display())
        })?;
        let relative_package =
            package_dir.strip_prefix(repo).map_err(|_| {
                format!(
                    "local package escapes repository: {}",
                    package_dir.display()
                )
            })?;
        if relative_package.starts_with("3rd") {
            scopes.insert(package_dir.to_path_buf());
        } else {
            scopes.extend(owned_package_inputs(package_dir)?);
        }
        let workspace = owning_workspace(repo, package_dir)?;
        scopes.insert(workspace.join("Cargo.toml"));
        for input in [workspace.join("Cargo.lock"), workspace.join(".cargo")] {
            if input.exists() {
                scopes.insert(input);
            }
        }
        selected.push(id.clone());
    }
    selected.sort();
    Ok(MetadataClosure {
        raw,
        scopes: scopes.into_iter().collect(),
        packages: selected,
    })
}

fn owned_package_inputs(package: &Path) -> AppResult<BTreeSet<PathBuf>> {
    let mut inputs = BTreeSet::new();
    fn visit(path: &Path, inputs: &mut BTreeSet<PathBuf>) -> AppResult<()> {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|e| format!("read owned package {}: {e}", path.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("read owned package entry: {e}"))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let kind = entry.file_type().map_err(|e| {
                format!("stat owned input {}: {e}", entry.path().display())
            })?;
            if kind.is_symlink() {
                return Err(format!(
                    "owned package contains forbidden symlink: {}",
                    entry.path().display()
                ));
            }
            if kind.is_dir() {
                if !matches!(
                    entry.file_name().to_str(),
                    Some("target" | ".git" | "__pycache__")
                ) {
                    visit(&entry.path(), inputs)?;
                }
            } else if kind.is_file() {
                let path = entry.path();
                let extension = path.extension().and_then(OsStr::to_str);
                if !matches!(
                    extension,
                    Some("sh" | "py" | "c" | "cc" | "cpp" | "h" | "hpp")
                ) {
                    inputs.insert(entry.path());
                }
            } else {
                return Err(format!(
                    "owned package contains non-regular input: {}",
                    entry.path().display()
                ));
            }
        }
        Ok(())
    }
    visit(package, &mut inputs)?;
    if inputs.is_empty() {
        return Err(format!(
            "owned package input selection is empty: {}",
            package.display()
        ));
    }
    Ok(inputs)
}

fn owning_workspace(repo: &Path, package: &Path) -> AppResult<PathBuf> {
    for ancestor in package.ancestors() {
        if !ancestor.starts_with(repo) {
            break;
        }
        let manifest = ancestor.join("Cargo.toml");
        if fs::read_to_string(&manifest).ok().is_some_and(|text| {
            text.lines().any(|line| line.trim() == "[workspace]")
        }) {
            return Ok(ancestor.to_path_buf());
        }
    }
    Err(format!(
        "cannot locate owning workspace for local package {}",
        package.display()
    ))
}

fn pinned_final_tool_option(
    option: &str,
    provided: Option<&str>,
    expected: &str,
) -> AppResult<PathBuf> {
    if let Some(provided) = provided
        && provided != expected
    {
        return Err(format!(
            "--{option} is pinned to {expected} for final and diagnostic runs; the campaign runs its pinned tools alone"
        ));
    }
    Ok(PathBuf::from(expected))
}

fn parse_cli(
    options: CampaignOptions,
    settings: Settings,
) -> AppResult<Config> {
    let invocation = format!("{options:?}");
    let repo = match options.repo.as_deref() {
        Some(path) => PathBuf::from(path),
        None => discover_workspace_root(
            &wasm_direct_example_base::working_directory()
                .map_err(|e| format!("read current directory: {e}"))?,
        )?,
    }
    .canonicalize()
    .map_err(|e| format!("canonicalize --repo/current directory: {e}"))?;
    let out = options
        .out
        .as_deref()
        .ok_or_else(|| "--out is required".to_string())
        .map(PathBuf::from)?;
    let out = if out.is_absolute() {
        out
    } else {
        repo.join(out)
    };
    let phases = parse_list("--phases", options.phases.as_str(), Phase::parse)?;
    let cpus = match options.cpus.as_deref() {
        Some(v) => {
            parse_list("--cpus", v, |item| parse_positive_or_zero("CPU", item))?
        }
        None => derive_two_physical_cpus()?,
    };
    let arm_timeout_s = parse_positive_usize(
        "--arm-timeout-seconds",
        options.arm_timeout_seconds.as_str(),
    )?;
    let campaign_timeout_s = parse_positive_usize(
        "--campaign-timeout-seconds",
        options.campaign_timeout_seconds.as_str(),
    )?;
    if options.profile_streams.is_some()
        && options.profile_stream_bytes.is_some()
    {
        return Err(
            "--profile-streams and --profile-stream-bytes are mutually exclusive"
                .into(),
        );
    }
    let profile_streams =
        if let Some(value) = options.profile_streams.as_deref() {
            parse_list("--profile-streams", value, parse_bytes)?
        } else if let Some(value) = options.profile_stream_bytes.as_deref() {
            vec![parse_bytes(value)?]
        } else {
            parse_list("--profile-streams", "1M,64M,1G", parse_bytes)?
        };
    let profile_folds = parse_list(
        "--profile-folds",
        options.profile_folds.as_str(),
        str::parse,
    )?;
    let size_streams = parse_list(
        "--size-streams",
        options.size_streams.as_str(),
        parse_bytes,
    )?;
    let geometry_chunks = parse_list(
        "--geometry-chunks",
        options.geometry_chunks.as_str(),
        parse_bytes,
    )?;
    let geometry_capacities = parse_list(
        "--geometry-capacities",
        options.geometry_capacities.as_str(),
        |v| parse_u64("geometry capacity", v),
    )?;
    let geometry_max_transport_bytes = match options.geometry_max_transport_bytes.as_deref() {
        Some(value) => parse_bytes(value)?,
        None => read_positive_u64_file(Path::new("/proc/sys/fs/pipe-max-size"))
            .map_err(|error| format!("cannot detect pipe capacity ceiling; pass --geometry-max-transport-bytes: {error}"))?,
    };
    let geometry_diagnostic_outside_envelope = match options
        .geometry_outside_envelope
        .as_str()
    {
        "fair" => false,
        "diagnostic" => true,
        value => {
            return Err(format!(
                "--geometry-outside-envelope must be fair or diagnostic, got {value:?}"
            ));
        }
    };
    if !options.primary_arg.is_empty() {
        return Err("--primary-arg is forbidden: delegated cell identity and evidence paths are canonical and cannot be overridden".into());
    }
    let primary_args = DEFAULT_PRIMARY_ARGS
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    let time_tool = pinned_final_tool_option(
        "time-tool",
        options.time_tool.as_deref(),
        "/usr/bin/time",
    )?;
    let strace_tool = pinned_final_tool_option(
        "strace-tool",
        options.strace_tool.as_deref(),
        "/usr/bin/strace",
    )?;
    let systemd_run_tool = pinned_final_tool_option(
        "systemd-run-tool",
        options.systemd_run_tool.as_deref(),
        "/usr/bin/systemd-run",
    )?;
    let time_tool_identity = PinnedToolIdentity::capture(
        &repo,
        &settings,
        &time_tool,
        &["--version"],
        "gnu-time",
    )?;
    let strace_tool_identity = PinnedToolIdentity::capture(
        &repo,
        &settings,
        &strace_tool,
        &["--version"],
        "strace",
    )?;
    let systemd_run_tool_identity = PinnedToolIdentity::capture(
        &repo,
        &settings,
        &systemd_run_tool,
        &["--version"],
        "systemd-run",
    )?;
    validate_pinned_tool_contract(
        &repo,
        &time_tool_identity,
        &strace_tool_identity,
        &systemd_run_tool_identity,
        &settings.contract,
    )?;
    let toolchain = ToolchainIdentity::capture(&repo, &settings)?;
    let metadata_closure =
        locked_metadata_closure(&repo, &toolchain, &settings)?;
    let mut default_source_scopes = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".cargo/config.toml",
        FINAL_CONTRACT_RELATIVE,
    ]
    .into_iter()
    .map(|path| repo.join(path))
    .collect::<Vec<_>>();
    default_source_scopes.extend(metadata_closure.scopes.iter().cloned());
    let default_lock_scopes = [
        "crates/wasm-direct-core/src/epipe",
        "contrib/demo-epipe-guest/src/lib.rs",
        "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs",
        "contrib/demo-cxl-guest-runner/src/main.rs",
    ]
    .into_iter()
    .map(|path| repo.join(path))
    .collect::<Vec<_>>();
    let normalize_scopes = |items: &[PathBuf], mut mandatory: Vec<PathBuf>| {
        mandatory.extend(items.iter().map(|path| {
            if path.is_absolute() {
                path.clone()
            } else {
                repo.join(path)
            }
        }));
        mandatory
    };
    let source_scopes =
        normalize_scopes(&options.source_scope, default_source_scopes);
    let lock_scopes =
        normalize_scopes(&options.lock_scope, default_lock_scopes);
    let self_executable = wasm_direct_example_base::current_executable()
        .map_err(|e| format!("locate auxiliary executable: {e}"))?;
    let mut config = Config {
        repo,
        out,
        self_executable,
        phases,
        runner: options.runner.as_deref().map(PathBuf::from),
        foldpipe: options.foldpipe.as_deref().map(PathBuf::from),
        foldwindow: options.foldwindow.as_deref().map(PathBuf::from),
        guest_wasm: options.guest_wasm.as_deref().map(PathBuf::from),
        guest_aot: options.guest_aot.as_deref().map(PathBuf::from),
        primary: options.primary.as_deref().map(PathBuf::from),
        time_tool,
        strace_tool,
        systemd_run_tool,
        cpus,
        arm_timeout: Duration::from_secs(arm_timeout_s.to_u64()),
        campaign_timeout: Duration::from_secs(campaign_timeout_s.to_u64()),
        peer_timeout_ms: parse_u64(
            "--peer-timeout-ms",
            options.peer_timeout_ms.as_str(),
        )?,
        readiness_timeout_ms: match options.readiness_timeout_ms.as_deref() {
            Some(value) => parse_u64("--readiness-timeout-ms", value)?,
            None => arm_timeout_s.to_u64().saturating_mul(1000).min(10_000),
        },
        region_bytes: parse_bytes(options.region_bytes.as_str())?,
        chunk_bytes: parse_bytes(options.chunk_bytes.as_str())?,
        capacity: parse_u64("--capacity", options.capacity.as_str())?,
        capability: parse_u64("--capability", options.capability.as_str())?,
        profile_streams,
        profile_max_rss_slope: parse_positive_f64(
            "--profile-max-rss-slope",
            options.profile_max_rss_slope.as_str(),
        )?,
        profile_max_largest_rss_ratio: parse_positive_f64(
            "--profile-max-largest-rss-ratio",
            options.profile_max_largest_rss_ratio.as_str(),
        )?,
        profile_max_cgroup_slope: parse_positive_f64(
            "--profile-max-cgroup-slope",
            options.profile_max_cgroup_slope.as_str(),
        )?,
        profile_max_largest_cgroup_ratio: parse_positive_f64(
            "--profile-max-largest-cgroup-ratio",
            options.profile_max_largest_cgroup_ratio.as_str(),
        )?,
        profile_memory_sample_interval: Duration::from_millis(
            parse_positive_usize(
                "--profile-memory-sample-interval-ms",
                options.profile_memory_sample_interval_ms.as_str(),
            )?
            .to_u64(),
        ),
        profile_memory_control_bytes: parse_bytes(
            options.profile_memory_control_bytes.as_str(),
        )?,
        profile_memory_control_hold: Duration::from_millis(
            parse_positive_usize(
                "--profile-memory-control-hold-ms",
                options.profile_memory_control_hold_ms.as_str(),
            )?
            .to_u64(),
        ),
        profile_memory_control_min_delta_ratio: parse_positive_f64(
            "--profile-memory-control-min-delta-ratio",
            options.profile_memory_control_min_delta_ratio.as_str(),
        )?,
        profile_memory_control_min_split_members: parse_positive_usize(
            "--profile-memory-control-min-split-members",
            options.profile_memory_control_min_split_members.as_str(),
        )?,
        profile_cgroup_cleanup_timeout: Duration::from_millis(
            parse_positive_usize(
                "--profile-cgroup-cleanup-timeout-ms",
                options.profile_cgroup_cleanup_timeout_ms.as_str(),
            )?
            .to_u64(),
        ),
        profile_landlock_abi: 0,
        profile_blocks: parse_positive_usize(
            "--profile-blocks",
            options.profile_blocks.as_str(),
        )?,
        profile_folds,
        profile_seed: parse_u64(
            "--profile-seed",
            options.profile_seed.as_str(),
        )?,
        futex_stream_bytes: match options.futex_stream_bytes.as_deref() {
            Some(v) => parse_bytes(v)?,
            None => parse_bytes("256M")?,
        },
        futex_fold: options.futex_fold.parse()?,
        size_streams,
        size_blocks: parse_positive_usize(
            "--size-blocks",
            options.size_blocks.as_str(),
        )?,
        size_crossover_lower_bytes: parse_bytes(
            options.size_crossover_lower.as_str(),
        )?,
        size_crossover_upper_bytes: parse_bytes(
            options.size_crossover_upper.as_str(),
        )?,
        size_crossover_max_holm_p: parse_positive_f64(
            "--size-crossover-max-holm-p",
            options.size_crossover_max_holm_p.as_str(),
        )?,
        size_max_stream_bytes: parse_bytes(options.size_max_stream.as_str())?,
        size_controls: parse_list(
            "--size-controls",
            options.size_controls.as_str(),
            |value| match value.parse()? {
                Arm::Pipe => Ok(Arm::Pipe),
                Arm::Tcp => Ok(Arm::Tcp),
                _ => Err(format!(
                    "size control {value:?} is not an assigned transport control"
                )),
            },
        )?,
        size_max_host_abs_log_ratio: parse_positive_f64(
            "--size-max-host-abs-log-ratio",
            options.size_max_host_abs_log_ratio.as_str(),
        )?,
        size_max_guest_host_slope_ns_per_byte: parse_positive_f64(
            "--size-max-guest-host-slope-ns-per-byte",
            options.size_max_guest_host_slope_ns_per_byte.as_str(),
        )?,
        geometry_stream_bytes: parse_bytes(
            options.geometry_stream_bytes.as_str(),
        )?,
        geometry_direction_scope_chunk_bytes: parse_bytes(
            options.geometry_direction_scope_chunk_bytes.as_str(),
        )?,
        geometry_chunks,
        geometry_capacities,
        geometry_max_transport_bytes,
        geometry_diagnostic_outside_envelope,
        geometry_blocks: parse_positive_usize(
            "--geometry-blocks",
            options.geometry_blocks.as_str(),
        )?,
        primary_rotations: parse_positive_usize(
            "--primary-rotations",
            options.primary_rotations.as_str(),
        )?,
        primary_warmups: parse_positive_or_zero(
            "--primary-warmups",
            options.primary_warmups.as_str(),
        )?,
        sweep_seed: parse_u64("--sweep-seed", options.sweep_seed.as_str())?,
        payload_seed: parse_u64(
            "--payload-seed",
            options.payload_seed.as_str(),
        )?,
        primary_args,
        primary_summary_name: options
            .primary_summary_name
            .as_deref()
            .unwrap_or("epipe_primary_summary.csv")
            .to_string(),
        source_scopes,
        lock_scopes,
        cargo_metadata_sha256: sha256_hex(&metadata_closure.raw),
        cargo_metadata: metadata_closure.raw,
        closure_packages: metadata_closure.packages,
        toolchain,
        time_tool_identity,
        strace_tool_identity,
        systemd_run_tool_identity,
        dry_run: options.dry_run,
        invocation,
        settings,
    };
    validate_config(&mut config)?;
    Ok(config)
}

fn parse_positive_or_zero(name: &str, value: &str) -> AppResult<usize> {
    value
        .parse::<usize>()
        .map_err(|_| format!("{name} must be a canonical non-negative integer"))
}

fn validate_cgroup_v2_memory_environment() -> AppResult<()> {
    let root = Path::new("/sys/fs/cgroup");
    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| "cgroup-v2 root path contains NUL".to_string())?;
    let mut statistics = ::std::mem::MaybeUninit::<::libc::statfs>::uninit();
    // SAFETY: root_c is NUL-terminated and statistics points to writable
    // storage for one libc::statfs result.
    let rc =
        unsafe { ::libc::statfs(root_c.as_ptr(), statistics.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!(
            "inspect cgroup filesystem type: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: libc::statfs returned success and initialized statistics.
    let statistics = unsafe { statistics.assume_init() };
    if u64::try_from(statistics.f_type) != Ok(CGROUP2_SUPER_MAGIC) {
        return Err(format!(
            "/sys/fs/cgroup is not cgroup v2: f_type=0x{:x}",
            statistics.f_type
        ));
    }
    let controllers = fs::read_to_string(root.join("cgroup.controllers"))
        .map_err(|error| format!("read cgroup-v2 controllers: {error}"))?;
    let controllers = controllers
        .split_ascii_whitespace()
        .collect::<BTreeSet<_>>();
    for required in ["memory", "pids"] {
        if !controllers.contains(required) {
            return Err(format!(
                "cgroup-v2 root lacks the {required} controller"
            ));
        }
    }
    let uid = unsafe { ::libc::geteuid() };
    let user_slice = root.join(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ));
    if !user_slice.is_dir() {
        return Err(format!(
            "user systemd app.slice is unavailable: {}",
            user_slice.display()
        ));
    }
    for required in [
        "memory.current",
        "memory.peak",
        "memory.swap.peak",
        "memory.stat",
        "memory.events",
        "memory.swap.events",
        "pids.peak",
    ] {
        if !user_slice.join(required).is_file() {
            return Err(format!(
                "cgroup-v2 user-scope kernel interface is absent: {required}"
            ));
        }
    }
    Ok(())
}

fn landlock_abi() -> AppResult<i32> {
    // SAFETY: the VERSION query requires a null attribute pointer and a zero
    // attribute size; no userspace memory is dereferenced by the kernel.
    let result = unsafe {
        ::libc::syscall(
            ::libc::SYS_landlock_create_ruleset,
            ::std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if result < 0 {
        return Err(format!(
            "query Landlock ABI: {}",
            io::Error::last_os_error()
        ));
    }
    i32::try_from(result).map_err(|_| "Landlock ABI exceeds i32".into())
}

fn open_landlock_path(path: &Path) -> AppResult<File> {
    let bytes = path.as_os_str().as_bytes();
    let path_c = CString::new(bytes).map_err(|_| {
        format!("Landlock path contains NUL: {}", path.display())
    })?;
    // SAFETY: path_c is NUL-terminated. O_PATH obtains an identity-only file
    // descriptor and O_CLOEXEC prevents it from surviving exec.
    let fd = unsafe {
        ::libc::open(path_c.as_ptr(), ::libc::O_PATH | ::libc::O_CLOEXEC)
    };
    if fd < 0 {
        return Err(format!(
            "open Landlock rule path {}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    // SAFETY: fd is newly returned and uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn add_landlock_write_rule(ruleset: RawFd, path: &Path) -> AppResult<()> {
    let parent = open_landlock_path(path)?;
    let rule = LandlockPathBeneathAttr {
        allowed_access: LANDLOCK_ACCESS_FS_WRITE_FILE,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: ruleset and parent are live descriptors, rule points to the
    // packed Linux UAPI structure for the duration of the syscall.
    let result = unsafe {
        ::libc::syscall(
            ::libc::SYS_landlock_add_rule,
            ruleset,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule,
            0u32,
        )
    };
    if result != 0 {
        return Err(format!(
            "add Landlock WRITE_FILE rule for {}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn prepare_landlock_write_ruleset(write_root: &Path) -> AppResult<File> {
    let abi = landlock_abi()?;
    if abi < LANDLOCK_MIN_ABI {
        return Err(format!(
            "Landlock ABI {abi} is below the required ABI {LANDLOCK_MIN_ABI}"
        ));
    }
    let canonical_root = write_root.canonicalize().map_err(|error| {
        format!(
            "canonicalize Landlock evidence/work root {}: {error}",
            write_root.display()
        )
    })?;
    if !canonical_root.is_dir() || canonical_root != write_root {
        return Err(format!(
            "Landlock evidence/work root is not an existing canonical directory: configured={} canonical={}",
            write_root.display(),
            canonical_root.display()
        ));
    }
    let ruleset_attributes = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_ACCESS_FS_WRITE_FILE,
    };
    // SAFETY: ruleset_attributes is the ABI-v1 prefix of the extensible Linux
    // UAPI structure and remains live for the syscall.
    let fd = unsafe {
        ::libc::syscall(
            ::libc::SYS_landlock_create_ruleset,
            &ruleset_attributes,
            ::std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(format!(
            "create Landlock WRITE_FILE ruleset: {}",
            io::Error::last_os_error()
        ));
    }
    let fd =
        i32::try_from(fd).map_err(|_| "Landlock ruleset FD exceeds i32")?;
    // SAFETY: fd is newly returned and uniquely owned.
    let ruleset = unsafe { File::from_raw_fd(fd) };
    if unsafe {
        ::libc::fcntl(ruleset.as_raw_fd(), ::libc::F_SETFD, ::libc::FD_CLOEXEC)
    } != 0
    {
        return Err(format!(
            "mark Landlock ruleset close-on-exec: {}",
            io::Error::last_os_error()
        ));
    }
    add_landlock_write_rule(ruleset.as_raw_fd(), &canonical_root)?;
    add_landlock_write_rule(ruleset.as_raw_fd(), Path::new("/dev/null"))?;
    Ok(ruleset)
}

fn configure_landlock_write_restriction(command: &mut Command, ruleset: File) {
    unsafe {
        command.pre_exec(move || {
            if ::libc::prctl(::libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if ::libc::syscall(
                ::libc::SYS_landlock_restrict_self,
                ruleset.as_raw_fd(),
                0u32,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn inherited_writable_cgroup_fd_is_forbidden(
    fd: RawFd,
    descriptor_flags: i32,
    status_flags: i32,
    target: &Path,
) -> bool {
    let root = Path::new("/sys/fs/cgroup");
    let inherited = fd <= ::libc::STDERR_FILENO
        || descriptor_flags & ::libc::FD_CLOEXEC == 0;
    let access = status_flags & ::libc::O_ACCMODE;
    inherited
        && matches!(access, ::libc::O_WRONLY | ::libc::O_RDWR)
        && (target == root || target.starts_with(root))
}

fn descriptor_vanished_during_scan(error: &io::Error) -> bool {
    error.raw_os_error() == Some(::libc::EBADF)
        || error.kind() == io::ErrorKind::NotFound
}

fn validate_no_inherited_writable_cgroup_fd() -> AppResult<()> {
    for entry in fs::read_dir("/proc/self/fd")
        .map_err(|error| format!("enumerate inherited descriptors: {error}"))?
    {
        let entry = entry
            .map_err(|error| format!("read inherited descriptor: {error}"))?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<RawFd>().ok())
        else {
            return Err(format!(
                "non-canonical descriptor entry {:?}",
                entry.file_name()
            ));
        };
        // SAFETY: F_GETFD and F_GETFL inspect but do not mutate a live file
        // descriptor. A descriptor that closes after read_dir reports it
        // cannot be inherited; every other inspection failure remains fatal.
        let descriptor_flags = unsafe { ::libc::fcntl(fd, ::libc::F_GETFD) };
        if descriptor_flags < 0 {
            let error = io::Error::last_os_error();
            if descriptor_vanished_during_scan(&error) {
                continue;
            }
            return Err(format!(
                "inspect inheritance flags for fd {fd}: {}",
                error
            ));
        }
        let status_flags = unsafe { ::libc::fcntl(fd, ::libc::F_GETFL) };
        if status_flags < 0 {
            let error = io::Error::last_os_error();
            if descriptor_vanished_during_scan(&error) {
                continue;
            }
            return Err(format!(
                "inspect access flags for inherited fd {fd}: {}",
                error
            ));
        }
        let target = match fs::read_link(format!("/proc/self/fd/{fd}")) {
            Ok(target) => target,
            Err(error) if descriptor_vanished_during_scan(&error) => {
                continue;
            }
            Err(error) => {
                return Err(format!("resolve inherited fd {fd}: {error}"));
            }
        };
        if inherited_writable_cgroup_fd_is_forbidden(
            fd,
            descriptor_flags,
            status_flags,
            &target,
        ) {
            return Err(format!(
                "inherited writable cgroup descriptor is forbidden: fd={fd} target={}",
                target.display()
            ));
        }
    }
    Ok(())
}

fn validate_config(config: &mut Config) -> AppResult<()> {
    config.source_scopes =
        canonical_scopes(&config.repo, &config.source_scopes)?;
    config.lock_scopes = canonical_scopes(&config.repo, &config.lock_scopes)?;
    validate_primary_argument_schema(&config.primary_args)?;
    if !PRIMARY_VALUE_OPTIONS.contains(&"--source-path") {
        return Err(
            "shared Primary schema lacks repeatable --source-path".into()
        );
    }
    if config.cpus.is_empty() {
        return Err("--cpus must select at least one logical CPU".into());
    }
    if config.arm_timeout.as_secs() > 1740
        || config.campaign_timeout.as_secs() > 1740
    {
        return Err("timeouts must be <=1740 seconds so cleanup is observed before 30 minutes".into());
    }
    let arm_timeout_ms = u64::try_from(config.arm_timeout.as_millis())
        .map_err(|_| {
            String::from(
                "--arm-timeout exceeds the 64-bit millisecond domain the peer and readiness timeouts are compared in",
            )
        })?;
    if config.peer_timeout_ms == 0 || config.peer_timeout_ms > arm_timeout_ms {
        return Err("--peer-timeout-ms must be positive and no greater than the arm timeout".into());
    }
    if config.readiness_timeout_ms == 0
        || config.readiness_timeout_ms > arm_timeout_ms
    {
        return Err("--readiness-timeout-ms must be positive and no greater than the arm timeout".into());
    }
    if config.chunk_bytes == 0 || !config.chunk_bytes.is_power_of_two() {
        return Err("--chunk-bytes must be a positive power of two".into());
    }
    if config.region_bytes == 0 || !config.region_bytes.is_power_of_two() {
        return Err("--region-bytes must be a positive power of two for identical profile/primary geometry".into());
    }
    if usize::try_from(config.region_bytes).is_err()
        || usize::try_from(config.chunk_bytes).is_err()
        || usize::try_from(config.capacity).is_err()
        || usize::try_from(config.profile_memory_control_bytes).is_err()
    {
        return Err(
            "region/chunk/capacity/memory-control exceeds the host arithmetic domain".into()
        );
    }
    if config.profile_memory_control_bytes < 2 {
        return Err("--profile-memory-control-bytes must split into two nonempty allocations".into());
    }
    if config.profile_memory_control_hold >= config.arm_timeout
        || config.profile_memory_sample_interval
            >= config.profile_memory_control_hold / 4
    {
        return Err("profile memory control must fit the arm timeout and permit at least four sampling periods".into());
    }
    if config.profile_memory_control_min_delta_ratio >= 1.0 {
        return Err(
            "--profile-memory-control-min-delta-ratio must be below one".into(),
        );
    }
    if config.profile_cgroup_cleanup_timeout >= config.arm_timeout {
        return Err(
            "--profile-cgroup-cleanup-timeout-ms must be below the arm timeout"
                .into(),
        );
    }
    if config.geometry_max_transport_bytes == 0 {
        return Err("--geometry-max-transport-bytes must be positive".into());
    }
    if config.profile_streams.contains(&0)
        || config.futex_stream_bytes == 0
        || config.geometry_stream_bytes == 0
        || config.size_streams.contains(&0)
    {
        return Err("every declared stream size must be positive".into());
    }
    if config
        .profile_streams
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(
            "--profile-streams must be strictly ascending and unique".into()
        );
    }
    if config
        .size_streams
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(
            "--size-streams must be strictly ascending and unique".into()
        );
    }
    let assigned_lower = config.size_crossover_lower_bytes;
    let assigned_upper = config.size_crossover_upper_bytes;
    if assigned_lower >= assigned_upper
        || !config.size_streams.contains(&assigned_lower)
        || !config.size_streams.contains(&assigned_upper)
    {
        return Err("configured size sign-change endpoints must be distinct ordered members of --size-streams".into());
    }
    if !config.size_crossover_max_holm_p.is_finite()
        || config.size_crossover_max_holm_p <= 0.0
        || config.size_crossover_max_holm_p > 1.0
    {
        return Err(
            "--size-crossover-max-holm-p must satisfy 0 < X <= 1".into()
        );
    }
    if config.size_streams.last().copied() != Some(config.size_max_stream_bytes)
    {
        return Err(
            "--size-max-stream must equal the largest declared size stream"
                .into(),
        );
    }
    if config.capacity == 0
        || config.region_bytes < config.chunk_bytes
        || config.capacity > (config.region_bytes / config.chunk_bytes) / 2
    {
        return Err("region must hold two capacity-sized sets of chunks".into());
    }
    let declared_transport = config
        .chunk_bytes
        .checked_mul(config.capacity)
        .ok_or_else(|| "chunk-bytes * capacity overflows u64".to_string())?;
    if declared_transport > config.geometry_max_transport_bytes {
        return Err(format!(
            "default/profile transport request {declared_transport} exceeds fair-envelope ceiling {}; reduce chunk/capacity or raise the explicitly justified ceiling",
            config.geometry_max_transport_bytes,
        ));
    }
    if config.size_blocks < 2 || config.geometry_blocks < 2 {
        return Err(
            "size and geometry replicate-block counts must be at least two"
                .into(),
        );
    }
    if !config.primary_rotations.is_multiple_of(ARMS.len()) {
        return Err("--primary-rotations must be a positive multiple of five for position-balanced delegated schedules".into());
    }
    config
        .profile_blocks
        .checked_mul(config.profile_folds.len())
        .and_then(|value| value.checked_mul(config.profile_streams.len()))
        .ok_or_else(|| {
            "profile schedule cardinality overflows usize".to_string()
        })?;
    config
        .geometry_chunks
        .len()
        .checked_mul(config.geometry_capacities.len())
        .and_then(|value| value.checked_add(config.size_streams.len()))
        .ok_or_else(|| "sweep grid cardinality overflows usize".to_string())?;
    for &chunk in &config.geometry_chunks {
        if chunk == 0 || !chunk.is_power_of_two() {
            return Err(format!(
                "geometry chunk {chunk} is not a positive power of two"
            ));
        }
        for &capacity in &config.geometry_capacities {
            if capacity == 0
                || config.region_bytes < chunk
                || capacity > (config.region_bytes / chunk) / 2
            {
                return Err(format!(
                    "geometry chunk={chunk} capacity={capacity} does not fit region {}",
                    config.region_bytes
                ));
            }
            chunk.checked_mul(capacity)
                .ok_or_else(|| format!("geometry transport bytes overflow for chunk={chunk} capacity={capacity}"))?;
        }
    }
    let requested: BTreeSet<Phase> = config.phases.iter().copied().collect();
    if requested.contains(&Phase::Profile) {
        config.profile_landlock_abi = landlock_abi()?;
        if config.profile_landlock_abi < LANDLOCK_MIN_ABI {
            return Err(format!(
                "Landlock ABI {} is below the predeclared minimum {LANDLOCK_MIN_ABI}",
                config.profile_landlock_abi
            ));
        }
    }
    if !config.dry_run {
        if requested.contains(&Phase::Profile) {
            require_file(Some(&config.time_tool), "--time-tool")?;
            require_file(Some(&config.systemd_run_tool), "--systemd-run-tool")?;
            validate_cgroup_v2_memory_environment()?;
        }
        if requested.contains(&Phase::Futex) {
            if wasm_direct_example_base::OS != "linux"
                || wasm_direct_example_base::ARCH != "x86_64"
            {
                return Err("futex phase supports and validates the Linux x86_64 futex and futex_waitv syscall set; time64 is native on this ABI".into());
            }
            require_command(
                &config.strace_tool,
                "--strace-tool",
                config.settings.search_path.as_deref(),
            )?;
            if config.lock_scopes.is_empty() {
                return Err("futex phase requires at least one --lock-scope for its lock audit".into());
            }
        }
    }
    for scope in &config.source_scopes {
        if !scope.exists() {
            return Err(format!(
                "source scope does not exist: {}",
                scope.display()
            ));
        }
    }
    for scope in &config.lock_scopes {
        if !scope.exists() {
            return Err(format!(
                "lock scope does not exist: {}",
                scope.display()
            ));
        }
    }
    for scope in &config.source_scopes {
        if config.out.starts_with(scope) || scope.starts_with(&config.out) {
            return Err(format!(
                "output/source containment overlaps: output={} source={}",
                config.out.display(),
                scope.display()
            ));
        }
    }
    let allowed = allowed_cpus()?;
    for cpu in &config.cpus {
        if !allowed.contains(cpu) {
            return Err(format!(
                "CPU {cpu} is not in this process's allowed affinity set {allowed:?}"
            ));
        }
    }
    Ok(())
}

fn canonical_scopes(
    repo: &Path,
    scopes: &[PathBuf],
) -> AppResult<Vec<PathBuf>> {
    let mut unique = BTreeSet::new();
    for scope in scopes {
        let metadata = fs::symlink_metadata(scope).map_err(|e| {
            format!("stat monitored scope {}: {e}", scope.display())
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "monitored scope is a symlink: {}",
                scope.display()
            ));
        }
        let canonical = scope.canonicalize().map_err(|e| {
            format!("canonicalize scope {}: {e}", scope.display())
        })?;
        if !canonical.starts_with(repo) {
            return Err(format!(
                "monitored scope escapes repository: {}",
                canonical.display()
            ));
        }
        unique.insert(canonical);
    }
    Ok(unique.into_iter().collect())
}

fn read_positive_u64_file(path: &Path) -> AppResult<u64> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let value = text
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{} is not a positive integer", path.display()))?;
    if value == 0 {
        Err(format!("{} contains zero", path.display()))
    } else {
        Ok(value)
    }
}

fn read_canonical_u64_file(path: &Path) -> AppResult<u64> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let trimmed = text.trim();
    canonical_decimal_u64(&path.display().to_string(), trimmed)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TransportCapacityState {
    required_bytes: u64,
    pipe_max_size: u64,
    tcp_rmem_max: u64,
    tcp_wmem_max: u64,
    sufficient: bool,
}

fn required_transport_capacity(config: &Config) -> AppResult<u64> {
    let requested: BTreeSet<Phase> = config.phases.iter().copied().collect();
    let mut required = 0_u64;
    if requested.contains(&Phase::Size) {
        required = config
            .chunk_bytes
            .checked_mul(config.capacity)
            .ok_or("size transport-capacity requirement overflows u64")?;
    }
    if requested.contains(&Phase::Geometry) {
        for &chunk in &config.geometry_chunks {
            for &capacity in &config.geometry_capacities {
                let bytes = chunk.checked_mul(capacity).ok_or(
                    "geometry transport-capacity requirement overflows u64",
                )?;
                if bytes <= config.geometry_max_transport_bytes
                    || config.geometry_diagnostic_outside_envelope
                {
                    required = required.max(bytes);
                }
            }
        }
    }
    Ok(required)
}

fn transport_capacity_state(
    config: &Config,
) -> AppResult<TransportCapacityState> {
    let required_bytes = required_transport_capacity(config)?;
    let pipe_max_size =
        read_canonical_u64_file(Path::new("/proc/sys/fs/pipe-max-size"))?;
    let tcp_rmem_max =
        read_canonical_u64_file(Path::new("/proc/sys/net/core/rmem_max"))?;
    let tcp_wmem_max =
        read_canonical_u64_file(Path::new("/proc/sys/net/core/wmem_max"))?;
    let sufficient = required_bytes == 0
        || (pipe_max_size >= required_bytes
            && tcp_rmem_max >= required_bytes
            && tcp_wmem_max >= required_bytes);
    Ok(TransportCapacityState {
        required_bytes,
        pipe_max_size,
        tcp_rmem_max,
        tcp_wmem_max,
        sufficient,
    })
}

fn record_transport_capacity(
    csv: &mut CsvWriter,
    stage: &str,
    state: TransportCapacityState,
) -> AppResult<()> {
    csv.record([
        stage.to_string(),
        state.required_bytes.to_string(),
        state.pipe_max_size.to_string(),
        state.tcp_rmem_max.to_string(),
        state.tcp_wmem_max.to_string(),
        if state.pipe_max_size >= state.required_bytes {
            "1"
        } else {
            "0"
        }
        .into(),
        if state.tcp_rmem_max >= state.required_bytes {
            "1"
        } else {
            "0"
        }
        .into(),
        if state.tcp_wmem_max >= state.required_bytes {
            "1"
        } else {
            "0"
        }
        .into(),
        u8::from(state.sufficient).to_string(),
    ])
}

fn discover_workspace_root(start: &Path) -> AppResult<PathBuf> {
    for directory in start.ancestors() {
        let manifest = directory.join("Cargo.toml");
        if let Ok(text) = fs::read_to_string(&manifest)
            && text.lines().any(|line| line.trim() == "[workspace]")
        {
            return Ok(directory.to_path_buf());
        }
    }
    Err(format!(
        "cannot find a Cargo workspace at or above {}; pass --repo",
        start.display()
    ))
}

fn require_file(path: Option<&Path>, option: &str) -> AppResult<()> {
    let path = path.ok_or_else(|| {
        format!("{option} is required by the selected phases")
    })?;
    if path.is_file() {
        Ok(())
    } else {
        Err(format!("{option} is not a file: {}", path.display()))
    }
}

fn require_command(
    path: &Path,
    option: &str,
    search_path: Option<&OsStr>,
) -> AppResult<()> {
    if path.components().count() > 1 {
        return require_file(Some(path), option);
    }
    let Some(paths) = search_path else {
        return Err(format!(
            "PATH is unset; cannot resolve {option}={}",
            path.display()
        ));
    };
    if wasm_direct_example_base::split_paths(paths)
        .any(|dir| dir.join(path).is_file())
    {
        Ok(())
    } else {
        Err(format!(
            "cannot resolve {option}={} through PATH",
            path.display()
        ))
    }
}

/// Returns the count of CPU indices a `cpu_set_t` carries, as a host index.
///
/// `CPU_SETSIZE` is a C `int`, and every use of it here is an index into that
/// set, so the width the host indexes with answers for it instead of a cast.
fn cpu_set_size() -> AppResult<usize> {
    usize::try_from(::libc::CPU_SETSIZE)
        .map_err(|_| String::from("CPU_SETSIZE is not a host index"))
}

fn allowed_cpus() -> AppResult<BTreeSet<usize>> {
    let mut set: ::libc::cpu_set_t = unsafe { ::std::mem::zeroed() };
    let rc = unsafe {
        ::libc::sched_getaffinity(
            0,
            ::std::mem::size_of::<::libc::cpu_set_t>(),
            &mut set,
        )
    };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            io::Error::last_os_error()
        ));
    }
    let mut output = BTreeSet::new();
    for cpu in 0..cpu_set_size()? {
        if unsafe { ::libc::CPU_ISSET(cpu, &set) } {
            output.insert(cpu);
        }
    }
    Ok(output)
}

fn derive_two_physical_cpus() -> AppResult<Vec<usize>> {
    let allowed = allowed_cpus()?;
    let mut physical = BTreeSet::new();
    let mut chosen = Vec::new();
    for cpu in allowed {
        let topology =
            PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/topology"));
        let package = fs::read_to_string(topology.join("physical_package_id"))
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok());
        let core = fs::read_to_string(topology.join("core_id"))
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok());
        let identity = match (package, core) {
            (Some(package), Some(core)) => format!("{package}:{core}"),
            _ => format!("logical:{cpu}"),
        };
        if physical.insert(identity) {
            chosen.push(cpu);
            if chosen.len() == 2 {
                return Ok(chosen);
            }
        }
    }
    Err("two allowed physical CPU cores are required; pass --cpus explicitly only if topology files are unavailable".into())
}

fn set_affinity(cpus: &[usize]) -> AppResult<()> {
    let mut set: ::libc::cpu_set_t = unsafe { ::std::mem::zeroed() };
    unsafe { ::libc::CPU_ZERO(&mut set) };
    for &cpu in cpus {
        if cpu >= cpu_set_size()? {
            return Err(format!("CPU index {cpu} exceeds CPU_SETSIZE"));
        }
        unsafe { ::libc::CPU_SET(cpu, &mut set) };
    }
    let rc = unsafe {
        ::libc::sched_setaffinity(
            0,
            ::std::mem::size_of::<::libc::cpu_set_t>(),
            &set,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("sched_setaffinity: {}", io::Error::last_os_error()))
    }
}

extern "C" fn terminate_active_group(_: ::libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
    for active in &ACTIVE_PROCESS_GROUPS {
        let pgid = active.load(Ordering::Relaxed);
        if pgid > 0 {
            unsafe {
                ::libc::kill(-pgid, ::libc::SIGTERM);
            }
        }
    }
}

#[allow(
    clippy::as_conversions,
    reason = "signal takes the handler as its address"
)]
fn install_signal_handlers() {
    unsafe {
        ::libc::signal(
            ::libc::SIGINT,
            terminate_active_group as *const () as ::libc::sighandler_t,
        );
        ::libc::signal(
            ::libc::SIGTERM,
            terminate_active_group as *const () as ::libc::sighandler_t,
        );
        ::libc::signal(
            ::libc::SIGHUP,
            terminate_active_group as *const () as ::libc::sighandler_t,
        );
    }
}

fn status_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

fn configure_process_group(command: &mut Command) {
    let expected_parent = unsafe { ::libc::getpid() };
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
            if ::libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn enable_child_subreaper() -> AppResult<()> {
    if unsafe { ::libc::prctl(::libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
        return Err(format!(
            "enable child-subreaper mode: {}",
            io::Error::last_os_error()
        ));
    }
    let mut enabled = 0_i32;
    if unsafe { ::libc::prctl(::libc::PR_GET_CHILD_SUBREAPER, &mut enabled) }
        != 0
    {
        return Err(format!(
            "query child-subreaper mode: {}",
            io::Error::last_os_error()
        ));
    }
    if enabled != 1 {
        return Err("kernel did not retain child-subreaper mode".into());
    }
    Ok(())
}

fn signal_process_group(pgid: i32, signal: ::libc::c_int) -> AppResult<()> {
    if pgid <= 0 {
        return Err(format!("invalid process-group id {pgid}"));
    }
    if unsafe { ::libc::kill(-pgid, signal) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(::libc::ESRCH) {
        Ok(())
    } else {
        Err(format!(
            "signal process group {pgid} with {signal}: {error}"
        ))
    }
}

fn process_group_exists(pgid: i32) -> AppResult<bool> {
    if pgid <= 0 {
        return Err(format!("invalid process-group id {pgid}"));
    }
    if unsafe { ::libc::kill(-pgid, 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(::libc::ESRCH) => Ok(false),
        Some(::libc::EPERM) => Ok(true),
        _ => Err(format!("query process group {pgid}: {error}")),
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProcProcessIdentity {
    pid: i32,
    parent: i32,
    group: i32,
    state: u8,
    start_ticks: u64,
}

fn capture_profile_leader_identity<F>(
    pid: i32,
    profile_enabled: bool,
    mut lookup: F,
) -> AppResult<Option<ProcProcessIdentity>>
where
    F: FnMut(i32) -> AppResult<Option<ProcProcessIdentity>>,
{
    if !profile_enabled {
        return Ok(None);
    }
    let identity = lookup(pid)?
        .ok_or("profiled cgroup scope leader disappeared before sampling")?;
    if identity.group != pid {
        return Err(
            "profiled cgroup scope leader lacks the isolated PGID".into()
        );
    }
    if matches!(identity.state, b'Z' | b'X' | b'x') {
        return Err("profiled cgroup scope leader is not live".into());
    }
    Ok(Some(identity))
}

fn parse_proc_process_identity(
    pid: i32,
    stat: &str,
) -> AppResult<ProcProcessIdentity> {
    let (_, tail) = stat
        .rsplit_once(") ")
        .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
    let fields: Vec<_> = tail.split_ascii_whitespace().collect();
    if fields.len() <= 19 {
        return Err(format!("short /proc/{pid}/stat"));
    }
    let state = fields[0]
        .as_bytes()
        .first()
        .copied()
        .ok_or_else(|| format!("missing state in /proc/{pid}/stat"))?;
    let parse_i32 = |index: usize, label: &str| {
        fields[index]
            .parse::<i32>()
            .map_err(|_| format!("invalid {label} in /proc/{pid}/stat"))
    };
    let start_ticks = fields[19]
        .parse::<u64>()
        .map_err(|_| format!("invalid start time in /proc/{pid}/stat"))?;
    Ok(ProcProcessIdentity {
        pid,
        parent: parse_i32(1, "parent")?,
        group: parse_i32(2, "process group")?,
        state,
        start_ticks,
    })
}

fn process_entry_vanished_during_scan(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || matches!(error.raw_os_error(), Some(::libc::ENOENT | ::libc::ESRCH))
}

fn proc_process_table() -> AppResult<BTreeMap<i32, ProcProcessIdentity>> {
    let mut processes = BTreeMap::new();
    for entry in fs::read_dir("/proc")
        .map_err(|e| format!("enumerate /proc for adopted cleanup: {e}"))?
    {
        let entry = entry.map_err(|e| format!("read /proc entry: {e}"))?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if process_entry_vanished_during_scan(&error) => {
                continue;
            }
            Err(error) => {
                return Err(format!("read /proc/{pid}/stat: {error}"));
            }
        };
        processes.insert(pid, parse_proc_process_identity(pid, &stat)?);
    }
    Ok(processes)
}

fn live_process_group_identities(pgid: i32) -> AppResult<BTreeMap<i32, u64>> {
    if pgid <= 0 {
        return Err(format!("invalid process-group id {pgid}"));
    }
    let mut identities = BTreeMap::new();
    for entry in fs::read_dir("/proc").map_err(|error| {
        format!("enumerate /proc for cgroup membership: {error}")
    })? {
        let entry = entry.map_err(|error| {
            format!("read /proc entry for cgroup membership: {error}")
        })?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if process_entry_vanished_during_scan(&error) => {
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "read /proc/{pid}/stat for cgroup membership: {error}"
                ));
            }
        };
        let identity = parse_proc_process_identity(pid, &stat)?;
        if identity.group == pgid
            && !matches!(identity.state, b'Z' | b'X')
            && identities.insert(pid, identity.start_ticks).is_some()
        {
            return Err(format!(
                "duplicate live process identity for process group {pgid}: {pid}"
            ));
        }
    }
    if identities.is_empty() {
        return Err(format!("process group {pgid} has no live member"));
    }
    Ok(identities)
}

/// Answers whether `direct_members` still holds every identity `before` had.
///
/// A membership snapshot that answers yes saw one or more confirmed
/// same-PGID children live entirely inside the bracketing interval: every
/// stable identity is still present and only short-lived members differ. Such
/// a snapshot is discarded rather than trusted: `memory.peak` and `pids.peak`
/// remain available to a later complete snapshot, and the completion barrier
/// releases the workload once a complete one is committed.
fn holds_every_stable_identity(
    direct_members: &BTreeMap<i32, u64>,
    before: &BTreeMap<i32, u64>,
) -> bool {
    before
        .iter()
        .all(|(pid, start_ticks)| direct_members.get(pid) == Some(start_ticks))
}

fn exact_bracketed_cgroup_membership(
    before: &BTreeMap<i32, u64>,
    direct_members: &BTreeMap<i32, u64>,
    after: &BTreeMap<i32, u64>,
) -> AppResult<bool> {
    if before != after {
        return Ok(false);
    }
    if direct_members == before {
        return Ok(true);
    }
    if holds_every_stable_identity(direct_members, before) {
        return Ok(false);
    }
    Err(format!(
        "direct cgroup membership omits or replaces a stable live process-group identity: live={before:?} cgroup={direct_members:?}"
    ))
}

fn parse_unified_cgroup_path(text: &str) -> AppResult<PathBuf> {
    let line = text
        .strip_suffix('\n')
        .ok_or("/proc PID cgroup record lacks one terminal newline")?;
    if line.contains('\n') || !line.starts_with("0::/") {
        return Err(format!(
            "process does not have one canonical unified-cgroup record: {line:?}"
        ));
    }
    let relative = Path::new(line.trim_start_matches("0::/"));
    if relative.as_os_str().is_empty()
        || relative.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        return Err(format!("non-canonical unified-cgroup path: {line:?}"));
    }
    Ok(relative.to_path_buf())
}

fn parse_cgroup_events(
    text: &str,
    source: &str,
    required: &[&str],
) -> AppResult<BTreeMap<String, u64>> {
    let mut events = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let key = fields.next().ok_or("empty cgroup event record")?;
        let value = fields.next().ok_or("cgroup event lacks value")?;
        if fields.next().is_some()
            || key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        {
            return Err(format!("non-canonical cgroup event record: {line:?}"));
        }
        let value = canonical_decimal_u64(key, value)?;
        if events.insert(key.to_owned(), value).is_some() {
            return Err(format!("duplicate cgroup event {key}"));
        }
    }
    for &required in required {
        if !events.contains_key(required) {
            return Err(format!("cgroup {source} lacks {required}"));
        }
    }
    Ok(events)
}

fn parse_cgroup_members(text: &str) -> AppResult<BTreeSet<i32>> {
    let mut members = BTreeSet::new();
    for line in text.lines() {
        let pid = line
            .parse::<i32>()
            .map_err(|_| format!("invalid cgroup member PID {line:?}"))?;
        if pid <= 0 || !members.insert(pid) {
            return Err(format!(
                "invalid or duplicate cgroup member PID {pid}"
            ));
        }
    }
    if members.is_empty() {
        return Err("cgroup.procs is empty during a completed snapshot".into());
    }
    Ok(members)
}

fn cgroup_sample_error(
    peak: &mut ProcessGroupMemoryPeak,
    error: impl fmt::Display,
) {
    let error = error.to_string();
    if peak.first_integrity_error.is_empty() {
        peak.first_integrity_error.clone_from(&error);
    }
    peak.cgroup_integrity_errors =
        peak.cgroup_integrity_errors.saturating_add(1);
    peak.sample_errors = peak.sample_errors.saturating_add(1);
    ::wasm_direct_core::tracing::warn!("cgroup memory sampler: {error}");
}

fn sample_cgroup_scope_memory(
    leader: ProcProcessIdentity,
    spec: &CgroupScopeSpec,
    peak: &mut ProcessGroupMemoryPeak,
) {
    peak.sample_attempts = peak.sample_attempts.saturating_add(1);
    let before = match current_process_identity(leader.pid) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            peak.cgroup_lifecycle_incomplete =
                peak.cgroup_lifecycle_incomplete.saturating_add(1);
            return;
        }
        Err(error) => {
            cgroup_sample_error(peak, error);
            return;
        }
    };
    if before.start_ticks != leader.start_ticks
        || before.group != leader.group
        || before.state == b'Z'
    {
        cgroup_sample_error(
            peak,
            "scope leader identity, process group, or live state changed",
        );
        return;
    }
    let relative =
        match fs::read_to_string(format!("/proc/{}/cgroup", leader.pid))
            .map_err(|error| format!("read scope leader cgroup: {error}"))
            .and_then(|text| parse_unified_cgroup_path(&text))
        {
            Ok(relative) => relative,
            Err(error) => {
                if current_process_identity(leader.pid)
                    .ok()
                    .flatten()
                    .is_none()
                {
                    peak.cgroup_lifecycle_incomplete =
                        peak.cgroup_lifecycle_incomplete.saturating_add(1);
                } else {
                    cgroup_sample_error(peak, error);
                }
                return;
            }
        };
    if relative != spec.expected_relative_path {
        if peak.cgroup_observed {
            cgroup_sample_error(
                peak,
                format!(
                    "scope leader left expected unit {} for {}",
                    spec.unit,
                    relative.display()
                ),
            );
        } else {
            peak.cgroup_pre_scope_observations =
                peak.cgroup_pre_scope_observations.saturating_add(1);
        }
        return;
    }
    let group_before = match live_process_group_identities(leader.group) {
        Ok(identities) => identities,
        Err(error) => {
            cgroup_sample_error(peak, error);
            return;
        }
    };
    let directory = Path::new("/sys/fs/cgroup").join(&relative);
    if !peak.cgroup_parent_write_open_control {
        match OpenOptions::new()
            .write(true)
            .open(directory.join("cgroup.procs"))
        {
            Ok(file) => {
                drop(file);
                peak.cgroup_parent_write_open_control = true;
            }
            Err(error) => {
                cgroup_sample_error(
                    peak,
                    format!(
                        "unrestricted sampler could not write-open scope cgroup.procs control: {error}"
                    ),
                );
                return;
            }
        }
    }
    let read = || -> AppResult<CgroupMemorySnapshot> {
        let cgroup_type = fs::read_to_string(directory.join("cgroup.type"))
            .map_err(|error| format!("read cgroup.type: {error}"))?;
        if cgroup_type != "domain\n" {
            return Err(format!(
                "scope cgroup type is not an exact domain: {cgroup_type:?}"
            ));
        }
        let current =
            read_canonical_u64_file(&directory.join("memory.current"))?;
        let memory_peak =
            read_canonical_u64_file(&directory.join("memory.peak"))?;
        let swap_peak =
            read_canonical_u64_file(&directory.join("memory.swap.peak"))?;
        let pids_peak = read_canonical_u64_file(&directory.join("pids.peak"))?;
        let memory_statistics = parse_cgroup_events(
            &fs::read_to_string(directory.join("memory.stat"))
                .map_err(|error| format!("read memory.stat: {error}"))?,
            "memory.stat",
            &["pgmajfault"],
        )?;
        let events = parse_cgroup_events(
            &fs::read_to_string(directory.join("memory.events"))
                .map_err(|error| format!("read memory.events: {error}"))?,
            "memory.events",
            &["low", "high", "max", "oom", "oom_kill", "oom_group_kill"],
        )?;
        let swap_events = parse_cgroup_events(
            &fs::read_to_string(directory.join("memory.swap.events"))
                .map_err(|error| format!("read memory.swap.events: {error}"))?,
            "memory.swap.events",
            &["high", "max", "fail"],
        )?;
        let members = parse_cgroup_members(
            &fs::read_to_string(directory.join("cgroup.procs"))
                .map_err(|error| format!("read cgroup.procs: {error}"))?,
        )?;
        Ok(CgroupMemorySnapshot {
            current_bytes: current,
            peak_bytes: memory_peak,
            swap_peak_bytes: swap_peak,
            pids_peak,
            major_faults: memory_statistics["pgmajfault"],
            events,
            swap_events,
            members,
        })
    };
    let snapshot = match read() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if current_process_identity(leader.pid)
                .ok()
                .flatten()
                .is_none()
            {
                peak.cgroup_lifecycle_incomplete =
                    peak.cgroup_lifecycle_incomplete.saturating_add(1);
            } else {
                cgroup_sample_error(peak, error);
            }
            return;
        }
    };
    if !snapshot.members.contains(&leader.pid) {
        cgroup_sample_error(
            peak,
            format!("scope membership omits leader PID {}", leader.pid),
        );
        return;
    }
    let mut direct_member_identities = BTreeMap::new();
    for &pid in &snapshot.members {
        let identity = match current_process_identity(pid) {
            Ok(Some(identity)) => identity,
            Ok(None) => {
                peak.cgroup_lifecycle_incomplete =
                    peak.cgroup_lifecycle_incomplete.saturating_add(1);
                return;
            }
            Err(error) => {
                cgroup_sample_error(peak, error);
                return;
            }
        };
        if matches!(identity.state, b'Z' | b'X') {
            peak.cgroup_lifecycle_incomplete =
                peak.cgroup_lifecycle_incomplete.saturating_add(1);
            return;
        }
        if identity.group != leader.group {
            cgroup_sample_error(
                peak,
                format!(
                    "scope member {pid} belongs to PGID {}, expected {}",
                    identity.group, leader.group
                ),
            );
            return;
        }
        direct_member_identities.insert(pid, identity.start_ticks);
    }
    let group_after = match live_process_group_identities(leader.group) {
        Ok(identities) => identities,
        Err(error) => {
            cgroup_sample_error(peak, error);
            return;
        }
    };
    match exact_bracketed_cgroup_membership(
        &group_before,
        &direct_member_identities,
        &group_after,
    ) {
        Ok(true) => {}
        Ok(false) => {
            peak.cgroup_lifecycle_incomplete =
                peak.cgroup_lifecycle_incomplete.saturating_add(1);
            return;
        }
        Err(error) => {
            cgroup_sample_error(peak, error);
            return;
        }
    }
    let after = match current_process_identity(leader.pid) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            peak.cgroup_lifecycle_incomplete =
                peak.cgroup_lifecycle_incomplete.saturating_add(1);
            return;
        }
        Err(error) => {
            cgroup_sample_error(peak, error);
            return;
        }
    };
    if after.start_ticks != before.start_ticks
        || after.group != before.group
        || after.state == b'Z'
    {
        peak.cgroup_lifecycle_incomplete =
            peak.cgroup_lifecycle_incomplete.saturating_add(1);
        return;
    }
    let after_relative =
        match fs::read_to_string(format!("/proc/{}/cgroup", leader.pid))
            .map_err(|error| format!("reread scope leader cgroup: {error}"))
            .and_then(|text| parse_unified_cgroup_path(&text))
        {
            Ok(relative) => relative,
            Err(error) => {
                cgroup_sample_error(peak, error);
                return;
            }
        };
    if after_relative != relative {
        cgroup_sample_error(
            peak,
            "scope leader changed cgroup during snapshot",
        );
        return;
    }
    let relative_text = relative.to_string_lossy().into_owned();
    if peak.cgroup_observed && peak.cgroup_path != relative_text {
        cgroup_sample_error(peak, "scope cgroup path changed across snapshots");
        return;
    }
    peak.cgroup_unit.clone_from(&spec.unit);
    peak.cgroup_path = relative_text;
    peak.cgroup_observed = true;
    peak.complete_samples = peak.complete_samples.saturating_add(1);
    peak.cgroup_peak_bytes = peak.cgroup_peak_bytes.max(snapshot.peak_bytes);
    peak.cgroup_max_current_bytes =
        peak.cgroup_max_current_bytes.max(snapshot.current_bytes);
    peak.cgroup_swap_peak_bytes =
        peak.cgroup_swap_peak_bytes.max(snapshot.swap_peak_bytes);
    peak.cgroup_max_members =
        peak.cgroup_max_members.max(snapshot.members.len());
    peak.cgroup_pids_peak = peak.cgroup_pids_peak.max(snapshot.pids_peak);
    peak.cgroup_major_faults =
        peak.cgroup_major_faults.max(snapshot.major_faults);
    peak.cgroup_low_events = peak.cgroup_low_events.max(snapshot.events["low"]);
    peak.cgroup_high_events =
        peak.cgroup_high_events.max(snapshot.events["high"]);
    peak.cgroup_max_events = peak.cgroup_max_events.max(snapshot.events["max"]);
    peak.cgroup_oom_events = peak.cgroup_oom_events.max(snapshot.events["oom"]);
    peak.cgroup_oom_kill_events =
        peak.cgroup_oom_kill_events.max(snapshot.events["oom_kill"]);
    peak.cgroup_oom_group_kill_events = peak
        .cgroup_oom_group_kill_events
        .max(snapshot.events["oom_group_kill"]);
    peak.cgroup_swap_high_events = peak
        .cgroup_swap_high_events
        .max(snapshot.swap_events["high"]);
    peak.cgroup_swap_max_events = peak
        .cgroup_swap_max_events
        .max(snapshot.swap_events["max"].max(snapshot.swap_events["fail"]));
}

fn service_cgroup_completion_barrier(
    spec: &CgroupScopeSpec,
    peak: &mut ProcessGroupMemoryPeak,
) {
    if peak.release_written {
        return;
    }
    if peak.completion_observed
        && (peak.complete_samples <= peak.completion_sample_floor
            || !peak.cgroup_observed
            || peak.cgroup_integrity_errors != 0)
    {
        return;
    }
    let completion = match fs::read_to_string(&spec.completion_path) {
        Ok(completion) => completion,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            cgroup_sample_error(
                peak,
                format!("read cgroup completion barrier: {error}"),
            );
            return;
        }
    };
    if completion != spec.expected_completion {
        if !peak.completion_observed {
            cgroup_sample_error(
                peak,
                format!(
                    "non-canonical cgroup completion record: observed={completion:?} expected={:?}",
                    spec.expected_completion
                ),
            );
            peak.completion_observed = true;
            peak.completion_sample_floor = peak.complete_samples;
        }
        return;
    }
    if !peak.completion_observed {
        peak.completion_observed = true;
        peak.completion_sample_floor = peak.complete_samples;
        return;
    }
    let release_result =
        atomic_publish_text(&spec.release_path, &spec.expected_release);
    match release_result {
        Ok(()) => peak.release_written = true,
        Err(error) => cgroup_sample_error(peak, error),
    }
}

fn atomic_publish_text(path: &Path, text: &str) -> AppResult<()> {
    let parent = path.parent().ok_or_else(|| {
        format!("atomic publication lacks parent: {}", path.display())
    })?;
    let name = path.file_name().and_then(OsStr::to_str).ok_or_else(|| {
        format!("atomic publication path is non-UTF-8: {}", path.display())
    })?;
    let temporary = parent.join(format!(
        ".{name}.tmp.{}.{}",
        ::std::process::id(),
        fresh_nonzero_run_tag()?
    ));
    let publication = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(|error| {
                format!("create atomic publication temporary: {error}")
            })?;
        file.write_all(text.as_bytes()).map_err(|error| {
            format!("write atomic publication temporary: {error}")
        })?;
        file.sync_all().map_err(|error| {
            format!("sync atomic publication temporary: {error}")
        })?;
        fs::hard_link(&temporary, path).map_err(|error| {
            format!("publish atomic record {}: {error}", path.display())
        })?;
        fs::remove_file(&temporary).map_err(|error| {
            format!("unlink atomic publication temporary: {error}")
        })?;
        Ok(())
    })();
    if let Err(error) = publication {
        discard_file(&temporary);
        return Err(error);
    }
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            format!("sync atomic publication directory: {error}")
        })?;
    Ok(())
}

fn active_process_groups() -> BTreeSet<i32> {
    ACTIVE_PROCESS_GROUPS
        .iter()
        .map(|slot| slot.load(Ordering::SeqCst))
        .filter(|pgid| *pgid > 0)
        .collect()
}

fn adopted_descendant_processes()
-> AppResult<BTreeMap<i32, ProcProcessIdentity>> {
    let _registration = PROCESS_REGISTRATION_LOCK
        .lock()
        .map_err(|_| "process registration lock poisoned".to_string())?;
    let table = proc_process_table()?;
    let supervisor = i32::try_from(::std::process::id())
        .map_err(|_| "supervisor PID exceeds i32".to_string())?;
    let active = active_process_groups();
    let mut owned = BTreeSet::new();
    for process in table.values() {
        if process.parent == supervisor
            && !active.contains(&process.pid)
            && !active.contains(&process.group)
        {
            owned.insert(process.pid);
        }
    }
    loop {
        let before = owned.len();
        for process in table.values() {
            if owned.contains(&process.parent) {
                owned.insert(process.pid);
            }
        }
        if owned.len() == before {
            break;
        }
    }
    Ok(owned
        .into_iter()
        .filter_map(|pid| {
            table.get(&pid).copied().map(|process| (pid, process))
        })
        .collect())
}

fn current_process_identity(
    pid: i32,
) -> AppResult<Option<ProcProcessIdentity>> {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if process_entry_vanished_during_scan(&error) => {
            return Ok(None);
        }
        Err(error) => return Err(format!("read /proc/{pid}/stat: {error}")),
    };
    parse_proc_process_identity(pid, &stat).map(Some)
}

fn signal_process_identity(
    identity: ProcProcessIdentity,
    signal: ::libc::c_int,
) -> AppResult<()> {
    let Some(current) = current_process_identity(identity.pid)? else {
        return Ok(());
    };
    if current.start_ticks != identity.start_ticks {
        return Err(format!(
            "PID {} was reused during adopted-descendant cleanup",
            identity.pid
        ));
    }
    if unsafe { ::libc::kill(identity.pid, signal) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(::libc::ESRCH) {
        Ok(())
    } else {
        Err(format!(
            "signal adopted descendant {} with {signal}: {error}",
            identity.pid
        ))
    }
}

fn reap_adopted_identity(identity: ProcProcessIdentity) -> AppResult<()> {
    let supervisor = i32::try_from(::std::process::id())
        .map_err(|_| "supervisor PID exceeds i32".to_string())?;
    let Some(current) = current_process_identity(identity.pid)? else {
        return Ok(());
    };
    if current.start_ticks != identity.start_ticks
        || current.parent != supervisor
    {
        return Ok(());
    }
    loop {
        let mut raw_status = 0_i32;
        let result = unsafe {
            ::libc::waitpid(identity.pid, &mut raw_status, ::libc::WNOHANG)
        };
        if result >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(::libc::EINTR) => continue,
            Some(::libc::ECHILD) => return Ok(()),
            _ => {
                return Err(format!(
                    "reap adopted descendant {}: {error}",
                    identity.pid
                ));
            }
        }
    }
}

fn cleanup_adopted_descendants(
    term_grace: Duration,
    kill_grace: Duration,
) -> AppResult<usize> {
    let mut discovered = BTreeSet::new();
    for (signal, grace, label) in [
        (::libc::SIGTERM, term_grace, "TERM"),
        (::libc::SIGKILL, kill_grace, "KILL"),
    ] {
        let deadline = Instant::now()
            .checked_add(grace)
            .ok_or_else(|| format!("adopted {label} deadline overflow"))?;
        loop {
            let processes = adopted_descendant_processes()?;
            if processes.is_empty() {
                return Ok(discovered.len());
            }
            for process in processes.values().copied() {
                discovered.insert((process.pid, process.start_ticks));
                if !matches!(process.state, b'Z' | b'X') {
                    signal_process_identity(process, signal)?;
                }
                reap_adopted_identity(process)?;
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(
                PROCESS_CLEANUP_POLL
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
    let remaining = adopted_descendant_processes()?;
    if remaining.is_empty() {
        Ok(discovered.len())
    } else {
        Err(format!(
            "{} adopted descendants remain after bounded TERM/KILL sweep: {:?}",
            remaining.len(),
            remaining.keys().collect::<Vec<_>>()
        ))
    }
}

fn process_group_population(pgid: i32) -> AppResult<ProcessGroupPopulation> {
    let mut population = ProcessGroupPopulation::default();
    for entry in fs::read_dir("/proc")
        .map_err(|e| format!("enumerate /proc for process cleanup: {e}"))?
    {
        let entry = entry.map_err(|e| format!("read /proc entry: {e}"))?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if process_entry_vanished_during_scan(&error) => {
                continue;
            }
            Err(error) => {
                return Err(format!("read /proc/{pid}/stat: {error}"));
            }
        };
        let (_, tail) = stat
            .rsplit_once(") ")
            .ok_or_else(|| format!("malformed /proc/{pid}/stat"))?;
        let mut fields = tail.split_ascii_whitespace();
        let state = fields
            .next()
            .and_then(|field| field.as_bytes().first().copied())
            .ok_or_else(|| format!("missing state in /proc/{pid}/stat"))?;
        let _parent = fields
            .next()
            .ok_or_else(|| format!("missing parent in /proc/{pid}/stat"))?;
        let group = fields
            .next()
            .ok_or_else(|| {
                format!("missing process group in /proc/{pid}/stat")
            })?
            .parse::<i32>()
            .map_err(|_| {
                format!("invalid process group in /proc/{pid}/stat")
            })?;
        if group != pgid {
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

fn reap_process_group(pgid: i32) -> AppResult<usize> {
    let mut reaped = 0usize;
    loop {
        let mut raw_status = 0_i32;
        let pid =
            unsafe { ::libc::waitpid(-pgid, &mut raw_status, ::libc::WNOHANG) };
        if pid > 0 {
            reaped = reaped
                .checked_add(1)
                .ok_or("reaped process-group count overflow")?;
            continue;
        }
        if pid == 0 {
            return Ok(reaped);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(::libc::EINTR) => continue,
            Some(::libc::ECHILD) => return Ok(reaped),
            _ => return Err(format!("reap process group {pgid}: {error}")),
        }
    }
}

fn verify_process_group_absent(pgid: i32, deadline: Instant) -> AppResult<()> {
    loop {
        reap_process_group(pgid)?;
        let population = process_group_population(pgid)?;
        let exists = process_group_exists(pgid)?;
        if population.total() == 0 && !exists {
            return Ok(());
        }
        signal_process_group(pgid, ::libc::SIGKILL)?;
        if Instant::now() >= deadline {
            return Err(format!(
                "process-group {pgid} residue after SIGKILL: non_zombie={} zombie={} kernel_group_exists={}",
                population.non_zombie,
                population.zombie,
                usize::from(exists),
            ));
        }
        thread::sleep(
            PROCESS_CLEANUP_POLL
                .min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn terminate_and_verify_process_group(
    pgid: i32,
    term_grace: Duration,
    kill_grace: Duration,
) -> AppResult<()> {
    signal_process_group(pgid, ::libc::SIGTERM)?;
    let term_deadline = Instant::now()
        .checked_add(term_grace)
        .ok_or("process TERM deadline overflow")?;
    loop {
        reap_process_group(pgid)?;
        let population = process_group_population(pgid)?;
        if population.total() == 0 && !process_group_exists(pgid)? {
            return Ok(());
        }
        if Instant::now() >= term_deadline {
            break;
        }
        thread::sleep(
            PROCESS_CLEANUP_POLL
                .min(term_deadline.saturating_duration_since(Instant::now())),
        );
    }
    signal_process_group(pgid, ::libc::SIGKILL)?;
    let kill_deadline = Instant::now()
        .checked_add(kill_grace)
        .ok_or("process KILL deadline overflow")?;
    verify_process_group_absent(pgid, kill_deadline)
}

fn run_command_group(
    command: Command,
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
) -> AppResult<RunResult> {
    run_command_group_inner(command, timeout, stdout_path, stderr_path, None)
}

fn run_command_group_profiled(
    command: Command,
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
    sample_interval: Duration,
    scope: CgroupScopeSpec,
) -> AppResult<RunResult> {
    run_command_group_inner(
        command,
        timeout,
        stdout_path,
        stderr_path,
        Some((sample_interval, scope)),
    )
}

fn wait_for_cgroup_scope_removal(spec: &CgroupScopeSpec) -> AppResult<bool> {
    let directory =
        Path::new("/sys/fs/cgroup").join(&spec.expected_relative_path);
    let deadline = Instant::now()
        .checked_add(spec.cleanup_timeout)
        .ok_or("cgroup cleanup deadline overflow")?;
    loop {
        match fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(true);
            }
            Err(error) => {
                return Err(format!(
                    "inspect cgroup scope cleanup {}: {error}",
                    directory.display()
                ));
            }
            Ok(_) => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        thread::sleep(
            Duration::from_millis(10)
                .min(deadline.saturating_duration_since(now)),
        );
    }
}

/// Runs `command` as a supervised process group and reports what it did.
///
/// Registration is complete the moment the process group occupies an active
/// supervision slot, and the registry is released before any fallible identity
/// inspection: an early return drops the armed guard, whose cleanup scans
/// adopted descendants under that same mutex, so holding the registry across a
/// fallible step would deadlock the cleanup that the failure triggers.
fn run_command_group_inner(
    mut command: Command,
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
    cgroup_profile: Option<(Duration, CgroupScopeSpec)>,
) -> AppResult<RunResult> {
    enable_child_subreaper()?;
    if SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst) {
        return Err("a prior process-group Drop cleanup failed".into());
    }
    let stdout = File::create(stdout_path)
        .map_err(|e| format!("create {}: {e}", stdout_path.display()))?;
    let stderr = File::create(stderr_path)
        .map_err(|e| format!("create {}: {e}", stderr_path.display()))?;
    command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let landlock_ruleset = if let Some((_, scope)) = cgroup_profile.as_ref() {
        validate_no_inherited_writable_cgroup_fd()?;
        Some(prepare_landlock_write_ruleset(&scope.write_root)?)
    } else {
        None
    };
    configure_process_group(&mut command);
    if let Some(ruleset) = landlock_ruleset {
        configure_landlock_write_restriction(&mut command, ruleset);
    }
    let start = Instant::now();
    let registration = PROCESS_REGISTRATION_LOCK
        .lock()
        .map_err(|_| "process registration lock poisoned".to_string())?;
    let mut child = command
        .spawn()
        .map_err(|e| format!("spawn {:?}: {e}", command.get_program()))?;
    let pid = match i32::try_from(child.id()) {
        Ok(pid) => pid,
        Err(_) => {
            discard_child(&mut child);
            return Err("child PID exceeds i32".into());
        }
    };
    let mut group_guard = match ProcessGroupGuard::acquire(pid) {
        Ok(guard) => guard,
        Err(error) => {
            drop(signal_process_group(pid, ::libc::SIGKILL));
            reap_child(&mut child);
            return Err(error);
        }
    };
    drop(registration);
    let leader_identity = capture_profile_leader_identity(
        pid,
        cgroup_profile.is_some(),
        current_process_identity,
    )?;
    let mut timed_out = false;
    let mut interrupted = false;
    let mut memory_peak = cgroup_profile
        .as_ref()
        .map(|_| ProcessGroupMemoryPeak::default());
    let mut next_memory_sample = Instant::now();
    let poll_interval = cgroup_profile
        .as_ref()
        .map(|(interval, _)| (*interval).min(Duration::from_millis(10)))
        .unwrap_or(Duration::from_millis(10));
    let status = loop {
        let now = Instant::now();
        if now >= next_memory_sample
            && let (Some((interval, scope)), Some(peak)) =
                (cgroup_profile.as_ref(), memory_peak.as_mut())
        {
            if !peak.release_written {
                let leader_identity = leader_identity.ok_or(
                    "profiled command lacks its captured leader identity",
                )?;
                sample_cgroup_scope_memory(leader_identity, scope, peak);
                service_cgroup_completion_barrier(scope, peak);
            }
            next_memory_sample = now.checked_add(*interval).unwrap_or(now);
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            interrupted = true;
            break terminate_process_tree(&mut child, pid, "interrupt")?;
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("wait for child {pid}: {e}"))?
        {
            break status;
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            break terminate_process_tree(&mut child, pid, "timeout")?;
        }
        thread::sleep(poll_interval);
    };
    let group_descendants_cleaned = cleanup_descendants(pid)?;
    let adopted_descendants_cleaned =
        cleanup_adopted_descendants(PROCESS_TERM_GRACE, PROCESS_KILL_GRACE)?;
    if adopted_descendants_cleaned != 0 {
        ADOPTED_DESCENDANT_CLEANUP_DETECTED.store(true, Ordering::SeqCst);
    }
    let descendants_cleaned =
        group_descendants_cleaned || adopted_descendants_cleaned != 0;
    if let (Some((_, scope)), Some(peak)) =
        (cgroup_profile.as_ref(), memory_peak.as_mut())
    {
        match wait_for_cgroup_scope_removal(scope) {
            Ok(true) => peak.cgroup_removed = true,
            Ok(false) => cgroup_sample_error(
                peak,
                format!(
                    "scope {} remained present after {} ms",
                    scope.unit,
                    scope.cleanup_timeout.as_millis()
                ),
            ),
            Err(error) => cgroup_sample_error(peak, error),
        }
    }
    if interrupted || INTERRUPTED.load(Ordering::SeqCst) {
        return Err(
            "campaign interrupted by signal after child-tree cleanup".into()
        );
    }
    group_guard.disarm();
    if SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst) {
        return Err("process-group cleanup integrity flag is set".into());
    }
    Ok(RunResult {
        status,
        timed_out,
        descendants_cleaned,
        wall: start.elapsed(),
        memory_peak,
    })
}

fn terminate_process_tree(
    child: &mut ::std::process::Child,
    pgid: i32,
    reason: &str,
) -> AppResult<ExitStatus> {
    let mut status = child.try_wait().map_err(|e| {
        format!("poll child {pgid} before {reason} cleanup: {e}")
    })?;
    signal_process_group(pgid, ::libc::SIGTERM)?;
    let term_deadline = Instant::now()
        .checked_add(PROCESS_TERM_GRACE)
        .ok_or("process TERM deadline overflow")?;
    while Instant::now() < term_deadline {
        if status.is_none() {
            status = child.try_wait().map_err(|e| {
                format!("poll child {pgid} after TERM ({reason}): {e}")
            })?;
        }
        if let Some(completed) = status {
            reap_process_group(pgid)?;
            if process_group_population(pgid)?.total() == 0
                && !process_group_exists(pgid)?
            {
                return Ok(completed);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    signal_process_group(pgid, ::libc::SIGKILL)?;
    let kill_deadline = Instant::now()
        .checked_add(PROCESS_KILL_GRACE)
        .ok_or("process KILL deadline overflow")?;
    while Instant::now() < kill_deadline {
        if status.is_none() {
            status = child.try_wait().map_err(|e| {
                format!("poll child {pgid} after KILL ({reason}): {e}")
            })?;
        }
        if let Some(completed) = status {
            reap_process_group(pgid)?;
            if process_group_population(pgid)?.total() == 0
                && !process_group_exists(pgid)?
            {
                return Ok(completed);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!(
        "cleanup incomplete after bounded TERM/KILL polls for process group {pgid} ({reason}); leader_reaped={} group_alive={}",
        status.is_some(),
        process_group_exists(pgid)?
    ))
}

fn cleanup_descendants(pgid: i32) -> AppResult<bool> {
    reap_process_group(pgid)?;
    if process_group_population(pgid)?.total() == 0
        && !process_group_exists(pgid)?
    {
        return Ok(false);
    }
    terminate_and_verify_process_group(
        pgid,
        PROCESS_TERM_GRACE,
        PROCESS_KILL_GRACE,
    )?;
    Ok(true)
}

fn utc_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn prepare_output(out: &Path) -> AppResult<OutputLock> {
    if out.exists() {
        let mut entries = fs::read_dir(out)
            .map_err(|e| format!("read output {}: {e}", out.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "output directory {} holds entries; the campaign writes into an empty one",
                out.display()
            ));
        }
    } else {
        fs::create_dir_all(out)
            .map_err(|e| format!("create output {}: {e}", out.display()))?;
    }
    let parent = out.parent().unwrap_or_else(|| Path::new("."));
    let name = out
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("epipe-auxiliary");
    let lock_path = parent.join(format!(".{name}.epipe_auxiliary.lock"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| {
            format!("acquire output lock {}: {e}", lock_path.display())
        })?;
    Ok(OutputLock { path: lock_path })
}

fn path_arg(path: &Path) -> AppResult<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        format!("experiment paths must be valid UTF-8: {}", path.display())
    })
}

fn option_path(path: &Option<PathBuf>, name: &str) -> AppResult<String> {
    path_arg(
        path.as_deref()
            .ok_or_else(|| format!("internal: missing {name}"))?,
    )
}

fn write_config(config: &Config, path: &Path) -> AppResult<()> {
    let mut csv = CsvWriter::create(path, &["key", "value"])?;
    let (contract_path, contract_sha256) = final_contract_evidence(config)?;
    let contract_configuration_match =
        final_contract_configuration_match(config)?;
    let observed_contract = observed_final_contract(config)?;
    let phases = config
        .phases
        .iter()
        .map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let cpus = config
        .cpus
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let folds = config
        .profile_folds
        .iter()
        .map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let profile_streams = join_numbers(&config.profile_streams);
    let size_streams = join_numbers(&config.size_streams);
    let size_controls = config
        .size_controls
        .iter()
        .map(|control| control.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let geometry_chunks = join_numbers(&config.geometry_chunks);
    let geometry_capacities = join_numbers(&config.geometry_capacities);
    let entries = [
        ("schema_version", "1".to_string()),
        ("repo", config.repo.to_string_lossy().into_owned()),
        (
            "self_executable",
            config.self_executable.to_string_lossy().into_owned(),
        ),
        ("invoked_unix_ns", utc_unix_ns().to_string()),
        ("phases", phases),
        (
            "overall_evidence_class",
            overall_evidence_class(
                config.dry_run,
                &config.phases,
                contract_configuration_match,
            )
            .into(),
        ),
        ("final_contract", path_arg(&contract_path)?),
        ("final_contract_sha256", contract_sha256),
        (
            "final_contract_configuration_match",
            usize::from(contract_configuration_match).to_string(),
        ),
        (
            "final_contract_differences",
            final_contract_differences(config)?,
        ),
        ("cpus", cpus),
        (
            "arm_timeout_seconds",
            config.arm_timeout.as_secs().to_string(),
        ),
        (
            "campaign_timeout_seconds",
            config.campaign_timeout.as_secs().to_string(),
        ),
        ("peer_timeout_ms", config.peer_timeout_ms.to_string()),
        (
            "readiness_timeout_ms",
            config.readiness_timeout_ms.to_string(),
        ),
        ("region_bytes", config.region_bytes.to_string()),
        ("chunk_bytes", config.chunk_bytes.to_string()),
        ("capacity", config.capacity.to_string()),
        ("capability", config.capability.to_string()),
        ("profile_streams", profile_streams),
        (
            "profile_max_rss_slope",
            format!("{:.9}", config.profile_max_rss_slope),
        ),
        (
            "profile_max_largest_rss_ratio",
            format!("{:.9}", config.profile_max_largest_rss_ratio),
        ),
        (
            "profile_max_cgroup_slope",
            format!("{:.9}", config.profile_max_cgroup_slope),
        ),
        (
            "profile_max_largest_cgroup_ratio",
            format!("{:.9}", config.profile_max_largest_cgroup_ratio),
        ),
        (
            "profile_memory_sample_interval_ms",
            config
                .profile_memory_sample_interval
                .as_millis()
                .to_string(),
        ),
        (
            "profile_memory_control_bytes",
            config.profile_memory_control_bytes.to_string(),
        ),
        (
            "profile_memory_control_hold_ms",
            config.profile_memory_control_hold.as_millis().to_string(),
        ),
        (
            "profile_memory_control_min_delta_ratio",
            format!("{:.9}", config.profile_memory_control_min_delta_ratio),
        ),
        (
            "profile_memory_control_min_split_members",
            config.profile_memory_control_min_split_members.to_string(),
        ),
        (
            "profile_cgroup_cleanup_timeout_ms",
            config
                .profile_cgroup_cleanup_timeout
                .as_millis()
                .to_string(),
        ),
        (
            "profile_cgroup_metric",
            "aggregate-cgroup-accounted-memory-hwm".into(),
        ),
        (
            "profile_cgroup_membership",
            "direct-cgroup-procs-equals-bracketed-live-pgid-pid-start-ticks"
                .into(),
        ),
        (
            "profile_cgroup_major_faults",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "profile_input_preparation",
            "sha256-and-both-fold-full-read-before-scope".into(),
        ),
        (
            "profile_input_residency_claim",
            "supervisor-pinned-same-inode-all-pages-resident-before-and-after"
                .into(),
        ),
        (
            "profile_measured_scope_major_faults",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "profile_measured_scope_block_inputs",
            "descriptive-not-resource-validity".into(),
        ),
        (
            "eligibility_authority",
            "root-eligible-sentinel-plus-exact-evidence-manifest-replay"
                .into(),
        ),
        (
            "eligibility_sentinel_schema",
            AUXILIARY_ELIGIBILITY_HEADER.into(),
        ),
        (
            "evidence_manifest_scope",
            "exact-regular-file-tree-excluding-root-manifest-and-sentinel"
                .into(),
        ),
        (
            "evidence_manifest_replay",
            "required-path-set-and-sha256".into(),
        ),
        (
            "eligibility_sentinel_order",
            "manifest-seal-replay-then-atomic-sentinel".into(),
        ),
        (
            "auxiliary_provenance_semantic_replay",
            "all-eligibility-critical-fields".into(),
        ),
        (
            "auxiliary_profile_semantic_replay",
            "exact-schedule-pinned-input-time-terminal-scope-memory-and-landlock-controls"
                .into(),
        ),
        (
            "auxiliary_futex_semantic_replay",
            "exact-lifecycle-trace-terminal-and-seeded-input".into(),
        ),
        (
            "auxiliary_sweep_semantic_replay",
            "exact-full-run-header-and-nested-evidence".into(),
        ),
        (
            "profile_cgroup_membership_write_guard",
            "landlock-inherited-write-file-deny-by-default".into(),
        ),
        (
            "profile_cgroup_guard_scope",
            "direct-cgroup-file-write-open".into(),
        ),
        (
            "profile_cgroup_control_channel_assumption",
            "source-frozen-trusted-workload".into(),
        ),
        (
            "profile_landlock_abi",
            config.profile_landlock_abi.to_string(),
        ),
        ("profile_landlock_min_abi", LANDLOCK_MIN_ABI.to_string()),
        ("profile_landlock_handled_access", "write-file".into()),
        (
            "profile_landlock_write_allowlist",
            format!("{},/dev/null", config.out.display()),
        ),
        (
            "profile_landlock_inherited_fd_gate",
            "zero-writable-cgroup-fds".into(),
        ),
        (
            "profile_landlock_live_control",
            "allowlisted-write-success;app-slice-and-own-scope-cgroup-procs-write-open-eacces"
                .into(),
        ),
        (
            "profile_landlock_rule_schema",
            LANDLOCK_RULE_SCHEMA.into(),
        ),
        (
            "profile_landlock_rule_schema_sha256",
            sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes()),
        ),
        ("profile_blocks", config.profile_blocks.to_string()),
        ("profile_folds", folds),
        ("profile_seed", config.profile_seed.to_string()),
        ("build_environment_overrides", "absent".into()),
        (
            "external_cargo_config",
            if external_cargo_config_absent(&config.repo, &config.settings)? {
                "absent".into()
            } else {
                "present".into()
            },
        ),
        ("aot_mode", "fresh".into()),
        ("input_mode", "seed-generated".into()),
        ("futex_stream_bytes", config.futex_stream_bytes.to_string()),
        ("futex_fold", config.futex_fold.as_str().to_string()),
        ("size_streams", size_streams),
        ("size_blocks", config.size_blocks.to_string()),
        (
            "size_crossover_lower_bytes",
            config.size_crossover_lower_bytes.to_string(),
        ),
        (
            "size_crossover_upper_bytes",
            config.size_crossover_upper_bytes.to_string(),
        ),
        (
            "size_crossover_max_holm_p",
            format!("{:.9}", config.size_crossover_max_holm_p),
        ),
        (
            "size_max_stream_bytes",
            config.size_max_stream_bytes.to_string(),
        ),
        ("size_controls", size_controls),
        ("size_host_convergence", "absolute-log-band-and-slope".into()),
        ("size_host_ci_role", "descriptive".into()),
        (
            "size_max_host_abs_log_ratio",
            format!("{:.9}", config.size_max_host_abs_log_ratio),
        ),
        (
            "size_max_guest_host_slope_ns_per_byte",
            format!("{:.9}", config.size_max_guest_host_slope_ns_per_byte),
        ),
        (
            "geometry_stream_bytes",
            config.geometry_stream_bytes.to_string(),
        ),
        (
            "geometry_direction_scope_chunk_bytes",
            config.geometry_direction_scope_chunk_bytes.to_string(),
        ),
        ("geometry_chunks", geometry_chunks),
        ("geometry_capacities", geometry_capacities),
        (
            "geometry_max_transport_bytes",
            config.geometry_max_transport_bytes.to_string(),
        ),
        (
            "geometry_outside_envelope",
            if config.geometry_diagnostic_outside_envelope {
                "diagnostic".into()
            } else {
                "fair".into()
            },
        ),
        ("geometry_blocks", config.geometry_blocks.to_string()),
        ("primary_rotations", config.primary_rotations.to_string()),
        ("primary_warmups", config.primary_warmups.to_string()),
        ("sweep_seed", config.sweep_seed.to_string()),
        ("payload_seed", config.payload_seed.to_string()),
        ("primary_summary_name", config.primary_summary_name.clone()),
        ("primary_args", config.primary_args.join("\u{1f}")),
        (
            "cargo_metadata_sha256",
            config.cargo_metadata_sha256.clone(),
        ),
        (
            "closure_package_count",
            config.closure_packages.len().to_string(),
        ),
        ("closure_packages", config.closure_packages.join("\u{1f}")),
        (
            "toolchain_sysroot",
            config.toolchain.sysroot.to_string_lossy().into_owned(),
        ),
        (
            "toolchain_cargo",
            config.toolchain.cargo.to_string_lossy().into_owned(),
        ),
        (
            "toolchain_cargo_sha256",
            config.toolchain.cargo_sha256.clone(),
        ),
        (
            "toolchain_cargo_release",
            config.toolchain.cargo_release.clone(),
        ),
        (
            "toolchain_cargo_commit",
            config.toolchain.cargo_commit.clone(),
        ),
        (
            "toolchain_cargo_verbose_version_sha256",
            sha256_hex(config.toolchain.cargo_verbose_version.as_bytes()),
        ),
        (
            "toolchain_rustc",
            config.toolchain.rustc.to_string_lossy().into_owned(),
        ),
        (
            "toolchain_rustc_sha256",
            config.toolchain.rustc_sha256.clone(),
        ),
        (
            "toolchain_rustc_release",
            config.toolchain.rustc_release.clone(),
        ),
        (
            "toolchain_rustc_commit",
            config.toolchain.rustc_commit.clone(),
        ),
        (
            "toolchain_rustc_verbose_version_sha256",
            sha256_hex(config.toolchain.rustc_verbose_version.as_bytes()),
        ),
        (
            "pinned_time_tool_source",
            path_arg(&config.time_tool_identity.path)?,
        ),
        (
            "pinned_time_tool_sha256",
            config.time_tool_identity.sha256.clone(),
        ),
        (
            "pinned_time_tool_version",
            config.time_tool_identity.version.clone(),
        ),
        (
            "pinned_strace_tool_source",
            path_arg(&config.strace_tool_identity.path)?,
        ),
        (
            "pinned_strace_tool_sha256",
            config.strace_tool_identity.sha256.clone(),
        ),
        (
            "pinned_strace_tool_version",
            config.strace_tool_identity.version.clone(),
        ),
        (
            "pinned_systemd_run_tool_source",
            path_arg(&config.systemd_run_tool_identity.path)?,
        ),
        (
            "pinned_systemd_run_tool_sha256",
            config.systemd_run_tool_identity.sha256.clone(),
        ),
        (
            "pinned_systemd_run_tool_version",
            config.systemd_run_tool_identity.version.clone(),
        ),
        ("dry_run", u8::from(config.dry_run).to_string()),
    ];
    for (key, value) in entries {
        csv.record([key, value.as_str()])?;
    }
    for key in PRIMARY_CONTRACT_PROVENANCE_KEYS {
        let value = observed_contract
            .get(*key)
            .ok_or_else(|| format!("observed final contract lacks {key}"))?;
        csv.record([*key, value])?;
    }
    for (key, path) in [
        ("runner", &config.runner),
        ("foldpipe", &config.foldpipe),
        ("foldwindow", &config.foldwindow),
        ("guest_wasm", &config.guest_wasm),
        ("guest_aot", &config.guest_aot),
        ("primary", &config.primary),
    ] {
        csv.record([
            key,
            path.as_deref()
                .map(|v| v.to_string_lossy())
                .unwrap_or_default()
                .as_ref(),
        ])?;
    }
    csv.record(["time_tool", config.time_tool.to_string_lossy().as_ref()])?;
    csv.record(["strace_tool", config.strace_tool.to_string_lossy().as_ref()])?;
    csv.record([
        "systemd_run_tool",
        config.systemd_run_tool.to_string_lossy().as_ref(),
    ])?;
    for scope in &config.source_scopes {
        csv.record(["source_scope", scope.to_string_lossy().as_ref()])?;
    }
    for scope in &config.lock_scopes {
        csv.record(["lock_scope", scope.to_string_lossy().as_ref()])?;
    }
    Ok(())
}

fn join_numbers<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn write_provenance_start(config: &Config, path: &Path) -> AppResult<()> {
    let (contract_path, contract_sha256) = final_contract_evidence(config)?;
    let contract_configuration_match =
        final_contract_configuration_match(config)?;
    let mut out = BufWriter::new(
        File::create(path).map_err(|e| format!("create provenance: {e}"))?,
    );
    writeln!(out, "experiment=V25 Rust auxiliary diagnostics")
        .map_err(|e| e.to_string())?;
    writeln!(out, "schema_version=1").map_err(|e| e.to_string())?;
    writeln!(
        out,
        "overall_evidence_class={}",
        overall_evidence_class(
            config.dry_run,
            &config.phases,
            contract_configuration_match,
        )
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "final_contract={}", contract_path.display())
        .map_err(|e| e.to_string())?;
    writeln!(out, "final_contract_sha256={contract_sha256}")
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "final_contract_configuration_match={}",
        usize::from(contract_configuration_match)
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "final_contract_differences={}",
        final_contract_differences(config)?
    )
    .map_err(|e| e.to_string())?;
    let observed_contract = observed_final_contract(config)?;
    for key in PRIMARY_CONTRACT_PROVENANCE_KEYS {
        let value = observed_contract
            .get(*key)
            .ok_or_else(|| format!("observed final contract lacks {key}"))?;
        writeln!(out, "{key}={value}").map_err(|e| e.to_string())?;
    }
    for key in SIZE_CONTRACT_PROVENANCE_KEYS {
        let value = observed_contract
            .get(*key)
            .ok_or_else(|| format!("observed final contract lacks {key}"))?;
        writeln!(out, "{key}={value}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "invoked_unix_ns={}", utc_unix_ns())
        .map_err(|e| e.to_string())?;
    writeln!(out, "pid={}", ::std::process::id()).map_err(|e| e.to_string())?;
    writeln!(
        out,
        "os_release={}",
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "invocation={}", config.invocation)
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "config={}",
        config
            .out
            .join("validate_v25_guest_auxiliary.config.csv")
            .display()
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "substrate=regular-file MAP_SHARED; no device-specific claim"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "resource_note=GNU-time CPU fields are command-tree aggregates; max_rss_kib is the command-tree maximum, not a process sum").map_err(|e| e.to_string())?;
    writeln!(out, "profile_cgroup_memory_metric=memory.peak;aggregate-cgroup-accounted-memory-hwm").map_err(|e| e.to_string())?;
    writeln!(out, "profile_cgroup_membership_gate=direct-cgroup.procs-equals-bracketed-live-pgid-pid-start-ticks").map_err(|e| e.to_string())?;
    writeln!(out, "profile_cgroup_major_fault_accounting=memory.stat:pgmajfault;cumulative;descriptive-not-resource-validity").map_err(|e| e.to_string())?;
    writeln!(out, "profile_gnu_time_major_fault_accounting=%F;workload-subtree;descriptive-not-resource-validity").map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_input_preparation=sha256-and-both-fold-full-read-before-scope"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "profile_input_residency_claim=supervisor-pinned-same-inode-all-pages-resident-before-and-after")
        .map_err(|e| e.to_string())?;
    writeln!(out, "profile_measured_scope_block_input_accounting=%I;workload-subtree;descriptive-not-resource-validity").map_err(|e| e.to_string())?;
    writeln!(out, "eligibility_authority=root-eligible-sentinel-plus-exact-evidence-manifest-replay").map_err(|e| e.to_string())?;
    writeln!(
        out,
        "eligibility_sentinel_schema={AUXILIARY_ELIGIBILITY_HEADER}"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "evidence_manifest_scope=exact-regular-file-tree-excluding-root-manifest-and-sentinel").map_err(|e| e.to_string())?;
    writeln!(out, "evidence_manifest_replay=required-path-set-and-sha256")
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "eligibility_sentinel_order=manifest-seal-replay-then-atomic-sentinel"
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "auxiliary_provenance_semantic_replay=all-eligibility-critical-fields"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "auxiliary_profile_semantic_replay=exact-schedule-pinned-input-time-terminal-scope-memory-and-landlock-controls")
        .map_err(|e| e.to_string())?;
    writeln!(out, "auxiliary_futex_semantic_replay=exact-lifecycle-trace-terminal-and-seeded-input")
        .map_err(|e| e.to_string())?;
    writeln!(out, "auxiliary_sweep_semantic_replay=exact-full-run-header-and-nested-evidence")
        .map_err(|e| e.to_string())?;
    writeln!(out, "profile_cgroup_membership_write_guard=landlock;inherited;write-file-deny-by-default").map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_cgroup_guard_scope=direct-cgroup-file-write-open"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "profile_cgroup_control_channel_assumption=source-frozen-trusted-workload").map_err(|e| e.to_string())?;
    writeln!(out, "profile_landlock_abi={}", config.profile_landlock_abi)
        .map_err(|e| e.to_string())?;
    writeln!(out, "profile_landlock_min_abi={LANDLOCK_MIN_ABI}")
        .map_err(|e| e.to_string())?;
    writeln!(out, "profile_landlock_handled_access=write-file")
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_landlock_write_allowlist={},/dev/null",
        config.out.display()
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_landlock_inherited_fd_gate=zero-writable-cgroup-fds"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "profile_landlock_live_control=allowlisted-write-success;app-slice-and-own-scope-cgroup-procs-write-open-eacces").map_err(|e| e.to_string())?;
    writeln!(out, "profile_landlock_rule_schema={LANDLOCK_RULE_SCHEMA}")
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_landlock_rule_schema_sha256={}",
        sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes())
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "profile_evidence_scope=resource_only_actual_guest_command_tree"
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "profile_wall_use=raw_diagnostic_only;not_throughput;not_arm_comparison;not_architecture_support_gate").map_err(|e| e.to_string())?;
    writeln!(out, "child_subreaper=1").map_err(|e| e.to_string())?;
    writeln!(out, "process_supervisor=isolated-session process groups; PDEATHSIG; bounded TERM-to-KILL; waitpid group reap; /proc live-and-zombie absence gate; Drop failure final-integrity flag").map_err(|e| e.to_string())?;
    writeln!(out, "adopted_descendant_supervisor=/proc PPid=self recursive sweep; active registered leader and process-group allowlist; bounded per-PID TERM-to-KILL; start-tick PID-reuse guard; waitpid ECHILD and /proc absence gate").map_err(|e| e.to_string())?;
    for (key, source) in [
        ("sysctl_fs_pipe_max_size", "/proc/sys/fs/pipe-max-size"),
        (
            "sysctl_fs_pipe_user_pages_soft",
            "/proc/sys/fs/pipe-user-pages-soft",
        ),
        (
            "sysctl_fs_pipe_user_pages_hard",
            "/proc/sys/fs/pipe-user-pages-hard",
        ),
        ("sysctl_net_core_rmem_max", "/proc/sys/net/core/rmem_max"),
        ("sysctl_net_core_wmem_max", "/proc/sys/net/core/wmem_max"),
    ] {
        writeln!(out, "{key}={}", read_canonical_u64_file(Path::new(source))?)
            .map_err(|e| e.to_string())?;
    }
    writeln!(out, "futex_note=FUTEX_WAIT calls are distinguished from FUTEX_WAKE calls; wakes are not blocking waits").map_err(|e| e.to_string())?;
    writeln!(
        out,
        "futex_syscall_set=futex,futex_waitv;linux-x86_64-native-time64"
    )
    .map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

fn append_provenance(path: &Path, entries: &[(&str, String)]) -> AppResult<()> {
    let mut out = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|e| format!("append provenance {}: {e}", path.display()))?;
    for (key, value) in entries {
        writeln!(out, "{key}={value}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    let Arguments {
        internal,
        campaign,
        settings,
    } = Arguments::parse();
    let result = match internal {
        Some(Internal::ProfileArm(options)) => hidden_profile_arm(&options),
        Some(Internal::EpipePair(options)) => hidden_epipe_pair(&options),
        Some(Internal::FutexPositive) => hidden_futex_positive(),
        Some(Internal::MemoryControl(options)) => {
            hidden_memory_control(&options)
        }
        Some(Internal::MemoryControlSplit(options)) => {
            hidden_memory_control_split(&options)
        }
        Some(Internal::LandlockLiveControl(options)) => {
            hidden_landlock_live_control(&options)
        }
        Some(Internal::SupervisorProbe { probe }) => {
            hidden_supervisor_probe(probe)
        }
        Some(Internal::SupervisorSelfTest) => {
            hidden_supervisor_self_test(&settings)
        }
        None => campaign_main(campaign, settings),
    };
    if let Err(error) = result {
        ::wasm_direct_core::tracing::warn!("epipe auxiliary: {error}");
        ::std::process::exit(2);
    }
}

fn hidden_memory_control(options: &MemoryControlOptions) -> AppResult<()> {
    let bytes =
        usize::try_from(parse_u64("memory control bytes", &options.bytes)?)
            .map_err(|_| "memory control bytes exceed usize".to_string())?;
    let hold = Duration::from_millis(parse_u64(
        "memory control hold",
        &options.hold_ms,
    )?);
    if hold.is_zero() {
        return Err("memory control hold must be positive".into());
    }
    let mut allocation = Vec::<u8>::new();
    allocation.try_reserve_exact(bytes).map_err(|error| {
        format!("reserve memory control allocation: {error}")
    })?;
    allocation.resize(bytes, 0);
    let page =
        usize::try_from(unsafe { ::libc::sysconf(::libc::_SC_PAGESIZE) })
            .ok()
            .filter(|value| *value != 0)
            .ok_or("read memory control page size")?;
    for offset in (0..bytes).step_by(page) {
        allocation[offset] = offset.to_le_bytes()[0].wrapping_add(1);
    }
    if let Some(last) = allocation.last_mut() {
        *last = last.wrapping_add(1);
    }
    let checksum = allocation
        .iter()
        .step_by(page)
        .fold(0u64, |sum, value| sum.wrapping_add(u64::from(*value)));
    ::wasm_direct_core::tracing::info!(
        "MEMORY_CONTROL v=1 bytes={bytes} checksum={checksum} status=ready"
    );
    ::std::hint::black_box(&allocation);
    thread::sleep(hold);
    ::std::hint::black_box(&allocation);
    hidden_cgroup_completion_barrier(&options.barrier, "memory-control")
}

fn expect_landlock_write_open_denied(path: &Path) -> AppResult<()> {
    match OpenOptions::new().write(true).open(path) {
        Err(error) if error.raw_os_error() == Some(::libc::EACCES) => Ok(()),
        Err(error) => Err(format!(
            "Landlock write-open denial for {} returned {error}, expected EACCES",
            path.display()
        )),
        Ok(_) => Err(format!(
            "Landlock unexpectedly permitted write-open of {}",
            path.display()
        )),
    }
}

fn hidden_landlock_live_control(
    options: &LandlockControlOptions,
) -> AppResult<()> {
    let expected_relative = options.expected_scope.as_path();
    if expected_relative.is_absolute()
        || expected_relative.as_os_str().is_empty()
        || expected_relative.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        return Err("Landlock control expected scope is non-canonical".into());
    }
    let observed_relative = parse_unified_cgroup_path(
        &fs::read_to_string("/proc/self/cgroup").map_err(|error| {
            format!("read Landlock control cgroup: {error}")
        })?,
    )?;
    if observed_relative != expected_relative {
        return Err(format!(
            "Landlock control entered an unexpected scope: expected={} observed={}",
            expected_relative.display(),
            observed_relative.display()
        ));
    }
    let allowed_probe = options.allowed_probe.as_path();
    let allowed_record = "EPIPE_LANDLOCK_ALLOWED_WRITE v=1\n";
    let mut allowed = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(allowed_probe)
        .map_err(|error| {
            format!(
                "Landlock denied the allowlisted evidence write {}: {error}",
                allowed_probe.display()
            )
        })?;
    allowed
        .write_all(allowed_record.as_bytes())
        .and_then(|_| allowed.flush())
        .map_err(|error| format!("write Landlock allowed probe: {error}"))?;
    let cgroup_root = Path::new("/sys/fs/cgroup");
    let uid = unsafe { ::libc::geteuid() };
    let app_slice = cgroup_root.join(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/cgroup.procs"
    ));
    let own_scope = cgroup_root.join(&observed_relative).join("cgroup.procs");
    expect_landlock_write_open_denied(&app_slice)?;
    expect_landlock_write_open_denied(&own_scope)?;
    ::wasm_direct_core::tracing::info!(
        "EPIPE_LANDLOCK_CONTROL v=1 abi={} rule_sha256={} allowed_write=1 app_slice_cgroup_write_denied=1 own_scope_cgroup_write_denied=1",
        landlock_abi()?,
        sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes())
    );
    hidden_cgroup_completion_barrier(&options.barrier, "landlock-live-control")
}

fn hidden_memory_control_split(
    options: &MemoryControlOptions,
) -> AppResult<()> {
    let bytes = parse_u64("split memory control bytes", &options.bytes)?;
    let hold_ms = parse_u64("split memory control hold", &options.hold_ms)?;
    if bytes < 2 || hold_ms == 0 {
        return Err("split memory control requires at least two bytes and a positive hold".into());
    }
    let executable =
        wasm_direct_example_base::current_executable().map_err(|error| {
            format!("locate memory control executable: {error}")
        })?;
    let left = bytes / 2;
    let right = bytes - left;
    let spawn = |size: u64| {
        Command::new(&executable)
            .arg("__memory-control")
            .arg("--bytes")
            .arg(size.to_string())
            .arg("--hold-ms")
            .arg(hold_ms.to_string())
            .spawn()
            .map_err(|error| format!("spawn split memory control: {error}"))
    };
    let mut first = spawn(left)?;
    let mut second = match spawn(right) {
        Ok(child) => child,
        Err(error) => {
            discard_child(&mut first);
            return Err(error);
        }
    };
    let first_status = first
        .wait()
        .map_err(|error| format!("wait for first memory control: {error}"))?;
    let second_status = second
        .wait()
        .map_err(|error| format!("wait for second memory control: {error}"))?;
    if !first_status.success() || !second_status.success() {
        return Err(format!(
            "split memory control failed: first={first_status} second={second_status}"
        ));
    }
    ::wasm_direct_core::tracing::info!(
        "MEMORY_CONTROL_SPLIT v=1 bytes={bytes} status=success"
    );
    hidden_cgroup_completion_barrier(&options.barrier, "memory-control-split")
}

fn hidden_cgroup_completion_barrier(
    options: &BarrierOptions,
    kind: &str,
) -> AppResult<()> {
    let values = [
        options.completion_barrier.as_ref(),
        options.release_barrier.as_ref(),
        options.barrier_token.as_ref(),
        options.barrier_timeout_ms.as_ref(),
    ];
    if values.iter().all(|value| value.is_none()) {
        return Ok(());
    }
    if values.iter().any(|value| value.is_none()) {
        return Err("cgroup completion barrier options must be supplied as a complete set".into());
    }
    let completion = Path::new(values[0].expect("checked Some"));
    let release = Path::new(values[1].expect("checked Some"));
    let token = values[2].expect("checked Some");
    if token.is_empty()
        || !token.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err("cgroup barrier token is not canonical".into());
    }
    let timeout = Duration::from_millis(parse_u64(
        "cgroup barrier timeout",
        values[3].expect("checked Some"),
    )?);
    if timeout.is_zero() {
        return Err("cgroup barrier timeout must be positive".into());
    }
    let completion_record =
        format!("EPIPE_CGROUP_COMPLETE v=1 kind={kind} token={token}\n");
    let release_record =
        format!("EPIPE_CGROUP_RELEASE v=1 kind={kind} token={token}\n");
    atomic_publish_text(completion, &completion_record)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("cgroup barrier deadline overflows")?;
    loop {
        match fs::read_to_string(release) {
            Ok(observed) if observed == release_record => return Ok(()),
            Ok(observed) => {
                return Err(format!(
                    "cgroup release barrier is non-canonical: {observed:?}"
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("read cgroup release barrier: {error}"));
            }
        }
        if Instant::now() >= deadline {
            return Err("cgroup completion barrier timed out".into());
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn hidden_supervisor_probe(probe: SupervisorProbe) -> AppResult<()> {
    match probe {
        SupervisorProbe::TermIgnore => {
            unsafe {
                ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN);
            }
            loop {
                thread::park_timeout(Duration::from_secs(60));
            }
        }
        SupervisorProbe::LeaderExitGrandchild => {
            let pid = unsafe { ::libc::fork() };
            if pid < 0 {
                return Err(format!(
                    "fork supervisor probe: {}",
                    io::Error::last_os_error()
                ));
            }
            if pid == 0 {
                unsafe {
                    ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN);
                }
                loop {
                    thread::park_timeout(Duration::from_secs(60));
                }
            }
            Ok(())
        }
        SupervisorProbe::LeaderExitEscapedSession => {
            let mut pipe_fds = [-1_i32; 2];
            if unsafe {
                ::libc::pipe2(pipe_fds.as_mut_ptr(), ::libc::O_CLOEXEC)
            } != 0
            {
                return Err(format!(
                    "create escaped-session readiness pipe: {}",
                    io::Error::last_os_error()
                ));
            }
            let pid = unsafe { ::libc::fork() };
            if pid < 0 {
                unsafe {
                    ::libc::close(pipe_fds[0]);
                    ::libc::close(pipe_fds[1]);
                }
                return Err(format!(
                    "fork escaped-session supervisor probe: {}",
                    io::Error::last_os_error()
                ));
            }
            if pid == 0 {
                unsafe {
                    ::libc::close(pipe_fds[0]);
                    if ::libc::setsid() < 0 {
                        ::libc::_exit(91);
                    }
                    ::libc::signal(::libc::SIGTERM, ::libc::SIG_IGN);
                    let ready = [1_u8; 1];
                    if ::libc::write(
                        pipe_fds[1],
                        ready.as_ptr().cast(),
                        ready.len(),
                    ) != 1
                    {
                        ::libc::_exit(92);
                    }
                    ::libc::close(pipe_fds[1]);
                }
                loop {
                    thread::park_timeout(Duration::from_secs(60));
                }
            }
            unsafe {
                ::libc::close(pipe_fds[1]);
            }
            let mut ready = [0_u8; 1];
            let read = unsafe {
                ::libc::read(
                    pipe_fds[0],
                    ready.as_mut_ptr().cast(),
                    ready.len(),
                )
            };
            unsafe {
                ::libc::close(pipe_fds[0]);
            }
            if read != 1 || ready != [1] {
                return Err("escaped-session child did not become ready".into());
            }
            ::wasm_direct_core::tracing::info!("ESCAPED_SESSION_PID {pid}");
            Ok(())
        }
    }
}

fn hidden_supervisor_self_test(settings: &Settings) -> AppResult<()> {
    enable_child_subreaper()?;
    let executable = wasm_direct_example_base::current_executable()
        .map_err(|e| format!("locate supervisor test executable: {e}"))?;
    let directory = settings.temporary_root.join(format!(
        "epipe-supervisor-self-test-{}-{}",
        ::std::process::id(),
        utc_unix_ns()
    ));
    fs::create_dir(&directory)
        .map_err(|e| format!("create supervisor self-test directory: {e}"))?;
    let mut timeout_command = Command::new(&executable);
    timeout_command.args(["__supervisor-probe", "term-ignore"]);
    let timeout = run_command_group(
        timeout_command,
        Duration::from_millis(50),
        &directory.join("timeout.stdout"),
        &directory.join("timeout.stderr"),
    )?;
    if !timeout.timed_out || timeout.descendants_cleaned {
        return Err(
            "TERM-ignore supervisor probe did not take bounded KILL path"
                .into(),
        );
    }
    let mut descendant_command = Command::new(&executable);
    descendant_command.args(["__supervisor-probe", "leader-exit-grandchild"]);
    let descendant = run_command_group(
        descendant_command,
        Duration::from_secs(2),
        &directory.join("descendant.stdout"),
        &directory.join("descendant.stderr"),
    )?;
    if descendant.timed_out || !descendant.descendants_cleaned {
        return Err("leader-exit/grandchild supervisor probe was not detected and cleaned".into());
    }
    let mut escaped_command = Command::new(&executable);
    escaped_command.args(["__supervisor-probe", "leader-exit-escaped-session"]);
    let escaped = run_command_group(
        escaped_command,
        Duration::from_secs(2),
        &directory.join("escaped.stdout"),
        &directory.join("escaped.stderr"),
    )?;
    if escaped.timed_out
        || !escaped.descendants_cleaned
        || !ADOPTED_DESCENDANT_CLEANUP_DETECTED.load(Ordering::SeqCst)
        || !adopted_descendant_processes()?.is_empty()
    {
        return Err(
            "setsid-escaped adopted descendant was not detected, killed, reaped, and verified absent"
                .into(),
        );
    }
    let escaped_stdout =
        fs::read_to_string(directory.join("escaped.stdout"))
            .map_err(|e| format!("read escaped-session probe stdout: {e}"))?;
    let escaped_pid = escaped_stdout
        .strip_prefix("ESCAPED_SESSION_PID ")
        .and_then(|value| value.trim_end().parse::<i32>().ok())
        .ok_or_else(|| {
            format!(
                "escaped-session probe did not emit its canonical PID: {escaped_stdout:?}"
            )
        })?;
    if current_process_identity(escaped_pid)?.is_some() {
        return Err(
            "setsid-escaped child still exists in /proc after cleanup".into()
        );
    }
    let mut escaped_status = 0_i32;
    let escaped_wait = unsafe {
        ::libc::waitpid(escaped_pid, &mut escaped_status, ::libc::WNOHANG)
    };
    if escaped_wait != -1
        || io::Error::last_os_error().raw_os_error() != Some(::libc::ECHILD)
    {
        return Err(format!(
            "setsid-escaped child was not fully reaped: waitpid={escaped_wait} error={}",
            io::Error::last_os_error()
        ));
    }
    ADOPTED_DESCENDANT_CLEANUP_DETECTED.store(false, Ordering::SeqCst);
    let mut unwind_pgid = 0_i32;
    let unwind = injected_supervisor_unwind(&executable, &mut unwind_pgid);
    if !matches!(&unwind, Err(error) if error == "injected supervisor unwind") {
        return Err(format!(
            "supervisor unwind probe returned unexpected result: {unwind:?}"
        ));
    }
    if process_group_population(unwind_pgid)?.total() != 0
        || process_group_exists(unwind_pgid)?
        || SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst)
    {
        return Err(
            "supervisor guard unwind did not verify residue-free cleanup"
                .into(),
        );
    }
    fs::remove_dir_all(&directory)
        .map_err(|e| format!("remove supervisor self-test directory: {e}"))?;
    ::wasm_direct_core::tracing::info!("SUPERVISOR SELF-TEST PASS");
    Ok(())
}

fn injected_supervisor_unwind(
    executable: &Path,
    observed_pgid: &mut i32,
) -> AppResult<()> {
    let mut command = Command::new(executable);
    command
        .args(["__supervisor-probe", "term-ignore"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_process_group(&mut command);
    let registration = PROCESS_REGISTRATION_LOCK
        .lock()
        .map_err(|_| "process registration lock poisoned".to_string())?;
    let child = command
        .spawn()
        .map_err(|e| format!("spawn supervisor unwind probe: {e}"))?;
    let pgid = i32::try_from(child.id())
        .map_err(|_| "supervisor unwind child PID exceeds i32".to_string())?;
    *observed_pgid = pgid;
    let _guard = ProcessGroupGuard::acquire(pgid)?;
    drop(registration);
    Err("injected supervisor unwind".into())
}

#[derive(Debug)]
struct AuxiliarySemanticReplay {
    failures: BTreeMap<Phase, usize>,
    profile_proposition_pass: bool,
}

fn process_group_peak_from_row(
    row: &BTreeMap<String, String>,
) -> AppResult<ProcessGroupMemoryPeak> {
    let usize_field = |name: &str| {
        usize::try_from(parse_field_u64(row, name)?)
            .map_err(|_| format!("{name} exceeds usize"))
    };
    Ok(ProcessGroupMemoryPeak {
        sample_attempts: parse_field_u64(row, "sample_attempts")?,
        complete_samples: parse_field_u64(row, "complete_snapshots")?,
        sample_errors: parse_field_u64(row, "integrity_errors")?,
        cgroup_unit: field(row, "unit")?.into(),
        cgroup_path: field(row, "cgroup_path")?.into(),
        cgroup_pre_scope_observations: parse_field_u64(
            row,
            "pre_scope_observations",
        )?,
        cgroup_lifecycle_incomplete: parse_field_u64(
            row,
            "lifecycle_incomplete",
        )?,
        cgroup_integrity_errors: parse_field_u64(row, "integrity_errors")?,
        first_integrity_error: field(row, "first_integrity_error")?.into(),
        cgroup_parent_write_open_control: canonical_binary_flag(
            "parent_unrestricted_cgroup_write_open_control",
            field(row, "parent_unrestricted_cgroup_write_open_control")?,
        )?,
        cgroup_peak_bytes: parse_field_u64(row, "peak_bytes")?,
        cgroup_max_current_bytes: parse_field_u64(row, "max_current_bytes")?,
        cgroup_swap_peak_bytes: parse_field_u64(row, "swap_peak_bytes")?,
        cgroup_max_members: usize_field("max_members")?,
        cgroup_pids_peak: parse_field_u64(row, "pids_peak")?,
        cgroup_major_faults: parse_field_u64(row, "cgroup_major_faults")?,
        cgroup_low_events: parse_field_u64(row, "low_events")?,
        cgroup_high_events: parse_field_u64(row, "high_events")?,
        cgroup_max_events: parse_field_u64(row, "max_events")?,
        cgroup_oom_events: parse_field_u64(row, "oom_events")?,
        cgroup_oom_kill_events: parse_field_u64(row, "oom_kill_events")?,
        cgroup_oom_group_kill_events: parse_field_u64(
            row,
            "oom_group_kill_events",
        )?,
        cgroup_swap_high_events: parse_field_u64(row, "swap_high_events")?,
        cgroup_swap_max_events: parse_field_u64(row, "swap_max_events")?,
        cgroup_observed: !field(row, "cgroup_path")?.is_empty(),
        completion_observed: canonical_binary_flag(
            "completion_observed",
            field(row, "completion_observed")?,
        )?,
        completion_sample_floor: parse_field_u64(
            row,
            "completion_sample_floor",
        )?,
        release_written: canonical_binary_flag(
            "release_written",
            field(row, "release_written")?,
        )?,
        cgroup_removed: canonical_binary_flag(
            "cgroup_removed",
            field(row, "cgroup_removed")?,
        )?,
    })
}

fn memory_control_peak_from_row(
    row: &BTreeMap<String, String>,
) -> AppResult<ProcessGroupMemoryPeak> {
    let usize_field = |name: &str| {
        usize::try_from(parse_field_u64(row, name)?)
            .map_err(|_| format!("{name} exceeds usize"))
    };
    Ok(ProcessGroupMemoryPeak {
        sample_attempts: parse_field_u64(row, "sample_attempts")?,
        complete_samples: parse_field_u64(row, "complete_snapshots")?,
        sample_errors: parse_field_u64(row, "integrity_errors")?,
        cgroup_unit: field(row, "unit")?.into(),
        cgroup_path: field(row, "cgroup_path")?.into(),
        cgroup_pre_scope_observations: parse_field_u64(
            row,
            "pre_scope_observations",
        )?,
        cgroup_lifecycle_incomplete: parse_field_u64(
            row,
            "lifecycle_incomplete",
        )?,
        cgroup_integrity_errors: parse_field_u64(row, "integrity_errors")?,
        first_integrity_error: field(row, "first_integrity_error")?.into(),
        cgroup_parent_write_open_control: canonical_binary_flag(
            "parent_unrestricted_cgroup_write_open_control",
            field(row, "parent_unrestricted_cgroup_write_open_control")?,
        )?,
        cgroup_peak_bytes: parse_field_u64(row, "peak_bytes")?,
        cgroup_max_current_bytes: 0,
        cgroup_swap_peak_bytes: parse_field_u64(row, "swap_peak_bytes")?,
        cgroup_max_members: usize_field("max_members")?,
        cgroup_pids_peak: parse_field_u64(row, "pids_peak")?,
        cgroup_major_faults: parse_field_u64(row, "cgroup_major_faults")?,
        cgroup_low_events: parse_field_u64(row, "low_events")?,
        cgroup_high_events: parse_field_u64(row, "high_events")?,
        cgroup_max_events: parse_field_u64(row, "max_events")?,
        cgroup_oom_events: parse_field_u64(row, "oom_events")?,
        cgroup_oom_kill_events: parse_field_u64(row, "oom_kill_events")?,
        cgroup_oom_group_kill_events: parse_field_u64(
            row,
            "oom_group_kill_events",
        )?,
        cgroup_swap_high_events: parse_field_u64(row, "swap_high_events")?,
        cgroup_swap_max_events: parse_field_u64(
            row,
            "swap_max_or_fail_events",
        )?,
        cgroup_observed: !field(row, "cgroup_path")?.is_empty(),
        completion_observed: canonical_binary_flag(
            "completion_observed",
            field(row, "completion_observed")?,
        )?,
        completion_sample_floor: parse_field_u64(
            row,
            "completion_sample_floor",
        )?,
        release_written: canonical_binary_flag(
            "release_written",
            field(row, "release_written")?,
        )?,
        cgroup_removed: canonical_binary_flag(
            "cgroup_removed",
            field(row, "cgroup_removed")?,
        )?,
    })
}

fn validate_profile_schedule_rows(
    rows: &[BTreeMap<String, String>],
    schedule: &[ScheduleRow],
) -> AppResult<()> {
    if rows.len() != schedule.len() {
        return Err(format!(
            "profile schedule replay cardinality differs: observed={} expected={}",
            rows.len(),
            schedule.len()
        ));
    }
    for (row, expected) in rows.iter().zip(schedule) {
        for (key, value) in [
            (
                "evidence_scope",
                "resource_only_actual_guest_command_tree".to_string(),
            ),
            ("block", expected.block.to_string()),
            ("fold", expected.fold.as_str().into()),
            ("rotation", expected.rotation.to_string()),
            ("position", expected.position.to_string()),
            ("arm", expected.arm.as_str().into()),
            ("stream_bytes", expected.stream_bytes.to_string()),
        ] {
            if field(row, key)? != value {
                return Err(format!(
                    "profile schedule replay differs at {key}: observed={:?} expected={value:?}",
                    field(row, key)?
                ));
            }
        }
    }
    Ok(())
}

fn validate_memory_control_rows(
    config: &Config,
    rows: &[BTreeMap<String, String>],
) -> AppResult<bool> {
    let expected = [
        ("baseline", "memory-baseline", 0_u64, 1_usize, false),
        (
            "single_private",
            "memory-single",
            config.profile_memory_control_bytes,
            1,
            false,
        ),
        (
            "split_private",
            "memory-split",
            config.profile_memory_control_bytes,
            2,
            true,
        ),
    ];
    if rows.len() != expected.len() {
        return Err(
            "memory-control replay lacks the exact control triplet".into()
        );
    }
    let peaks = rows
        .iter()
        .map(memory_control_peak_from_row)
        .collect::<AppResult<Vec<_>>>()?;
    let baseline = peaks[0].cgroup_peak_bytes;
    let mut all_pass = true;
    for ((row, peak), (name, scope_kind, requested, children, split)) in
        rows.iter().zip(&peaks).zip(expected)
    {
        let unit = field(row, "unit")?;
        let unit_prefix = format!("epipe-{scope_kind}-");
        if !unit.starts_with(&unit_prefix)
            || unit.len() != unit_prefix.len() + 16
            || !unit[unit_prefix.len()..].bytes().all(|byte| {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            })
            || !field(row, "cgroup_path")?.ends_with(&format!("/{unit}.scope"))
        {
            return Err(format!(
                "memory-control {name} has a noncanonical scope identity"
            ));
        }
        for (key, value) in [
            ("control", name.to_string()),
            ("requested_total_bytes", requested.to_string()),
            ("child_allocations", children.to_string()),
            (
                "sample_interval_ms",
                config
                    .profile_memory_sample_interval
                    .as_millis()
                    .to_string(),
            ),
            ("baseline_peak_bytes", baseline.to_string()),
            (
                "peak_delta_bytes",
                peak.cgroup_peak_bytes.saturating_sub(baseline).to_string(),
            ),
        ] {
            if field(row, key)? != value {
                return Err(format!(
                    "memory-control {name} replay differs at {key}: observed={:?} expected={value:?}",
                    field(row, key)?
                ));
            }
        }
        let rc =
            canonical_decimal_i128("memory-control rc", field(row, "rc")?)?;
        let timed_out = canonical_binary_flag(
            "memory-control timed_out",
            field(row, "timed_out")?,
        )?;
        let descendants_cleaned = canonical_binary_flag(
            "memory-control descendants_cleaned",
            field(row, "descendants_cleaned")?,
        )?;
        let peak_valid = validate_cgroup_memory_peak(Some(peak)).is_ok();
        let membership_valid = if split {
            peak.cgroup_pids_peak
                >= config.profile_memory_control_min_split_members.to_u64()
                && peak.cgroup_max_members
                    >= config.profile_memory_control_min_split_members
        } else {
            peak.cgroup_max_members >= 1
        };
        let allocation_visible = requested == 0
            || peak
                .cgroup_peak_bytes
                .saturating_sub(baseline)
                .to_f64_rounded()
                >= requested.to_f64_rounded()
                    * config.profile_memory_control_min_delta_ratio;
        let pass = rc == 0
            && !timed_out
            && !descendants_cleaned
            && peak_valid
            && membership_valid
            && allocation_visible;
        let expected_reason = if pass {
            ""
        } else {
            "cgroup_control_did_not_recover_predeclared_allocation_delta_or_membership"
        };
        if field(row, "status")? != if rc == 0 { "ok" } else { "failed" }
            || field(row, "failure_reason")? != expected_reason
            || canonical_binary_flag(
                "memory-control control_pass",
                field(row, "control_pass")?,
            )? != pass
        {
            return Err(format!(
                "memory-control {name} result fields disagree with raw replay"
            ));
        }
        all_pass &= pass;
    }
    Ok(all_pass)
}

fn landlock_scope_record(
    inherited_writable_cgroup_fds_zero: bool,
    parent_unrestricted_own_scope_write_open: bool,
    scope_snapshot_valid: bool,
    completion_observed: bool,
    release_written: bool,
    cgroup_removed: bool,
) -> String {
    format!(
        "EPIPE_LANDLOCK_SCOPE v=1 inherited_writable_cgroup_fds_zero={} parent_unrestricted_own_scope_write_open={} scope_snapshot_valid={} completion_observed={} release_written={} cgroup_removed={}\n",
        u8::from(inherited_writable_cgroup_fds_zero),
        u8::from(parent_unrestricted_own_scope_write_open),
        u8::from(scope_snapshot_valid),
        u8::from(completion_observed),
        u8::from(release_written),
        u8::from(cgroup_removed),
    )
}

fn validate_landlock_control_row(
    config: &Config,
    row: &BTreeMap<String, String>,
) -> AppResult<bool> {
    let rule_sha256 = sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes());
    for (key, value) in [
        (
            "control",
            "landlock_direct_cgroup_file_write_open".to_string(),
        ),
        ("landlock_abi", config.profile_landlock_abi.to_string()),
        ("minimum_abi", LANDLOCK_MIN_ABI.to_string()),
        ("handled_access", "write-file".into()),
        ("rule_schema", LANDLOCK_RULE_SCHEMA.into()),
        ("rule_sha256", rule_sha256),
        ("write_root", path_arg(&config.out)?),
        ("inherited_writable_cgroup_fds_zero", "1".into()),
        ("allowed_evidence_write", "1".into()),
        ("app_slice_cgroup_write_denied", "1".into()),
        ("own_scope_cgroup_write_denied", "1".into()),
        ("parent_unrestricted_own_scope_write_open", "1".into()),
        ("scope_snapshot_valid", "1".into()),
    ] {
        if field(row, key)? != value {
            return Err(format!(
                "Landlock control replay differs at {key}: observed={:?} expected={value:?}",
                field(row, key)?
            ));
        }
    }
    let rc = canonical_decimal_i128("Landlock control rc", field(row, "rc")?)?;
    let timed_out = canonical_binary_flag(
        "Landlock control timed_out",
        field(row, "timed_out")?,
    )?;
    let descendants_cleaned = canonical_binary_flag(
        "Landlock control descendants_cleaned",
        field(row, "descendants_cleaned")?,
    )?;
    let pass = rc == 0 && !timed_out && !descendants_cleaned;
    if field(row, "status")? != if pass { "ok" } else { "failed" }
        || canonical_binary_flag(
            "Landlock control control_pass",
            field(row, "control_pass")?,
        )? != pass
    {
        return Err("Landlock result fields disagree with raw replay".into());
    }
    let observed_scope = fs::read_to_string(
        config.out.join("logs/landlock-cgroup-control.scope"),
    )
    .map_err(|error| format!("replay Landlock scope record: {error}"))?;
    let expected_scope =
        landlock_scope_record(true, true, true, true, true, true);
    if observed_scope != expected_scope {
        return Err(
            "Landlock scope authority record differs under disk replay".into(),
        );
    }
    Ok(pass)
}

fn expect_csv_record(
    row: &BTreeMap<String, String>,
    header: &[&str],
    expected: &[String],
    scope: &str,
) -> AppResult<()> {
    if header.len() != expected.len() || row.len() != header.len() {
        return Err(format!(
            "{scope} width differs: row={} header={} expected={}",
            row.len(),
            header.len(),
            expected.len()
        ));
    }
    for (name, value) in header.iter().zip(expected) {
        if field(row, name)? != value {
            return Err(format!(
                "{scope} differs at {name}: observed={:?} expected={value:?}",
                field(row, name)?
            ));
        }
    }
    Ok(())
}

fn profile_schedule_label(row: &ScheduleRow) -> String {
    format!(
        "s{}.b{}.{}.r{}.p{}.{}",
        row.stream_bytes,
        row.block,
        row.fold.as_str(),
        row.rotation,
        row.position,
        row.arm.as_str()
    )
}

fn validate_profile_raw_success_row(
    row: &BTreeMap<String, String>,
    schedule: &ScheduleRow,
    time: &TimeRecord,
) -> AppResult<()> {
    let wall = parse_field_f64(row, "wall_seconds")?;
    if !wall.is_finite()
        || wall <= 0.0
        || field(row, "wall_seconds")? != format!("{wall:.9}")
    {
        return Err("profile wall time is noncanonical or nonpositive".into());
    }
    let expected = profile_record(
        schedule,
        wall,
        Some(time),
        schedule.stream_bytes,
        "ok",
        "",
        0,
    );
    expect_csv_record(row, &PROFILE_HEADER, &expected, "profile raw row")
}

fn validate_profile_scope_identity(
    row: &BTreeMap<String, String>,
    run_tag: u64,
) -> AppResult<()> {
    let expected_unit = cgroup_scope_unit("profile", run_tag)?;
    let expected_path = path_arg(&expected_user_scope_path(&expected_unit))?;
    if field(row, "unit")? != expected_unit
        || field(row, "cgroup_path")? != expected_path
    {
        return Err(
            "profile cgroup unit/path is not bound to the scope run tag".into(),
        );
    }
    let integrity_errors = parse_field_u64(row, "integrity_errors")?;
    let first_integrity_error = field(row, "first_integrity_error")?;
    if (integrity_errors == 0 && !first_integrity_error.is_empty())
        || (integrity_errors != 0 && first_integrity_error.is_empty())
    {
        return Err(
            "profile cgroup integrity count and first error disagree".into()
        );
    }
    Ok(())
}

fn validate_profile_scope_barriers(
    out: &Path,
    scope_run_tag: u64,
) -> AppResult<()> {
    let unit = cgroup_scope_unit("profile", scope_run_tag)?;
    let token = format!("{scope_run_tag:016x}");
    let logs = out.join("logs");
    for (suffix, expected) in [
        (
            "complete",
            format!("EPIPE_CGROUP_COMPLETE v=1 kind=profile token={token}\n"),
        ),
        (
            "release",
            format!("EPIPE_CGROUP_RELEASE v=1 kind=profile token={token}\n"),
        ),
    ] {
        let path = logs.join(format!("{unit}.{suffix}"));
        canonical_regular_file(&path, out)?;
        if fs::read_to_string(&path).map_err(|error| {
            format!("replay profile {suffix} barrier: {error}")
        })? != expected
        {
            return Err(format!(
                "profile {suffix} barrier differs from its scope run tag"
            ));
        }
    }
    Ok(())
}

fn validate_profile_input_residency_rows(
    config: &Config,
    rows: &[BTreeMap<String, String>],
    schedule: &[ScheduleRow],
) -> AppResult<()> {
    if rows.len() != schedule.len() {
        return Err(format!(
            "profile input-residency cardinality differs: observed={} expected={}",
            rows.len(),
            schedule.len()
        ));
    }
    let page_size = system_page_size()?;
    for (index, (row, expected)) in rows.iter().zip(schedule).enumerate() {
        let payload = config
            .out
            .join(format!("profile_payload_{}.bin", expected.stream_bytes));
        canonical_regular_file(&payload, &config.out)?;
        let metadata = fs::symlink_metadata(&payload).map_err(|error| {
            format!(
                "stat replay profile residency payload {}: {error}",
                payload.display()
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!(
                "replay profile residency payload is not a regular non-symlink file: {}",
                payload.display()
            ));
        }
        let identity = regular_file_identity(&metadata);
        if identity.length != expected.stream_bytes {
            return Err(format!(
                "replay profile residency payload length={} expected={}",
                identity.length, expected.stream_bytes
            ));
        }
        let page_count = identity.length.div_ceil(page_size);
        let locked_bytes = page_count
            .checked_mul(page_size)
            .ok_or("replay profile residency locked bytes overflow")?;
        let baseline = canonical_decimal_u64(
            "profile residency vmlck_baseline_bytes",
            field(row, "vmlck_baseline_bytes")?,
        )?;
        if baseline % page_size != 0 {
            return Err(
                "profile residency VmLck baseline is not page aligned".into()
            );
        }
        let pinned = baseline
            .checked_add(locked_bytes)
            .ok_or("replay profile residency pinned VmLck overflows")?;
        let payload_sha256 = sha256_file(&payload)?;
        let fold_value = hash_fold_file(&payload, expected.fold)?;
        let replayed = ProfileInputResidencyEvidence {
            payload_path: path_arg(&payload)?,
            identity,
            page_size,
            page_count,
            mapped_bytes: identity.length,
            locked_bytes,
            vmlck_baseline_bytes: baseline,
            vmlck_pinned_bytes: pinned,
            vmlck_restored_bytes: baseline,
            resident_pages_before: page_count,
            resident_pages_after: page_count,
            payload_sha256_before: payload_sha256.clone(),
            payload_sha256_after: payload_sha256,
            expected_fold_value: fold_value,
            observed_fold_value_after: fold_value,
        };
        let expected_record =
            profile_input_residency_record(index + 1, expected, &replayed);
        expect_csv_record(
            row,
            &PROFILE_INPUT_RESIDENCY_HEADER,
            &expected_record,
            "profile input-residency row",
        )?;
    }
    Ok(())
}

fn replay_profile_semantics(config: &Config) -> AppResult<(usize, bool)> {
    let schedule = profile_schedule(
        config.profile_blocks,
        &config.profile_folds,
        &config.profile_streams,
        config.profile_seed,
    );
    let schedule_rows = read_csv_maps_exact(
        &config.out.join("validate_v25_guest_resources_schedule.csv"),
        &PROFILE_SCHEDULE_HEADER,
    )?;
    validate_profile_schedule_rows(&schedule_rows, &schedule)?;
    let residency_rows = read_csv_maps_exact(
        &config
            .out
            .join("validate_v25_guest_profile_input_residency.csv"),
        &PROFILE_INPUT_RESIDENCY_HEADER,
    )?;
    validate_profile_input_residency_rows(config, &residency_rows, &schedule)?;
    let raw_path = config.out.join("validate_v25_guest_resources.csv");
    let raw = read_csv_maps_exact(&raw_path, &PROFILE_HEADER)?;
    validate_profile_schedule_identity(
        &raw,
        config,
        "resource_only_actual_guest_command_tree",
    )?;
    let failures = raw
        .iter()
        .filter(|row| row.get("status").is_none_or(|status| status != "ok"))
        .count();
    for (row, expected) in raw.iter().zip(&schedule) {
        if row["status"] == "ok" {
            let label = profile_schedule_label(expected);
            let time = parse_time_file(
                &config
                    .out
                    .join("logs")
                    .join(format!("profile.{label}.time.csv")),
            )?;
            validate_profile_raw_success_row(row, expected, &time)?;
        }
    }

    let memory_path = config
        .out
        .join("validate_v25_guest_resource_cgroup_memory.csv");
    let memory =
        read_csv_maps_exact(&memory_path, &PROFILE_CGROUP_MEMORY_HEADER)?;
    validate_profile_schedule_identity(
        &memory,
        config,
        "resource_only_cgroup_v2_memory_peak",
    )?;
    for row in memory.iter().filter(|row| row["status"] == "ok") {
        if !field(row, "failure_reason")?.is_empty() {
            return Err(
                "successful cgroup-memory row has a failure reason".into()
            );
        }
        validate_cgroup_memory_peak(Some(&process_group_peak_from_row(row)?))?;
    }

    let terminals = read_csv_maps_exact(
        &config
            .out
            .join("validate_v25_guest_resources_terminals.csv"),
        &PROFILE_TERMINAL_HEADER,
    )?;
    if terminals.len() != schedule.len() {
        return Err("profile terminal replay cardinality differs".into());
    }
    for (index, (row, expected)) in terminals.iter().zip(&schedule).enumerate()
    {
        let payload = config
            .out
            .join(format!("profile_payload_{}.bin", expected.stream_bytes));
        let fold = hash_fold_file(&payload, expected.fold)?;
        for (key, value) in [
            (
                "evidence_scope",
                "resource_only_actual_guest_command_tree".to_string(),
            ),
            ("block", expected.block.to_string()),
            ("fold", expected.fold.as_str().into()),
            ("rotation", expected.rotation.to_string()),
            ("position", expected.position.to_string()),
            ("arm", expected.arm.as_str().into()),
            ("observed_bytes", expected.stream_bytes.to_string()),
            ("expected_fold_value", fold.to_string()),
            ("terminal_records", "2".into()),
            ("payload_sha256", sha256_file(&payload)?),
            ("payload_stable", "1".into()),
        ] {
            if field(row, key)? != value {
                return Err(format!(
                    "profile terminal replay differs at {key}: observed={:?} expected={value:?}",
                    field(row, key)?
                ));
            }
        }
        let scope_run_tag = canonical_decimal_u64(
            "profile scope_run_tag",
            field(row, "scope_run_tag")?,
        )?;
        if scope_run_tag == 0 {
            return Err("profile terminal has a zero scope run tag".into());
        }
        if canonical_decimal_u64("profile run_tag", field(row, "run_tag")?)?
            == 0
        {
            return Err("profile terminal has a zero run tag".into());
        }
        let run_tag =
            canonical_decimal_u64("profile run_tag", field(row, "run_tag")?)?;
        validate_profile_scope_identity(&memory[index], scope_run_tag)?;
        validate_profile_scope_barriers(&config.out, scope_run_tag)?;
        let label = profile_schedule_label(expected);
        let stdout = config
            .out
            .join("logs")
            .join(format!("profile.{label}.stdout"));
        let stderr = config
            .out
            .join("logs")
            .join(format!("profile.{label}.stderr"));
        canonical_regular_file(&stdout, &config.out)?;
        canonical_regular_file(&stderr, &config.out)?;
        let terminal_log = read_terminal_union(&stdout, &stderr)?;
        validate_terminal_records(
            &terminal_log,
            run_tag,
            expected.stream_bytes,
            expected.fold,
            fold,
            Arm::Guest,
        )?;
    }

    let summary_path =
        config.out.join("validate_v25_guest_resources_summary.csv");
    let summary_hash = sha256_file(&summary_path)?;
    summarize_profile(&raw_path, &summary_path, config, &schedule)?;
    if sha256_file(&summary_path)? != summary_hash {
        return Err("profile summary differs under disk replay".into());
    }
    let rss_path = config.out.join("validate_v25_guest_resource_scaling.csv");
    let rss_hash = sha256_file(&rss_path)?;
    let rss_pass =
        evaluate_profile_resource_scaling(&raw_path, &rss_path, config)?;
    if sha256_file(&rss_path)? != rss_hash {
        return Err("profile RSS proposition differs under disk replay".into());
    }
    let cgroup_path = config
        .out
        .join("validate_v25_guest_resource_cgroup_memory_scaling.csv");
    let cgroup_hash = sha256_file(&cgroup_path)?;
    let cgroup_pass =
        evaluate_profile_cgroup_scaling(&memory_path, &cgroup_path, config)?;
    if sha256_file(&cgroup_path)? != cgroup_hash {
        return Err(
            "profile cgroup proposition differs under disk replay".into()
        );
    }
    let controls = read_csv_maps_exact(
        &config
            .out
            .join("validate_v25_guest_memory_sampler_controls.csv"),
        &PROFILE_MEMORY_CONTROL_HEADER,
    )?;
    let controls_pass = validate_memory_control_rows(config, &controls)?;
    let landlock = read_csv_maps_exact(
        &config
            .out
            .join("validate_v25_guest_landlock_cgroup_control.csv"),
        &PROFILE_LANDLOCK_CONTROL_HEADER,
    )?;
    if landlock.len() != 1 {
        return Err("Landlock replay requires exactly one control row".into());
    }
    let landlock_pass = validate_landlock_control_row(config, &landlock[0])?;
    let rule_sha256 = sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes());
    let expected_stdout = format!(
        "EPIPE_LANDLOCK_CONTROL v=1 abi={} rule_sha256={} allowed_write=1 app_slice_cgroup_write_denied=1 own_scope_cgroup_write_denied=1\n",
        config.profile_landlock_abi, rule_sha256
    );
    let logs = config.out.join("logs");
    if fs::read_to_string(logs.join("landlock-cgroup-control.stdout"))
        .map_err(|e| format!("replay Landlock stdout: {e}"))?
        != expected_stdout
        || !fs::read(logs.join("landlock-cgroup-control.stderr"))
            .map_err(|e| format!("replay Landlock stderr: {e}"))?
            .is_empty()
        || fs::read_to_string(logs.join("landlock-allowed-write.probe"))
            .map_err(|e| format!("replay Landlock allowed probe: {e}"))?
            != "EPIPE_LANDLOCK_ALLOWED_WRITE v=1\n"
    {
        return Err(
            "Landlock raw control files differ under disk replay".into()
        );
    }
    Ok((
        failures,
        rss_pass && cgroup_pass && controls_pass && landlock_pass,
    ))
}

fn replay_futex_semantics(config: &Config) -> AppResult<usize> {
    let rows = read_csv_maps_exact(
        &config.out.join("validate_v25_guest_futex.csv"),
        &FUTEX_HEADER,
    )?;
    if rows.len() != 2
        || field(&rows[0], "case")? != "actual_guest_and_producer"
        || field(&rows[1], "case")? != "contended_lock_positive_control"
    {
        return Err("futex replay lacks the exact actual/control pair".into());
    }
    let actual_trace = config.out.join("validate_v25_guest_futex.trace");
    let positive_trace =
        config.out.join("validate_v25_guest_futex_positive.trace");
    canonical_regular_file(&actual_trace, &config.out)?;
    canonical_regular_file(&positive_trace, &config.out)?;
    let counts = [
        parse_futex_trace(&actual_trace)?,
        parse_futex_trace(&positive_trace)?,
    ];
    for (index, (row, count)) in rows.iter().zip(counts).enumerate() {
        let expected_trace = if index == 0 {
            &actual_trace
        } else {
            &positive_trace
        };
        if field(row, "trace")? != path_arg(expected_trace)?
            || parse_field_u64(row, "futex_wait_calls")? != count.waits
            || parse_field_u64(row, "successful_futex_wait_calls")?
                != count.successful_waits
            || parse_field_u64(row, "futex_wake_calls")? != count.wakes
        {
            return Err("futex trace counts differ under disk replay".into());
        }
    }
    for (scope, row) in [
        ("actual futex arm", &rows[0]),
        ("contended futex control", &rows[1]),
    ] {
        validate_successful_row_lifecycle(scope, row)?;
    }
    let audit = audit_sources(&config.lock_scopes)?;
    validate_mandatory_protocol_audit(config, &audit)?;
    if parse_field_u64(&rows[0], "source_lock_matches")?
        != audit.lock_identifiers.to_u64()
        || parse_field_u64(&rows[0], "source_atomic_matches")?
            != audit.atomic_identifiers.to_u64()
    {
        return Err("futex source audit differs under disk replay".into());
    }
    for (key, expected) in [
        ("source_lock_matches", "na"),
        ("source_atomic_matches", "na"),
        ("run_tag", "na"),
        ("input_sha256", "na"),
        ("observed_bytes", "na"),
        ("expected_fold_value", "na"),
        ("terminal_records", "na"),
    ] {
        if field(&rows[1], key)? != expected {
            return Err(format!(
                "futex positive-control {key} is not the exact inapplicable marker"
            ));
        }
    }
    let input = config.out.join("futex_payload.bin");
    let canonical_input = canonical_regular_file(&input, &config.out)?;
    let input_metadata = fs::metadata(&canonical_input)
        .map_err(|e| format!("stat futex replay input: {e}"))?;
    let expected_input_sha256 = seeded_payload_sha256(
        config.futex_stream_bytes,
        config.payload_seed ^ 0xf0_7e,
    );
    let observed_input_sha256 = sha256_file(&canonical_input)?;
    if input_metadata.len() != config.futex_stream_bytes
        || observed_input_sha256 != expected_input_sha256
        || field(&rows[0], "input_sha256")? != expected_input_sha256
        || parse_field_u64(&rows[0], "observed_bytes")?
            != config.futex_stream_bytes
    {
        return Err(
            "futex input does not exactly replay the configured seeded payload"
                .into(),
        );
    }
    let expected_fold = hash_fold_file(&canonical_input, config.futex_fold)?;
    if parse_field_u64(&rows[0], "expected_fold_value")? != expected_fold
        || parse_field_u64(&rows[0], "terminal_records")? != 2
    {
        return Err("futex row disagrees with the seeded-input oracle".into());
    }
    let run_tag = canonical_decimal_u64(
        "futex actual run_tag",
        field(&rows[0], "run_tag")?,
    )?;
    if run_tag == 0 {
        return Err("futex actual run_tag is zero".into());
    }
    let logs = config.out.join("logs");
    let actual_stdout = logs.join("futex.actual.stdout");
    let actual_stderr = logs.join("futex.actual.stderr");
    canonical_regular_file(&actual_stdout, &config.out)?;
    canonical_regular_file(&actual_stderr, &config.out)?;
    let terminal_log = read_terminal_union(&actual_stdout, &actual_stderr)?;
    validate_terminal_records(
        &terminal_log,
        run_tag,
        config.futex_stream_bytes,
        config.futex_fold,
        expected_fold,
        Arm::Guest,
    )?;
    canonical_regular_file(&logs.join("futex.positive.stdout"), &config.out)?;
    canonical_regular_file(&logs.join("futex.positive.stderr"), &config.out)?;
    if counts[0].waits != 0
        || audit.lock_identifiers != 0
        || audit.atomic_identifiers == 0
        || counts[1].waits == 0
        || counts[1].successful_waits == 0
    {
        return Err("futex raw evidence does not satisfy the exact actual/control oracle".into());
    }
    Ok(0)
}

fn validate_successful_row_lifecycle(
    scope: &str,
    row: &BTreeMap<String, String>,
) -> AppResult<()> {
    let rc = canonical_decimal_i128(&format!("{scope} rc"), field(row, "rc")?)?;
    let timed_out = canonical_binary_flag(
        &format!("{scope} timed_out"),
        field(row, "timed_out")?,
    )?;
    let descendants_cleaned = canonical_binary_flag(
        &format!("{scope} descendants_cleaned"),
        field(row, "descendants_cleaned")?,
    )?;
    if rc != 0
        || timed_out
        || descendants_cleaned
        || field(row, "result")? != "pass"
        || !field(row, "failure_reason")?.is_empty()
    {
        return Err(format!(
            "{scope} is not an exact rc=0, non-timeout, cleanup-free successful lifecycle"
        ));
    }
    Ok(())
}

fn sweep_proposition_artifact_contract(
    phases: &[Phase],
) -> AppResult<(Vec<&'static str>, Vec<&'static str>)> {
    let requested: BTreeSet<Phase> = phases.iter().copied().collect();
    if !requested.contains(&Phase::Size)
        && !requested.contains(&Phase::Geometry)
    {
        return Err(
            "sweep proposition artifact contract requires size or geometry"
                .into(),
        );
    }
    let mut required = vec![
        SIZE_CROSSOVER_COMMON_ARTIFACT,
        SIZE_HOST_CONVERGENCE_ARTIFACT,
    ];
    let mut forbidden = Vec::new();
    if requested.contains(&Phase::Size) {
        required.insert(0, SIZE_CROSSOVER_ARTIFACT);
    } else {
        forbidden.push(SIZE_CROSSOVER_ARTIFACT);
    }
    if requested.contains(&Phase::Geometry) {
        required.push(GEOMETRY_ROBUSTNESS_ARTIFACT);
    } else {
        forbidden.push(GEOMETRY_ROBUSTNESS_ARTIFACT);
    }
    Ok((required, forbidden))
}

fn snapshot_sweep_proposition_artifacts(
    config: &Config,
) -> AppResult<Vec<(String, String)>> {
    let (required, forbidden) =
        sweep_proposition_artifact_contract(&config.phases)?;
    for name in forbidden {
        let path = config.out.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(format!(
                    "unrequested sweep proposition artifact exists: {}",
                    path.display()
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "inspect unrequested sweep proposition artifact {}: {error}",
                    path.display()
                ));
            }
        }
    }
    required
        .into_iter()
        .map(|name| {
            let path = config.out.join(name);
            let canonical = canonical_regular_file(&path, &config.out)?;
            Ok((name.to_string(), sha256_file(&canonical)?))
        })
        .collect()
}

fn validate_sweep_proposition_snapshot_stable(
    before: &[(String, String)],
    after: &[(String, String)],
) -> AppResult<()> {
    if before != after {
        return Err(
            "derived sweep propositions differ under disk replay".into()
        );
    }
    Ok(())
}

fn replay_sweep_semantics(config: &Config) -> AppResult<(usize, usize)> {
    let cells = auxiliary_sweep_cells(config)?;
    let runs = read_csv_maps_exact(
        &config.out.join("validate_v25_guest_sweep_runs.csv"),
        &SWEEP_RUN_HEADER,
    )?;
    if runs.len() != cells.len() {
        return Err("sweep run replay cardinality differs".into());
    }
    let nonce = format!("{}-{}", ::std::process::id(), utc_unix_ns());
    let summary_replay = config
        .settings
        .temporary_root
        .join(format!("epipe-aux-summary-replay-{nonce}.csv"));
    let host_replay = config
        .settings
        .temporary_root
        .join(format!("epipe-aux-host-replay-{nonce}.csv"));
    let replay_result = (|| -> AppResult<(usize, usize)> {
        let mut summary =
            CsvWriter::create_new(&summary_replay, &PRIMARY_SUMMARY_HEADER)?;
        let mut host =
            CsvWriter::create_new(&host_replay, &SIZE_HOST_BLOCK_HEADER)?;
        let size_failures = 0usize;
        let geometry_failures = 0usize;
        for (row, cell) in runs.iter().zip(&cells) {
            let (result, payload) =
                validate_successful_sweep_run_row(config, cell, row)?;
            let (primary_summary, confirmatory_pass) =
                validate_nested_primary_evidence(
                    config, cell, &result, &payload,
                )?;
            append_primary_summary(
                &mut summary,
                cell,
                &result,
                &primary_summary,
                field(row, "evidence_class")?,
                confirmatory_pass,
            )?;
            if cell.kind == "size" {
                append_size_host_overhead_blocks(
                    &mut host, config, cell, &result,
                )?;
            }
        }
        summary.finish_sync()?;
        host.finish_sync()?;
        if fs::read(&summary_replay).map_err(|e| e.to_string())?
            != fs::read(config.out.join("validate_v25_guest_sweeps.csv"))
                .map_err(|e| e.to_string())?
            || fs::read(&host_replay).map_err(|e| e.to_string())?
                != fs::read(
                    config.out.join(
                        "validate_v25_guest_size_host_overhead_blocks.csv",
                    ),
                )
                .map_err(|e| e.to_string())?
        {
            return Err(
                "combined sweep evidence differs under disk replay".into()
            );
        }
        let before = snapshot_sweep_proposition_artifacts(config)?;
        let (size_proposition, geometry_proposition) =
            evaluate_auxiliary_propositions(
                config,
                &config.out.join("validate_v25_guest_sweep_runs.csv"),
                &config.out.join("validate_v25_guest_sweeps.csv"),
            )?;
        let after = snapshot_sweep_proposition_artifacts(config)?;
        validate_sweep_proposition_snapshot_stable(&before, &after)?;
        Ok((
            size_failures + size_proposition,
            geometry_failures + geometry_proposition,
        ))
    })();
    discard_file(&summary_replay);
    discard_file(&host_replay);
    replay_result
}

fn validate_successful_sweep_run_row(
    config: &Config,
    cell: &SweepCell,
    row: &BTreeMap<String, String>,
) -> AppResult<(PathBuf, PathBuf)> {
    let declared =
        cell.chunk_bytes.checked_mul(cell.capacity).ok_or_else(|| {
            format!("transport bytes overflow for {}", cell.label)
        })?;
    let expected_class = if declared <= config.geometry_max_transport_bytes {
        "fair_assigned_auxiliary"
    } else if config.geometry_diagnostic_outside_envelope {
        "diagnostic_outside_fair_envelope"
    } else {
        return Err(format!(
            "successful sweep row {} is outside the predeclared fair envelope",
            cell.label
        ));
    };
    let safe = safe_label(&cell.label);
    let result = config.out.join(format!("{}-{safe}", cell.kind));
    let payload = config.out.join(format!("{}-{safe}.payload.bin", cell.kind));
    let stdout = config
        .out
        .join("logs")
        .join(format!("{}-{safe}.stdout", cell.kind));
    let stderr = config
        .out
        .join("logs")
        .join(format!("{}-{safe}.stderr", cell.kind));
    let payload_hash = sha256_file(&payload)?;
    for (key, value) in [
        ("sweep", cell.kind.to_string()),
        ("label", cell.label.clone()),
        ("stream_bytes", cell.stream_bytes.to_string()),
        ("region_bytes", config.region_bytes.to_string()),
        ("chunk_bytes", cell.chunk_bytes.to_string()),
        ("capacity", cell.capacity.to_string()),
        ("declared_transport_bytes", declared.to_string()),
        (
            "fair_envelope_bytes",
            config.geometry_max_transport_bytes.to_string(),
        ),
        ("evidence_class", expected_class.into()),
        ("status", "ok".into()),
        ("failure_reason", String::new()),
        ("rc", "0".into()),
        ("timed_out", "0".into()),
        ("descendants_cleaned", "0".into()),
        ("payload_sha256", payload_hash),
        ("result_directory", path_arg(&result)?),
        ("stdout", path_arg(&stdout)?),
        ("stderr", path_arg(&stderr)?),
    ] {
        if field(row, key)? != value {
            return Err(format!(
                "sweep replay differs at {key}: observed={:?} expected={value:?}",
                field(row, key)?
            ));
        }
    }
    let wall = parse_field_f64(row, "wall_seconds")?;
    if !wall.is_finite()
        || wall <= 0.0
        || field(row, "wall_seconds")? != format!("{wall:.9}")
    {
        return Err(format!(
            "sweep {} has a noncanonical/nonpositive wall time",
            cell.label
        ));
    }
    canonical_regular_file(&payload, &config.out)?;
    canonical_regular_file(&stdout, &config.out)?;
    canonical_regular_file(&stderr, &config.out)?;
    Ok((result, payload))
}

fn replay_auxiliary_semantics_from_disk(
    config: &Config,
) -> AppResult<AuxiliarySemanticReplay> {
    let requested: BTreeSet<Phase> = config.phases.iter().copied().collect();
    let mut failures = BTreeMap::new();
    let mut profile_proposition_pass = false;
    if requested.contains(&Phase::Profile) {
        let (profile_failures, proposition_pass) =
            replay_profile_semantics(config)?;
        failures.insert(Phase::Profile, profile_failures);
        profile_proposition_pass = proposition_pass;
    }
    if requested.contains(&Phase::Futex) {
        failures.insert(Phase::Futex, replay_futex_semantics(config)?);
    }
    if requested.contains(&Phase::Size) || requested.contains(&Phase::Geometry)
    {
        let (size, geometry) = replay_sweep_semantics(config)?;
        if requested.contains(&Phase::Size) {
            failures.insert(Phase::Size, size);
        }
        if requested.contains(&Phase::Geometry) {
            failures.insert(Phase::Geometry, geometry);
        }
    }
    Ok(AuxiliarySemanticReplay {
        failures,
        profile_proposition_pass,
    })
}

fn campaign_main(
    options: CampaignOptions,
    settings: Settings,
) -> AppResult<()> {
    install_signal_handlers();
    enable_child_subreaper()?;
    let mut config = parse_cli(options, settings)?;
    let _lock = prepare_output(&config.out)?;
    config.out = config.out.canonicalize().map_err(|e| {
        format!("canonicalize output {}: {e}", config.out.display())
    })?;
    validate_output_source_containment(&config)?;
    let logs = config.out.join("logs");
    fs::create_dir_all(&logs).map_err(|e| format!("create logs: {e}"))?;
    let mutation_fallback_validated = if config.dry_run {
        false
    } else {
        validate_metadata_fallback_detector(&config.out)?;
        true
    };
    let (self_source, self_source_hash, self_source_bytes) =
        read_self_source(&config)?;
    let source_before = source_manifest(&config.repo, &config.source_scopes)?;
    audit_owned_source_manifest(&config.repo, &source_before)?;
    let watch_plan = source_watch_plan(&config.repo, &source_before)?;
    let source_watch_directories = watch_plan.directories.len();
    let source_watch_system_max = watch_plan.system_max_watches;
    let source_watch_budget = watch_plan.watch_budget;
    drop(watch_plan);
    let snapshot = config
        .out
        .join("validate_v25_guest_auxiliary.sources.snapshot");
    let snapshot_before =
        create_source_snapshot(&config.repo, &snapshot, &source_before)?;
    if source_before != snapshot_before {
        return Err("live source and read-only source snapshot differ".into());
    }
    let metadata_path = config
        .out
        .join("validate_v25_guest_auxiliary.cargo-metadata.json");
    fs::write(&metadata_path, &config.cargo_metadata)
        .map_err(|e| format!("write locked Cargo metadata: {e}"))?;
    let freeze_evidence = freeze_artifacts(&mut config, &source_before)?;
    let adopted_residue_start = adopted_descendant_processes()?.len();
    let config_path =
        config.out.join("validate_v25_guest_auxiliary.config.csv");
    let provenance = config
        .out
        .join("validate_v25_guest_auxiliary.provenance.txt");
    write_config(&config, &config_path)?;
    write_provenance_start(&config, &provenance)?;
    append_provenance(
        &provenance,
        &[
            ("driver_source", path_arg(&self_source)?),
            ("driver_source_embedded_sha256", self_source_hash.clone()),
            ("driver_source_disk_sha256", self_source_hash.clone()),
            ("driver_source_bytes", self_source_bytes.to_string()),
            ("driver_source_byte_exact", "1".into()),
            ("source_snapshot", path_arg(&snapshot)?),
            (
                "cargo_metadata_sha256",
                config.cargo_metadata_sha256.clone(),
            ),
            ("toolchain_sysroot", path_arg(&config.toolchain.sysroot)?),
            ("toolchain_cargo", path_arg(&config.toolchain.cargo)?),
            (
                "toolchain_cargo_sha256",
                config.toolchain.cargo_sha256.clone(),
            ),
            (
                "toolchain_cargo_release",
                config.toolchain.cargo_release.clone(),
            ),
            (
                "toolchain_cargo_commit",
                config.toolchain.cargo_commit.clone(),
            ),
            ("toolchain_rustc", path_arg(&config.toolchain.rustc)?),
            (
                "toolchain_rustc_sha256",
                config.toolchain.rustc_sha256.clone(),
            ),
            (
                "toolchain_rustc_release",
                config.toolchain.rustc_release.clone(),
            ),
            (
                "toolchain_rustc_commit",
                config.toolchain.rustc_commit.clone(),
            ),
            (
                "pinned_time_tool_source",
                path_arg(&config.time_tool_identity.path)?,
            ),
            (
                "pinned_time_tool_sha256",
                config.time_tool_identity.sha256.clone(),
            ),
            (
                "pinned_time_tool_version",
                config.time_tool_identity.version.clone(),
            ),
            (
                "pinned_strace_tool_source",
                path_arg(&config.strace_tool_identity.path)?,
            ),
            (
                "pinned_strace_tool_sha256",
                config.strace_tool_identity.sha256.clone(),
            ),
            (
                "pinned_strace_tool_version",
                config.strace_tool_identity.version.clone(),
            ),
            (
                "pinned_systemd_run_tool_source",
                path_arg(&config.systemd_run_tool_identity.path)?,
            ),
            (
                "pinned_systemd_run_tool_sha256",
                config.systemd_run_tool_identity.sha256.clone(),
            ),
            (
                "pinned_systemd_run_tool_version",
                config.systemd_run_tool_identity.version.clone(),
            ),
            (
                "closure_package_count",
                config.closure_packages.len().to_string(),
            ),
            ("owned_source_manifest_audit", "1".into()),
            (
                "source_watch_recursive_directories",
                source_watch_directories.to_string(),
            ),
            (
                "source_watch_system_max",
                source_watch_system_max.to_string(),
            ),
            ("source_watch_budget", source_watch_budget.to_string()),
            (
                "build_bracket_stable",
                u8::from(freeze_evidence.build_bracket_stable).to_string(),
            ),
            (
                "aot_inputs_stable",
                u8::from(freeze_evidence.aot_inputs_stable).to_string(),
            ),
            (
                "fresh_aot_compile_complete",
                u8::from(freeze_evidence.fresh_aot_compile_complete).to_string(),
            ),
            (
                "fresh_aot_compile_wall_seconds",
                format!(
                    "{:.9}",
                    freeze_evidence.fresh_aot_compile_wall_seconds
                ),
            ),
            (
                "source_mutation_detector_active",
                u8::from(freeze_evidence.mutation_detector_active).to_string(),
            ),
            (
                "source_mutation_fallback_used",
                u8::from(freeze_evidence.mutation_fallback_used).to_string(),
            ),
            (
                "source_mutation_fallback_validated",
                u8::from(mutation_fallback_validated).to_string(),
            ),
            (
                "ambient_codegen_override_count",
                freeze_evidence.build_override_environment_count.to_string(),
            ),
            (
                "fresh_build_override_environment_cleared",
                u8::from(freeze_evidence.fresh_build_override_environment_cleared)
                    .to_string(),
            ),
            (
                "fresh_build_cargo_binding",
                "source_frozen_pinned_fd".into(),
            ),
            (
                "fresh_build_rustc_binding",
                "source_frozen_internal_pinned_fd_after_inherited_override_clear"
                    .into(),
            ),
            ("tool_identity_pinned_fd", "1".into()),
            (
                "external_cargo_config_absent",
                u8::from(freeze_evidence.external_cargo_config_absent)
                    .to_string(),
            ),
            (
                "adopted_descendant_residue_start",
                adopted_residue_start.to_string(),
            ),
        ],
    )?;
    let transport_capacity_start = transport_capacity_state(&config)?;
    let mut transport_capacity_csv = CsvWriter::create(
        &config.out.join("validate_v25_guest_transport_capacity.csv"),
        &[
            "stage",
            "required_bytes",
            "pipe_max_size",
            "tcp_rmem_max",
            "tcp_wmem_max",
            "pipe_sufficient",
            "tcp_rmem_sufficient",
            "tcp_wmem_sufficient",
            "all_sufficient",
        ],
    )?;
    record_transport_capacity(
        &mut transport_capacity_csv,
        "start",
        transport_capacity_start,
    )?;
    write_manifest(
        &config.out.join("validate_v25_guest_auxiliary.sources.csv"),
        &source_before,
    )?;
    write_manifest(
        &config
            .out
            .join("validate_v25_guest_auxiliary.sources.snapshot.csv"),
        &snapshot_before,
    )?;
    let artifacts_before = artifact_manifest(&config)?;
    write_manifest(
        &config
            .out
            .join("validate_v25_guest_auxiliary.artifacts.csv"),
        &artifacts_before,
    )?;

    let requested: BTreeSet<Phase> = config.phases.iter().copied().collect();
    let mut failures = BTreeMap::new();
    let mut profile_proposition_pass = false;
    if requested.contains(&Phase::Profile) {
        let (profile_failures, proposition_pass) = run_profile(&config, &logs)?;
        profile_proposition_pass = proposition_pass;
        failures.insert(Phase::Profile, profile_failures);
    }
    if requested.contains(&Phase::Futex) {
        failures.insert(Phase::Futex, run_futex(&config, &logs)?);
    }
    if requested.contains(&Phase::Size) || requested.contains(&Phase::Geometry)
    {
        let (size, geometry) = run_sweeps(&config, &logs)?;
        let sweep_rows = read_csv_maps(
            &config.out.join("validate_v25_guest_sweep_runs.csv"),
        )?;
        let fair_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("evidence_class")
                    .is_some_and(|v| v == "fair_assigned_auxiliary")
            })
            .count();
        let excluded_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("status")
                    .is_some_and(|v| v == "excluded_predeclared")
            })
            .count();
        let diagnostic_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("evidence_class")
                    .is_some_and(|v| v == "diagnostic_outside_fair_envelope")
            })
            .count();
        append_provenance(
            &provenance,
            &[
                (
                    "geometry_fair_envelope_bytes",
                    config.geometry_max_transport_bytes.to_string(),
                ),
                ("fair_sweep_cells", fair_cells.to_string()),
                ("predeclared_excluded_cells", excluded_cells.to_string()),
                (
                    "diagnostic_outside_envelope_cells",
                    diagnostic_cells.to_string(),
                ),
            ],
        )?;
        if requested.contains(&Phase::Size) {
            failures.insert(Phase::Size, size);
        }
        if requested.contains(&Phase::Geometry) {
            failures.insert(Phase::Geometry, geometry);
        }
    }

    let output_semantic_self_read = if config.dry_run {
        false
    } else {
        let replay = replay_auxiliary_semantics_from_disk(&config)?;
        if replay.failures != failures
            || replay.profile_proposition_pass != profile_proposition_pass
        {
            return Err(format!(
                "auxiliary disk semantic replay differs from in-memory outcomes: replay={:?}/{} memory={failures:?}/{}",
                replay.failures,
                usize::from(replay.profile_proposition_pass),
                usize::from(profile_proposition_pass),
            ));
        }
        true
    };

    let source_after = source_manifest(&config.repo, &config.source_scopes)?;
    write_manifest(
        &config
            .out
            .join("validate_v25_guest_auxiliary.sources.finished.csv"),
        &source_after,
    )?;
    let artifacts_after = artifact_manifest(&config)?;
    let cargo_metadata_finished = locked_cargo_metadata(
        &config.repo,
        &config.toolchain,
        &config.settings,
    )?;
    let cargo_metadata_stable =
        cargo_metadata_finished == config.cargo_metadata;
    let toolchain_finished =
        ToolchainIdentity::capture(&config.repo, &config.settings)?;
    let toolchain_stable = toolchain_finished == config.toolchain;
    config.toolchain.validate()?;
    config.time_tool_identity.validate()?;
    config.strace_tool_identity.validate()?;
    config.systemd_run_tool_identity.validate()?;
    let time_tool_finished = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.time_tool_identity.path,
        &["--version"],
        "gnu-time-finished",
    )?;
    let strace_tool_finished = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.strace_tool_identity.path,
        &["--version"],
        "strace-finished",
    )?;
    let systemd_run_tool_finished = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.systemd_run_tool_identity.path,
        &["--version"],
        "systemd-run-finished",
    )?;
    let evidence_tools_stable = time_tool_finished == config.time_tool_identity
        && strace_tool_finished == config.strace_tool_identity
        && systemd_run_tool_finished == config.systemd_run_tool_identity
        && sha256_file(&config.time_tool)? == config.time_tool_identity.sha256
        && sha256_file(&config.strace_tool)?
            == config.strace_tool_identity.sha256
        && sha256_file(&config.systemd_run_tool)?
            == config.systemd_run_tool_identity.sha256;
    fs::write(
        config
            .out
            .join("validate_v25_guest_auxiliary.cargo-metadata.finished.json"),
        &cargo_metadata_finished,
    )
    .map_err(|e| format!("write finished Cargo metadata: {e}"))?;
    let source_stable = source_before == source_after;
    let snapshot_after = snapshot_manifest(&snapshot, source_before.keys())?;
    let snapshot_stable = snapshot_before == snapshot_after;
    let self_source_finished = sha256_file(&self_source)?;
    let self_source_stable = self_source_finished == self_source_hash
        && snapshot_after
            .get("examples/cxl-experiments/runner/src/bin/epipe_auxiliary_campaign.rs")
            == Some(&self_source_hash);
    let artifacts_stable = artifacts_before == artifacts_after;
    let (final_contract_path, final_contract_embedded_sha256) =
        final_contract_evidence(&config)?;
    let final_contract_finished_sha256 = sha256_file(&final_contract_path)?;
    let final_contract_stable =
        final_contract_finished_sha256 == final_contract_embedded_sha256;
    let transport_capacity_finished = transport_capacity_state(&config)?;
    record_transport_capacity(
        &mut transport_capacity_csv,
        "finished",
        transport_capacity_finished,
    )?;
    drop(transport_capacity_csv);
    let transport_capacity_stable =
        transport_capacity_start == transport_capacity_finished;
    let transport_capacity_sufficient = transport_capacity_start.sufficient
        && transport_capacity_finished.sufficient;
    let adopted_cleanup_finished =
        cleanup_adopted_descendants(PROCESS_TERM_GRACE, PROCESS_KILL_GRACE)?;
    if adopted_cleanup_finished != 0 {
        ADOPTED_DESCENDANT_CLEANUP_DETECTED.store(true, Ordering::SeqCst);
    }
    let adopted_residue_finished = adopted_descendant_processes()?.len();
    let adopted_residue_zero = adopted_residue_start == 0
        && adopted_cleanup_finished == 0
        && adopted_residue_finished == 0
        && !ADOPTED_DESCENDANT_CLEANUP_DETECTED.load(Ordering::SeqCst);
    let external_cargo_config_absent_finished =
        external_cargo_config_absent(&config.repo, &config.settings)?;
    let final_contract_configuration_match =
        final_contract_configuration_match(&config)?;
    let phase_failures: usize = failures.values().sum();
    let integrity_failures = usize::from(
        !source_stable
            || !snapshot_stable
            || !self_source_stable
            || !cargo_metadata_stable
            || !toolchain_stable
            || !evidence_tools_stable
            || !artifacts_stable
            || !final_contract_stable
            || !transport_capacity_stable
            || !transport_capacity_sufficient
            || !adopted_residue_zero
            || SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst)
            || (!config.dry_run
                && (!freeze_evidence.build_bracket_stable
                    || !freeze_evidence.aot_inputs_stable
                    || !freeze_evidence.fresh_aot_compile_complete
                    || !freeze_evidence.mutation_detector_active
                    || !freeze_evidence
                        .fresh_build_override_environment_cleared
                    || !freeze_evidence.external_cargo_config_absent
                    || !external_cargo_config_absent_finished
                    || (freeze_evidence.mutation_fallback_used
                        && !mutation_fallback_validated))),
    );
    let requested_phase_results_complete = failures.len() == requested.len()
        && requested.iter().all(|phase| failures.contains_key(phase));
    let run_complete = !config.dry_run
        && requested_phase_results_complete
        && phase_failures + integrity_failures == 0;
    let final_phase_scope = has_complete_final_phase_set(&config.phases);
    let final_contract_scope =
        final_phase_scope && final_contract_configuration_match;
    let eligibility_candidate =
        final_contract_scope && profile_proposition_pass && run_complete;
    let diagnostic_complete = !final_contract_scope && run_complete;
    append_provenance(
        &provenance,
        &[
            ("finished_unix_ns", utc_unix_ns().to_string()),
            ("source_stable", u8::from(source_stable).to_string()),
            (
                "source_snapshot_stable",
                u8::from(snapshot_stable).to_string(),
            ),
            (
                "driver_source_finished_sha256",
                self_source_finished.clone(),
            ),
            (
                "driver_source_stable",
                u8::from(self_source_stable).to_string(),
            ),
            (
                "cargo_metadata_finished_sha256",
                sha256_hex(&cargo_metadata_finished),
            ),
            (
                "cargo_metadata_stable",
                u8::from(cargo_metadata_stable).to_string(),
            ),
            ("toolchain_stable", u8::from(toolchain_stable).to_string()),
            (
                "toolchain_cargo_finished_sha256",
                toolchain_finished.cargo_sha256.clone(),
            ),
            (
                "toolchain_cargo_finished_commit",
                toolchain_finished.cargo_commit.clone(),
            ),
            (
                "toolchain_rustc_finished_sha256",
                toolchain_finished.rustc_sha256.clone(),
            ),
            (
                "toolchain_rustc_finished_commit",
                toolchain_finished.rustc_commit.clone(),
            ),
            (
                "evidence_tools_stable",
                u8::from(evidence_tools_stable).to_string(),
            ),
            (
                "time_tool_finished_sha256",
                time_tool_finished.sha256.clone(),
            ),
            (
                "time_tool_finished_version",
                time_tool_finished.version.clone(),
            ),
            (
                "strace_tool_finished_sha256",
                strace_tool_finished.sha256.clone(),
            ),
            (
                "strace_tool_finished_version",
                strace_tool_finished.version.clone(),
            ),
            (
                "systemd_run_tool_finished_sha256",
                systemd_run_tool_finished.sha256.clone(),
            ),
            (
                "systemd_run_tool_finished_version",
                systemd_run_tool_finished.version.clone(),
            ),
            ("artifacts_stable", u8::from(artifacts_stable).to_string()),
            (
                "final_contract_finished_sha256",
                final_contract_finished_sha256.clone(),
            ),
            (
                "final_contract_stable",
                u8::from(final_contract_stable).to_string(),
            ),
            (
                "transport_capacity_required_bytes",
                transport_capacity_finished.required_bytes.to_string(),
            ),
            (
                "transport_capacity_stable",
                u8::from(transport_capacity_stable).to_string(),
            ),
            (
                "transport_capacity_sufficient",
                u8::from(transport_capacity_sufficient).to_string(),
            ),
            (
                "final_contract_configuration_match_finished",
                u8::from(final_contract_configuration_match).to_string(),
            ),
            (
                "external_cargo_config_absent_finished",
                u8::from(external_cargo_config_absent_finished).to_string(),
            ),
            (
                "supervisor_cleanup_failed",
                u8::from(SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst))
                    .to_string(),
            ),
            (
                "adopted_descendant_cleanup_detected",
                u8::from(
                    ADOPTED_DESCENDANT_CLEANUP_DETECTED.load(Ordering::SeqCst),
                )
                .to_string(),
            ),
            (
                "adopted_descendant_cleanup_finished",
                adopted_cleanup_finished.to_string(),
            ),
            (
                "adopted_descendant_residue_finished",
                adopted_residue_finished.to_string(),
            ),
            (
                "adopted_descendant_residue_zero",
                u8::from(adopted_residue_zero).to_string(),
            ),
            ("phase_failures", phase_failures.to_string()),
            ("integrity_failures", integrity_failures.to_string()),
            (
                "requested_phase_results_complete",
                u8::from(requested_phase_results_complete).to_string(),
            ),
            ("final_phase_scope", u8::from(final_phase_scope).to_string()),
            (
                "final_contract_scope",
                u8::from(final_contract_scope).to_string(),
            ),
            (
                "profile_proposition_pass",
                u8::from(profile_proposition_pass).to_string(),
            ),
            (
                "output_semantic_self_read",
                u8::from(output_semantic_self_read).to_string(),
            ),
            (
                "semantic_replay",
                if output_semantic_self_read {
                    "canonical-raw-to-auxiliary-propositions"
                } else {
                    "not-executed-dry-run"
                }
                .into(),
            ),
            (
                "diagnostic_complete",
                u8::from(diagnostic_complete).to_string(),
            ),
            (
                "eligibility_candidate",
                u8::from(eligibility_candidate).to_string(),
            ),
            (
                "evidence_candidate_complete",
                u8::from(eligibility_candidate).to_string(),
            ),
            ("final_evidence_eligible", "0".into()),
            ("evidence_complete", "0".into()),
        ],
    )?;
    for phase in &config.phases {
        append_provenance(
            &provenance,
            &[(
                &format!("{}_failures", phase.as_str()),
                failures.get(phase).copied().unwrap_or(0).to_string(),
            )],
        )?;
    }
    let (final_provenance, validated_provenance_sha256) =
        read_provenance_with_sha256(&provenance)?;
    let (semantic_contract_path, semantic_contract_sha256) =
        final_contract_evidence(&config)?;
    let observed_contract = observed_final_contract(&config)?;
    let contract_configuration_match_start = final_contract_configuration_match;
    expect_provenance_entries(
        &final_provenance,
        &[
            ("experiment", "V25 Rust auxiliary diagnostics".into()),
            ("schema_version", "1".into()),
            (
                "overall_evidence_class",
                overall_evidence_class(
                    config.dry_run,
                    &config.phases,
                    contract_configuration_match_start,
                )
                .into(),
            ),
            ("final_contract", path_arg(&semantic_contract_path)?),
            ("final_contract_sha256", semantic_contract_sha256.clone()),
            (
                "final_contract_configuration_match",
                u8::from(contract_configuration_match_start).to_string(),
            ),
            (
                "final_contract_differences",
                final_contract_differences(&config)?,
            ),
            (
                "config",
                path_arg(
                    &config.out.join("validate_v25_guest_auxiliary.config.csv"),
                )?,
            ),
            (
                "eligibility_authority",
                "root-eligible-sentinel-plus-exact-evidence-manifest-replay"
                    .into(),
            ),
            (
                "eligibility_sentinel_schema",
                AUXILIARY_ELIGIBILITY_HEADER.into(),
            ),
            (
                "evidence_manifest_scope",
                "exact-regular-file-tree-excluding-root-manifest-and-sentinel"
                    .into(),
            ),
            (
                "evidence_manifest_replay",
                "required-path-set-and-sha256".into(),
            ),
            (
                "eligibility_sentinel_order",
                "manifest-seal-replay-then-atomic-sentinel".into(),
            ),
            (
                "auxiliary_provenance_semantic_replay",
                "all-eligibility-critical-fields".into(),
            ),
            (
                "auxiliary_profile_semantic_replay",
                "exact-schedule-pinned-input-time-terminal-scope-memory-and-landlock-controls"
                    .into(),
            ),
            (
                "auxiliary_futex_semantic_replay",
                "exact-lifecycle-trace-terminal-and-seeded-input".into(),
            ),
            (
                "auxiliary_sweep_semantic_replay",
                "exact-full-run-header-and-nested-evidence".into(),
            ),
            (
                "profile_landlock_abi",
                config.profile_landlock_abi.to_string(),
            ),
            ("profile_landlock_min_abi", LANDLOCK_MIN_ABI.to_string()),
            ("profile_landlock_rule_schema", LANDLOCK_RULE_SCHEMA.into()),
            (
                "profile_landlock_rule_schema_sha256",
                sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes()),
            ),
            ("child_subreaper", "1".into()),
            (
                "futex_syscall_set",
                "futex,futex_waitv;linux-x86_64-native-time64".into(),
            ),
        ],
    )?;
    expect_size_contract_provenance(&config, &final_provenance)?;
    for key in PRIMARY_CONTRACT_PROVENANCE_KEYS {
        expect_provenance(
            &final_provenance,
            key,
            observed_contract.get(*key).ok_or_else(|| {
                format!("observed final contract lacks {key}")
            })?,
        )?;
    }
    expect_provenance_entries(
        &final_provenance,
        &[
            ("driver_source", path_arg(&self_source)?),
            ("driver_source_embedded_sha256", self_source_hash.clone()),
            ("driver_source_disk_sha256", self_source_hash.clone()),
            ("driver_source_bytes", self_source_bytes.to_string()),
            ("driver_source_byte_exact", "1".into()),
            ("source_snapshot", path_arg(&snapshot)?),
            (
                "cargo_metadata_sha256",
                config.cargo_metadata_sha256.clone(),
            ),
            ("toolchain_sysroot", path_arg(&config.toolchain.sysroot)?),
            ("toolchain_cargo", path_arg(&config.toolchain.cargo)?),
            (
                "toolchain_cargo_sha256",
                config.toolchain.cargo_sha256.clone(),
            ),
            (
                "toolchain_cargo_release",
                config.toolchain.cargo_release.clone(),
            ),
            (
                "toolchain_cargo_commit",
                config.toolchain.cargo_commit.clone(),
            ),
            ("toolchain_rustc", path_arg(&config.toolchain.rustc)?),
            (
                "toolchain_rustc_sha256",
                config.toolchain.rustc_sha256.clone(),
            ),
            (
                "toolchain_rustc_release",
                config.toolchain.rustc_release.clone(),
            ),
            (
                "toolchain_rustc_commit",
                config.toolchain.rustc_commit.clone(),
            ),
            (
                "pinned_time_tool_source",
                path_arg(&config.time_tool_identity.path)?,
            ),
            (
                "pinned_time_tool_sha256",
                config.time_tool_identity.sha256.clone(),
            ),
            (
                "pinned_time_tool_version",
                config.time_tool_identity.version.clone(),
            ),
            (
                "pinned_strace_tool_source",
                path_arg(&config.strace_tool_identity.path)?,
            ),
            (
                "pinned_strace_tool_sha256",
                config.strace_tool_identity.sha256.clone(),
            ),
            (
                "pinned_strace_tool_version",
                config.strace_tool_identity.version.clone(),
            ),
            (
                "pinned_systemd_run_tool_source",
                path_arg(&config.systemd_run_tool_identity.path)?,
            ),
            (
                "pinned_systemd_run_tool_sha256",
                config.systemd_run_tool_identity.sha256.clone(),
            ),
            (
                "pinned_systemd_run_tool_version",
                config.systemd_run_tool_identity.version.clone(),
            ),
            (
                "closure_package_count",
                config.closure_packages.len().to_string(),
            ),
            ("owned_source_manifest_audit", "1".into()),
            (
                "source_watch_recursive_directories",
                source_watch_directories.to_string(),
            ),
            (
                "source_watch_system_max",
                source_watch_system_max.to_string(),
            ),
            ("source_watch_budget", source_watch_budget.to_string()),
            (
                "build_bracket_stable",
                u8::from(freeze_evidence.build_bracket_stable).to_string(),
            ),
            (
                "aot_inputs_stable",
                u8::from(freeze_evidence.aot_inputs_stable).to_string(),
            ),
            (
                "fresh_aot_compile_complete",
                u8::from(freeze_evidence.fresh_aot_compile_complete)
                    .to_string(),
            ),
            (
                "fresh_aot_compile_wall_seconds",
                format!(
                    "{:.9}",
                    freeze_evidence.fresh_aot_compile_wall_seconds
                ),
            ),
            (
                "source_mutation_detector_active",
                u8::from(freeze_evidence.mutation_detector_active).to_string(),
            ),
            (
                "source_mutation_fallback_used",
                u8::from(freeze_evidence.mutation_fallback_used).to_string(),
            ),
            (
                "source_mutation_fallback_validated",
                u8::from(mutation_fallback_validated).to_string(),
            ),
            (
                "ambient_codegen_override_count",
                freeze_evidence.build_override_environment_count.to_string(),
            ),
            (
                "fresh_build_override_environment_cleared",
                u8::from(
                    freeze_evidence.fresh_build_override_environment_cleared,
                )
                .to_string(),
            ),
            (
                "external_cargo_config_absent",
                u8::from(freeze_evidence.external_cargo_config_absent)
                    .to_string(),
            ),
            (
                "adopted_descendant_residue_start",
                adopted_residue_start.to_string(),
            ),
        ],
    )?;
    expect_provenance_entries(
        &final_provenance,
        &[
            ("source_stable", u8::from(source_stable).to_string()),
            (
                "source_snapshot_stable",
                u8::from(snapshot_stable).to_string(),
            ),
            (
                "driver_source_finished_sha256",
                self_source_finished.clone(),
            ),
            (
                "driver_source_stable",
                u8::from(self_source_stable).to_string(),
            ),
            (
                "cargo_metadata_finished_sha256",
                sha256_hex(&cargo_metadata_finished),
            ),
            (
                "cargo_metadata_stable",
                u8::from(cargo_metadata_stable).to_string(),
            ),
            ("toolchain_stable", u8::from(toolchain_stable).to_string()),
            (
                "toolchain_cargo_finished_sha256",
                toolchain_finished.cargo_sha256.clone(),
            ),
            (
                "toolchain_cargo_finished_commit",
                toolchain_finished.cargo_commit.clone(),
            ),
            (
                "toolchain_rustc_finished_sha256",
                toolchain_finished.rustc_sha256.clone(),
            ),
            (
                "toolchain_rustc_finished_commit",
                toolchain_finished.rustc_commit.clone(),
            ),
            (
                "evidence_tools_stable",
                u8::from(evidence_tools_stable).to_string(),
            ),
            (
                "time_tool_finished_sha256",
                time_tool_finished.sha256.clone(),
            ),
            (
                "time_tool_finished_version",
                time_tool_finished.version.clone(),
            ),
            (
                "strace_tool_finished_sha256",
                strace_tool_finished.sha256.clone(),
            ),
            (
                "strace_tool_finished_version",
                strace_tool_finished.version.clone(),
            ),
            (
                "systemd_run_tool_finished_sha256",
                systemd_run_tool_finished.sha256.clone(),
            ),
            (
                "systemd_run_tool_finished_version",
                systemd_run_tool_finished.version.clone(),
            ),
            ("artifacts_stable", u8::from(artifacts_stable).to_string()),
            (
                "final_contract_finished_sha256",
                final_contract_finished_sha256.clone(),
            ),
            (
                "final_contract_stable",
                u8::from(final_contract_stable).to_string(),
            ),
            (
                "transport_capacity_required_bytes",
                transport_capacity_finished.required_bytes.to_string(),
            ),
            (
                "transport_capacity_stable",
                u8::from(transport_capacity_stable).to_string(),
            ),
            (
                "transport_capacity_sufficient",
                u8::from(transport_capacity_sufficient).to_string(),
            ),
            (
                "final_contract_configuration_match_finished",
                u8::from(final_contract_configuration_match).to_string(),
            ),
            (
                "external_cargo_config_absent_finished",
                u8::from(external_cargo_config_absent_finished).to_string(),
            ),
            (
                "supervisor_cleanup_failed",
                u8::from(SUPERVISOR_CLEANUP_FAILED.load(Ordering::SeqCst))
                    .to_string(),
            ),
            (
                "adopted_descendant_cleanup_detected",
                u8::from(
                    ADOPTED_DESCENDANT_CLEANUP_DETECTED.load(Ordering::SeqCst),
                )
                .to_string(),
            ),
            (
                "adopted_descendant_cleanup_finished",
                adopted_cleanup_finished.to_string(),
            ),
            (
                "adopted_descendant_residue_finished",
                adopted_residue_finished.to_string(),
            ),
            (
                "adopted_descendant_residue_zero",
                u8::from(adopted_residue_zero).to_string(),
            ),
            ("phase_failures", phase_failures.to_string()),
            ("integrity_failures", integrity_failures.to_string()),
            (
                "requested_phase_results_complete",
                u8::from(requested_phase_results_complete).to_string(),
            ),
            ("final_phase_scope", u8::from(final_phase_scope).to_string()),
            (
                "final_contract_scope",
                u8::from(final_contract_scope).to_string(),
            ),
            (
                "profile_proposition_pass",
                u8::from(profile_proposition_pass).to_string(),
            ),
            (
                "output_semantic_self_read",
                u8::from(output_semantic_self_read).to_string(),
            ),
            (
                "semantic_replay",
                if output_semantic_self_read {
                    "canonical-raw-to-auxiliary-propositions"
                } else {
                    "not-executed-dry-run"
                }
                .into(),
            ),
            (
                "diagnostic_complete",
                u8::from(diagnostic_complete).to_string(),
            ),
            (
                "eligibility_candidate",
                u8::from(eligibility_candidate).to_string(),
            ),
            (
                "evidence_candidate_complete",
                u8::from(eligibility_candidate).to_string(),
            ),
            ("final_evidence_eligible", "0".into()),
            ("evidence_complete", "0".into()),
        ],
    )?;
    let invoked_unix_ns = canonical_decimal_u64(
        "provenance invoked_unix_ns",
        final_provenance
            .get("invoked_unix_ns")
            .map(String::as_str)
            .ok_or("provenance lacks invoked_unix_ns")?,
    )?;
    let finished_unix_ns = canonical_decimal_u64(
        "provenance finished_unix_ns",
        final_provenance
            .get("finished_unix_ns")
            .map(String::as_str)
            .ok_or("provenance lacks finished_unix_ns")?,
    )?;
    if invoked_unix_ns == 0 || finished_unix_ns < invoked_unix_ns {
        return Err(
            "provenance start/finish timestamps are inconsistent".into()
        );
    }
    if requested.contains(&Phase::Size) || requested.contains(&Phase::Geometry)
    {
        let sweep_rows = read_csv_maps_exact(
            &config.out.join("validate_v25_guest_sweep_runs.csv"),
            &SWEEP_RUN_HEADER,
        )?;
        let fair_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("evidence_class")
                    .is_some_and(|value| value == "fair_assigned_auxiliary")
            })
            .count();
        let excluded_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("status")
                    .is_some_and(|value| value == "excluded_predeclared")
            })
            .count();
        let diagnostic_cells = sweep_rows
            .iter()
            .filter(|row| {
                row.get("evidence_class").is_some_and(|value| {
                    value == "diagnostic_outside_fair_envelope"
                })
            })
            .count();
        expect_provenance_entries(
            &final_provenance,
            &[
                (
                    "geometry_fair_envelope_bytes",
                    config.geometry_max_transport_bytes.to_string(),
                ),
                ("fair_sweep_cells", fair_cells.to_string()),
                ("predeclared_excluded_cells", excluded_cells.to_string()),
                (
                    "diagnostic_outside_envelope_cells",
                    diagnostic_cells.to_string(),
                ),
            ],
        )?;
    }
    for (key, expected) in [
        ("phase_failures", phase_failures.to_string()),
        ("integrity_failures", integrity_failures.to_string()),
        (
            "requested_phase_results_complete",
            u8::from(requested_phase_results_complete).to_string(),
        ),
        ("final_phase_scope", u8::from(final_phase_scope).to_string()),
        (
            "final_contract_scope",
            u8::from(final_contract_scope).to_string(),
        ),
        (
            "profile_proposition_pass",
            u8::from(profile_proposition_pass).to_string(),
        ),
        (
            "diagnostic_complete",
            u8::from(diagnostic_complete).to_string(),
        ),
        (
            "eligibility_candidate",
            u8::from(eligibility_candidate).to_string(),
        ),
        (
            "evidence_candidate_complete",
            u8::from(eligibility_candidate).to_string(),
        ),
        (
            "output_semantic_self_read",
            u8::from(output_semantic_self_read).to_string(),
        ),
        ("final_evidence_eligible", "0".into()),
        ("evidence_complete", "0".into()),
    ] {
        expect_provenance(&final_provenance, key, expected)?;
    }
    for phase in &config.phases {
        expect_provenance(
            &final_provenance,
            &format!("{}_failures", phase.as_str()),
            failures.get(phase).copied().unwrap_or(0).to_string(),
        )?;
    }
    let (manifest, manifest_sha256) = seal_evidence_manifest(&config.out)?;
    verify_validated_file_manifest_binding(
        &config.out,
        &provenance,
        &validated_provenance_sha256,
        &manifest,
    )?;
    if !config.dry_run {
        let replay = replay_auxiliary_semantics_from_disk(&config)?;
        if replay.failures != failures
            || replay.profile_proposition_pass != profile_proposition_pass
        {
            return Err(format!(
                "post-seal auxiliary disk semantic replay differs from in-memory outcomes: replay={:?}/{} memory={failures:?}/{}",
                replay.failures,
                usize::from(replay.profile_proposition_pass),
                usize::from(profile_proposition_pass),
            ));
        }
        let (replayed_manifest, replayed_manifest_sha256) =
            verify_evidence_manifest(&config.out)?;
        if replayed_manifest != manifest
            || replayed_manifest_sha256 != manifest_sha256
        {
            return Err(
                "evidence tree changed across post-seal semantic replay".into(),
            );
        }
    }
    let eligibility_verified = if eligibility_candidate {
        let text = auxiliary_eligibility_text(
            &final_contract_finished_sha256,
            manifest.len(),
            &manifest_sha256,
            &validated_provenance_sha256,
            failures.get(&Phase::Profile).copied().unwrap_or(0),
            failures.get(&Phase::Futex).copied().unwrap_or(0),
            failures.get(&Phase::Size).copied().unwrap_or(0),
            failures.get(&Phase::Geometry).copied().unwrap_or(0),
        )?;
        publish_auxiliary_eligibility(
            &config.out,
            &text,
            manifest.len(),
            &manifest_sha256,
        )?;
        true
    } else {
        if fs::symlink_metadata(config.out.join(AUXILIARY_ELIGIBILITY_SENTINEL))
            .is_ok()
        {
            return Err(
                "non-eligible auxiliary run unexpectedly has a root sentinel"
                    .into(),
            );
        }
        false
    };
    if config.dry_run {
        ::wasm_direct_core::tracing::info!(
            "V25 DRY-RUN COMPLETE: evidence_complete=0"
        );
        Ok(())
    } else if eligibility_verified {
        ::wasm_direct_core::tracing::info!(
            "V25 Rust PASS: all four final auxiliary phases, assigned propositions, and integrity oracles passed."
        );
        Ok(())
    } else if diagnostic_complete {
        ::wasm_direct_core::tracing::info!(
            "V25 Rust DIAGNOSTIC COMPLETE: requested non-final phase subset and integrity oracles completed; evidence_complete=0."
        );
        Ok(())
    } else {
        Err(format!(
            "campaign failed: phase_failures={phase_failures}, integrity_failures={integrity_failures}, profile_proposition_pass={} final_contract_scope={}",
            usize::from(profile_proposition_pass),
            usize::from(final_contract_scope),
        ))
    }
}

fn validate_output_source_containment(config: &Config) -> AppResult<()> {
    let output = config.out.canonicalize().map_err(|e| {
        format!("canonicalize output {}: {e}", config.out.display())
    })?;
    let work = output.join("primary-work");
    let snapshot = output.join("validate_v25_guest_auxiliary.sources.snapshot");
    if !work.starts_with(&output) || !snapshot.starts_with(&output) {
        return Err("output/work/snapshot lexical containment failed".into());
    }
    for source in &config.source_scopes {
        if output.starts_with(source) || source.starts_with(&output) {
            return Err(format!(
                "output/source containment overlaps after canonicalization: output={} source={}",
                output.display(),
                source.display()
            ));
        }
    }
    Ok(())
}

fn evidence_tree_manifest(out: &Path) -> AppResult<BTreeMap<String, String>> {
    let root = out
        .canonicalize()
        .map_err(|e| format!("canonicalize evidence root: {e}"))?;
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|e| format!("stat evidence root: {e}"))?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err("evidence root is not a non-symlink directory".into());
    }
    let excluded = BTreeSet::from([
        root.join(AUXILIARY_EVIDENCE_MANIFEST),
        root.join(AUXILIARY_ELIGIBILITY_SENTINEL),
    ]);
    let mut manifest = BTreeMap::new();
    fn visit(
        root: &Path,
        path: &Path,
        excluded: &BTreeSet<PathBuf>,
        manifest: &mut BTreeMap<String, String>,
    ) -> AppResult<()> {
        for entry in fs::read_dir(path).map_err(|e| {
            format!("read evidence directory {}: {e}", path.display())
        })? {
            let entry = entry.map_err(|e| {
                format!("read evidence entry below {}: {e}", path.display())
            })?;
            let candidate = entry.path();
            let kind = entry.file_type().map_err(|e| {
                format!("stat evidence path {}: {e}", candidate.display())
            })?;
            if kind.is_symlink() {
                return Err(format!(
                    "evidence tree contains forbidden symlink: {}",
                    candidate.display()
                ));
            }
            if kind.is_dir() {
                visit(root, &candidate, excluded, manifest)?;
                continue;
            }
            if !kind.is_file() {
                return Err(format!(
                    "evidence tree contains a non-regular node: {}",
                    candidate.display()
                ));
            }
            let canonical = candidate.canonicalize().map_err(|e| {
                format!(
                    "canonicalize evidence path {}: {e}",
                    candidate.display()
                )
            })?;
            if !canonical.starts_with(root) {
                return Err(format!(
                    "evidence path escapes output: {}",
                    canonical.display()
                ));
            }
            if excluded.contains(&canonical) {
                continue;
            }
            let relative = canonical.strip_prefix(root).map_err(|_| {
                format!("evidence path escapes output: {}", canonical.display())
            })?;
            if relative.as_os_str().is_empty()
                || relative.components().any(|component| {
                    !matches!(component, ::std::path::Component::Normal(_))
                })
            {
                return Err(format!(
                    "evidence path is not a canonical relative path: {}",
                    relative.display()
                ));
            }
            let relative = path_arg(relative)?;
            if manifest
                .insert(relative.clone(), sha256_file(&canonical)?)
                .is_some()
            {
                return Err(format!("duplicate evidence path {relative:?}"));
            }
        }
        Ok(())
    }
    visit(&root, &root, &excluded, &mut manifest)?;
    Ok(manifest)
}

fn verify_evidence_manifest(
    out: &Path,
) -> AppResult<(BTreeMap<String, String>, String)> {
    let destination = out.join(AUXILIARY_EVIDENCE_MANIFEST);
    let bytes = fs::read(&destination).map_err(|e| {
        format!("read evidence manifest {}: {e}", destination.display())
    })?;
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&b'\r') {
        return Err("evidence manifest has noncanonical line endings".into());
    }
    let rows = read_csv_maps_exact(&destination, &["path", "sha256"])?;
    let mut declared = BTreeMap::new();
    let mut previous: Option<String> = None;
    for row in rows {
        let path = field(&row, "path")?;
        let digest = field(&row, "sha256")?;
        let relative = Path::new(path);
        if path.is_empty()
            || relative.is_absolute()
            || relative.components().any(|component| {
                !matches!(component, ::std::path::Component::Normal(_))
            })
            || matches!(
                path,
                AUXILIARY_EVIDENCE_MANIFEST | AUXILIARY_ELIGIBILITY_SENTINEL
            )
        {
            return Err(format!(
                "noncanonical evidence manifest path {path:?}"
            ));
        }
        if digest.len() != 64
            || !digest.bytes().all(|byte| {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            })
        {
            return Err(format!(
                "noncanonical evidence manifest digest for {path:?}"
            ));
        }
        if previous.as_deref().is_some_and(|value| value >= path) {
            return Err(
                "evidence manifest paths are not strictly sorted".into()
            );
        }
        previous = Some(path.to_string());
        if declared
            .insert(path.to_string(), digest.to_string())
            .is_some()
        {
            return Err(format!("duplicate evidence manifest path {path:?}"));
        }
    }
    let observed = evidence_tree_manifest(out)?;
    if declared != observed {
        return Err(format!(
            "evidence manifest differs from the exact regular-file tree: declared={} observed={}",
            declared.len(),
            observed.len()
        ));
    }
    Ok((declared, sha256_hex(&bytes)))
}

fn seal_evidence_manifest(
    out: &Path,
) -> AppResult<(BTreeMap<String, String>, String)> {
    let destination = out.join(AUXILIARY_EVIDENCE_MANIFEST);
    let sentinel = out.join(AUXILIARY_ELIGIBILITY_SENTINEL);
    if fs::symlink_metadata(&destination).is_ok()
        || fs::symlink_metadata(&sentinel).is_ok()
    {
        return Err(
            "evidence manifest or eligibility sentinel already exists".into()
        );
    }
    let manifest = evidence_tree_manifest(out)?;
    let mut csv = CsvWriter::create_new(&destination, &["path", "sha256"])?;
    for (path, digest) in &manifest {
        csv.record([path.as_str(), digest.as_str()])?;
    }
    csv.finish_sync()?;
    let (replayed, digest) = verify_evidence_manifest(out)?;
    if replayed != manifest {
        return Err("evidence manifest changed during immediate replay".into());
    }
    Ok((manifest, digest))
}

fn verify_validated_file_manifest_binding(
    out: &Path,
    path: &Path,
    validated_sha256: &str,
    manifest: &BTreeMap<String, String>,
) -> AppResult<()> {
    canonical_regular_file(path, out)?;
    let relative = path.strip_prefix(out).map_err(|_| {
        format!("validated evidence file escapes output: {}", path.display())
    })?;
    let relative = path_arg(relative)?;
    let observed_sha256 = sha256_file(path)?;
    if observed_sha256 != validated_sha256
        || manifest.get(&relative).map(String::as_str) != Some(validated_sha256)
    {
        return Err(format!(
            "validated evidence file is not bound to the sealed manifest: {relative}"
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the record this assembles names one campaign \
              field per argument, so folding them into a \
              struct would only move the same list"
)]
fn auxiliary_eligibility_text(
    contract_sha256: &str,
    manifest_entries: usize,
    manifest_sha256: &str,
    provenance_sha256: &str,
    profile_failures: usize,
    futex_failures: usize,
    size_failures: usize,
    geometry_failures: usize,
) -> AppResult<String> {
    for (name, digest) in [
        ("contract", contract_sha256),
        ("manifest", manifest_sha256),
        ("provenance", provenance_sha256),
    ] {
        if digest.len() != 64
            || !digest.bytes().all(|byte| {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            })
        {
            return Err(format!("eligibility {name} digest is noncanonical"));
        }
    }
    let phase_failures = profile_failures
        .checked_add(futex_failures)
        .and_then(|value| value.checked_add(size_failures))
        .and_then(|value| value.checked_add(geometry_failures))
        .ok_or("eligibility phase failure count overflows")?;
    let text = format!(
        "{AUXILIARY_ELIGIBILITY_HEADER}\n\
evidence_scope=fresh-build-all-four-final-auxiliary-phases\n\
contract=epipe-auxiliary\n\
contract_sha256={contract_sha256}\n\
final_contract_configuration_match=1\n\
final_phase_scope=1\n\
requested_phase_results_complete=1\n\
profile_proposition_pass=1\n\
profile_failures={profile_failures}\n\
futex_failures={futex_failures}\n\
size_failures={size_failures}\n\
geometry_failures={geometry_failures}\n\
phase_failures={phase_failures}\n\
integrity_failures=0\n\
output_semantic_self_read=1\n\
semantic_replay=canonical-raw-to-auxiliary-propositions\n\
tree_closure=all-regular-files-except-root-manifest-and-root-sentinel\n\
manifest_entries={manifest_entries}\n\
manifest_sha256={manifest_sha256}\n\
provenance_sha256={provenance_sha256}\n\
final_evidence_eligible=1\n\
evidence_complete=1\n"
    );
    if text.lines().count() != AUXILIARY_ELIGIBILITY_LINES {
        return Err("internal eligibility sentinel line count differs".into());
    }
    Ok(text)
}

fn publish_auxiliary_eligibility(
    out: &Path,
    expected_text: &str,
    expected_manifest_entries: usize,
    expected_manifest_sha256: &str,
) -> AppResult<()> {
    let path = out.join(AUXILIARY_ELIGIBILITY_SENTINEL);
    if fs::symlink_metadata(&path).is_ok() {
        return Err("eligibility sentinel already exists".into());
    }
    let parent = out
        .parent()
        .ok_or("eligibility output has no parent directory")?;
    let temporary = parent.join(format!(
        ".epipe-auxiliary-eligible-{}-{:016x}.tmp",
        ::std::process::id(),
        fresh_nonzero_run_tag()?,
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| format!("create temporary eligibility sentinel: {e}"))?;
    let mut published = false;
    let result = (|| -> AppResult<()> {
        file.write_all(expected_text.as_bytes()).map_err(|e| {
            format!("write temporary eligibility sentinel: {e}")
        })?;
        file.sync_all()
            .map_err(|e| format!("sync temporary eligibility sentinel: {e}"))?;
        drop(file);
        let (manifest_before, manifest_sha256_before) =
            verify_evidence_manifest(out)?;
        if manifest_before.len() != expected_manifest_entries
            || manifest_sha256_before != expected_manifest_sha256
        {
            return Err(
                "evidence tree changed before eligibility sentinel publication"
                    .into(),
            );
        }
        fs::hard_link(&temporary, &path).map_err(|e| {
            format!("atomically publish eligibility sentinel: {e}")
        })?;
        published = true;
        fs::remove_file(&temporary).map_err(|e| {
            format!("unlink temporary eligibility sentinel: {e}")
        })?;
        File::open(out)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| format!("sync eligibility directory: {e}"))?;
        let observed = fs::read_to_string(&path)
            .map_err(|e| format!("re-read eligibility sentinel: {e}"))?;
        if observed != expected_text
            || observed.lines().count() != AUXILIARY_ELIGIBILITY_LINES
        {
            return Err("eligibility sentinel failed exact self-read".into());
        }
        let (manifest_after, manifest_sha256_after) =
            verify_evidence_manifest(out)?;
        if manifest_after != manifest_before
            || manifest_sha256_after != manifest_sha256_before
        {
            return Err(
                "evidence tree changed across eligibility sentinel publication"
                    .into(),
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut cleanup_errors = Vec::new();
        if published && let Err(cleanup) = fs::remove_file(&path) {
            cleanup_errors.push(format!("remove sentinel: {cleanup}"));
        }
        if fs::symlink_metadata(&temporary).is_ok()
            && let Err(cleanup) = fs::remove_file(&temporary)
        {
            cleanup_errors.push(format!("remove temporary: {cleanup}"));
        }
        if let Err(cleanup) =
            File::open(out).and_then(|directory| directory.sync_all())
        {
            cleanup_errors.push(format!("sync directory: {cleanup}"));
        }
        if cleanup_errors.is_empty() {
            return Err(error);
        }
        return Err(format!(
            "{error}; eligibility cleanup failed: {}",
            cleanup_errors.join("; ")
        ));
    }
    Ok(())
}

fn artifact_manifest(config: &Config) -> AppResult<BTreeMap<String, String>> {
    let mut manifest = BTreeMap::new();
    for (name, path) in [
        ("runner", &config.runner),
        ("foldpipe", &config.foldpipe),
        ("foldwindow", &config.foldwindow),
        ("guest_wasm", &config.guest_wasm),
        ("guest_aot", &config.guest_aot),
        ("primary", &config.primary),
        ("self_executable", &Some(config.self_executable.clone())),
        ("time_tool", &Some(config.time_tool.clone())),
        ("strace_tool", &Some(config.strace_tool.clone())),
        ("systemd_run_tool", &Some(config.systemd_run_tool.clone())),
    ] {
        if let Some(path) = path
            && path.is_file()
        {
            manifest.insert(
                format!("{name}:{}", path.display()),
                sha256_file(path)?,
            );
        }
    }
    Ok(manifest)
}

struct FreezeEvidence {
    build_bracket_stable: bool,
    aot_inputs_stable: bool,
    fresh_aot_compile_complete: bool,
    fresh_aot_compile_wall_seconds: f64,
    mutation_detector_active: bool,
    mutation_fallback_used: bool,
    build_override_environment_count: usize,
    fresh_build_override_environment_cleared: bool,
    external_cargo_config_absent: bool,
}

fn is_native_tool_override_environment_key(key: &[u8]) -> bool {
    NATIVE_TOOLS.iter().any(|stem| {
        let stem = stem.as_bytes();
        key == stem
            || key
                .strip_prefix(stem)
                .is_some_and(|suffix| suffix.starts_with(b"_"))
            || key
                .strip_suffix(stem)
                .is_some_and(|prefix| prefix.ends_with(b"_"))
    })
}

fn is_codegen_override_environment_key(key: &OsStr) -> bool {
    let key = key.as_bytes();
    CODEGEN_VARIABLES.contains(&key)
        || key.starts_with(b"CARGO_BUILD_")
        || key.starts_with(b"CARGO_PROFILE_")
        || key.starts_with(b"CARGO_TARGET_")
        || is_native_tool_override_environment_key(key)
}

fn ambient_codegen_overrides(settings: &Settings) -> Vec<(OsString, OsString)> {
    let mut overrides: Vec<_> = settings
        .build_variables
        .0
        .iter()
        .filter(|(key, _)| is_codegen_override_environment_key(key))
        .cloned()
        .collect();
    overrides.sort_by(|(left, _), (right, _)| {
        left.as_os_str()
            .as_bytes()
            .cmp(right.as_os_str().as_bytes())
    });
    overrides
}

fn clear_codegen_override_environment(
    command: &mut Command,
    settings: &Settings,
) {
    for key in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTFLAGS",
    ] {
        command.env_remove(key);
    }
    for (key, _) in ambient_codegen_overrides(settings) {
        command.env_remove(key);
    }
}

fn external_cargo_config_candidates(
    repo: &Path,
    settings: &Settings,
) -> AppResult<Vec<(String, PathBuf)>> {
    let allowed_repository_config = repo.join(".cargo/config.toml");
    let mut candidates: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    let mut ancestor = Some(repo);
    while let Some(directory) = ancestor {
        for name in ["config.toml", "config"] {
            let path = directory.join(".cargo").join(name);
            if path != allowed_repository_config {
                candidates
                    .entry(path)
                    .or_default()
                    .insert("cargo-working-directory-ancestor".into());
            }
        }
        ancestor = directory.parent();
    }
    let cargo_home = match &settings.cargo_home {
        Some(path) => {
            if path.is_absolute() {
                path.clone()
            } else {
                repo.join(path)
            }
        }
        None => settings
            .home
            .as_ref()
            .ok_or("HOME and CARGO_HOME are both unset")?
            .join(".cargo"),
    };
    for name in ["config.toml", "config"] {
        let path = cargo_home.join(name);
        if path != allowed_repository_config {
            candidates
                .entry(path)
                .or_default()
                .insert("cargo-home".into());
        }
    }
    Ok(candidates
        .into_iter()
        .map(|(path, discoveries)| {
            (discoveries.into_iter().collect::<Vec<_>>().join("+"), path)
        })
        .collect())
}

fn external_cargo_config_absent(
    repo: &Path,
    settings: &Settings,
) -> AppResult<bool> {
    for (_, path) in external_cargo_config_candidates(repo, settings)? {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "stat external Cargo config candidate {}: {error}",
                    path.display()
                ));
            }
        }
    }
    Ok(true)
}

fn write_external_cargo_config_evidence(config: &Config) -> AppResult<bool> {
    let mut csv = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_external_cargo_config.csv"),
        &["discovery", "path", "state", "sha256"],
    )?;
    let mut absent = true;
    for (discovery, path) in
        external_cargo_config_candidates(&config.repo, &config.settings)?
    {
        let (state, digest) = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                absent = false;
                let state = if metadata.file_type().is_symlink() {
                    "symlink"
                } else if metadata.is_file() {
                    "regular_file"
                } else if metadata.is_dir() {
                    "directory"
                } else {
                    "special"
                };
                let digest = if metadata.is_file()
                    && !metadata.file_type().is_symlink()
                {
                    sha256_file(&path)?
                } else {
                    String::new()
                };
                (state, digest)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                ("absent", String::new())
            }
            Err(error) => {
                return Err(format!(
                    "stat external Cargo config candidate {}: {error}",
                    path.display()
                ));
            }
        };
        csv.record([
            discovery.as_str(),
            path.to_string_lossy().as_ref(),
            state,
            digest.as_str(),
        ])?;
    }
    Ok(absent)
}

fn write_build_override_environment_evidence(
    config: &Config,
    overrides: &[(OsString, OsString)],
) -> AppResult<()> {
    let mut csv = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_build_environment_overrides.csv"),
        &[
            "ambient_key",
            "ambient_value_sha256",
            "ambient_value_bytes",
            "fresh_build_child_action",
        ],
    )?;
    if overrides.is_empty() {
        csv.record([
            "none",
            &sha256_hex(b""),
            "0",
            if config.dry_run {
                "not_spawned_dry_run"
            } else {
                "canonical_absence"
            },
        ])?;
    } else {
        for (key, value) in overrides {
            csv.record([
                key.to_string_lossy().as_ref(),
                sha256_hex(value.as_os_str().as_bytes()).as_str(),
                value.as_os_str().as_bytes().len().to_string().as_str(),
                if config.dry_run {
                    "not_spawned_dry_run"
                } else {
                    "removed_from_fresh_build_child"
                },
            ])?;
        }
    }
    Ok(())
}

/// Drops every artifact path the invocation supplied on the command line.
///
/// Experiment artifacts are invocation-owned: a CLI path serves the
/// scheduling syntax alone and stays outside the final record, so the frozen
/// configuration answers with none of them.
fn clear_invocation_owned_artifacts(config: &mut Config) {
    config.runner = None;
    config.foldpipe = None;
    config.foldwindow = None;
    config.guest_wasm = None;
    config.guest_aot = None;
    config.primary = None;
}

fn freeze_artifacts(
    config: &mut Config,
    source_manifest: &BTreeMap<String, String>,
) -> AppResult<FreezeEvidence> {
    let build_overrides = ambient_codegen_overrides(&config.settings);
    write_build_override_environment_evidence(config, &build_overrides)?;
    let external_cargo_config_absent =
        write_external_cargo_config_evidence(config)?;
    if !config.dry_run && !external_cargo_config_absent {
        return Err(
            "external Cargo config is present; fresh final-evidence builds require canonical absence"
                .into(),
        );
    }
    clear_invocation_owned_artifacts(config);
    let directory = config.out.join("validate_v25_guest_auxiliary.artifacts");
    fs::create_dir_all(&directory).map_err(|e| {
        format!(
            "create frozen artifact directory {}: {e}",
            directory.display()
        )
    })?;
    let (fresh_target, mutation_fallback_used) = if config.dry_run {
        (None, false)
    } else {
        let (target, fallback_used) =
            fresh_build_owned_artifacts(config, source_manifest)?;
        (Some(target), fallback_used)
    };
    let manifest_path =
        config.out.join("validate_v25_guest_auxiliary.frozen.csv");
    let mut manifest = CsvWriter::create(
        &manifest_path,
        &["name", "source", "frozen", "sha256"],
    )?;
    let mut bindings = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_auxiliary.source_bindings.csv"),
        &[
            "artifact",
            "artifact_sha256",
            "depfile",
            "depfile_sha256",
            "source",
            "source_sha256",
            "snapshot_sha256",
        ],
    )?;
    for (name, path) in [
        ("self_executable", Some(&config.self_executable)),
        ("runner", config.runner.as_ref()),
        ("foldpipe", config.foldpipe.as_ref()),
        ("foldwindow", config.foldwindow.as_ref()),
        ("guest_wasm", config.guest_wasm.as_ref()),
        ("primary", config.primary.as_ref()),
    ] {
        if let Some(path) = path {
            validate_artifact_source_binding(
                name,
                path,
                &config.repo,
                source_manifest,
                &directory,
                &mut bindings,
            )?;
        }
    }
    config.self_executable = freeze_one(
        "self_executable",
        &config.self_executable,
        &directory.join("exp-epipe-auxiliary"),
        &mut manifest,
    )?;
    freeze_optional(
        "runner",
        &mut config.runner,
        &directory.join("cxl-guest-runner"),
        &mut manifest,
    )?;
    freeze_optional(
        "foldpipe",
        &mut config.foldpipe,
        &directory.join("exp-foldpipe"),
        &mut manifest,
    )?;
    freeze_optional(
        "foldwindow",
        &mut config.foldwindow,
        &directory.join("exp-foldwindow"),
        &mut manifest,
    )?;
    freeze_optional(
        "guest_wasm",
        &mut config.guest_wasm,
        &directory.join("demo_epipe_guest.wasm"),
        &mut manifest,
    )?;
    let supplied_aot = config.guest_aot.take();
    let mut frozen_supplied_aot = supplied_aot;
    freeze_optional(
        "guest_aot_supplied",
        &mut frozen_supplied_aot,
        &directory.join("demo_epipe_guest.supplied.cwasm"),
        &mut manifest,
    )?;
    freeze_optional(
        "primary",
        &mut config.primary,
        &directory.join("epipe-primary-campaign"),
        &mut manifest,
    )?;
    let mut aot_binding_stable = false;
    let mut fresh_aot_compile_complete = false;
    let mut fresh_aot_compile_wall_seconds = 0.0;
    if config.dry_run {
        config.guest_aot = frozen_supplied_aot;
    } else if let (Some(runner), Some(wasm)) =
        (config.runner.as_ref(), config.guest_wasm.as_ref())
    {
        let generated = directory.join("demo_epipe_guest.cwasm");
        let runner_before = sha256_file(runner)?;
        let wasm_before = sha256_file(wasm)?;
        let mut command = Command::new(runner);
        command
            .arg("compile-guest")
            .arg("--guest")
            .arg(wasm)
            .arg("--output")
            .arg(&generated);
        let result = run_command_group(
            command,
            config.arm_timeout,
            &directory.join("aot-build.stdout"),
            &directory.join("aot-build.stderr"),
        )?;
        let runner_after = sha256_file(runner)?;
        let wasm_after = sha256_file(wasm)?;
        let aot_inputs_stable =
            runner_before == runner_after && wasm_before == wasm_after;
        aot_binding_stable = aot_inputs_stable;
        fresh_aot_compile_wall_seconds = result.wall.as_secs_f64();
        let generated_regular_nonempty = fs::symlink_metadata(&generated)
            .is_ok_and(|metadata| {
                metadata.is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.len() != 0
            });
        fresh_aot_compile_complete = aot_inputs_stable
            && !result.timed_out
            && !result.descendants_cleaned
            && result.status.success()
            && generated_regular_nonempty;
        let mut aot_binding = CsvWriter::create(
            &config
                .out
                .join("validate_v25_guest_auxiliary.aot-binding.csv"),
            &[
                "runner_before_sha256",
                "runner_after_sha256",
                "wasm_before_sha256",
                "wasm_after_sha256",
                "stable",
                "compile_rc",
                "timed_out",
                "descendants_cleaned",
                "compile_wall_seconds",
                "generated_regular_nonempty",
                "compile_complete",
            ],
        )?;
        let compile_rc = status_code(result.status).to_string();
        let compile_wall = format!("{fresh_aot_compile_wall_seconds:.9}");
        aot_binding.record([
            runner_before.as_str(),
            runner_after.as_str(),
            wasm_before.as_str(),
            wasm_after.as_str(),
            if aot_inputs_stable { "1" } else { "0" },
            compile_rc.as_str(),
            if result.timed_out { "1" } else { "0" },
            if result.descendants_cleaned { "1" } else { "0" },
            compile_wall.as_str(),
            if generated_regular_nonempty { "1" } else { "0" },
            if fresh_aot_compile_complete { "1" } else { "0" },
        ])?;
        if !aot_inputs_stable {
            return Err(
                "frozen runner/wasm changed while generating current-invocation AOT"
                    .into(),
            );
        }
        if !fresh_aot_compile_complete {
            return Err(format!(
                "frozen runner failed to generate a non-empty current-invocation AOT: rc={} timed_out={} descendants_cleaned={}",
                status_code(result.status),
                result.timed_out,
                result.descendants_cleaned
            ));
        }
        let digest = sha256_file(&generated)?;
        let binding = format!(
            "runner_sha256={};wasm_sha256={}",
            runner_before, wasm_before
        );
        manifest.record([
            "guest_aot_generated",
            binding.as_str(),
            generated.to_string_lossy().as_ref(),
            digest.as_str(),
        ])?;
        config.guest_aot = Some(generated);
    } else {
        return Err(
            "fresh non-dry invocation lacks its source-frozen runner or Wasm input for AOT generation"
                .into(),
        );
    }
    let time_before = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.time_tool_identity.path,
        &["--version"],
        "gnu-time-freeze-before",
    )?;
    if time_before != config.time_tool_identity {
        return Err("pinned GNU time identity changed before freezing".into());
    }
    config.time_tool = freeze_pinned_tool(
        "time_tool",
        &config.time_tool_identity,
        &directory.join("gnu-time"),
        &mut manifest,
    )?;
    if sha256_file(&config.time_tool)? != config.time_tool_identity.sha256
        || PinnedToolIdentity::capture(
            &config.repo,
            &config.settings,
            &config.time_tool_identity.path,
            &["--version"],
            "gnu-time-freeze-after",
        )? != config.time_tool_identity
    {
        return Err("pinned GNU time identity changed across freezing".into());
    }
    let strace_before = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.strace_tool_identity.path,
        &["--version"],
        "strace-freeze-before",
    )?;
    if strace_before != config.strace_tool_identity {
        return Err("pinned strace identity changed before freezing".into());
    }
    config.strace_tool = freeze_pinned_tool(
        "strace_tool",
        &config.strace_tool_identity,
        &directory.join("strace"),
        &mut manifest,
    )?;
    if sha256_file(&config.strace_tool)? != config.strace_tool_identity.sha256
        || PinnedToolIdentity::capture(
            &config.repo,
            &config.settings,
            &config.strace_tool_identity.path,
            &["--version"],
            "strace-freeze-after",
        )? != config.strace_tool_identity
    {
        return Err("pinned strace identity changed across freezing".into());
    }
    let systemd_run_before = PinnedToolIdentity::capture(
        &config.repo,
        &config.settings,
        &config.systemd_run_tool_identity.path,
        &["--version"],
        "systemd-run-freeze-before",
    )?;
    if systemd_run_before != config.systemd_run_tool_identity {
        return Err(
            "pinned systemd-run identity changed before freezing".into()
        );
    }
    config.systemd_run_tool = freeze_pinned_tool(
        "systemd_run_tool",
        &config.systemd_run_tool_identity,
        &directory.join("systemd-run"),
        &mut manifest,
    )?;
    if sha256_file(&config.systemd_run_tool)?
        != config.systemd_run_tool_identity.sha256
        || PinnedToolIdentity::capture(
            &config.repo,
            &config.settings,
            &config.systemd_run_tool_identity.path,
            &["--version"],
            "systemd-run-freeze-after",
        )? != config.systemd_run_tool_identity
    {
        return Err(
            "pinned systemd-run identity changed across freezing".into()
        );
    }
    write_tool_versions(config, &directory)?;
    if let Some(target) = fresh_target {
        fs::remove_dir_all(&target).map_err(|e| {
            format!("remove fresh-build target {}: {e}", target.display())
        })?;
    }
    Ok(FreezeEvidence {
        build_bracket_stable: !config.dry_run,
        aot_inputs_stable: aot_binding_stable,
        fresh_aot_compile_complete,
        fresh_aot_compile_wall_seconds,
        mutation_detector_active: !config.dry_run,
        mutation_fallback_used,
        build_override_environment_count: build_overrides.len(),
        fresh_build_override_environment_cleared: !config.dry_run,
        external_cargo_config_absent,
    })
}

struct BuildBracketCapture {
    live: BTreeMap<String, String>,
    snapshot: BTreeMap<String, String>,
    live_path: PathBuf,
    snapshot_path: PathBuf,
}

struct BracketedRunResult {
    run: RunResult,
    fallback_used: bool,
}

fn capture_build_bracket(
    config: &Config,
    initial_source: &BTreeMap<String, String>,
    label: &str,
    stage: &str,
) -> AppResult<BuildBracketCapture> {
    let live = source_manifest(&config.repo, &config.source_scopes)?;
    let snapshot_root = config
        .out
        .join("validate_v25_guest_auxiliary.sources.snapshot");
    let snapshot = snapshot_manifest(&snapshot_root, initial_source.keys())?;
    let prefix =
        format!("validate_v25_guest_auxiliary.build-bracket.{label}.{stage}");
    let live_path = config.out.join(format!("{prefix}.live.csv"));
    let snapshot_path = config.out.join(format!("{prefix}.snapshot.csv"));
    write_manifest(&live_path, &live)?;
    write_manifest(&snapshot_path, &snapshot)?;
    Ok(BuildBracketCapture {
        live,
        snapshot,
        live_path,
        snapshot_path,
    })
}

fn run_bracketed_build(
    config: &Config,
    initial_source: &BTreeMap<String, String>,
    label: &str,
    command: Command,
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
) -> AppResult<BracketedRunResult> {
    let plan = source_watch_plan(&config.repo, initial_source)?;
    if plan
        .directories
        .iter()
        .any(|directory| directory.starts_with(&config.out))
    {
        return Err("source watch plan contains output/build directory".into());
    }
    let watcher = SourceMutationWatch::start_with_plan(
        &config.repo,
        initial_source,
        &plan,
    )?;
    let mutation_detector = watcher.mode();
    let fallback_used = mutation_detector == "inode-ctime-fallback";
    let mut watch_evidence = CsvWriter::create(
        &config.out.join(format!(
            "validate_v25_guest_auxiliary.build-bracket.{label}.watch-plan.csv"
        )),
        &[
            "source_files",
            "recursive_directories",
            "system_max_watches",
            "watch_budget",
            "detector",
            "fallback_used",
            "active",
        ],
    )?;
    watch_evidence.record([
        initial_source.len().to_string().as_str(),
        plan.directories.len().to_string().as_str(),
        plan.system_max_watches.to_string().as_str(),
        plan.watch_budget.to_string().as_str(),
        mutation_detector,
        if fallback_used { "1" } else { "0" },
        "1",
    ])?;
    let pre = match capture_build_bracket(config, initial_source, label, "pre")
    {
        Ok(capture) => capture,
        Err(error) => {
            let _ = watcher.finish();
            return Err(format!(
                "capture {label} pre-build source bracket: {error}"
            ));
        }
    };
    if pre.live != *initial_source || pre.snapshot != *initial_source {
        let mutation = watcher.finish()?;
        return Err(format!(
            "{label} pre-build source bracket differs from initial closure; mutation_detector={mutation_detector} mutation_event={mutation}"
        ));
    }
    let command_result =
        run_command_group(command, timeout, stdout_path, stderr_path);
    let post_result =
        capture_build_bracket(config, initial_source, label, "post");
    let mutation = watcher.finish()?;
    let post = post_result.map_err(|error| {
        format!("capture {label} post-build source bracket: {error}")
    })?;
    let stable = !mutation
        && post.live == pre.live
        && post.snapshot == pre.snapshot
        && post.live == *initial_source
        && post.snapshot == *initial_source;
    let mut evidence = CsvWriter::create(
        &config.out.join(format!(
            "validate_v25_guest_auxiliary.build-bracket.{label}.hashes.csv"
        )),
        &[
            "stage",
            "live_manifest",
            "live_manifest_sha256",
            "snapshot_manifest",
            "snapshot_manifest_sha256",
            "stable",
            "mutation_detector",
            "mutation_event",
        ],
    )?;
    for (stage, capture) in [("pre", &pre), ("post", &post)] {
        evidence.record([
            stage,
            path_arg(&capture.live_path)?.as_str(),
            sha256_file(&capture.live_path)?.as_str(),
            path_arg(&capture.snapshot_path)?.as_str(),
            sha256_file(&capture.snapshot_path)?.as_str(),
            if stable { "1" } else { "0" },
            mutation_detector,
            if mutation { "1" } else { "0" },
        ])?;
    }
    if !stable {
        return Err(format!(
            "{label} build source bracket was unstable; mutation_detector={mutation_detector} mutation_event={mutation} live_post_equals_pre={} snapshot_post_equals_pre={}",
            post.live == pre.live,
            post.snapshot == pre.snapshot
        ));
    }
    Ok(BracketedRunResult {
        run: command_result?,
        fallback_used,
    })
}

fn fresh_build_owned_artifacts(
    config: &mut Config,
    initial_source: &BTreeMap<String, String>,
) -> AppResult<(PathBuf, bool)> {
    if !external_cargo_config_absent(&config.repo, &config.settings)? {
        return Err(
            "external Cargo config is present before fresh build".into()
        );
    }
    config.toolchain.validate()?;
    if ToolchainIdentity::capture(&config.repo, &config.settings)?
        != config.toolchain
    {
        return Err(
            "canonical Cargo/rustc identity differs before fresh build".into(),
        );
    }
    config.toolchain.validate()?;
    let target = config.out.join("fresh-build-target");
    if target.exists() {
        return Err(format!(
            "fresh-build target already exists: {}",
            target.display()
        ));
    }
    if !target.starts_with(&config.out) {
        return Err("fresh-build target escapes output".into());
    }
    let logs = config.out.join("logs");
    let mut native =
        Command::new(&config.toolchain.cargo_pinned.executable_path);
    native
        .current_dir(&config.repo)
        .args([
            "build",
            "--locked",
            "--offline",
            "--profile",
            "production",
            "--target-dir",
        ])
        .arg(&target)
        .args([
            "--package",
            "wasm-direct-example-cxl-experiments",
            "--bin",
            "exp-epipe-auxiliary",
            "--bin",
            "epipe-primary-campaign",
            "--bin",
            "exp-foldpipe",
            "--bin",
            "exp-foldwindow",
            "--package",
            "demo-cxl-guest-runner",
            "--bin",
            "cxl-guest-runner",
        ]);
    configure_canonical_toolchain_environment(
        &mut native,
        &config.toolchain,
        &config.settings,
    )?;
    let native_result = run_bracketed_build(
        config,
        initial_source,
        "native",
        native,
        config.campaign_timeout,
        &logs.join("fresh-build-native.stdout"),
        &logs.join("fresh-build-native.stderr"),
    )?;
    if !external_cargo_config_absent(&config.repo, &config.settings)? {
        return Err(
            "external Cargo config appeared during fresh native build".into()
        );
    }
    if ToolchainIdentity::capture(&config.repo, &config.settings)?
        != config.toolchain
    {
        return Err(
            "canonical Cargo/rustc identity changed during fresh native build"
                .into(),
        );
    }
    config.toolchain.validate()?;
    if native_result.run.timed_out
        || native_result.run.descendants_cleaned
        || !native_result.run.status.success()
    {
        return Err(format!(
            "fresh native production build failed: rc={} timed_out={} descendants_cleaned={}",
            status_code(native_result.run.status),
            native_result.run.timed_out,
            native_result.run.descendants_cleaned
        ));
    }
    let mut guest =
        Command::new(&config.toolchain.cargo_pinned.executable_path);
    guest
        .current_dir(&config.repo)
        .args([
            "build",
            "--locked",
            "--offline",
            "--profile",
            "production",
            "--target",
            "wasm32-unknown-unknown",
            "--target-dir",
        ])
        .arg(&target)
        .args(["--package", "demo-epipe-guest", "--no-default-features"]);
    configure_canonical_toolchain_environment(
        &mut guest,
        &config.toolchain,
        &config.settings,
    )?;
    let guest_result = run_bracketed_build(
        config,
        initial_source,
        "wasm",
        guest,
        config.campaign_timeout,
        &logs.join("fresh-build-wasm.stdout"),
        &logs.join("fresh-build-wasm.stderr"),
    )?;
    if !external_cargo_config_absent(&config.repo, &config.settings)? {
        return Err(
            "external Cargo config appeared during fresh Wasm build".into()
        );
    }
    if ToolchainIdentity::capture(&config.repo, &config.settings)?
        != config.toolchain
    {
        return Err(
            "canonical Cargo/rustc identity changed during fresh Wasm build"
                .into(),
        );
    }
    config.toolchain.validate()?;
    if guest_result.run.timed_out
        || guest_result.run.descendants_cleaned
        || !guest_result.run.status.success()
    {
        return Err(format!(
            "fresh wasm production build failed: rc={} timed_out={} descendants_cleaned={}",
            status_code(guest_result.run.status),
            guest_result.run.timed_out,
            guest_result.run.descendants_cleaned
        ));
    }
    let native = target.join("production");
    config.self_executable = native.join("exp-epipe-auxiliary");
    config.primary = Some(native.join("epipe-primary-campaign"));
    config.foldpipe = Some(native.join("exp-foldpipe"));
    config.foldwindow = Some(native.join("exp-foldwindow"));
    config.runner = Some(native.join("cxl-guest-runner"));
    config.guest_wasm = Some(
        target
            .join("wasm32-unknown-unknown")
            .join("production")
            .join("demo_epipe_guest.wasm"),
    );
    config.guest_aot = None;
    for (name, path) in [
        ("self", Some(&config.self_executable)),
        ("primary", config.primary.as_ref()),
        ("foldpipe", config.foldpipe.as_ref()),
        ("foldwindow", config.foldwindow.as_ref()),
        ("runner", config.runner.as_ref()),
        ("wasm", config.guest_wasm.as_ref()),
    ] {
        require_file(path.map(PathBuf::as_path), name)?;
    }
    Ok((
        target,
        native_result.fallback_used || guest_result.fallback_used,
    ))
}

fn write_tool_versions(config: &Config, directory: &Path) -> AppResult<()> {
    let path = config.out.join("validate_v25_guest_auxiliary.tools.csv");
    let mut csv =
        CsvWriter::create(&path, &["name", "path", "sha256", "version"])?;
    for (name, tool, expected) in [
        ("gnu_time", &config.time_tool, &config.time_tool_identity),
        ("strace", &config.strace_tool, &config.strace_tool_identity),
        (
            "systemd_run",
            &config.systemd_run_tool,
            &config.systemd_run_tool_identity,
        ),
    ] {
        let stdout = directory.join(format!("{name}.version.stdout"));
        let stderr = directory.join(format!("{name}.version.stderr"));
        let mut command = Command::new(tool);
        command.arg("--version");
        let result = run_command_group(
            command,
            Duration::from_secs(5),
            &stdout,
            &stderr,
        )?;
        if result.timed_out
            || result.descendants_cleaned
            || !result.status.success()
        {
            return Err(format!("version probe failed for frozen tool {name}"));
        }
        let mut version = fs::read_to_string(&stdout).unwrap_or_default();
        version.push_str(&fs::read_to_string(&stderr).unwrap_or_default());
        let version = version
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| format!("frozen tool {name} emitted no version"))?;
        let digest = sha256_file(tool)?;
        if digest != expected.sha256 || version != expected.version {
            return Err(format!(
                "frozen {name} identity differs from the source-frozen contract: sha256={digest} version={version:?}"
            ));
        }
        csv.record([
            name,
            tool.to_string_lossy().as_ref(),
            digest.as_str(),
            version,
        ])?;
    }
    Ok(())
}

fn validate_artifact_source_binding(
    name: &str,
    artifact: &Path,
    repo: &Path,
    source_manifest: &BTreeMap<String, String>,
    frozen_directory: &Path,
    output: &mut CsvWriter,
) -> AppResult<()> {
    let artifact_metadata = fs::symlink_metadata(artifact).map_err(|e| {
        format!("stat source-bound artifact {}: {e}", artifact.display())
    })?;
    if artifact_metadata.file_type().is_symlink()
        || !artifact_metadata.is_file()
    {
        return Err(format!(
            "source-bound artifact must be a regular non-symlink file: {}",
            artifact.display()
        ));
    }
    let depfile = artifact.with_extension("d");
    let dep_metadata = fs::symlink_metadata(&depfile).map_err(|e| {
        format!(
            "source→binary binding for {name} requires Cargo depfile {}: {e}",
            depfile.display()
        )
    })?;
    if dep_metadata.file_type().is_symlink() || !dep_metadata.is_file() {
        return Err(format!(
            "depfile for {name} must be a regular non-symlink file: {}",
            depfile.display()
        ));
    }
    let text = fs::read_to_string(&depfile)
        .map_err(|e| format!("read depfile {}: {e}", depfile.display()))?
        .replace("\\\n", " ");
    let dependencies = text
        .split_once(':')
        .ok_or_else(|| {
            format!("depfile {} lacks target separator", depfile.display())
        })?
        .1;
    let artifact_hash = sha256_file(artifact)?;
    let depfile_hash = sha256_file(&depfile)?;
    let depfile_directory = frozen_directory.join("source-bindings");
    fs::create_dir_all(&depfile_directory).map_err(|e| {
        format!(
            "create frozen depfile directory {}: {e}",
            depfile_directory.display()
        )
    })?;
    let frozen_depfile = depfile_directory.join(format!("{name}.d"));
    fs::copy(&depfile, &frozen_depfile).map_err(|e| {
        format!(
            "freeze depfile {} to {}: {e}",
            depfile.display(),
            frozen_depfile.display()
        )
    })?;
    if sha256_file(&frozen_depfile)? != depfile_hash {
        return Err(format!("frozen depfile changed for {name}"));
    }
    let artifact_modified = artifact_metadata.modified().map_err(|e| {
        format!("read artifact mtime {}: {e}", artifact.display())
    })?;
    let mut local = BTreeSet::new();
    for token in dependencies.split_whitespace() {
        let dependency = PathBuf::from(token);
        if !dependency.is_absolute() || !dependency.starts_with(repo) {
            continue;
        }
        for source in regular_dependency_files(name, &dependency)? {
            let metadata = fs::symlink_metadata(&source).map_err(|e| {
                format!("stat {name} dependency {}: {e}", source.display())
            })?;
            let canonical = source.canonicalize().map_err(|e| {
                format!(
                    "canonicalize {name} dependency {}: {e}",
                    source.display()
                )
            })?;
            let relative =
                path_arg(canonical.strip_prefix(repo).map_err(|_| {
                    format!(
                        "{name} dependency escapes repository: {}",
                        canonical.display()
                    )
                })?)?;
            if relative.starts_with("target/") {
                continue;
            }
            let snapshot_hash =
                source_manifest.get(&relative).ok_or_else(|| {
                    format!(
                        "complete local dependency closure is absent from source snapshot: artifact={name} source={relative}"
                    )
                })?;
            let source_hash = sha256_file(&canonical)?;
            if &source_hash != snapshot_hash {
                return Err(format!(
                    "{name} dependency differs from source snapshot: {relative}"
                ));
            }
            if metadata.modified().map_err(|e| {
                format!("read source mtime {}: {e}", canonical.display())
            })? > artifact_modified
            {
                return Err(format!(
                    "artifact {name} predates dependency {relative}; rebuild required"
                ));
            }
            if local.insert(relative.clone()) {
                output.record([
                    name,
                    artifact_hash.as_str(),
                    frozen_depfile.to_string_lossy().as_ref(),
                    depfile_hash.as_str(),
                    relative.as_str(),
                    source_hash.as_str(),
                    snapshot_hash.as_str(),
                ])?;
            }
        }
    }
    let required = match name {
        "self_executable" => Some(
            "examples/cxl-experiments/runner/src/bin/epipe_auxiliary_campaign.rs",
        ),
        "runner" => Some("contrib/demo-cxl-guest-runner/src/main.rs"),
        "foldpipe" => {
            Some("examples/cxl-experiments/runner/src/bin/foldpipe.rs")
        }
        "foldwindow" => {
            Some("examples/cxl-experiments/runner/src/bin/foldwindow.rs")
        }
        "guest_wasm" => Some("contrib/demo-epipe-guest/src/lib.rs"),
        "primary" => Some(
            "examples/cxl-experiments/runner/src/bin/epipe_primary_campaign.rs",
        ),
        _ => None,
    };
    if local.is_empty() || required.is_some_and(|path| !local.contains(path)) {
        return Err(format!(
            "depfile {} does not bind artifact {name} to its required owned source {required:?}",
            depfile.display()
        ));
    }
    Ok(())
}

fn regular_dependency_files(
    name: &str,
    root: &Path,
) -> AppResult<Vec<PathBuf>> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).map_err(|e| {
            format!("stat {name} dependency {}: {e}", path.display())
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "{name} dependency closure contains a symlink: {}",
                path.display()
            ));
        }
        if metadata.is_file() {
            files.push(path);
            continue;
        }
        if !metadata.is_dir() {
            return Err(format!(
                "{name} dependency is neither a regular file nor a directory: {}",
                path.display()
            ));
        }
        let mut entries = fs::read_dir(&path)
            .map_err(|e| {
                format!(
                    "read {name} dependency directory {}: {e}",
                    path.display()
                )
            })?
            .map(|entry| {
                entry.map(|entry| entry.path()).map_err(|e| {
                    format!(
                        "read entry in {name} dependency directory {}: {e}",
                        path.display()
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if entries.is_empty() {
            return Err(format!(
                "{name} dependency closure contains an empty directory: {}",
                path.display()
            ));
        }
        entries.sort();
        pending.extend(entries.into_iter().rev());
    }
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "{name} dependency directory contains no regular files: {}",
            root.display()
        ));
    }
    Ok(files)
}

fn freeze_optional(
    name: &str,
    slot: &mut Option<PathBuf>,
    destination: &Path,
    manifest: &mut CsvWriter,
) -> AppResult<()> {
    if let Some(source) = slot.clone() {
        *slot = Some(freeze_one(name, &source, destination, manifest)?);
    }
    Ok(())
}

fn freeze_pinned_tool(
    name: &str,
    identity: &PinnedToolIdentity,
    destination: &Path,
    manifest: &mut CsvWriter,
) -> AppResult<PathBuf> {
    identity.validate()?;
    fs::copy(&identity.pinned.executable_path, destination).map_err(|e| {
        format!(
            "freeze pinned {name} from {} to {}: {e}",
            identity.path.display(),
            destination.display()
        )
    })?;
    File::open(destination)
        .and_then(|file| file.sync_all())
        .map_err(|e| {
            format!("sync frozen {name} {}: {e}", destination.display())
        })?;
    let digest = sha256_file(destination)?;
    if digest != identity.sha256 {
        return Err(format!(
            "frozen pinned {name} digest differs from contract: observed={digest} expected={}",
            identity.sha256
        ));
    }
    identity.validate()?;
    manifest.record([
        name,
        identity.path.to_string_lossy().as_ref(),
        destination.to_string_lossy().as_ref(),
        digest.as_str(),
    ])?;
    Ok(destination.to_path_buf())
}

fn freeze_one(
    name: &str,
    source: &Path,
    destination: &Path,
    manifest: &mut CsvWriter,
) -> AppResult<PathBuf> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|e| format!("stat frozen source {}: {e}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "frozen source must be a regular non-symlink file: {}",
            source.display()
        ));
    }
    fs::copy(source, destination).map_err(|e| {
        format!(
            "freeze {name} from {} to {}: {e}",
            source.display(),
            destination.display()
        )
    })?;
    File::open(destination)
        .and_then(|file| file.sync_all())
        .map_err(|e| {
            format!("sync frozen {name} {}: {e}", destination.display())
        })?;
    let digest = sha256_file(destination)?;
    manifest.record([
        name,
        source.to_string_lossy().as_ref(),
        destination.to_string_lossy().as_ref(),
        digest.as_str(),
    ])?;
    Ok(destination.to_path_buf())
}

fn source_manifest(
    repo: &Path,
    scopes: &[PathBuf],
) -> AppResult<BTreeMap<String, String>> {
    let mut files = BTreeSet::new();
    for scope in scopes {
        collect_source_files(scope, &mut files)?;
    }
    let mut manifest = BTreeMap::new();
    for file in files {
        let canonical = file.canonicalize().map_err(|e| {
            format!("canonicalize source {}: {e}", file.display())
        })?;
        let relative = canonical.strip_prefix(repo).map_err(|_| {
            format!("source escapes repository: {}", canonical.display())
        })?;
        let key = path_arg(relative)?;
        if manifest
            .insert(key.clone(), sha256_file(&canonical)?)
            .is_some()
        {
            return Err(format!("duplicate canonical source path {key}"));
        }
    }
    Ok(manifest)
}

fn audit_owned_source_manifest(
    repo: &Path,
    manifest: &BTreeMap<String, String>,
) -> AppResult<()> {
    for path in manifest.keys() {
        if !path.starts_with("3rd/")
            && matches!(
                Path::new(path).extension().and_then(OsStr::to_str),
                Some("sh" | "py")
            )
        {
            return Err(format!(
                "project-owned non-Rust script entered source closure: {path}"
            ));
        }
    }
    let bin_directory = repo.join("examples/cxl-experiments/runner/src/bin");
    for entry in fs::read_dir(&bin_directory).map_err(|e| {
        format!(
            "read Rust experiment drivers {}: {e}",
            bin_directory.display()
        )
    })? {
        let entry =
            entry.map_err(|e| format!("read Rust driver entry: {e}"))?;
        if entry
            .file_type()
            .map_err(|e| format!("stat Rust driver: {e}"))?
            .is_file()
            && entry.path().extension().and_then(OsStr::to_str) == Some("rs")
        {
            let relative =
                path_arg(entry.path().strip_prefix(repo).map_err(|_| {
                    format!(
                        "Rust driver escapes repository: {}",
                        entry.path().display()
                    )
                })?)?;
            if !manifest.contains_key(&relative) {
                return Err(format!(
                    "Rust experiment driver/fold tool missing from source closure: {relative}"
                ));
            }
        }
    }
    for required in [
        "contrib/demo-epipe-guest/src/lib.rs",
        "contrib/demo-cxl-guest-runner/src/main.rs",
        "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs",
        "crates/wasm-direct-core/src/epipe/mod.rs",
    ] {
        if !manifest.contains_key(required) {
            return Err(format!(
                "mandatory Rust architecture source missing: {required}"
            ));
        }
    }
    Ok(())
}

fn collect_source_files(
    path: &Path,
    output: &mut BTreeSet<PathBuf>,
) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("stat source path {}: {e}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("source symlink is forbidden: {}", path.display()));
    }
    if path.is_file() {
        if is_owned_source(path) {
            output.insert(path.to_path_buf());
        }
        return Ok(());
    }
    let entries = fs::read_dir(path)
        .map_err(|e| format!("read source scope {}: {e}", path.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!("read source entry under {}: {e}", path.display())
        })?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "source symlink is forbidden: {}",
                entry.path().display()
            ));
        }
        if file_type.is_dir() {
            if matches!(
                entry.file_name().to_str(),
                Some("target" | ".git" | "__pycache__")
            ) {
                continue;
            }
            collect_source_files(&entry.path(), output)?;
        } else if file_type.is_file() && is_owned_source(&entry.path()) {
            output.insert(entry.path());
        }
    }
    Ok(())
}

fn is_owned_source(path: &Path) -> bool {
    path.file_name().and_then(OsStr::to_str).is_some()
}

fn write_manifest(
    path: &Path,
    manifest: &BTreeMap<String, String>,
) -> AppResult<()> {
    let mut csv = CsvWriter::create(path, &["path", "sha256"])?;
    for (path, digest) in manifest {
        csv.record([path.as_str(), digest.as_str()])?;
    }
    Ok(())
}

/// Reads the driver source and answers its path, SHA-256 and byte count.
fn read_self_source(config: &Config) -> AppResult<(PathBuf, String, usize)> {
    let path = config.repo.join(
        "examples/cxl-experiments/runner/src/bin/epipe_auxiliary_campaign.rs",
    );
    let metadata = fs::symlink_metadata(&path).map_err(|e| {
        format!("stat auxiliary driver source {}: {e}", path.display())
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "auxiliary driver source must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    let bytes = fs::read(&path).map_err(|e| {
        format!("read auxiliary driver source {}: {e}", path.display())
    })?;
    Ok((path, sha256_hex(&bytes), bytes.len()))
}

fn create_source_snapshot(
    repo: &Path,
    snapshot: &Path,
    manifest: &BTreeMap<String, String>,
) -> AppResult<BTreeMap<String, String>> {
    if snapshot.exists() {
        return Err(format!(
            "source snapshot already exists: {}",
            snapshot.display()
        ));
    }
    fs::create_dir(snapshot).map_err(|e| {
        format!("create source snapshot {}: {e}", snapshot.display())
    })?;
    for (relative, expected_hash) in manifest {
        let source = repo.join(relative);
        let destination = snapshot.join(relative);
        if !source.starts_with(repo) || !destination.starts_with(snapshot) {
            return Err(format!(
                "source snapshot containment failure: {relative}"
            ));
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("create snapshot directory {}: {e}", parent.display())
            })?;
        }
        let bytes = fs::read(&source).map_err(|e| {
            format!("read source snapshot input {}: {e}", source.display())
        })?;
        if sha256_hex(&bytes) != *expected_hash {
            return Err(format!(
                "source changed while snapshotting: {}",
                source.display()
            ));
        }
        fs::write(&destination, &bytes).map_err(|e| {
            format!("write source snapshot {}: {e}", destination.display())
        })?;
        let copied = fs::read(&destination).map_err(|e| {
            format!("read back source snapshot {}: {e}", destination.display())
        })?;
        if copied != bytes {
            return Err(format!(
                "source snapshot is not byte exact: {}",
                destination.display()
            ));
        }
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o444))
            .map_err(|e| {
                format!(
                    "make source snapshot read-only {}: {e}",
                    destination.display()
                )
            })?;
    }
    make_directories_read_only(snapshot)?;
    snapshot_manifest(snapshot, manifest.keys())
}

fn make_directories_read_only(path: &Path) -> AppResult<()> {
    let mut directories = Vec::new();
    fn visit(path: &Path, directories: &mut Vec<PathBuf>) -> AppResult<()> {
        directories.push(path.to_path_buf());
        for entry in fs::read_dir(path).map_err(|e| {
            format!("read snapshot directory {}: {e}", path.display())
        })? {
            let entry = entry.map_err(|e| {
                format!("read snapshot entry under {}: {e}", path.display())
            })?;
            let kind = entry.file_type().map_err(|e| {
                format!("stat snapshot entry {}: {e}", entry.path().display())
            })?;
            if kind.is_symlink() {
                return Err(format!(
                    "snapshot contains forbidden symlink: {}",
                    entry.path().display()
                ));
            }
            if kind.is_dir() {
                visit(&entry.path(), directories)?;
            }
        }
        Ok(())
    }
    visit(path, &mut directories)?;
    directories.sort_by_key(|directory| {
        ::std::cmp::Reverse(directory.components().count())
    });
    for directory in directories {
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o555))
            .map_err(|e| {
                format!(
                    "make snapshot directory read-only {}: {e}",
                    directory.display()
                )
            })?;
    }
    Ok(())
}

fn snapshot_manifest<'a>(
    snapshot: &Path,
    relative_paths: impl Iterator<Item = &'a String>,
) -> AppResult<BTreeMap<String, String>> {
    let expected: BTreeSet<String> = relative_paths.cloned().collect();
    let mut observed = BTreeSet::new();
    fn visit(
        root: &Path,
        path: &Path,
        observed: &mut BTreeSet<String>,
    ) -> AppResult<()> {
        for entry in fs::read_dir(path).map_err(|e| {
            format!("read source snapshot {}: {e}", path.display())
        })? {
            let entry = entry.map_err(|e| {
                format!("read snapshot entry below {}: {e}", path.display())
            })?;
            let kind = entry.file_type().map_err(|e| {
                format!("stat snapshot path {}: {e}", entry.path().display())
            })?;
            if kind.is_symlink() {
                return Err(format!(
                    "snapshot contains forbidden symlink: {}",
                    entry.path().display()
                ));
            }
            if kind.is_dir() {
                visit(root, &entry.path(), observed)?;
            } else if kind.is_file() {
                let relative = entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|_| {
                        format!(
                            "snapshot path escapes root: {}",
                            entry.path().display()
                        )
                    })?
                    .to_path_buf();
                observed.insert(path_arg(&relative)?);
            } else {
                return Err(format!(
                    "snapshot contains non-regular path: {}",
                    entry.path().display()
                ));
            }
        }
        Ok(())
    }
    visit(snapshot, snapshot, &mut observed)?;
    if observed != expected {
        return Err(format!(
            "snapshot file set differs: observed={} expected={}",
            observed.len(),
            expected.len()
        ));
    }
    let mut manifest = BTreeMap::new();
    for relative in &expected {
        let path = snapshot.join(relative);
        let metadata = fs::symlink_metadata(&path).map_err(|e| {
            format!("stat snapshot file {}: {e}", path.display())
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!(
                "snapshot path is not a regular non-symlink file: {}",
                path.display()
            ));
        }
        manifest.insert(relative.clone(), sha256_file(&path)?);
    }
    Ok(manifest)
}

fn sha256_file(path: &Path) -> AppResult<String> {
    let file = File::open(path)
        .map_err(|e| format!("open {} for SHA-256: {e}", path.display()))?;
    sha256_read(file)
        .map_err(|e| format!("read {} for SHA-256: {e}", path.display()))
}

fn ensure_payload(path: &Path, bytes: u64, seed: u64) -> AppResult<String> {
    if path.exists() {
        let length = fs::metadata(path)
            .map_err(|e| format!("stat payload {}: {e}", path.display()))?
            .len();
        if length != bytes {
            return Err(format!(
                "existing payload {} has {length} bytes, expected {bytes}",
                path.display()
            ));
        }
        return sha256_file(path);
    }
    let file = File::create(path)
        .map_err(|e| format!("create payload {}: {e}", path.display()))?;
    let mut writer = BufWriter::with_capacity(1024 * 1024, file);
    let mut rng = SplitMix64::new(seed ^ bytes);
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut remaining = bytes;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(buffer.len().to_u64()))
            .expect("bounded buffer length");
        for chunk in buffer[..count].chunks_mut(8) {
            let word = rng.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        writer
            .write_all(&buffer[..count])
            .map_err(|e| format!("write payload {}: {e}", path.display()))?;
        remaining -= count.to_u64();
    }
    writer
        .flush()
        .map_err(|e| format!("flush payload {}: {e}", path.display()))?;
    sha256_file(path)
}

fn seeded_payload_sha256(bytes: u64, seed: u64) -> String {
    let mut state = Sha256::new();
    let mut rng = SplitMix64::new(seed ^ bytes);
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut remaining = bytes;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(buffer.len().to_u64()))
            .expect("bounded buffer length");
        for chunk in buffer[..count].chunks_mut(8) {
            let word = rng.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        state.update(&buffer[..count]);
        remaining -= count.to_u64();
    }
    hex(&state.finalize())
}

fn fresh_nonzero_run_tag() -> AppResult<u64> {
    let mut random = File::open("/dev/urandom")
        .map_err(|e| format!("open OS randomness for run tag: {e}"))?;
    loop {
        let mut bytes = [0u8; 8];
        random
            .read_exact(&mut bytes)
            .map_err(|e| format!("read OS randomness for run tag: {e}"))?;
        let tag = u64::from_le_bytes(bytes);
        if tag != 0 {
            return Ok(tag);
        }
    }
}

fn validate_profile_payload(
    path: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
    fold: Fold,
    expected_fold: u64,
) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("stat profile payload {}: {e}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() != expected_bytes
    {
        return Err(format!(
            "profile payload is not the expected regular file/length: {}",
            path.display()
        ));
    }
    let observed_sha256 = sha256_file(path)?;
    let observed_fold = hash_fold_file(path, fold)?;
    if observed_sha256 != expected_sha256 || observed_fold != expected_fold {
        return Err(format!(
            "profile payload changed: sha256={observed_sha256} fold={observed_fold}, expected sha256={expected_sha256} fold={expected_fold}"
        ));
    }
    Ok(())
}

fn regular_file_identity(metadata: &fs::Metadata) -> RegularFileIdentity {
    RegularFileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
    }
}

fn system_page_size() -> AppResult<u64> {
    let value = unsafe { ::libc::sysconf(::libc::_SC_PAGESIZE) };
    u64::try_from(value)
        .ok()
        .filter(|page_size| *page_size != 0)
        .ok_or_else(|| {
            "sysconf(_SC_PAGESIZE) returned no positive page size".into()
        })
}

fn current_vm_lck_bytes() -> AppResult<u64> {
    let text = fs::read_to_string("/proc/self/status").map_err(|error| {
        format!("read /proc/self/status for VmLck: {error}")
    })?;
    let rows = text
        .lines()
        .filter(|line| line.starts_with("VmLck:"))
        .collect::<Vec<_>>();
    if rows.len() != 1 {
        return Err(format!(
            "/proc/self/status has {} VmLck rows, expected one",
            rows.len()
        ));
    }
    let fields = rows[0].split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() != 3 || fields[0] != "VmLck:" || fields[2] != "kB" {
        return Err(format!("noncanonical VmLck row: {:?}", rows[0]));
    }
    canonical_decimal_u64("VmLck kB", fields[1])?
        .checked_mul(1024)
        .ok_or_else(|| "VmLck byte count overflows u64".into())
}

fn resident_page_count(
    address: *mut ::libc::c_void,
    mapped_length: usize,
    page_count: u64,
) -> AppResult<u64> {
    let vector_length = usize::try_from(page_count)
        .map_err(|_| "profile residency page count exceeds usize")?;
    let mut residency = vec![0_u8; vector_length];
    if unsafe {
        ::libc::mincore(address, mapped_length, residency.as_mut_ptr())
    } != 0
    {
        return Err(format!(
            "mincore profile payload mapping: {}",
            io::Error::last_os_error()
        ));
    }
    u64::try_from(residency.into_iter().filter(|entry| entry & 1 == 1).count())
        .map_err(|_| {
            String::from("mincore residency exceeds the 64-bit page domain")
        })
}

fn sha256_file_handle(file: &File, scope: &str) -> AppResult<String> {
    let mut reader = file
        .try_clone()
        .map_err(|error| format!("clone {scope} for SHA-256: {error}"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| format!("seek {scope} for SHA-256: {error}"))?;
    sha256_read(reader)
        .map_err(|error| format!("read {scope} for SHA-256: {error}"))
}

impl PinnedProfilePayload {
    fn acquire(
        path: &Path,
        expected_bytes: u64,
        expected_sha256: &str,
        fold: Fold,
        expected_fold: u64,
    ) -> AppResult<Self> {
        let path_metadata = fs::symlink_metadata(path).map_err(|error| {
            format!("stat profile residency path {}: {error}", path.display())
        })?;
        if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
            return Err(format!(
                "profile residency input is not a regular non-symlink file: {}",
                path.display()
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(::libc::O_CLOEXEC | ::libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| {
                format!(
                    "open profile residency input {} O_RDONLY/O_NOFOLLOW: {error}",
                    path.display()
                )
            })?;
        let fd_metadata = file.metadata().map_err(|error| {
            format!("fstat profile residency input {}: {error}", path.display())
        })?;
        let identity = regular_file_identity(&fd_metadata);
        if identity != regular_file_identity(&path_metadata)
            || identity.length != expected_bytes
        {
            return Err(format!(
                "profile residency path/fd identity or length differs: path={} fd={identity:?} expected_bytes={expected_bytes}",
                path.display()
            ));
        }
        let mapped_length = usize::try_from(identity.length)
            .map_err(|_| "profile residency mapping length exceeds usize")?;
        if mapped_length == 0 {
            return Err("profile residency mapping cannot be empty".into());
        }
        let page_size = system_page_size()?;
        let page_count = identity.length.div_ceil(page_size);
        let locked_bytes = page_count
            .checked_mul(page_size)
            .ok_or("profile residency locked byte count overflows")?;
        let vmlck_baseline_bytes = current_vm_lck_bytes()?;
        let address = unsafe {
            ::libc::mmap(
                ::std::ptr::null_mut(),
                mapped_length,
                ::libc::PROT_READ,
                ::libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if address == ::libc::MAP_FAILED {
            return Err(format!(
                "mmap profile payload {} MAP_SHARED/PROT_READ: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let mut guard = Self {
            file,
            path: path.to_path_buf(),
            address,
            mapped_length,
            identity,
            page_size,
            page_count,
            locked_bytes,
            vmlck_baseline_bytes,
            vmlck_pinned_bytes: 0,
            resident_pages_before: 0,
            payload_sha256_before: String::new(),
            expected_fold_value: expected_fold,
            fold,
            active: true,
        };
        if unsafe { ::libc::mlock(guard.address, guard.mapped_length) } != 0 {
            return Err(format!(
                "mlock profile payload {}: {}",
                guard.path.display(),
                io::Error::last_os_error()
            ));
        }
        guard.vmlck_pinned_bytes = current_vm_lck_bytes()?;
        let expected_pinned = guard
            .vmlck_baseline_bytes
            .checked_add(guard.locked_bytes)
            .ok_or("profile residency pinned VmLck overflows")?;
        if guard.vmlck_pinned_bytes != expected_pinned {
            return Err(format!(
                "profile residency VmLck delta differs: baseline={} pinned={} expected_delta={}",
                guard.vmlck_baseline_bytes,
                guard.vmlck_pinned_bytes,
                guard.locked_bytes
            ));
        }
        guard.resident_pages_before = resident_page_count(
            guard.address,
            guard.mapped_length,
            guard.page_count,
        )?;
        if guard.resident_pages_before != guard.page_count {
            return Err(format!(
                "profile payload lacks resident pages after mlock: resident={} pages={}",
                guard.resident_pages_before, guard.page_count
            ));
        }
        guard.payload_sha256_before =
            sha256_file_handle(&guard.file, "pinned profile payload")?;
        let observed_fold =
            hash_fold_file_handle(&guard.file, fold, "pinned profile payload")?;
        if guard.payload_sha256_before != expected_sha256
            || observed_fold != expected_fold
        {
            return Err(format!(
                "pinned profile payload differs before measurement: sha256={} fold={observed_fold}",
                guard.payload_sha256_before
            ));
        }
        Ok(guard)
    }

    fn finish(mut self) -> AppResult<ProfileInputResidencyEvidence> {
        let resident_pages_after = resident_page_count(
            self.address,
            self.mapped_length,
            self.page_count,
        )?;
        let fd_identity = regular_file_identity(&self.file.metadata().map_err(
            |error| {
                format!(
                    "fstat pinned profile payload {} after measurement: {error}",
                    self.path.display()
                )
            },
        )?);
        let path_metadata = fs::symlink_metadata(&self.path).map_err(|error| {
            format!(
                "stat pinned profile payload path {} after measurement: {error}",
                self.path.display()
            )
        })?;
        let path_identity = regular_file_identity(&path_metadata);
        let fd_identity_stable = fd_identity == self.identity;
        let path_identity_stable = !path_metadata.file_type().is_symlink()
            && path_metadata.is_file()
            && path_identity == self.identity;
        let payload_sha256_after =
            sha256_file_handle(&self.file, "pinned profile payload")?;
        let observed_fold_value_after = hash_fold_file_handle(
            &self.file,
            self.fold,
            "pinned profile payload",
        )?;
        let munlock_result =
            unsafe { ::libc::munlock(self.address, self.mapped_length) };
        let munlock_error = (munlock_result != 0)
            .then(|| io::Error::last_os_error().to_string());
        let munmap_result =
            unsafe { ::libc::munmap(self.address, self.mapped_length) };
        let munmap_error = (munmap_result != 0)
            .then(|| io::Error::last_os_error().to_string());
        if munmap_result == 0 {
            self.active = false;
        }
        let vmlck_restored_bytes = current_vm_lck_bytes()?;
        if let Some(error) = munlock_error {
            return Err(format!(
                "munlock pinned profile payload {}: {error}",
                self.path.display()
            ));
        }
        if let Some(error) = munmap_error {
            return Err(format!(
                "munmap pinned profile payload {}: {error}",
                self.path.display()
            ));
        }
        if resident_pages_after != self.page_count
            || !fd_identity_stable
            || !path_identity_stable
            || payload_sha256_after != self.payload_sha256_before
            || observed_fold_value_after != self.expected_fold_value
            || vmlck_restored_bytes != self.vmlck_baseline_bytes
        {
            return Err(format!(
                "profile payload residency/identity changed across measurement: pages={resident_pages_after}/{} fd_stable={} path_stable={} sha_stable={} fold_stable={} vmlck={vmlck_restored_bytes}/{}",
                self.page_count,
                u8::from(fd_identity_stable),
                u8::from(path_identity_stable),
                u8::from(payload_sha256_after == self.payload_sha256_before),
                u8::from(observed_fold_value_after == self.expected_fold_value),
                self.vmlck_baseline_bytes,
            ));
        }
        Ok(ProfileInputResidencyEvidence {
            payload_path: path_arg(&self.path)?,
            identity: self.identity,
            page_size: self.page_size,
            page_count: self.page_count,
            mapped_bytes: self.identity.length,
            locked_bytes: self.locked_bytes,
            vmlck_baseline_bytes: self.vmlck_baseline_bytes,
            vmlck_pinned_bytes: self.vmlck_pinned_bytes,
            vmlck_restored_bytes,
            resident_pages_before: self.resident_pages_before,
            resident_pages_after,
            payload_sha256_before: self.payload_sha256_before.clone(),
            payload_sha256_after,
            expected_fold_value: self.expected_fold_value,
            observed_fold_value_after,
        })
    }
}

impl Drop for PinnedProfilePayload {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        unsafe {
            ::libc::munlock(self.address, self.mapped_length);
            ::libc::munmap(self.address, self.mapped_length);
        }
        self.active = false;
    }
}

fn profile_input_residency_record(
    schedule_index: usize,
    row: &ScheduleRow,
    evidence: &ProfileInputResidencyEvidence,
) -> Vec<String> {
    vec![
        "supervisor-pinned-same-inode-profile-input".into(),
        schedule_index.to_string(),
        row.block.to_string(),
        row.fold.as_str().into(),
        row.rotation.to_string(),
        row.position.to_string(),
        row.arm.as_str().into(),
        row.stream_bytes.to_string(),
        evidence.payload_path.clone(),
        evidence.identity.device.to_string(),
        evidence.identity.inode.to_string(),
        evidence.identity.length.to_string(),
        evidence.page_size.to_string(),
        evidence.page_count.to_string(),
        evidence.mapped_bytes.to_string(),
        evidence.locked_bytes.to_string(),
        evidence.vmlck_baseline_bytes.to_string(),
        evidence.vmlck_pinned_bytes.to_string(),
        evidence.vmlck_restored_bytes.to_string(),
        evidence.resident_pages_before.to_string(),
        evidence.resident_pages_after.to_string(),
        "1".into(),
        "1".into(),
        evidence.payload_sha256_before.clone(),
        evidence.payload_sha256_after.clone(),
        evidence.expected_fold_value.to_string(),
        evidence.observed_fold_value_after.to_string(),
        "1".into(),
        "1".into(),
        "1".into(),
        "1".into(),
        "pass".into(),
        String::new(),
    ]
}

fn dry_run_profile_input_residency_record(
    schedule_index: usize,
    row: &ScheduleRow,
    payload: &Path,
) -> AppResult<Vec<String>> {
    Ok(vec![
        "supervisor-pinned-same-inode-profile-input".into(),
        schedule_index.to_string(),
        row.block.to_string(),
        row.fold.as_str().into(),
        row.rotation.to_string(),
        row.position.to_string(),
        row.arm.as_str().into(),
        row.stream_bytes.to_string(),
        path_arg(payload)?,
        "0".into(),
        "0".into(),
        row.stream_bytes.to_string(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "dry_run".into(),
        "dry_run".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "dry_run".into(),
        "not_executed_dry_run".into(),
    ])
}

fn validate_cgroup_memory_peak(
    peak: Option<&ProcessGroupMemoryPeak>,
) -> AppResult<()> {
    let peak = peak.ok_or("cgroup-v2 memory sampler did not run")?;
    if peak.sample_attempts == 0
        || peak.complete_samples == 0
        || !peak.cgroup_observed
    {
        return Err(
            "cgroup-v2 memory sampler produced no complete scope snapshot"
                .into(),
        );
    }
    if peak.sample_errors != 0 || peak.cgroup_integrity_errors != 0 {
        return Err(format!(
            "cgroup-v2 memory sampler recorded {} integrity errors",
            peak.cgroup_integrity_errors
        ));
    }
    if !peak.completion_observed || !peak.release_written {
        return Err("cgroup-v2 peak was not captured across the completion/release barrier".into());
    }
    if peak.complete_samples <= peak.completion_sample_floor {
        return Err(
            "cgroup-v2 peak lacks a valid post-completion scope snapshot"
                .into(),
        );
    }
    if !peak.cgroup_removed {
        return Err(
            "cgroup-v2 scope remained present after bounded cleanup".into()
        );
    }
    if peak.cgroup_path.is_empty()
        || !peak.cgroup_parent_write_open_control
        || peak.cgroup_peak_bytes == 0
        || peak.cgroup_max_members == 0
        || peak.cgroup_pids_peak == 0
        || peak.cgroup_pids_peak < peak.cgroup_max_members.to_u64()
    {
        return Err(
            "cgroup-v2 memory scope snapshot is structurally incomplete".into(),
        );
    }
    if peak.cgroup_low_events != 0
        || peak.cgroup_high_events != 0
        || peak.cgroup_max_events != 0
        || peak.cgroup_oom_events != 0
        || peak.cgroup_oom_kill_events != 0
        || peak.cgroup_oom_group_kill_events != 0
        || peak.cgroup_swap_high_events != 0
        || peak.cgroup_swap_max_events != 0
        || peak.cgroup_swap_peak_bytes != 0
    {
        return Err(format!(
            "cgroup-v2 scope used swap or recorded a memory-control event: swap_peak={} low={} high={} max={} oom={} oom_kill={} oom_group_kill={} swap_high={} swap_max_or_fail={}",
            peak.cgroup_swap_peak_bytes,
            peak.cgroup_low_events,
            peak.cgroup_high_events,
            peak.cgroup_max_events,
            peak.cgroup_oom_events,
            peak.cgroup_oom_kill_events,
            peak.cgroup_oom_group_kill_events,
            peak.cgroup_swap_high_events,
            peak.cgroup_swap_max_events,
        ));
    }
    Ok(())
}

fn memory_control_snapshot_pass(
    result: &RunResult,
    split: bool,
    min_split_members: usize,
) -> bool {
    if !result.status.success()
        || result.timed_out
        || result.descendants_cleaned
    {
        return false;
    }
    let Some(peak) = result.memory_peak.as_ref() else {
        return false;
    };
    if validate_cgroup_memory_peak(Some(peak)).is_err() {
        return false;
    }
    if split {
        peak.cgroup_pids_peak >= min_split_members.to_u64()
            && peak.cgroup_max_members >= min_split_members
    } else {
        peak.cgroup_max_members >= 1
    }
}

fn cgroup_scope_unit(kind: &str, token: u64) -> AppResult<String> {
    if token == 0
        || kind.is_empty()
        || !kind.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
        })
    {
        return Err("cgroup scope kind/token is not canonical".into());
    }
    Ok(format!("epipe-{kind}-{token:016x}"))
}

fn expected_user_scope_path(unit: &str) -> PathBuf {
    let uid = unsafe { ::libc::geteuid() };
    PathBuf::from(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}.scope"
    ))
}

fn scoped_command(config: &Config, unit: &str, program: &Path) -> Command {
    let mut command = Command::new(&config.systemd_run_tool);
    command
        .args([
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--expand-environment=no",
        ])
        .arg("--slice=app.slice")
        .arg(format!("--unit={unit}"))
        .arg("--property=MemoryAccounting=yes")
        .arg("--")
        .arg(program);
    command
}

fn cgroup_scope_spec(
    logs: &Path,
    write_root: &Path,
    unit: String,
    kind: &str,
    token: &str,
    cleanup_timeout: Duration,
) -> CgroupScopeSpec {
    CgroupScopeSpec {
        expected_relative_path: expected_user_scope_path(&unit),
        completion_path: logs.join(format!("{unit}.complete")),
        release_path: logs.join(format!("{unit}.release")),
        expected_completion: format!(
            "EPIPE_CGROUP_COMPLETE v=1 kind={kind} token={token}\n"
        ),
        expected_release: format!(
            "EPIPE_CGROUP_RELEASE v=1 kind={kind} token={token}\n"
        ),
        cleanup_timeout,
        write_root: write_root.to_path_buf(),
        unit,
    }
}

fn add_cgroup_barrier_arguments(
    command: &mut Command,
    spec: &CgroupScopeSpec,
    token: &str,
    timeout: Duration,
) {
    command
        .arg("--completion-barrier")
        .arg(&spec.completion_path)
        .arg("--release-barrier")
        .arg(&spec.release_path)
        .arg("--barrier-token")
        .arg(token)
        .arg("--barrier-timeout-ms")
        .arg(timeout.as_millis().to_string());
}

fn run_landlock_live_control(config: &Config, logs: &Path) -> AppResult<bool> {
    let mut csv = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_landlock_cgroup_control.csv"),
        &PROFILE_LANDLOCK_CONTROL_HEADER,
    )?;
    let rule_sha256 = sha256_hex(LANDLOCK_RULE_SCHEMA.as_bytes());
    if config.dry_run {
        csv.record([
            "landlock_direct_cgroup_file_write_open".into(),
            config.profile_landlock_abi.to_string(),
            LANDLOCK_MIN_ABI.to_string(),
            "write-file".into(),
            LANDLOCK_RULE_SCHEMA.into(),
            rule_sha256,
            path_arg(&config.out)?,
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),
            "not_executed_dry_run".into(),
            "0".into(),
        ])?;
        return Ok(false);
    }
    validate_no_inherited_writable_cgroup_fd()?;
    let run_tag = fresh_nonzero_run_tag()?;
    let token = format!("{run_tag:016x}");
    let unit = cgroup_scope_unit("landlock-control", run_tag)?;
    let scope = cgroup_scope_spec(
        logs,
        &config.out,
        unit,
        "landlock-live-control",
        &token,
        config.profile_cgroup_cleanup_timeout,
    );
    let expected_relative = scope.expected_relative_path.clone();
    let stdout = logs.join("landlock-cgroup-control.stdout");
    let stderr = logs.join("landlock-cgroup-control.stderr");
    let allowed_probe = logs.join("landlock-allowed-write.probe");
    File::create(&allowed_probe).map_err(|error| {
        format!(
            "create Landlock allowed-write probe {}: {error}",
            allowed_probe.display()
        )
    })?;
    let mut command =
        scoped_command(config, &scope.unit, &config.self_executable);
    command
        .arg("__landlock-live-control")
        .arg("--expected-scope")
        .arg(&expected_relative)
        .arg("--allowed-probe")
        .arg(&allowed_probe);
    add_cgroup_barrier_arguments(
        &mut command,
        &scope,
        &token,
        Duration::from_millis(config.readiness_timeout_ms),
    );
    let result = run_command_group_profiled(
        command,
        config.arm_timeout,
        &stdout,
        &stderr,
        config.profile_memory_sample_interval,
        scope,
    )?;
    let expected_stdout = format!(
        "EPIPE_LANDLOCK_CONTROL v=1 abi={} rule_sha256={} allowed_write=1 app_slice_cgroup_write_denied=1 own_scope_cgroup_write_denied=1\n",
        config.profile_landlock_abi, rule_sha256
    );
    let observed_stdout = fs::read_to_string(&stdout)
        .map_err(|error| format!("read Landlock control stdout: {error}"))?;
    let observed_stderr = fs::read(&stderr)
        .map_err(|error| format!("read Landlock control stderr: {error}"))?;
    let allowed_record =
        fs::read_to_string(&allowed_probe).map_err(|error| {
            format!("read Landlock allowed-write probe: {error}")
        })?;
    let parent_unrestricted_write_open = result
        .memory_peak
        .as_ref()
        .is_some_and(|peak| peak.cgroup_parent_write_open_control);
    let scope_valid =
        validate_cgroup_memory_peak(result.memory_peak.as_ref()).is_ok();
    let completion_observed = result
        .memory_peak
        .as_ref()
        .is_some_and(|peak| peak.completion_observed);
    let release_written = result
        .memory_peak
        .as_ref()
        .is_some_and(|peak| peak.release_written);
    let cgroup_removed = result
        .memory_peak
        .as_ref()
        .is_some_and(|peak| peak.cgroup_removed);
    atomic_publish_text(
        &logs.join("landlock-cgroup-control.scope"),
        &landlock_scope_record(
            true,
            parent_unrestricted_write_open,
            scope_valid,
            completion_observed,
            release_written,
            cgroup_removed,
        ),
    )?;
    let pass = result.status.success()
        && !result.timed_out
        && !result.descendants_cleaned
        && observed_stdout == expected_stdout
        && observed_stderr.is_empty()
        && allowed_record == "EPIPE_LANDLOCK_ALLOWED_WRITE v=1\n"
        && scope_valid;
    csv.record([
        "landlock_direct_cgroup_file_write_open".into(),
        config.profile_landlock_abi.to_string(),
        LANDLOCK_MIN_ABI.to_string(),
        "write-file".into(),
        LANDLOCK_RULE_SCHEMA.into(),
        rule_sha256,
        path_arg(&config.out)?,
        "1".into(),
        usize::from(allowed_record == "EPIPE_LANDLOCK_ALLOWED_WRITE v=1\n")
            .to_string(),
        usize::from(
            observed_stdout.contains("app_slice_cgroup_write_denied=1"),
        )
        .to_string(),
        usize::from(
            observed_stdout.contains("own_scope_cgroup_write_denied=1"),
        )
        .to_string(),
        usize::from(parent_unrestricted_write_open).to_string(),
        usize::from(scope_valid).to_string(),
        status_code(result.status).to_string(),
        usize::from(result.timed_out).to_string(),
        usize::from(result.descendants_cleaned).to_string(),
        if pass { "ok" } else { "failed" }.into(),
        usize::from(pass).to_string(),
    ])?;
    if !pass {
        return Err(format!(
            "Landlock direct cgroup-file write-open control failed: rc={} timed_out={} descendants_cleaned={} stdout={observed_stdout:?} stderr={:?} allowed_probe={allowed_record:?} scope_valid={scope_valid}",
            status_code(result.status),
            result.timed_out,
            result.descendants_cleaned,
            String::from_utf8_lossy(&observed_stderr),
        ));
    }
    Ok(true)
}

fn run_memory_sampler_controls(
    config: &Config,
    logs: &Path,
) -> AppResult<bool> {
    let mut csv = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_memory_sampler_controls.csv"),
        &PROFILE_MEMORY_CONTROL_HEADER,
    )?;
    if config.dry_run {
        for (name, requested, children) in [
            ("baseline", 0, 1),
            ("single_private", config.profile_memory_control_bytes, 1),
            ("split_private", config.profile_memory_control_bytes, 2),
        ] {
            csv.record([
                name.into(),
                requested.to_string(),
                children.to_string(),
                String::new(),
                config
                    .profile_memory_sample_interval
                    .as_millis()
                    .to_string(),
                "0".into(),
                "0".into(),
                String::new(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                String::new(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "dry_run".into(),
                "not_executed_dry_run".into(),
                "0".into(),
            ])?;
        }
        return Ok(false);
    }
    let mut observations = Vec::new();
    for (name, scope_kind, command_name, requested, split, children) in [
        (
            "baseline",
            "memory-baseline",
            "__memory-control",
            0,
            false,
            1usize,
        ),
        (
            "single_private",
            "memory-single",
            "__memory-control",
            config.profile_memory_control_bytes,
            false,
            1usize,
        ),
        (
            "split_private",
            "memory-split",
            "__memory-control-split",
            config.profile_memory_control_bytes,
            true,
            2usize,
        ),
    ] {
        let run_tag = fresh_nonzero_run_tag()?;
        let token = format!("{run_tag:016x}");
        let unit = cgroup_scope_unit(scope_kind, run_tag)?;
        let barrier_kind = command_name.trim_start_matches("__");
        let scope = cgroup_scope_spec(
            logs,
            &config.out,
            unit,
            barrier_kind,
            &token,
            config.profile_cgroup_cleanup_timeout,
        );
        let stdout = logs.join(format!("memory-control.{name}.stdout"));
        let stderr = logs.join(format!("memory-control.{name}.stderr"));
        let mut command =
            scoped_command(config, &scope.unit, &config.self_executable);
        command
            .arg(command_name)
            .arg("--bytes")
            .arg(requested.to_string())
            .arg("--hold-ms")
            .arg(config.profile_memory_control_hold.as_millis().to_string());
        add_cgroup_barrier_arguments(
            &mut command,
            &scope,
            &token,
            Duration::from_millis(config.readiness_timeout_ms),
        );
        let result = run_command_group_profiled(
            command,
            config.arm_timeout,
            &stdout,
            &stderr,
            config.profile_memory_sample_interval,
            scope,
        )?;
        observations.push((name, requested, children, split, result));
    }
    let baseline_peak = observations
        .first()
        .and_then(|(_, _, _, _, result)| result.memory_peak.as_ref())
        .map(|peak| peak.cgroup_peak_bytes)
        .ok_or("cgroup baseline control lacks a memory snapshot")?;
    let mut all_pass = true;
    for (name, requested, children, split, result) in observations {
        let empty = ProcessGroupMemoryPeak::default();
        let peak = result.memory_peak.as_ref().unwrap_or(&empty);
        let delta = peak.cgroup_peak_bytes.saturating_sub(baseline_peak);
        let allocation_visible = requested == 0
            || delta.to_f64_rounded()
                >= requested.to_f64_rounded()
                    * config.profile_memory_control_min_delta_ratio;
        let pass = memory_control_snapshot_pass(
            &result,
            split,
            config.profile_memory_control_min_split_members,
        ) && allocation_visible;
        all_pass &= pass;
        let reason = if pass {
            String::new()
        } else {
            "cgroup_control_did_not_recover_predeclared_allocation_delta_or_membership".into()
        };
        csv.record([
            name.into(),
            requested.to_string(),
            children.to_string(),
            peak.cgroup_unit.clone(),
            config
                .profile_memory_sample_interval
                .as_millis()
                .to_string(),
            peak.sample_attempts.to_string(),
            peak.cgroup_pre_scope_observations.to_string(),
            peak.complete_samples.to_string(),
            peak.cgroup_lifecycle_incomplete.to_string(),
            peak.cgroup_integrity_errors.to_string(),
            peak.first_integrity_error.clone(),
            peak.cgroup_path.clone(),
            usize::from(peak.cgroup_parent_write_open_control).to_string(),
            peak.cgroup_peak_bytes.to_string(),
            baseline_peak.to_string(),
            delta.to_string(),
            peak.cgroup_max_members.to_string(),
            peak.cgroup_pids_peak.to_string(),
            peak.cgroup_major_faults.to_string(),
            peak.cgroup_swap_peak_bytes.to_string(),
            peak.cgroup_low_events.to_string(),
            peak.cgroup_high_events.to_string(),
            peak.cgroup_max_events.to_string(),
            peak.cgroup_oom_events.to_string(),
            peak.cgroup_oom_kill_events.to_string(),
            peak.cgroup_oom_group_kill_events.to_string(),
            peak.cgroup_swap_high_events.to_string(),
            peak.cgroup_swap_max_events.to_string(),
            usize::from(peak.completion_observed).to_string(),
            peak.completion_sample_floor.to_string(),
            usize::from(peak.release_written).to_string(),
            usize::from(peak.cgroup_removed).to_string(),
            status_code(result.status).to_string(),
            usize::from(result.timed_out).to_string(),
            usize::from(result.descendants_cleaned).to_string(),
            if result.status.success() {
                "ok"
            } else {
                "failed"
            }
            .into(),
            reason,
            usize::from(pass).to_string(),
        ])?;
    }
    Ok(all_pass)
}

fn run_profile(config: &Config, logs: &Path) -> AppResult<(usize, bool)> {
    let landlock_control_pass = run_landlock_live_control(config, logs)?;
    let schedule = profile_schedule(
        config.profile_blocks,
        &config.profile_folds,
        &config.profile_streams,
        config.profile_seed,
    );
    let schedule_path =
        config.out.join("validate_v25_guest_resources_schedule.csv");
    let mut schedule_csv =
        CsvWriter::create(&schedule_path, &PROFILE_SCHEDULE_HEADER)?;
    for row in &schedule {
        schedule_csv.record([
            "resource_only_actual_guest_command_tree".into(),
            row.block.to_string(),
            row.fold.as_str().into(),
            row.rotation.to_string(),
            row.position.to_string(),
            row.arm.as_str().into(),
            row.stream_bytes.to_string(),
        ])?;
    }
    let raw_path = config.out.join("validate_v25_guest_resources.csv");
    let mut raw = CsvWriter::create(&raw_path, &PROFILE_HEADER)?;
    let memory_path = config
        .out
        .join("validate_v25_guest_resource_cgroup_memory.csv");
    let mut memory =
        CsvWriter::create(&memory_path, &PROFILE_CGROUP_MEMORY_HEADER)?;
    let mut terminals = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_resources_terminals.csv"),
        &PROFILE_TERMINAL_HEADER,
    )?;
    let mut residency = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_profile_input_residency.csv"),
        &PROFILE_INPUT_RESIDENCY_HEADER,
    )?;
    if config.dry_run {
        for (index, row) in schedule.iter().enumerate() {
            raw.record(profile_record(
                row,
                0.0,
                None,
                row.stream_bytes,
                "dry_run",
                "not_executed_dry_run",
                0,
            ))?;
            terminals.record([
                "resource_only_actual_guest_command_tree".into(),
                row.block.to_string(),
                row.fold.as_str().into(),
                row.rotation.to_string(),
                row.position.to_string(),
                row.arm.as_str().into(),
                "dry_run".into(),
                "dry_run".into(),
                "0".into(),
                "0".into(),
                "0".into(),
                "dry_run".into(),
                "0".into(),
            ])?;
            memory.record(profile_cgroup_memory_record(
                row,
                row.stream_bytes,
                "",
                None,
                "dry_run",
                "not_executed_dry_run",
            ))?;
            residency.record(dry_run_profile_input_residency_record(
                index + 1,
                row,
                &config
                    .out
                    .join(format!("profile_payload_{}.bin", row.stream_bytes)),
            )?)?;
        }
        run_memory_sampler_controls(config, logs)?;
        write_dry_run_profile_proposition(config)?;
        write_dry_run_profile_cgroup_proposition(config)?;
        return Ok((0, false));
    }
    let memory_controls_pass = run_memory_sampler_controls(config, logs)?;
    let mut payloads = BTreeMap::new();
    for (index, &stream_bytes) in config.profile_streams.iter().enumerate() {
        let payload = config
            .out
            .join(format!("profile_payload_{stream_bytes}.bin"));
        let payload_hash = ensure_payload(
            &payload,
            stream_bytes,
            config.payload_seed ^ index.to_u64(),
        )?;
        let folds = [Fold::Fnv, Fold::Crc32c]
            .into_iter()
            .map(|fold| {
                hash_fold_file(&payload, fold).map(|value| (fold, value))
            })
            .collect::<AppResult<BTreeMap<_, _>>>()?;
        payloads.insert(stream_bytes, (payload, payload_hash, folds));
    }
    let mut failures = 0usize;
    let executable = &config.self_executable;
    for (index, row) in schedule.iter().enumerate() {
        let label = profile_schedule_label(row);
        ::wasm_direct_core::tracing::info!(
            "[{}] profile start {label}",
            utc_unix_ns()
        );
        let time_path = logs.join(format!("profile.{label}.time.csv"));
        let stdout_path = logs.join(format!("profile.{label}.stdout"));
        let stderr_path = logs.join(format!("profile.{label}.stderr"));
        let region = config.out.join(format!("profile.{label}.region"));
        let (payload, payload_hash, payload_folds) = payloads
            .get(&row.stream_bytes)
            .ok_or("internal: missing predeclared profile payload")?;
        let expected_fold = payload_folds[&row.fold];
        validate_profile_payload(
            payload,
            row.stream_bytes,
            payload_hash,
            row.fold,
            expected_fold,
        )?;
        let pinned_payload = PinnedProfilePayload::acquire(
            payload,
            row.stream_bytes,
            payload_hash,
            row.fold,
            expected_fold,
        )?;
        let requested_run_tag = fresh_nonzero_run_tag()?;
        let token = format!("{requested_run_tag:016x}");
        let unit = cgroup_scope_unit("profile", requested_run_tag)?;
        let scope = cgroup_scope_spec(
            logs,
            &config.out,
            unit,
            "profile",
            &token,
            config.profile_cgroup_cleanup_timeout,
        );
        let mut command =
            scoped_command(config, &scope.unit, &config.time_tool);
        command
            .args(["-q", "-f", "%U,%S,%M,%F,%R,%w,%c,%I,%O,%x", "-o"])
            .arg(&time_path)
            .arg(executable)
            .arg("__profile-arm");
        add_hidden_common(&mut command, config, payload, &region, row.fold)?;
        command
            .arg("--arm")
            .arg(row.arm.as_str())
            .arg("--run-tag")
            .arg(requested_run_tag.to_string());
        add_cgroup_barrier_arguments(
            &mut command,
            &scope,
            &token,
            Duration::from_millis(config.readiness_timeout_ms),
        );
        let result = run_command_group_profiled(
            command,
            config.arm_timeout,
            &stdout_path,
            &stderr_path,
            config.profile_memory_sample_interval,
            scope,
        )?;
        let residency_evidence = pinned_payload.finish()?;
        residency.record(profile_input_residency_record(
            index + 1,
            row,
            &residency_evidence,
        ))?;
        let time_result = parse_time_file(&time_path);
        let rc = status_code(result.status);
        let payload_result = validate_profile_payload(
            payload,
            row.stream_bytes,
            payload_hash,
            row.fold,
            expected_fold,
        );
        let capacity_result = Ok::<(), String>(());
        let terminal_result = validate_current_epipe_run(
            &region,
            payload,
            (&stdout_path, &stderr_path),
            config,
            row.stream_bytes,
            row.fold,
            Arm::Guest,
        )
        .map(|tag| (tag, 2usize));
        let memory_result =
            validate_cgroup_memory_peak(result.memory_peak.as_ref());
        let (status, failure_reason) = if result.timed_out {
            (
                "timeout",
                format!(
                    "process_group_exceeded_{}ms",
                    config.arm_timeout.as_millis()
                ),
            )
        } else if result.descendants_cleaned {
            (
                "leaked_descendants",
                "leader_exited_with_live_process_group_members".into(),
            )
        } else if rc != 0 {
            ("failed", format!("process_exit_status={rc}"))
        } else if let Err(error) = &time_result {
            ("failed", format!("gnu_time_parse_error={error}"))
        } else if time_result.as_ref().is_ok_and(|time| time.exit_status != 0) {
            (
                "failed",
                format!(
                    "gnu_time_exit_status={}",
                    time_result.as_ref().expect("checked Ok").exit_status
                ),
            )
        } else if let Err(error) = &payload_result {
            ("failed", format!("payload_integrity_error={error}"))
        } else if let Err(error) = &capacity_result {
            (
                "unfair_capacity",
                format!("transport_capacity_error={error}"),
            )
        } else if let Err(error) = &terminal_result {
            ("failed", format!("terminal_oracle_error={error}"))
        } else if let Err(error) = &memory_result {
            ("failed", format!("memory_sampler_error={error}"))
        } else {
            ("ok", String::new())
        };
        if status != "ok" {
            failures += 1;
        }
        raw.record(profile_record(
            row,
            result.wall.as_secs_f64(),
            time_result.as_ref().ok(),
            row.stream_bytes,
            status,
            &failure_reason,
            rc,
        ))?;
        terminals.record([
            "resource_only_actual_guest_command_tree".into(),
            row.block.to_string(),
            row.fold.as_str().into(),
            row.rotation.to_string(),
            row.position.to_string(),
            row.arm.as_str().into(),
            requested_run_tag.to_string(),
            terminal_result
                .as_ref()
                .ok()
                .map(|(tag, _)| tag.to_string())
                .unwrap_or_else(|| "na".into()),
            row.stream_bytes.to_string(),
            expected_fold.to_string(),
            terminal_result
                .as_ref()
                .ok()
                .map(|(_, records)| records.to_string())
                .unwrap_or_else(|| "0".into()),
            payload_hash.clone(),
            u8::from(payload_result.is_ok()).to_string(),
        ])?;
        memory.record(profile_cgroup_memory_record(
            row,
            row.stream_bytes,
            result
                .memory_peak
                .as_ref()
                .map(|peak| peak.cgroup_unit.as_str())
                .unwrap_or(""),
            result.memory_peak.as_ref(),
            if status == "ok" && memory_result.is_ok() {
                "ok"
            } else {
                "failed"
            },
            if status != "ok" {
                &failure_reason
            } else {
                memory_result.as_ref().err().map_or("", String::as_str)
            },
        ))?;
        discard_file(&region);
        ::wasm_direct_core::tracing::info!(
            "[{}] profile done {label} status={status} wall={:.6}",
            utc_unix_ns(),
            result.wall.as_secs_f64()
        );
    }
    let summary_path =
        config.out.join("validate_v25_guest_resources_summary.csv");
    summarize_profile(&raw_path, &summary_path, config, &schedule)?;
    for (payload, payload_hash, _) in payloads.values() {
        if sha256_file(payload)? != *payload_hash {
            failures += 1;
        }
    }
    let rss_proposition_pass = evaluate_profile_resource_scaling(
        &raw_path,
        &config.out.join("validate_v25_guest_resource_scaling.csv"),
        config,
    )?;
    let memory_proposition_pass = evaluate_profile_cgroup_scaling(
        &memory_path,
        &config
            .out
            .join("validate_v25_guest_resource_cgroup_memory_scaling.csv"),
        config,
    )?;
    Ok((
        failures,
        rss_proposition_pass
            && memory_proposition_pass
            && memory_controls_pass
            && landlock_control_pass,
    ))
}

fn canonical_decimal_u64(name: &str, value: &str) -> AppResult<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| format!("{name} is not u64: {value:?}"))?;
    if parsed.to_string() != value {
        return Err(format!("{name} is not canonical: {value:?}"));
    }
    Ok(parsed)
}

fn canonical_decimal_i128(name: &str, value: &str) -> AppResult<i128> {
    if value.is_empty()
        || value.starts_with('+')
        || value == "-0"
        || value.strip_prefix('-').unwrap_or(value).starts_with('0')
            && value.strip_prefix('-').unwrap_or(value).len() > 1
        || !value
            .strip_prefix('-')
            .unwrap_or(value)
            .bytes()
            .all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{name} is not a canonical i128: {value:?}"));
    }
    let parsed = value
        .parse::<i128>()
        .map_err(|_| format!("{name} is not i128: {value:?}"))?;
    if parsed.to_string() != value {
        return Err(format!("{name} is not canonical: {value:?}"));
    }
    Ok(parsed)
}

fn primary_seconds_from_ns(elapsed_ns: u64) -> f64 {
    elapsed_ns.to_f64_rounded() / 1_000_000_000.0
}

fn validate_primary_trial_timing(
    row: &BTreeMap<String, String>,
) -> AppResult<u64> {
    for (key, expected) in [
        ("timing_schema", PRIMARY_DYNSTAT_TRIAL_SCHEMA),
        ("timing_clock", PRIMARY_DYNSTAT_CLOCK_ID),
        ("timing_boundary", PRIMARY_TRIAL_TIMING_BOUNDARY),
        ("timing_status", "complete"),
    ] {
        if field(row, key)? != expected {
            return Err(format!(
                "nested Primary trial {key} differs from the dynstat contract"
            ));
        }
    }
    let start_ns = canonical_decimal_u64(
        "nested Primary start_ns",
        field(row, "start_ns")?,
    )?;
    let stop_ns = canonical_decimal_u64(
        "nested Primary stop_ns",
        field(row, "stop_ns")?,
    )?;
    let elapsed_ns = canonical_decimal_u64(
        "nested Primary elapsed_ns",
        field(row, "elapsed_ns")?,
    )?;
    if elapsed_ns == 0 || stop_ns.checked_sub(start_ns) != Some(elapsed_ns) {
        return Err(
            "nested Primary trial has nonpositive or inconsistent dynstat nanoseconds"
                .into(),
        );
    }
    let expected_seconds =
        format!("{:.9}", primary_seconds_from_ns(elapsed_ns));
    if field(row, "seconds_derived")? != expected_seconds {
        return Err(
            "nested Primary seconds_derived is not the canonical elapsed_ns derivation"
                .into(),
        );
    }
    Ok(elapsed_ns)
}

fn canonical_binary_flag(name: &str, value: &str) -> AppResult<bool> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("{name} is not a canonical binary flag: {value:?}")),
    }
}

fn read_terminal_union(
    stdout_path: &Path,
    stderr_path: &Path,
) -> AppResult<String> {
    let mut union = String::new();
    for (channel, path) in [("stdout", stdout_path), ("stderr", stderr_path)] {
        let text = fs::read_to_string(path).map_err(|e| {
            format!("read terminal {channel} {}: {e}", path.display())
        })?;
        union.push_str(&text);
        if !text.ends_with('\n') {
            union.push('\n');
        }
    }
    Ok(union)
}

fn terminal_marker_lines(text: &str) -> AppResult<Vec<&str>> {
    let mut lines = Vec::new();
    for line in text.lines() {
        if !line.contains("EPIPE_TERMINAL") {
            continue;
        }
        if !line.starts_with("EPIPE_TERMINAL ") {
            return Err(format!(
                "malformed or forged terminal marker prefix: {line:?}"
            ));
        }
        lines.push(line);
    }
    Ok(lines)
}

fn profile_record(
    row: &ScheduleRow,
    wall: f64,
    time: Option<&TimeRecord>,
    bytes: u64,
    status: &str,
    failure_reason: &str,
    rc: i32,
) -> Vec<String> {
    let nan = f64::NAN;
    let record = time.cloned().unwrap_or(TimeRecord {
        user_seconds: nan,
        system_seconds: nan,
        max_rss_kib: 0,
        major_faults: 0,
        minor_faults: 0,
        voluntary_switches: 0,
        involuntary_switches: 0,
        fs_inputs: 0,
        fs_outputs: 0,
        exit_status: rc,
    });
    vec![
        "resource_only_actual_guest_command_tree".into(),
        row.block.to_string(),
        row.fold.as_str().into(),
        row.rotation.to_string(),
        row.position.to_string(),
        row.arm.as_str().into(),
        format!("{wall:.9}"),
        format_float(record.user_seconds),
        format_float(record.system_seconds),
        record.max_rss_kib.to_string(),
        record.major_faults.to_string(),
        record.minor_faults.to_string(),
        record.voluntary_switches.to_string(),
        record.involuntary_switches.to_string(),
        record.fs_inputs.to_string(),
        record.fs_outputs.to_string(),
        bytes.to_string(),
        status.into(),
        failure_reason.into(),
        rc.to_string(),
        record.exit_status.to_string(),
    ]
}

fn profile_cgroup_memory_record(
    row: &ScheduleRow,
    bytes: u64,
    unit: &str,
    peak: Option<&ProcessGroupMemoryPeak>,
    status: &str,
    failure_reason: &str,
) -> Vec<String> {
    let empty = ProcessGroupMemoryPeak::default();
    let peak = peak.unwrap_or(&empty);
    vec![
        "resource_only_cgroup_v2_memory_peak".into(),
        row.block.to_string(),
        row.fold.as_str().into(),
        row.rotation.to_string(),
        row.position.to_string(),
        row.arm.as_str().into(),
        bytes.to_string(),
        unit.into(),
        peak.sample_attempts.to_string(),
        peak.cgroup_pre_scope_observations.to_string(),
        peak.complete_samples.to_string(),
        peak.cgroup_lifecycle_incomplete.to_string(),
        peak.cgroup_integrity_errors.to_string(),
        peak.first_integrity_error.clone(),
        peak.cgroup_path.clone(),
        usize::from(peak.cgroup_parent_write_open_control).to_string(),
        peak.cgroup_peak_bytes.to_string(),
        peak.cgroup_max_current_bytes.to_string(),
        peak.cgroup_swap_peak_bytes.to_string(),
        peak.cgroup_max_members.to_string(),
        peak.cgroup_pids_peak.to_string(),
        peak.cgroup_major_faults.to_string(),
        peak.cgroup_low_events.to_string(),
        peak.cgroup_high_events.to_string(),
        peak.cgroup_max_events.to_string(),
        peak.cgroup_oom_events.to_string(),
        peak.cgroup_oom_kill_events.to_string(),
        peak.cgroup_oom_group_kill_events.to_string(),
        peak.cgroup_swap_high_events.to_string(),
        peak.cgroup_swap_max_events.to_string(),
        usize::from(peak.completion_observed).to_string(),
        peak.completion_sample_floor.to_string(),
        usize::from(peak.release_written).to_string(),
        usize::from(peak.cgroup_removed).to_string(),
        status.into(),
        failure_reason.into(),
    ]
}

fn format_float(value: f64) -> String {
    if value.is_finite() {
        format!("{value:.6}")
    } else {
        "nan".into()
    }
}

fn parse_time_file(path: &Path) -> AppResult<TimeRecord> {
    let bytes = fs::read(path)
        .map_err(|e| format!("read GNU time output {}: {e}", path.display()))?;
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&b'\r') {
        return Err(format!(
            "GNU time output {} has noncanonical line endings",
            path.display()
        ));
    }
    let text = ::std::str::from_utf8(&bytes).map_err(|e| {
        format!("GNU time output {} is not UTF-8: {e}", path.display())
    })?;
    let lines = text.lines().collect::<Vec<_>>();
    if lines.len() != 1 || lines[0].trim().is_empty() {
        return Err(format!(
            "GNU time output {} must contain exactly one nonempty row",
            path.display()
        ));
    }
    parse_time_record(lines[0])
}

fn parse_time_record(line: &str) -> AppResult<TimeRecord> {
    let fields: Vec<&str> = line.trim().split(',').collect();
    if fields.len() != 10 {
        return Err(format!(
            "GNU time record has {} fields, expected 10: {line:?}",
            fields.len()
        ));
    }
    let float = |index: usize, name: &str| {
        fields[index].parse::<f64>().map_err(|_| {
            format!("invalid GNU time {name}: {:?}", fields[index])
        })
    };
    let uint = |index: usize, name: &str| {
        fields[index].parse::<u64>().map_err(|_| {
            format!("invalid GNU time {name}: {:?}", fields[index])
        })
    };
    Ok(TimeRecord {
        user_seconds: float(0, "user seconds")?,
        system_seconds: float(1, "system seconds")?,
        max_rss_kib: uint(2, "maximum RSS")?,
        major_faults: uint(3, "major faults")?,
        minor_faults: uint(4, "minor faults")?,
        voluntary_switches: uint(5, "voluntary switches")?,
        involuntary_switches: uint(6, "involuntary switches")?,
        fs_inputs: uint(7, "filesystem inputs")?,
        fs_outputs: uint(8, "filesystem outputs")?,
        exit_status: fields[9].parse::<i32>().map_err(|_| {
            format!("invalid GNU time exit status: {:?}", fields[9])
        })?,
    })
}

fn summarize_profile(
    raw_path: &Path,
    summary_path: &Path,
    config: &Config,
    schedule: &[ScheduleRow],
) -> AppResult<()> {
    let rows = read_csv_maps_exact(raw_path, &PROFILE_HEADER)?;
    if rows.len() != schedule.len() {
        return Err(format!(
            "profile raw row count {} differs from schedule {}",
            rows.len(),
            schedule.len()
        ));
    }
    for (actual, expected) in rows.iter().zip(schedule) {
        let key = format!(
            "resource_only_actual_guest_command_tree,{},{},{},{},{},{}",
            expected.block,
            expected.fold.as_str(),
            expected.rotation,
            expected.position,
            expected.arm.as_str(),
            expected.stream_bytes,
        );
        let observed = format!(
            "{},{},{},{},{},{},{}",
            field(actual, "evidence_scope")?,
            field(actual, "block")?,
            field(actual, "fold")?,
            field(actual, "rotation")?,
            field(actual, "position")?,
            field(actual, "arm")?,
            field(actual, "bytes")?,
        );
        if key != observed {
            return Err(format!(
                "profile execution order differs from committed schedule: expected {key}, got {observed}"
            ));
        }
    }
    let header = [
        "evidence_scope",
        "stream_bytes",
        "fold",
        "n",
        "median_cpu_seconds",
        "min_cpu_seconds",
        "max_cpu_seconds",
        "median_max_rss_kib",
        "min_max_rss_kib",
        "max_max_rss_kib",
        "median_major_faults",
        "median_minor_faults",
        "median_voluntary_context_switches",
        "median_involuntary_context_switches",
    ];
    let mut output = CsvWriter::create(summary_path, &header)?;
    for &stream_bytes in &config.profile_streams {
        for &fold in &config.profile_folds {
            let selected: Vec<_> = rows
                .iter()
                .filter(|row| {
                    row.get("fold").is_some_and(|v| v == fold.as_str())
                        && row
                            .get("bytes")
                            .is_some_and(|v| v == &stream_bytes.to_string())
                        && row.get("status").is_some_and(|v| v == "ok")
                })
                .collect();
            if selected.is_empty() {
                continue;
            }
            let mut cpu = Vec::new();
            let mut rss = Vec::new();
            let mut major_faults = Vec::new();
            let mut minor_faults = Vec::new();
            let mut voluntary = Vec::new();
            let mut involuntary = Vec::new();
            for row in selected {
                let bytes = parse_field_u64(row, "bytes")?;
                let cpu_seconds = parse_field_f64(row, "user_seconds")?
                    + parse_field_f64(row, "system_seconds")?;
                if !cpu_seconds.is_finite()
                    || cpu_seconds < 0.0
                    || bytes != stream_bytes
                    || field(row, "arm")? != "guest"
                    || field(row, "evidence_scope")?
                        != "resource_only_actual_guest_command_tree"
                {
                    return Err("resource-only profile summary encountered invalid scope, CPU time, or payload length".into());
                }
                cpu.push(cpu_seconds);
                rss.push(parse_field_u64(row, "max_rss_kib")?.to_f64_rounded());
                major_faults.push(
                    parse_field_u64(row, "major_faults")?.to_f64_rounded(),
                );
                minor_faults.push(
                    parse_field_u64(row, "minor_faults")?.to_f64_rounded(),
                );
                voluntary.push(
                    parse_field_u64(row, "voluntary_context_switches")?
                        .to_f64_rounded(),
                );
                involuntary.push(
                    parse_field_u64(row, "involuntary_context_switches")?
                        .to_f64_rounded(),
                );
            }
            output.record([
                "resource_only_actual_guest_command_tree".into(),
                stream_bytes.to_string(),
                fold.as_str().into(),
                cpu.len().to_string(),
                format!("{:.6}", median(&mut cpu)?),
                format!("{:.6}", min_finite(&cpu)?),
                format!("{:.6}", max_finite(&cpu)?),
                format!("{:.1}", median(&mut rss)?),
                format!("{:.0}", min_finite(&rss)?),
                format!("{:.0}", max_finite(&rss)?),
                format!("{:.1}", median(&mut major_faults)?),
                format!("{:.1}", median(&mut minor_faults)?),
                format!("{:.1}", median(&mut voluntary)?),
                format!("{:.1}", median(&mut involuntary)?),
            ])?;
        }
    }
    Ok(())
}

fn validate_profile_schedule_identity(
    rows: &[BTreeMap<String, String>],
    config: &Config,
    evidence_scope: &str,
) -> AppResult<()> {
    let schedule = profile_schedule(
        config.profile_blocks,
        &config.profile_folds,
        &config.profile_streams,
        config.profile_seed,
    );
    if rows.len() != schedule.len() {
        return Err(format!(
            "profile evidence row count {} differs from schedule {}",
            rows.len(),
            schedule.len()
        ));
    }
    for (actual, expected) in rows.iter().zip(schedule) {
        for (key, value) in [
            ("evidence_scope", evidence_scope.to_string()),
            ("block", expected.block.to_string()),
            ("fold", expected.fold.as_str().to_string()),
            ("rotation", expected.rotation.to_string()),
            ("position", expected.position.to_string()),
            ("arm", expected.arm.as_str().to_string()),
            ("bytes", expected.stream_bytes.to_string()),
        ] {
            if field(actual, key)? != value {
                return Err(format!(
                    "profile evidence differs from schedule at {key}: observed={:?} expected={value:?}",
                    field(actual, key)?
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ProfileResourceOutcome {
    pass: bool,
    observed_sizes: String,
    max_pair_slope: f64,
    largest_stream_bytes: u64,
    largest_max_rss_kib: u64,
    largest_ratio: f64,
    failure_reason: String,
}

fn profile_resource_outcome(
    declared_streams: &[u64],
    expected_samples_per_size: usize,
    observations: &BTreeMap<u64, Vec<u64>>,
    max_allowed_pair_slope: f64,
    max_allowed_largest_ratio: f64,
) -> ProfileResourceOutcome {
    let observed_sizes = declared_streams
        .iter()
        .map(|stream| {
            format!(
                "{}:{}",
                stream,
                observations.get(stream).map_or(0, Vec::len)
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    let largest_stream_bytes = declared_streams.last().copied().unwrap_or(0);
    let largest_max_rss_kib = observations
        .get(&largest_stream_bytes)
        .and_then(|values| values.iter().max().copied())
        .unwrap_or(0);
    let largest_ratio = if largest_stream_bytes == 0 {
        f64::INFINITY
    } else {
        largest_max_rss_kib.to_f64_rounded() * 1024.0
            / largest_stream_bytes.to_f64_rounded()
    };
    let mut reasons = Vec::<String>::new();
    if declared_streams.len() < 2 {
        reasons.push("fewer_than_two_declared_sizes".to_string());
    }
    for stream in declared_streams {
        let count = observations.get(stream).map_or(0, Vec::len);
        if count != expected_samples_per_size {
            reasons.push(format!(
                "stream_{stream}_samples_{count}_expected_{expected_samples_per_size}"
            ));
        }
    }
    if observations
        .keys()
        .any(|stream| !declared_streams.contains(stream))
    {
        reasons.push("undeclared_observation_size".into());
    }
    let mut max_pair_slope = 0.0f64;
    for (left_index, &left_stream) in declared_streams.iter().enumerate() {
        let Some(left_min_kib) = observations
            .get(&left_stream)
            .and_then(|values| values.iter().min().copied())
        else {
            continue;
        };
        for &right_stream in &declared_streams[left_index + 1..] {
            let Some(right_max_kib) = observations
                .get(&right_stream)
                .and_then(|values| values.iter().max().copied())
            else {
                continue;
            };
            let rss_growth_bytes = right_max_kib
                .saturating_sub(left_min_kib)
                .saturating_mul(1024);
            let stream_growth = right_stream.saturating_sub(left_stream);
            if stream_growth > 0 {
                max_pair_slope = max_pair_slope.max(
                    rss_growth_bytes.to_f64_rounded()
                        / stream_growth.to_f64_rounded(),
                );
            }
        }
    }
    if max_pair_slope.partial_cmp(&max_allowed_pair_slope)
        != Some(::std::cmp::Ordering::Less)
    {
        reasons.push(format!(
            "max_pair_slope_{max_pair_slope:.9}_not_below_{max_allowed_pair_slope:.9}"
        ));
    }
    if largest_ratio.partial_cmp(&max_allowed_largest_ratio)
        != Some(::std::cmp::Ordering::Less)
    {
        reasons.push(format!(
            "largest_ratio_{largest_ratio:.9}_not_below_{max_allowed_largest_ratio:.9}"
        ));
    }
    ProfileResourceOutcome {
        pass: reasons.is_empty(),
        observed_sizes,
        max_pair_slope,
        largest_stream_bytes,
        largest_max_rss_kib,
        largest_ratio,
        failure_reason: reasons.join(";"),
    }
}

fn evaluate_profile_resource_scaling(
    raw_path: &Path,
    output_path: &Path,
    config: &Config,
) -> AppResult<bool> {
    let rows = read_csv_maps_exact(raw_path, &PROFILE_HEADER)?;
    validate_profile_schedule_identity(
        &rows,
        config,
        "resource_only_actual_guest_command_tree",
    )?;
    let mut observations = BTreeMap::<u64, Vec<u64>>::new();
    for row in &rows {
        if field(row, "arm")? == "guest" && field(row, "status")? == "ok" {
            observations
                .entry(parse_field_u64(row, "bytes")?)
                .or_default()
                .push(parse_field_u64(row, "max_rss_kib")?);
        }
    }
    let expected_samples = config
        .profile_blocks
        .checked_mul(config.profile_folds.len())
        .ok_or("profile sample cardinality overflows")?;
    let outcome = profile_resource_outcome(
        &config.profile_streams,
        expected_samples,
        &observations,
        config.profile_max_rss_slope,
        config.profile_max_largest_rss_ratio,
    );
    let mut output =
        CsvWriter::create(output_path, &PROFILE_PROPOSITION_HEADER)?;
    output.record([
        "resource_only_actual_guest_command_tree".into(),
        join_numbers(&config.profile_streams),
        expected_samples.to_string(),
        outcome.observed_sizes.clone(),
        format!("{:.9}", outcome.max_pair_slope),
        format!("{:.9}", config.profile_max_rss_slope),
        outcome.largest_stream_bytes.to_string(),
        outcome.largest_max_rss_kib.to_string(),
        format!("{:.9}", outcome.largest_ratio),
        format!("{:.9}", config.profile_max_largest_rss_ratio),
        usize::from(outcome.pass).to_string(),
        outcome.failure_reason.clone(),
    ])?;
    Ok(outcome.pass)
}

fn write_dry_run_profile_proposition(config: &Config) -> AppResult<()> {
    let mut output = CsvWriter::create(
        &config.out.join("validate_v25_guest_resource_scaling.csv"),
        &PROFILE_PROPOSITION_HEADER,
    )?;
    output.record([
        "resource_only_actual_guest_command_tree".into(),
        join_numbers(&config.profile_streams),
        config
            .profile_blocks
            .saturating_mul(config.profile_folds.len())
            .to_string(),
        "dry_run".into(),
        "nan".into(),
        format!("{:.9}", config.profile_max_rss_slope),
        config
            .profile_streams
            .last()
            .copied()
            .unwrap_or(0)
            .to_string(),
        "0".into(),
        "nan".into(),
        format!("{:.9}", config.profile_max_largest_rss_ratio),
        "0".into(),
        "not_executed_dry_run".into(),
    ])
}

fn evaluate_profile_cgroup_scaling(
    raw_path: &Path,
    output_path: &Path,
    config: &Config,
) -> AppResult<bool> {
    let rows = read_csv_maps_exact(raw_path, &PROFILE_CGROUP_MEMORY_HEADER)?;
    validate_profile_schedule_identity(
        &rows,
        config,
        "resource_only_cgroup_v2_memory_peak",
    )?;
    let expected_samples = config
        .profile_blocks
        .checked_mul(config.profile_folds.len())
        .ok_or("profile cgroup sample cardinality overflows")?;
    let mut observations = BTreeMap::<u64, Vec<u64>>::new();
    for row in &rows {
        if field(row, "arm")? == "guest" && field(row, "status")? == "ok" {
            let peak_bytes = parse_field_u64(row, "peak_bytes")?;
            observations
                .entry(parse_field_u64(row, "bytes")?)
                .or_default()
                .push(peak_bytes.saturating_add(1023) / 1024);
        }
    }
    let outcome = profile_resource_outcome(
        &config.profile_streams,
        expected_samples,
        &observations,
        config.profile_max_cgroup_slope,
        config.profile_max_largest_cgroup_ratio,
    );
    let mut output =
        CsvWriter::create(output_path, &PROFILE_CGROUP_PROPOSITION_HEADER)?;
    output.record([
        "resource_only_cgroup_v2_memory_peak".into(),
        "aggregate_cgroup_accounted_memory_hwm".into(),
        join_numbers(&config.profile_streams),
        expected_samples.to_string(),
        outcome.observed_sizes,
        format!("{:.9}", outcome.max_pair_slope),
        format!("{:.9}", config.profile_max_cgroup_slope),
        outcome.largest_stream_bytes.to_string(),
        outcome.largest_max_rss_kib.to_string(),
        format!("{:.9}", outcome.largest_ratio),
        format!("{:.9}", config.profile_max_largest_cgroup_ratio),
        usize::from(outcome.pass).to_string(),
        outcome.failure_reason,
    ])?;
    Ok(outcome.pass)
}

fn write_dry_run_profile_cgroup_proposition(config: &Config) -> AppResult<()> {
    let mut output = CsvWriter::create(
        &config
            .out
            .join("validate_v25_guest_resource_cgroup_memory_scaling.csv"),
        &PROFILE_CGROUP_PROPOSITION_HEADER,
    )?;
    output.record([
        "resource_only_cgroup_v2_memory_peak".into(),
        "aggregate_cgroup_accounted_memory_hwm".into(),
        join_numbers(&config.profile_streams),
        config
            .profile_blocks
            .saturating_mul(config.profile_folds.len())
            .to_string(),
        "dry_run".into(),
        "nan".into(),
        format!("{:.9}", config.profile_max_cgroup_slope),
        config
            .profile_streams
            .last()
            .copied()
            .unwrap_or(0)
            .to_string(),
        "0".into(),
        "nan".into(),
        format!("{:.9}", config.profile_max_largest_cgroup_ratio),
        "0".into(),
        "not_executed_dry_run".into(),
    ])
}

fn median(values: &mut [f64]) -> AppResult<f64> {
    if values.is_empty() || values.iter().any(|v| !v.is_finite()) {
        return Err("median requires a non-empty finite sample".into());
    }
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        Ok((values[middle - 1] + values[middle]) / 2.0)
    } else {
        Ok(values[middle])
    }
}

fn min_finite(values: &[f64]) -> AppResult<f64> {
    values
        .iter()
        .copied()
        .reduce(f64::min)
        .filter(|v| v.is_finite())
        .ok_or_else(|| "minimum requires a non-empty finite sample".into())
}

fn max_finite(values: &[f64]) -> AppResult<f64> {
    values
        .iter()
        .copied()
        .reduce(f64::max)
        .filter(|v| v.is_finite())
        .ok_or_else(|| "maximum requires a non-empty finite sample".into())
}

fn read_csv_maps(path: &Path) -> AppResult<Vec<BTreeMap<String, String>>> {
    let file = File::open(path)
        .map_err(|e| format!("open CSV {}: {e}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header_line = lines
        .next()
        .ok_or_else(|| format!("CSV {} is empty", path.display()))?
        .map_err(|e| format!("read CSV header {}: {e}", path.display()))?;
    let header = parse_csv_line(&header_line)?;
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let line = line.map_err(|e| {
            format!("read CSV {} line {}: {e}", path.display(), index + 2)
        })?;
        let fields = parse_csv_line(&line)?;
        if fields.len() != header.len() {
            return Err(format!(
                "CSV {} line {} has {} fields, expected {}",
                path.display(),
                index + 2,
                fields.len(),
                header.len()
            ));
        }
        rows.push(header.iter().cloned().zip(fields).collect());
    }
    Ok(rows)
}

fn field<'a>(
    row: &'a BTreeMap<String, String>,
    name: &str,
) -> AppResult<&'a str> {
    row.get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("CSV lacks required column {name:?}"))
}

fn parse_field_f64(
    row: &BTreeMap<String, String>,
    name: &str,
) -> AppResult<f64> {
    field(row, name)?
        .parse::<f64>()
        .map_err(|_| format!("invalid floating field {name}"))
}

fn parse_field_u64(
    row: &BTreeMap<String, String>,
    name: &str,
) -> AppResult<u64> {
    field(row, name)?
        .parse::<u64>()
        .map_err(|_| format!("invalid integer field {name}"))
}

fn add_hidden_common(
    command: &mut Command,
    config: &Config,
    input: &Path,
    region: &Path,
    fold: Fold,
) -> AppResult<()> {
    command
        .arg("--runner")
        .arg(config.runner.as_deref().ok_or("missing runner")?)
        .arg("--foldpipe")
        .arg(config.foldpipe.as_deref().unwrap_or_else(|| Path::new("-")))
        .arg("--foldwindow")
        .arg(
            config
                .foldwindow
                .as_deref()
                .unwrap_or_else(|| Path::new("-")),
        )
        .arg("--guest-wasm")
        .arg(config.guest_wasm.as_deref().ok_or("missing guest wasm")?)
        .arg("--guest-aot")
        .arg(config.guest_aot.as_deref().ok_or("missing guest AOT")?)
        .arg("--input")
        .arg(input)
        .arg("--region")
        .arg(region)
        .arg("--region-bytes")
        .arg(config.region_bytes.to_string())
        .arg("--chunk-bytes")
        .arg(config.chunk_bytes.to_string())
        .arg("--capacity")
        .arg(config.capacity.to_string())
        .arg("--capability")
        .arg(config.capability.to_string())
        .arg("--peer-timeout-ms")
        .arg(config.peer_timeout_ms.to_string())
        .arg("--readiness-timeout-ms")
        .arg(config.readiness_timeout_ms.to_string())
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--cpus")
        .arg(join_numbers(&config.cpus));
    Ok(())
}

fn hidden_profile_arm(options: &ProfileArmOptions) -> AppResult<()> {
    let common = &options.common;
    let cpus = parse_list("internal CPUs", &common.cpus, |v| {
        parse_positive_or_zero("CPU", v)
    })?;
    set_affinity(&cpus)?;
    let arm: Arm = options.arm.parse()?;
    let fold: Fold = common.fold.parse()?;
    let runner = common.runner.as_path();
    let foldpipe = common.foldpipe.as_path();
    let foldwindow = common.foldwindow.as_path();
    let wasm = common.guest_wasm.as_path();
    let aot = common.guest_aot.as_path();
    let input = common.input.as_path();
    let region = common.region.as_path();
    let region_bytes = parse_u64("region bytes", &common.region_bytes)?;
    let chunk = parse_u64("chunk bytes", &common.chunk_bytes)?;
    let capacity = parse_u64("capacity", &common.capacity)?;
    let capability = parse_u64("capability", &common.capability)?;
    let peer_timeout = parse_u64("peer timeout", &common.peer_timeout_ms)?;
    let run_tag = canonical_decimal_u64("internal run tag", &options.run_tag)?;
    if run_tag == 0 {
        return Err("internal run tag must be nonzero".into());
    }
    let result = match arm {
        Arm::Guest | Arm::Host => run_epipe_pair(
            runner,
            arm,
            region,
            input,
            region_bytes,
            chunk,
            capacity,
            peer_timeout,
            fold,
            wasm,
            aot,
            capability,
            true,
        ),
        Arm::Window => {
            run_window(foldwindow, input, fold, chunk, capacity, run_tag)
        }
        Arm::Pipe => run_pipe(foldpipe, input, fold, chunk, capacity, run_tag),
        Arm::Tcp => run_tcp(
            foldpipe,
            input,
            fold,
            chunk,
            capacity,
            run_tag,
            Duration::from_millis(parse_u64(
                "readiness timeout",
                &common.readiness_timeout_ms,
            )?),
        ),
    };
    result?;
    hidden_cgroup_completion_barrier(&options.barrier, "profile")
}

fn hidden_epipe_pair(options: &ArmOptions) -> AppResult<()> {
    let cpus = parse_list("internal CPUs", &options.cpus, |v| {
        parse_positive_or_zero("CPU", v)
    })?;
    set_affinity(&cpus)?;
    run_epipe_pair(
        &options.runner,
        Arm::Guest,
        &options.region,
        &options.input,
        parse_u64("region bytes", &options.region_bytes)?,
        parse_u64("chunk bytes", &options.chunk_bytes)?,
        parse_u64("capacity", &options.capacity)?,
        parse_u64("peer timeout", &options.peer_timeout_ms)?,
        options.fold.parse()?,
        &options.guest_wasm,
        &options.guest_aot,
        parse_u64("capability", &options.capability)?,
        true,
    )
}

fn hidden_futex_positive() -> AppResult<()> {
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let child_state = Arc::clone(&state);
    let waiter = thread::spawn(move || -> AppResult<()> {
        let (lock, condition) = &*child_state;
        let mut ready = lock
            .lock()
            .map_err(|_| "positive-control mutex poisoned".to_string())?;
        while !*ready {
            let (guard, result) = condition
                .wait_timeout(ready, Duration::from_secs(2))
                .map_err(|_| "positive-control condvar poisoned".to_string())?;
            ready = guard;
            if result.timed_out() && !*ready {
                return Err("positive-control wait timed out".into());
            }
        }
        Ok(())
    });
    thread::sleep(Duration::from_millis(100));
    let (lock, condition) = &*state;
    *lock
        .lock()
        .map_err(|_| "positive-control mutex poisoned".to_string())? = true;
    condition.notify_one();
    waiter
        .join()
        .map_err(|_| "positive-control waiter panicked".to_string())??;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the record this assembles names one campaign \
              field per argument, so folding them into a \
              struct would only move the same list"
)]
fn run_epipe_pair(
    runner: &Path,
    arm: Arm,
    region: &Path,
    input: &Path,
    region_bytes: u64,
    chunk: u64,
    capacity: u64,
    peer_timeout: u64,
    fold: Fold,
    wasm: &Path,
    aot: &Path,
    capability: u64,
    preserve_region: bool,
) -> AppResult<()> {
    let region_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(region)
        .map_err(|e| format!("create region {}: {e}", region.display()))?;
    region_file
        .set_len(region_bytes)
        .map_err(|e| format!("size region {}: {e}", region.display()))?;
    drop(region_file);
    let common = |command: &mut Command| {
        command
            .arg("--path")
            .arg(region)
            .arg("--size")
            .arg(region_bytes.to_string())
            .arg("--chunk-size")
            .arg(chunk.to_string())
            .arg("--ring-capacity")
            .arg(capacity.to_string())
            .arg("--pool-min-chunks")
            .arg(capacity.to_string())
            .arg("--timeout-ms")
            .arg(peer_timeout.to_string())
            .arg("--fold")
            .arg(fold.as_str());
    };
    let mut producer_command = Command::new(runner);
    producer_command.arg("produce").arg("--input").arg(input);
    common(&mut producer_command);
    producer_command
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut producer = producer_command
        .spawn()
        .map_err(|e| format!("spawn ePipe producer: {e}"))?;

    let mut consumer_command = Command::new(runner);
    consumer_command.arg(match arm {
        Arm::Host => "host-consume",
        _ => "guest-consume",
    });
    common(&mut consumer_command);
    consumer_command
        .arg("--capability")
        .arg(capability.to_string());
    if arm != Arm::Host {
        consumer_command
            .arg("--guest")
            .arg(wasm)
            .arg("--guest-aot")
            .arg(aot);
    }
    consumer_command
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let consumer_status = match consumer_command.status() {
        Ok(status) => status,
        Err(error) => {
            discard_child(&mut producer);
            if !preserve_region {
                discard_file(region);
            }
            return Err(format!("run ePipe consumer: {error}"));
        }
    };
    if !consumer_status.success() {
        end_child(&mut producer);
    }
    let producer_status = producer
        .wait()
        .map_err(|e| format!("wait for ePipe producer: {e}"))?;
    if !preserve_region {
        discard_file(region);
    }
    if consumer_status.success() && producer_status.success() {
        Ok(())
    } else {
        Err(format!(
            "ePipe pair failed: consumer={} producer={}",
            status_code(consumer_status),
            status_code(producer_status)
        ))
    }
}

fn run_window(
    tool: &Path,
    input: &Path,
    fold: Fold,
    chunk: u64,
    capacity: u64,
    run_tag: u64,
) -> AppResult<()> {
    let input =
        File::open(input).map_err(|e| format!("open window input: {e}"))?;
    let status = Command::new(tool)
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(chunk.to_string())
        .arg("--window-slots")
        .arg(capacity.to_string())
        .arg("--run-tag")
        .arg(run_tag.to_string())
        .stdin(Stdio::from(input))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("run window control: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("window control exited {}", status_code(status)))
    }
}

fn make_pipe(flags: ::libc::c_int) -> AppResult<[RawFd; 2]> {
    let mut fds = [-1; 2];
    if unsafe { ::libc::pipe2(fds.as_mut_ptr(), flags) } == 0 {
        Ok(fds)
    } else {
        Err(format!("pipe2: {}", io::Error::last_os_error()))
    }
}

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            ::libc::close(fd);
        }
    }
}

fn run_pipe(
    tool: &Path,
    input: &Path,
    fold: Fold,
    chunk: u64,
    capacity: u64,
    run_tag: u64,
) -> AppResult<()> {
    let data = make_pipe(::libc::O_CLOEXEC)?;
    let ack = make_pipe(0)?;
    let ack_read = format!("/proc/self/fd/{}", ack[0]);
    let ack_write = format!("/proc/self/fd/{}", ack[1]);
    let data_read = unsafe { File::from_raw_fd(data[0]) };
    let data_write = unsafe { File::from_raw_fd(data[1]) };
    let mut verifier_command = Command::new(tool);
    verifier_command
        .arg("verify")
        .arg("--run-tag")
        .arg(run_tag.to_string())
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(chunk.to_string())
        .arg("--credit-chunks")
        .arg(capacity.to_string())
        .arg("--ack-write")
        .arg(&ack_write)
        .stdin(Stdio::from(data_read))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let verifier_close = ack[0];
    unsafe {
        verifier_command.pre_exec(move || {
            ::libc::close(verifier_close);
            Ok(())
        });
    }
    let mut verifier = match verifier_command.spawn() {
        Ok(child) => child,
        Err(error) => {
            close_fd(ack[0]);
            close_fd(ack[1]);
            return Err(format!("spawn pipe verifier: {error}"));
        }
    };
    let input =
        File::open(input).map_err(|e| format!("open pipe input: {e}"))?;
    let mut stamp_command = Command::new(tool);
    stamp_command
        .arg("stamp")
        .arg("--run-tag")
        .arg(run_tag.to_string())
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(chunk.to_string())
        .arg("--credit-chunks")
        .arg(capacity.to_string())
        .arg("--ack-read")
        .arg(&ack_read)
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(data_write))
        .stderr(Stdio::inherit());
    let stamp_close = ack[1];
    unsafe {
        stamp_command.pre_exec(move || {
            ::libc::close(stamp_close);
            Ok(())
        });
    }
    let stamp_status = match stamp_command.status() {
        Ok(status) => status,
        Err(error) => {
            discard_child(&mut verifier);
            close_fd(ack[0]);
            close_fd(ack[1]);
            return Err(format!("run pipe sender: {error}"));
        }
    };
    close_fd(ack[0]);
    close_fd(ack[1]);
    if !stamp_status.success() {
        end_child(&mut verifier);
    }
    let verifier_status = verifier
        .wait()
        .map_err(|e| format!("wait for pipe verifier: {e}"))?;
    if stamp_status.success() && verifier_status.success() {
        Ok(())
    } else {
        Err(format!(
            "pipe control failed: stamp={} verify={}",
            status_code(stamp_status),
            status_code(verifier_status)
        ))
    }
}

fn free_loopback_port() -> AppResult<u16> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("reserve loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("query loopback port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn tcp_listener_ready(port: u16, timeout: Duration) -> bool {
    let target = format!("0100007F:{port:04X}");
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(text) = fs::read_to_string("/proc/net/tcp")
            && text.lines().skip(1).any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.get(1).is_some_and(|v| *v == target)
                    && fields.get(3) == Some(&"0A")
            })
        {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

fn run_tcp(
    tool: &Path,
    input: &Path,
    fold: Fold,
    chunk: u64,
    capacity: u64,
    run_tag: u64,
    readiness_timeout: Duration,
) -> AppResult<()> {
    let port = free_loopback_port()?;
    let endpoint = format!("127.0.0.1:{port}");
    let mut verifier = Command::new(tool)
        .arg("verify")
        .arg("--run-tag")
        .arg(run_tag.to_string())
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(chunk.to_string())
        .arg("--credit-chunks")
        .arg(capacity.to_string())
        .arg("--listen")
        .arg(&endpoint)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("spawn TCP verifier: {e}"))?;
    if !tcp_listener_ready(port, readiness_timeout) {
        discard_child(&mut verifier);
        return Err(format!(
            "TCP verifier did not listen on {endpoint} within {} ms",
            readiness_timeout.as_millis()
        ));
    }
    let input =
        File::open(input).map_err(|e| format!("open TCP input: {e}"))?;
    let sender_status = Command::new(tool)
        .arg("stamp")
        .arg("--run-tag")
        .arg(run_tag.to_string())
        .arg("--fold")
        .arg(fold.as_str())
        .arg("--chunk-size")
        .arg(chunk.to_string())
        .arg("--credit-chunks")
        .arg(capacity.to_string())
        .arg("--connect")
        .arg(&endpoint)
        .stdin(Stdio::from(input))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("run TCP sender: {e}"))?;
    if !sender_status.success() {
        end_child(&mut verifier);
    }
    let verifier_status = verifier
        .wait()
        .map_err(|e| format!("wait for TCP verifier: {e}"))?;
    if sender_status.success() && verifier_status.success() {
        Ok(())
    } else {
        Err(format!(
            "TCP control failed: stamp={} verify={}",
            status_code(sender_status),
            status_code(verifier_status)
        ))
    }
}

fn run_futex(config: &Config, logs: &Path) -> AppResult<usize> {
    let csv_path = config.out.join("validate_v25_guest_futex.csv");
    let mut csv = CsvWriter::create(&csv_path, &FUTEX_HEADER)?;
    if config.dry_run {
        csv.record([
            "actual_guest_and_producer",
            "0",
            "0",
            "0",
            "na",
            "na",
            "0",
            "0",
            "0",
            "0",
            "0",
            "0",
            "0",
            "0",
            "dry_run",
            "not_executed_dry_run",
            "",
        ])?;
        csv.record([
            "contended_lock_positive_control",
            "0",
            "0",
            "0",
            "na",
            "na",
            "na",
            "na",
            "na",
            "0",
            "0",
            "0",
            "na",
            "na",
            "dry_run",
            "not_executed_dry_run",
            "",
        ])?;
        return Ok(0);
    }
    let input = config.out.join("futex_payload.bin");
    let input_hash = ensure_payload(
        &input,
        config.futex_stream_bytes,
        config.payload_seed ^ 0xf0_7e,
    )?;
    let region = config.out.join("futex.region");
    let actual_trace = config.out.join("validate_v25_guest_futex.trace");
    let positive_trace =
        config.out.join("validate_v25_guest_futex_positive.trace");
    let executable = &config.self_executable;

    let mut actual_command = Command::new(&config.strace_tool);
    actual_command
        .args(["-f", "-qq", "-e", "trace=futex,futex_waitv", "-o"])
        .arg(&actual_trace)
        .arg(executable)
        .arg("__epipe-pair");
    add_hidden_common(
        &mut actual_command,
        config,
        &input,
        &region,
        config.futex_fold,
    )?;
    let actual = run_command_group(
        actual_command,
        config.arm_timeout,
        &logs.join("futex.actual.stdout"),
        &logs.join("futex.actual.stderr"),
    )?;
    let current_run = validate_current_epipe_run(
        &region,
        &input,
        (
            &logs.join("futex.actual.stdout"),
            &logs.join("futex.actual.stderr"),
        ),
        config,
        config.futex_stream_bytes,
        config.futex_fold,
        Arm::Guest,
    );
    discard_file(&region);
    let actual_counts = parse_futex_trace(&actual_trace)?;

    let mut positive_command = Command::new(&config.strace_tool);
    positive_command
        .args(["-f", "-qq", "-e", "trace=futex,futex_waitv", "-o"])
        .arg(&positive_trace)
        .arg(executable)
        .arg("__futex-positive");
    let positive = run_command_group(
        positive_command,
        Duration::from_secs(10),
        &logs.join("futex.positive.stdout"),
        &logs.join("futex.positive.stderr"),
    )?;
    let positive_counts = parse_futex_trace(&positive_trace)?;
    let audit = audit_sources(&config.lock_scopes)?;
    let protocol_audit = validate_mandatory_protocol_audit(config, &audit);
    let audit_path =
        config.out.join("validate_v25_guest_lock_source_audit.csv");
    let mut audit_csv = CsvWriter::create(
        &audit_path,
        &["path", "lock_identifiers", "atomic_identifiers"],
    )?;
    for (path, locks, atomics) in &audit.per_file {
        audit_csv.record([
            path.as_str(),
            locks.to_string().as_str(),
            atomics.to_string().as_str(),
        ])?;
    }
    let actual_rc = status_code(actual.status);
    let positive_rc = status_code(positive.status);
    let input_stable = sha256_file(&input)? == input_hash;
    let actual_pass = actual_rc == 0
        && !actual.timed_out
        && !actual.descendants_cleaned
        && actual_counts.waits == 0
        && audit.lock_identifiers == 0
        && audit.atomic_identifiers > 0
        && protocol_audit.is_ok()
        && current_run.is_ok()
        && input_stable;
    let positive_pass = positive_rc == 0
        && !positive.timed_out
        && !positive.descendants_cleaned
        && positive_counts.waits > 0
        && positive_counts.successful_waits > 0;
    let mut actual_reasons = Vec::new();
    if actual_rc != 0 {
        actual_reasons.push(format!("process_exit_status={actual_rc}"));
    }
    if actual.timed_out {
        actual_reasons.push(format!(
            "process_group_exceeded_{}ms",
            config.arm_timeout.as_millis()
        ));
    }
    if actual.descendants_cleaned {
        actual_reasons
            .push("leader_exited_with_live_process_group_members".into());
    }
    if actual_counts.waits != 0 {
        actual_reasons
            .push(format!("observed_futex_wait_calls={}", actual_counts.waits));
    }
    if audit.lock_identifiers != 0 {
        actual_reasons.push(format!(
            "source_lock_identifiers={}",
            audit.lock_identifiers
        ));
    }
    if audit.atomic_identifiers == 0 {
        actual_reasons.push("source_atomic_identifiers=0".into());
    }
    if let Err(error) = &protocol_audit {
        actual_reasons.push(format!("mandatory_protocol_source_audit={error}"));
    }
    if let Err(error) = &current_run {
        actual_reasons.push(format!("current_run_evidence={error}"));
    }
    if !input_stable {
        actual_reasons.push("payload_sha256_changed_during_trace".into());
    }
    let mut positive_reasons = Vec::new();
    if positive_rc != 0 {
        positive_reasons.push(format!("process_exit_status={positive_rc}"));
    }
    if positive.timed_out {
        positive_reasons.push("positive_control_exceeded_10000ms".into());
    }
    if positive.descendants_cleaned {
        positive_reasons
            .push("leader_exited_with_live_process_group_members".into());
    }
    if positive_counts.waits == 0 {
        positive_reasons.push("no_futex_wait_observed".into());
    }
    if positive_counts.successful_waits == 0 {
        positive_reasons.push("no_successful_futex_wait_observed".into());
    }
    csv.record([
        "actual_guest_and_producer".into(),
        actual_rc.to_string(),
        u8::from(actual.timed_out).to_string(),
        u8::from(actual.descendants_cleaned).to_string(),
        current_run
            .as_ref()
            .map(u64::to_string)
            .unwrap_or_else(|_| "na".into()),
        input_hash.clone(),
        config.futex_stream_bytes.to_string(),
        hash_fold_file(&input, config.futex_fold)?.to_string(),
        if current_run.is_ok() { "2" } else { "0" }.into(),
        actual_counts.waits.to_string(),
        actual_counts.successful_waits.to_string(),
        actual_counts.wakes.to_string(),
        audit.lock_identifiers.to_string(),
        audit.atomic_identifiers.to_string(),
        if actual_pass {
            "pass".into()
        } else {
            "fail".into()
        },
        actual_reasons.join(";"),
        path_arg(&actual_trace)?,
    ])?;
    csv.record([
        "contended_lock_positive_control".into(),
        positive_rc.to_string(),
        u8::from(positive.timed_out).to_string(),
        u8::from(positive.descendants_cleaned).to_string(),
        "na".into(),
        "na".into(),
        "na".into(),
        "na".into(),
        "na".into(),
        positive_counts.waits.to_string(),
        positive_counts.successful_waits.to_string(),
        positive_counts.wakes.to_string(),
        "na".into(),
        "na".into(),
        if positive_pass {
            "pass".into()
        } else {
            "fail".into()
        },
        positive_reasons.join(";"),
        path_arg(&positive_trace)?,
    ])?;
    Ok(usize::from(!actual_pass) + usize::from(!positive_pass))
}

fn parse_futex_trace(path: &Path) -> AppResult<FutexCounts> {
    let file = File::open(path)
        .map_err(|e| format!("open futex trace {}: {e}", path.display()))?;
    let mut counts = FutexCounts::default();
    let mut pending = BTreeMap::<String, PendingFutex>::new();
    for line in BufReader::new(file).lines() {
        let line = line
            .map_err(|e| format!("read futex trace {}: {e}", path.display()))?;
        let (pid, body) = line.split_once(' ').ok_or_else(|| {
            format!("futex trace line lacks a PID prefix: {line:?}")
        })?;
        let resumed = if body.contains("<... futex_waitv resumed>") {
            Some(FutexSyscall::FutexWaitv)
        } else if body.contains("<... futex resumed>") {
            Some(FutexSyscall::Futex)
        } else {
            None
        };
        if let Some(resumed) = resumed {
            let started = pending.remove(pid).ok_or_else(|| {
                format!(
                    "futex trace has orphan {resumed:?} resumption for PID {pid}"
                )
            })?;
            if started.syscall != resumed {
                return Err(format!(
                    "futex trace syscall mismatch for PID {pid}: started {:?}, resumed {resumed:?}",
                    started.syscall
                ));
            }
            if started.wait && strace_returned_zero(body) {
                counts.successful_waits += 1;
            }
            continue;
        }
        let syscall = if body.contains("futex_waitv(") {
            Some(FutexSyscall::FutexWaitv)
        } else if body.contains("futex(") {
            Some(FutexSyscall::Futex)
        } else {
            None
        };
        let Some(syscall) = syscall else {
            continue;
        };
        if pending.contains_key(pid) {
            return Err(format!(
                "futex trace starts a new {syscall:?} call before PID {pid} resumed its pending call"
            ));
        }
        let is_wait =
            syscall == FutexSyscall::FutexWaitv || body.contains("FUTEX_WAIT");
        let is_wake =
            syscall == FutexSyscall::Futex && body.contains("FUTEX_WAKE");
        if is_wait {
            counts.waits += 1;
        }
        if is_wake {
            counts.wakes += 1;
        }
        if body.contains("<unfinished ...>") {
            if pending
                .insert(
                    pid.to_string(),
                    PendingFutex {
                        syscall,
                        wait: is_wait,
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "futex trace has overlapping unfinished calls for PID {pid}"
                ));
            }
        } else if is_wait && strace_returned_zero(body) {
            counts.successful_waits += 1;
        }
    }
    if !pending.is_empty() {
        return Err(format!(
            "futex trace ended with unmatched unfinished calls: {pending:?}"
        ));
    }
    Ok(counts)
}

fn validate_primary_argument_schema(arguments: &[String]) -> AppResult<()> {
    let mut index = 0usize;
    while index < arguments.len() {
        let option = arguments[index].as_str();
        if PRIMARY_FLAG_OPTIONS.contains(&option) {
            index += 1;
        } else if PRIMARY_VALUE_OPTIONS.contains(&option) {
            if index + 1 == arguments.len() {
                return Err(format!(
                    "nested Primary option {option} lacks its value"
                ));
            }
            index += 2;
        } else {
            return Err(format!(
                "nested Auxiliary template contains unsupported Primary option {option:?}"
            ));
        }
    }
    Ok(())
}

fn strace_returned_zero(line: &str) -> bool {
    line.rsplit_once("= ")
        .is_some_and(|(_, value)| value == "0" || value.starts_with("0 "))
}

fn validate_current_epipe_run(
    region: &Path,
    input: &Path,
    channels: (&Path, &Path),
    config: &Config,
    stream_bytes: u64,
    fold: Fold,
    consumer_arm: Arm,
) -> AppResult<u64> {
    let log = read_terminal_union(channels.0, channels.1)?;
    let header = fs::read(region).map_err(|e| {
        format!("read current-run region {}: {e}", region.display())
    })?;
    let slot = |offset: usize| -> AppResult<u64> {
        let bytes = header.get(offset..offset + 8).ok_or_else(|| {
            format!("region header lacks slot at offset {offset}")
        })?;
        Ok(u64::from_le_bytes(
            bytes.try_into().expect("checked eight-byte slot"),
        ))
    };
    let magic = u64::from_le_bytes(*b"CXLPOOL4");
    let request_nonce = slot(128)?;
    let run_nonce = slot(192)?;
    let prepare_seq = slot(256)?;
    let produced = slot(320)?;
    let consumed = slot(384)?;
    let expected_fold = hash_fold_file(input, fold)?;
    let expected_fold_kind = match fold {
        Fold::Fnv => 1,
        Fold::Crc32c => 2,
    };
    let active_chunks = config
        .capacity
        .checked_next_power_of_two()
        .ok_or("current-run active pool chunk count overflows")?;
    let expected = [
        ("magic", slot(0)?, magic),
        ("layout_version", slot(64)?, 6),
        ("terminal", slot(448)?, 1),
        ("checksum", slot(512)?, expected_fold),
        ("final_bytes", slot(576)?, stream_bytes),
        ("fold_kind", slot(640)?, expected_fold_kind),
        ("chunk_size", slot(704)?, config.chunk_bytes),
        ("region_size", slot(768)?, config.region_bytes),
        ("ring_capacity", slot(896)?, config.capacity),
        ("epoch_slots", slot(1024)?, active_chunks),
        ("pool_chunks", slot(1216)?, active_chunks),
        ("pool_min_chunks", slot(1280)?, config.capacity),
    ];
    for (name, observed, wanted) in expected {
        if observed != wanted {
            return Err(format!(
                "current-run {name}={observed}, expected {wanted}"
            ));
        }
    }
    if request_nonce == 0 || request_nonce != run_nonce {
        return Err(format!(
            "current-run nonce mismatch request={request_nonce} run={run_nonce}"
        ));
    }
    if prepare_seq % 2 != 0 {
        return Err(format!("current-run prepare_seq={prepare_seq} is odd"));
    }
    if produced == 0 || produced != consumed {
        return Err(format!(
            "current-run cursors disagree producer={produced} consumer={consumed}"
        ));
    }
    validate_terminal_records(
        &log,
        run_nonce,
        stream_bytes,
        fold,
        expected_fold,
        consumer_arm,
    )?;
    Ok(run_nonce)
}

#[derive(Debug, PartialEq, Eq)]
struct TerminalRecord {
    role: String,
    origin: String,
    run_tag: u64,
    observed_bytes: u64,
    fold: String,
    fold_value: u64,
}

fn parse_terminal_record(line: &str) -> AppResult<TerminalRecord> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() != 9 || fields[0] != "EPIPE_TERMINAL" {
        return Err(format!("malformed terminal record: {line:?}"));
    }
    let expected_keys = [
        "v",
        "role",
        "origin",
        "run_tag",
        "observed_bytes",
        "fold",
        "fold_value",
        "terminal",
    ];
    let mut values = Vec::new();
    for (field, expected_key) in fields[1..].iter().zip(expected_keys) {
        let (key, value) = field
            .split_once('=')
            .ok_or_else(|| format!("terminal field lacks '=': {field:?}"))?;
        if key != expected_key || value.is_empty() {
            return Err(format!(
                "terminal schema key/value mismatch: observed={field:?} expected_key={expected_key}"
            ));
        }
        values.push(value);
    }
    if values[0] != "1" || values[7] != "success" {
        return Err(format!(
            "unsupported/non-success terminal record: {line:?}"
        ));
    }
    let canonical_u64 = |name: &str, value: &str| -> AppResult<u64> {
        let parsed = value
            .parse::<u64>()
            .map_err(|_| format!("terminal {name} is not u64: {value:?}"))?;
        if parsed.to_string() != value {
            return Err(format!("terminal {name} is not canonical: {value:?}"));
        }
        Ok(parsed)
    };
    Ok(TerminalRecord {
        role: values[1].into(),
        origin: values[2].into(),
        run_tag: canonical_u64("run_tag", values[3])?,
        observed_bytes: canonical_u64("observed_bytes", values[4])?,
        fold: values[5].into(),
        fold_value: canonical_u64("fold_value", values[6])?,
    })
}

fn validate_terminal_records(
    log: &str,
    run_tag: u64,
    observed_bytes: u64,
    fold: Fold,
    fold_value: u64,
    consumer_arm: Arm,
) -> AppResult<()> {
    let records = terminal_marker_lines(log)?
        .into_iter()
        .map(parse_terminal_record)
        .collect::<AppResult<Vec<_>>>()?;
    if records.len() != 2 {
        return Err(format!(
            "terminal record cardinality={}, expected exactly producer+consumer",
            records.len()
        ));
    }
    let consumer_origin = if consumer_arm == Arm::Host {
        "host"
    } else {
        "guest"
    };
    let expected = [("producer", "host"), ("consumer", consumer_origin)];
    let mut roles = BTreeSet::new();
    for record in &records {
        if !roles.insert((record.role.clone(), record.origin.clone())) {
            return Err(format!(
                "duplicate terminal role/origin {}/{}",
                record.role, record.origin
            ));
        }
        if record.run_tag == 0
            || record.run_tag != run_tag
            || record.observed_bytes != observed_bytes
            || record.fold != fold.as_str()
            || record.fold_value != fold_value
        {
            return Err(format!(
                "terminal record disagrees with current region/input: {record:?}"
            ));
        }
    }
    let expected: BTreeSet<(String, String)> = expected
        .into_iter()
        .map(|(role, origin)| (role.into(), origin.into()))
        .collect();
    if roles != expected {
        return Err(format!(
            "terminal role/origin set {roles:?}, expected {expected:?}"
        ));
    }
    Ok(())
}

fn hash_fold_file(path: &Path, fold: Fold) -> AppResult<u64> {
    let file = File::open(path)
        .map_err(|e| format!("open fold input {}: {e}", path.display()))?;
    hash_fold_file_handle(
        &file,
        fold,
        &format!("fold input {}", path.display()),
    )
}

fn hash_fold_file_handle(
    file: &File,
    fold: Fold,
    scope: &str,
) -> AppResult<u64> {
    let mut reader = BufReader::new(
        file.try_clone()
            .map_err(|error| format!("clone {scope}: {error}"))?,
    );
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| format!("seek {scope}: {error}"))?;
    fold.read(reader)
        .map_err(|error| format!("read {scope}: {error}"))
}

#[derive(Debug)]
struct SourceAudit {
    lock_identifiers: usize,
    atomic_identifiers: usize,
    per_file: Vec<(String, usize, usize)>,
}

fn validate_mandatory_protocol_audit(
    config: &Config,
    audit: &SourceAudit,
) -> AppResult<()> {
    let mandatory = [
        "contrib/demo-epipe-guest/src/lib.rs",
        "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs",
        "contrib/demo-cxl-guest-runner/src/main.rs",
    ];
    for relative in mandatory {
        let expected = path_arg(&config.repo.join(relative))?;
        if !audit.per_file.iter().any(|(path, _, _)| path == &expected) {
            return Err(format!(
                "mandatory protocol file was not audited: {relative}"
            ));
        }
    }
    let epipe_cxl = path_arg(
        &config
            .repo
            .join("contrib/demo-cxl-guest-runner/src/epipe_cxl.rs"),
    )?;
    let (_, locks, atomics) = audit
        .per_file
        .iter()
        .find(|(path, _, _)| path == &epipe_cxl)
        .ok_or("mandatory epipe_cxl.rs audit row missing")?;
    if *locks != 0 || *atomics == 0 {
        return Err(format!(
            "epipe_cxl.rs requires zero lock identifiers and positive atomic membership; locks={locks} atomics={atomics}"
        ));
    }
    let core = config.repo.join("crates/wasm-direct-core/src/epipe");
    if !audit
        .per_file
        .iter()
        .any(|(path, _, _)| Path::new(path).starts_with(&core))
    {
        return Err("mandatory wasm-direct-core ePipe scope produced no audited Rust file".into());
    }
    Ok(())
}

fn audit_sources(scopes: &[PathBuf]) -> AppResult<SourceAudit> {
    let mut files = BTreeSet::new();
    for scope in scopes {
        collect_source_files(scope, &mut files)?;
    }
    let mut audit = SourceAudit {
        lock_identifiers: 0,
        atomic_identifiers: 0,
        per_file: Vec::new(),
    };
    for path in files
        .into_iter()
        .filter(|path| path.extension().and_then(OsStr::to_str) == Some("rs"))
    {
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("read source {}: {e}", path.display()))?;
        let identifiers = rust_identifiers(&text);
        let locks = identifiers
            .iter()
            .filter(|token| {
                matches!(
                    token.as_str(),
                    "Mutex" | "RwLock" | "Condvar" | "parking_lot"
                )
            })
            .count();
        let atomics = identifiers
            .iter()
            .filter(|token| {
                matches!(
                    token.as_str(),
                    "AtomicBool"
                        | "AtomicI8"
                        | "AtomicI16"
                        | "AtomicI32"
                        | "AtomicI64"
                        | "AtomicIsize"
                        | "AtomicPtr"
                        | "AtomicU8"
                        | "AtomicU16"
                        | "AtomicU32"
                        | "AtomicU64"
                        | "AtomicUsize"
                )
            })
            .count();
        audit.lock_identifiers += locks;
        audit.atomic_identifiers += atomics;
        audit.per_file.push((
            path.to_string_lossy().into_owned(),
            locks,
            atomics,
        ));
    }
    Ok(audit)
}

fn rust_identifiers(source: &str) -> Vec<String> {
    #[derive(Copy, Clone)]
    enum State {
        Code,
        LineComment,
        BlockComment(usize),
        String,
        Char,
        RawString(usize),
    }
    let bytes = source.as_bytes();
    let mut state = State::Code;
    let mut output = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match state {
            State::Code if raw_string_start(bytes, i).is_some() => {
                let (consumed, hashes) =
                    raw_string_start(bytes, i).expect("guarded raw string");
                state = State::RawString(hashes);
                i += consumed;
            }
            State::Code if bytes[i..].starts_with(b"//") => {
                state = State::LineComment;
                i += 2;
            }
            State::Code if bytes[i..].starts_with(b"/*") => {
                state = State::BlockComment(1);
                i += 2;
            }
            State::Code if bytes[i] == b'"' => {
                state = State::String;
                i += 1;
            }
            State::Code if bytes[i] == b'\'' => {
                if opens_lifetime(bytes, i) {
                    i += 1;
                } else {
                    state = State::Char;
                    i += 1;
                }
            }
            State::Code if is_ident_start(bytes[i]) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                output.push(
                    String::from_utf8_lossy(&bytes[start..i]).into_owned(),
                );
            }
            State::Code => i += 1,
            State::LineComment if bytes[i] == b'\n' => {
                state = State::Code;
                i += 1;
            }
            State::LineComment => i += 1,
            State::BlockComment(depth) if bytes[i..].starts_with(b"/*") => {
                state = State::BlockComment(depth + 1);
                i += 2;
            }
            State::BlockComment(depth) if bytes[i..].starts_with(b"*/") => {
                state = if depth == 1 {
                    State::Code
                } else {
                    State::BlockComment(depth - 1)
                };
                i += 2;
            }
            State::BlockComment(_) => i += 1,
            State::String | State::Char if bytes[i] == b'\\' => {
                i = (i + 2).min(bytes.len());
            }
            State::String if bytes[i] == b'"' => {
                state = State::Code;
                i += 1;
            }
            State::Char if bytes[i] == b'\'' => {
                state = State::Code;
                i += 1;
            }
            State::String | State::Char => i += 1,
            State::RawString(hashes) if raw_string_end(bytes, i, hashes) => {
                state = State::Code;
                i += 1 + hashes;
            }
            State::RawString(_) => i += 1,
        }
    }
    output
}

fn raw_string_start(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut i = start;
    if bytes.get(i) == Some(&b'b') && bytes.get(i + 1) == Some(&b'r') {
        i += 2;
    } else if bytes.get(i) == Some(&b'r') {
        i += 1;
    } else {
        return None;
    }
    let hashes_start = i;
    while bytes.get(i) == Some(&b'#') {
        i += 1;
    }
    if bytes.get(i) == Some(&b'"') {
        Some((i + 1 - start, i - hashes_start))
    } else {
        None
    }
}

fn raw_string_end(bytes: &[u8], start: usize, hashes: usize) -> bool {
    bytes.get(start) == Some(&b'"')
        && (0..hashes)
            .all(|offset| bytes.get(start + 1 + offset) == Some(&b'#'))
}

/// Answers whether the quote byte at `i` opens a lifetime rather than a
/// `char`.
///
/// `'name` is a lifetime while `'x'` and `'\n'` are char literals, so a quote
/// followed by an identifier start and then a byte other than a quote opens a
/// lifetime.
fn opens_lifetime(bytes: &[u8], i: usize) -> bool {
    i + 2 < bytes.len() && is_ident_start(bytes[i + 1]) && bytes[i + 2] != b'\''
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit()
}

fn auxiliary_sweep_cells(config: &Config) -> AppResult<Vec<SweepCell>> {
    let requested: BTreeSet<Phase> = config.phases.iter().copied().collect();
    let mut cells = Vec::new();
    let mut index = 0u64;
    if requested.contains(&Phase::Size) {
        for &stream in &config.size_streams {
            index += 1;
            cells.push(SweepCell {
                kind: "size",
                label: format!("stream-{stream}"),
                stream_bytes: stream,
                region_bytes: config.region_bytes,
                chunk_bytes: config.chunk_bytes,
                capacity: config.capacity,
                blocks: config.size_blocks,
                seed: config.sweep_seed.wrapping_add(index),
            });
        }
    }
    if requested.contains(&Phase::Geometry) {
        for &chunk in &config.geometry_chunks {
            for &capacity in &config.geometry_capacities {
                index += 1;
                cells.push(SweepCell {
                    kind: "geometry",
                    label: format!("chunk-{chunk}-capacity-{capacity}"),
                    stream_bytes: config.geometry_stream_bytes,
                    region_bytes: config.region_bytes,
                    chunk_bytes: chunk,
                    capacity,
                    blocks: config.geometry_blocks,
                    seed: config.sweep_seed.wrapping_add(index),
                });
            }
        }
    }
    Ok(cells)
}

fn run_sweeps(config: &Config, logs: &Path) -> AppResult<(usize, usize)> {
    let cells = auxiliary_sweep_cells(config)?;
    let runs_path = config.out.join("validate_v25_guest_sweep_runs.csv");
    let mut runs = CsvWriter::create(&runs_path, &SWEEP_RUN_HEADER)?;
    let summary_path = config.out.join("validate_v25_guest_sweeps.csv");
    let mut summary =
        CsvWriter::create(&summary_path, &PRIMARY_SUMMARY_HEADER)?;
    let size_host_blocks_path = config
        .out
        .join("validate_v25_guest_size_host_overhead_blocks.csv");
    let mut size_host_blocks =
        CsvWriter::create(&size_host_blocks_path, &SIZE_HOST_BLOCK_HEADER)?;
    let executable = config.primary.as_deref();
    let mut size_failures = 0usize;
    let mut geometry_failures = 0usize;
    for cell in cells {
        let declared =
            cell.chunk_bytes.checked_mul(cell.capacity).ok_or_else(|| {
                format!("transport bytes overflow for {}", cell.label)
            })?;
        let inside_fair_envelope =
            declared <= config.geometry_max_transport_bytes;
        let evidence_class = if inside_fair_envelope {
            "fair_assigned_auxiliary"
        } else {
            "diagnostic_outside_fair_envelope"
        };
        let safe = safe_label(&cell.label);
        let result_directory = config.out.join(format!("{}-{safe}", cell.kind));
        let payload =
            config.out.join(format!("{}-{safe}.payload.bin", cell.kind));
        let stdout_path = logs.join(format!("{}-{safe}.stdout", cell.kind));
        let stderr_path = logs.join(format!("{}-{safe}.stderr", cell.kind));
        if !inside_fair_envelope && !config.geometry_diagnostic_outside_envelope
        {
            runs.record(sweep_run_record(
                config,
                &cell,
                declared,
                evidence_class,
                "excluded_predeclared",
                &format!("declared_transport_bytes={declared}>fair_envelope_bytes={}", config.geometry_max_transport_bytes),
                0,
                false,
                false,
                0.0,
                "",
                &result_directory,
                &stdout_path,
                &stderr_path,
            ))?;
            continue;
        }
        if config.dry_run {
            runs.record(sweep_run_record(
                config,
                &cell,
                declared,
                evidence_class,
                "dry_run",
                "not_executed_dry_run",
                0,
                false,
                false,
                0.0,
                "",
                &result_directory,
                &stdout_path,
                &stderr_path,
            ))?;
            continue;
        }
        let payload_hash = ensure_payload(
            &payload,
            cell.stream_bytes,
            config.payload_seed ^ cell.seed,
        )?;
        let context =
            primary_context(config, &cell, &result_directory, &payload)?;
        let mut args = expand_primary_args(&config.primary_args, &context)?;
        for scope in &config.source_scopes {
            let relative = scope.strip_prefix(&config.repo).map_err(|_| {
                format!(
                    "primary source scope escapes repo: {}",
                    scope.display()
                )
            })?;
            args.push("--source-path".into());
            args.push(path_arg(relative)?);
        }
        let mut command = Command::new(executable.ok_or_else(|| {
            "internal: primary executable missing".to_string()
        })?);
        command.args(args);
        ::wasm_direct_core::tracing::info!(
            "[{}] {} sweep start {} class={evidence_class}",
            utc_unix_ns(),
            cell.kind,
            cell.label
        );
        let result = run_command_group(
            command,
            config.campaign_timeout,
            &stdout_path,
            &stderr_path,
        )?;
        let rc = status_code(result.status);
        let stable = sha256_file(&payload)? == payload_hash;
        let (status, mut failure_reason) = if result.timed_out {
            (
                "timeout",
                format!(
                    "process_group_exceeded_{}ms",
                    config.campaign_timeout.as_millis()
                ),
            )
        } else if result.descendants_cleaned {
            (
                "leaked_descendants",
                "leader_exited_with_live_process_group_members".into(),
            )
        } else if rc != 0 {
            ("failed", format!("primary_exit_status={rc}"))
        } else if !stable {
            (
                "input_changed",
                "payload_sha256_changed_during_primary_campaign".into(),
            )
        } else {
            ("ok", String::new())
        };
        let mut cell_failed = status != "ok";
        if status == "ok" {
            let summary_result = validate_nested_primary_evidence(
                config,
                &cell,
                &result_directory,
                &payload,
            )
            .and_then(|(primary_summary, confirmatory_pass)| {
                append_primary_summary(
                    &mut summary,
                    &cell,
                    &result_directory,
                    &primary_summary,
                    evidence_class,
                    confirmatory_pass,
                )?;
                if cell.kind == "size" {
                    append_size_host_overhead_blocks(
                        &mut size_host_blocks,
                        config,
                        &cell,
                        &result_directory,
                    )?;
                }
                Ok(())
            });
            if let Err(error) = summary_result {
                ::wasm_direct_core::tracing::warn!(
                    "{} summary invalid: {error}",
                    cell.label
                );
                cell_failed = true;
                failure_reason = format!("primary_summary_error={error}");
            }
        }
        runs.record(sweep_run_record(
            config,
            &cell,
            declared,
            evidence_class,
            if cell_failed && status == "ok" {
                "invalid_summary"
            } else {
                status
            },
            &failure_reason,
            rc,
            result.timed_out,
            result.descendants_cleaned,
            result.wall.as_secs_f64(),
            &payload_hash,
            &result_directory,
            &stdout_path,
            &stderr_path,
        ))?;
        if cell_failed {
            if cell.kind == "size" {
                size_failures += 1;
            } else {
                geometry_failures += 1;
            }
        }
        ::wasm_direct_core::tracing::info!(
            "[{}] {} sweep done {} status={} wall={:.6}",
            utc_unix_ns(),
            cell.kind,
            cell.label,
            status,
            result.wall.as_secs_f64()
        );
    }
    drop(runs);
    drop(summary);
    drop(size_host_blocks);
    let (size_proposition_failures, geometry_proposition_failures) =
        evaluate_auxiliary_propositions(config, &runs_path, &summary_path)?;
    size_failures += size_proposition_failures;
    geometry_failures += geometry_proposition_failures;
    Ok((size_failures, geometry_failures))
}

fn evaluate_auxiliary_propositions(
    config: &Config,
    runs_path: &Path,
    summary_path: &Path,
) -> AppResult<(usize, usize)> {
    if config.dry_run {
        let size_requested = config.phases.contains(&Phase::Size);
        if size_requested {
            let mut size = CsvWriter::create(
                &config.out.join(SIZE_CROSSOVER_ARTIFACT),
                &[
                    "fold",
                    "control",
                    "expected_points",
                    "observed_points",
                    "configured_sign_change_envelope",
                    "certified_sign_change_envelope",
                    "lower_stream_bytes",
                    "lower_pointwise_95_upper",
                    "lower_holm_p",
                    "lower_ci_below_one",
                    "lower_holm_pass",
                    "upper_stream_bytes",
                    "upper_pointwise_95_lower",
                    "upper_holm_p",
                    "upper_ci_above_one",
                    "upper_holm_pass",
                    "strict_holm_alpha",
                    "max_stream_bytes",
                    "max_pointwise_95_lower",
                    "result",
                    "failure_reason",
                ],
            )?;
            size.record([
                "dry_run",
                "dry_run",
                config.size_streams.len().to_string().as_str(),
                "0",
                format!(
                    "{}:{}",
                    config.size_crossover_lower_bytes,
                    config.size_crossover_upper_bytes
                )
                .as_str(),
                "0",
                config.size_crossover_lower_bytes.to_string().as_str(),
                "nan",
                "nan",
                "0",
                "0",
                config.size_crossover_upper_bytes.to_string().as_str(),
                "nan",
                "nan",
                "0",
                "0",
                format!("{:.9}", config.size_crossover_max_holm_p).as_str(),
                config
                    .size_streams
                    .iter()
                    .max()
                    .copied()
                    .unwrap_or(0)
                    .to_string()
                    .as_str(),
                "nan",
                "dry_run",
                "not_executed_dry_run",
            ])?;
        }
        if config.phases.contains(&Phase::Geometry) {
            let mut geometry = CsvWriter::create(
                &config.out.join(GEOMETRY_ROBUSTNESS_ARTIFACT),
                &[
                    "label",
                    "chunk_bytes",
                    "capacity",
                    "fold",
                    "control",
                    "geometric_mean_ratio",
                    "cell_summary_rows",
                    "run_status",
                    "result",
                    "failure_reason",
                ],
            )?;
            geometry.record([
                "dry_run",
                "0",
                "0",
                "dry_run",
                "dry_run",
                "nan",
                "0",
                "dry_run",
                "dry_run",
                "not_executed_dry_run",
            ])?;
        }
        let size_status = if size_requested {
            "dry_run"
        } else {
            "not_requested"
        };
        write_size_common_envelopes(config, &BTreeSet::new(), size_status)?;
        write_size_host_convergence_status(config, size_status)?;
        return Ok((0, 0));
    }
    let summaries = read_csv_maps_exact(summary_path, &PRIMARY_SUMMARY_HEADER)?;
    let runs = read_csv_maps_exact(runs_path, &SWEEP_RUN_HEADER)?;
    let size_host_blocks = read_csv_maps_exact(
        &config
            .out
            .join("validate_v25_guest_size_host_overhead_blocks.csv"),
        &SIZE_HOST_BLOCK_HEADER,
    )?;
    let size_failures = if config.phases.contains(&Phase::Size) {
        evaluate_size_crossover(config, &summaries, &size_host_blocks)?
    } else {
        write_size_common_envelopes(config, &BTreeSet::new(), "not_requested")?;
        write_size_host_convergence_status(config, "not_requested")?;
        0
    };
    let geometry_failures = if config.phases.contains(&Phase::Geometry) {
        evaluate_geometry_robustness(config, &summaries, &runs)?
    } else {
        0
    };
    Ok((size_failures, geometry_failures))
}

fn write_size_common_envelopes(
    config: &Config,
    envelopes: &BTreeSet<(u64, u64)>,
    empty_status: &str,
) -> AppResult<()> {
    let mut csv = CsvWriter::create(
        &config.out.join(SIZE_CROSSOVER_COMMON_ARTIFACT),
        &["lower_stream_bytes", "upper_stream_bytes", "status"],
    )?;
    if envelopes.is_empty() {
        csv.record(["na", "na", empty_status])?;
    } else {
        for (lower, upper) in envelopes {
            csv.record([
                lower.to_string().as_str(),
                upper.to_string().as_str(),
                "common_certified_sign_change_envelope",
            ])?;
        }
    }
    Ok(())
}

#[derive(Debug)]
struct HostConvergenceOutcome {
    pass: bool,
    minimum_abs_log_ratio: f64,
    maximum_abs_log_ratio: f64,
    ci_contains_one: bool,
    converges: bool,
    within_bound: bool,
    minimum_guest_host_delta_seconds: f64,
    maximum_guest_host_delta_seconds: f64,
    absolute_endpoint_slope_ns_per_byte: f64,
    slope_within_bound: bool,
    failure_reason: String,
}

#[derive(Copy, Clone, Debug)]
struct HostConvergenceInput {
    minimum_ratio: f64,
    maximum_ratio: f64,
    maximum_lower: f64,
    maximum_upper: f64,
    maximum_abs_log_ratio: f64,
    minimum_guest_host_delta_seconds: f64,
    maximum_guest_host_delta_seconds: f64,
    stream_span_bytes: u64,
    maximum_slope_ns_per_byte: f64,
}

fn host_convergence_outcome(
    input: HostConvergenceInput,
) -> HostConvergenceOutcome {
    let HostConvergenceInput {
        minimum_ratio,
        maximum_ratio,
        maximum_lower,
        maximum_upper,
        maximum_abs_log_ratio,
        minimum_guest_host_delta_seconds,
        maximum_guest_host_delta_seconds,
        stream_span_bytes,
        maximum_slope_ns_per_byte,
    } = input;
    let minimum_abs_log_ratio = minimum_ratio.ln().abs();
    let observed_maximum_abs_log_ratio = maximum_ratio.ln().abs();
    let ci_contains_one = maximum_lower <= 1.0 && maximum_upper >= 1.0;
    let converges = observed_maximum_abs_log_ratio < minimum_abs_log_ratio;
    let within_bound = observed_maximum_abs_log_ratio <= maximum_abs_log_ratio;
    let absolute_endpoint_slope_ns_per_byte = if stream_span_bytes == 0 {
        f64::INFINITY
    } else {
        (maximum_guest_host_delta_seconds - minimum_guest_host_delta_seconds)
            .abs()
            * 1_000_000_000.0
            / stream_span_bytes.to_f64_rounded()
    };
    let slope_within_bound =
        absolute_endpoint_slope_ns_per_byte <= maximum_slope_ns_per_byte;
    let mut reasons = Vec::<String>::new();
    if !minimum_ratio.is_finite()
        || !maximum_ratio.is_finite()
        || minimum_ratio <= 0.0
        || maximum_ratio <= 0.0
    {
        reasons.push("nonpositive_or_nonfinite_ratio".into());
    }
    if !within_bound {
        reasons.push("maximum_stream_abs_log_ratio_exceeds_bound".into());
    }
    if !minimum_guest_host_delta_seconds.is_finite()
        || !maximum_guest_host_delta_seconds.is_finite()
    {
        reasons.push("nonfinite_guest_host_delta".into());
    }
    if !slope_within_bound {
        reasons.push("guest_host_endpoint_slope_exceeds_bound".into());
    }
    HostConvergenceOutcome {
        pass: reasons.is_empty(),
        minimum_abs_log_ratio,
        maximum_abs_log_ratio: observed_maximum_abs_log_ratio,
        ci_contains_one,
        converges,
        within_bound,
        minimum_guest_host_delta_seconds,
        maximum_guest_host_delta_seconds,
        absolute_endpoint_slope_ns_per_byte,
        slope_within_bound,
        failure_reason: reasons.join(";"),
    }
}

fn write_size_host_convergence_status(
    config: &Config,
    status: &str,
) -> AppResult<()> {
    let mut csv = CsvWriter::create(
        &config.out.join(SIZE_HOST_CONVERGENCE_ARTIFACT),
        &SIZE_HOST_CONVERGENCE_HEADER,
    )?;
    csv.record([
        status,
        config.size_streams.len().to_string().as_str(),
        "0",
        config
            .size_streams
            .first()
            .copied()
            .unwrap_or(0)
            .to_string()
            .as_str(),
        "nan",
        "nan",
        config.size_max_stream_bytes.to_string().as_str(),
        "nan",
        "nan",
        "nan",
        "nan",
        format!("{:.9}", config.size_max_host_abs_log_ratio).as_str(),
        "0",
        "0",
        "0",
        config
            .size_streams
            .len()
            .saturating_mul(config.size_blocks)
            .to_string()
            .as_str(),
        "0",
        "nan",
        "nan",
        "nan",
        format!("{:.9}", config.size_max_guest_host_slope_ns_per_byte).as_str(),
        "0",
        status,
        status,
    ])
}

fn evaluate_size_host_convergence(
    config: &Config,
    summaries: &[BTreeMap<String, String>],
    size_host_blocks: &[BTreeMap<String, String>],
) -> AppResult<usize> {
    let path = config.out.join(SIZE_HOST_CONVERGENCE_ARTIFACT);
    let mut csv = CsvWriter::create(&path, &SIZE_HOST_CONVERGENCE_HEADER)?;
    let declared: BTreeSet<u64> = config.size_streams.iter().copied().collect();
    let mut points = BTreeMap::<(Fold, u64), (f64, f64, f64)>::new();
    for row in summaries.iter().filter(|row| {
        row.get("sweep").is_some_and(|value| value == "size")
            && row.get("control").is_some_and(|value| value == "host")
    }) {
        if field(row, "evidence_class")? != "fair_assigned_auxiliary" {
            continue;
        }
        let fold: Fold = field(row, "fold")?.parse()?;
        let stream = parse_field_u64(row, "stream_bytes")?;
        if !declared.contains(&stream) {
            return Err(format!(
                "host convergence contains undeclared stream size {stream}"
            ));
        }
        let point = (
            validated_finite_field(row, "geometric_mean_ratio")?,
            validated_finite_field(row, "pointwise_95_lower")?,
            validated_finite_field(row, "pointwise_95_upper")?,
        );
        if points.insert((fold, stream), point).is_some() {
            return Err(format!(
                "duplicate host convergence point {}/{stream}",
                fold.as_str()
            ));
        }
    }
    let mut overheads = BTreeMap::<(Fold, u64, usize), i128>::new();
    for row in size_host_blocks {
        let fold: Fold = field(row, "fold")?.parse()?;
        let stream = parse_field_u64(row, "stream_bytes")?;
        let session = parse_field_u64(row, "session")?.to_usize();
        if !declared.contains(&stream)
            || session == 0
            || session > config.size_blocks
            || parse_field_u64(row, "paired_trials")?
                != config.primary_rotations.to_u64()
        {
            return Err(format!(
                "host overhead block lies outside the declared size/session/paired-trial design: fold={} stream={stream} session={session}",
                fold.as_str()
            ));
        }
        let guest_twice_ns = canonical_decimal_i128(
            "median_guest_elapsed_ns_twice",
            field(row, "median_guest_elapsed_ns_twice")?,
        )?;
        let host_twice_ns = canonical_decimal_i128(
            "median_host_elapsed_ns_twice",
            field(row, "median_host_elapsed_ns_twice")?,
        )?;
        let delta_twice_ns = canonical_decimal_i128(
            "median_guest_minus_host_elapsed_ns_twice",
            field(row, "median_guest_minus_host_elapsed_ns_twice")?,
        )?;
        if guest_twice_ns <= 0 || host_twice_ns <= 0 {
            return Err(
                "host overhead block has nonpositive elapsed nanoseconds"
                    .into(),
            );
        }
        for (field_name, value) in [
            ("median_guest_seconds", guest_twice_ns),
            ("median_host_seconds", host_twice_ns),
            ("median_guest_minus_host_seconds", delta_twice_ns),
        ] {
            let expected = format!("{:.17}", scaled_ns_to_seconds(value, 2));
            if field(row, field_name)? != expected {
                return Err(format!(
                    "host overhead block {field_name} is not derived byte-exactly from integer nanoseconds"
                ));
            }
        }
        if overheads
            .insert((fold, stream, session), delta_twice_ns)
            .is_some()
        {
            return Err(format!(
                "duplicate host overhead block fold={} stream={stream} session={session}",
                fold.as_str()
            ));
        }
    }
    let minimum_stream = config.size_streams.first().copied().unwrap_or(0);
    let stream_span = config
        .size_max_stream_bytes
        .checked_sub(minimum_stream)
        .ok_or("size host endpoint order underflows")?;
    let mut failures = 0usize;
    for fold in [Fold::Fnv, Fold::Crc32c] {
        let observed = config
            .size_streams
            .iter()
            .filter(|stream| points.contains_key(&(fold, **stream)))
            .count();
        let minimum = points.get(&(fold, minimum_stream));
        let maximum = points.get(&(fold, config.size_max_stream_bytes));
        let overhead_observed = config
            .size_streams
            .iter()
            .flat_map(|stream| {
                (1..=config.size_blocks).map(move |session| (*stream, session))
            })
            .filter(|(stream, session)| {
                overheads.contains_key(&(fold, *stream, *session))
            })
            .count();
        let overhead_expected = config
            .size_streams
            .len()
            .checked_mul(config.size_blocks)
            .ok_or("size host overhead cardinality overflows")?;
        let mut minimum_deltas = (1..=config.size_blocks)
            .filter_map(|session| {
                overheads.get(&(fold, minimum_stream, session)).copied()
            })
            .collect::<Vec<_>>();
        let mut maximum_deltas = (1..=config.size_blocks)
            .filter_map(|session| {
                overheads
                    .get(&(fold, config.size_max_stream_bytes, session))
                    .copied()
            })
            .collect::<Vec<_>>();
        let endpoint_deltas = if minimum_deltas.len() == config.size_blocks
            && maximum_deltas.len() == config.size_blocks
        {
            let minimum_four_ns = median_integer_twice(&mut minimum_deltas)?;
            let maximum_four_ns = median_integer_twice(&mut maximum_deltas)?;
            Some((
                scaled_ns_to_seconds(minimum_four_ns, 4),
                scaled_ns_to_seconds(maximum_four_ns, 4),
            ))
        } else {
            None
        };
        let outcome = match (minimum, maximum, endpoint_deltas) {
            (
                Some((minimum_ratio, _, _)),
                Some((maximum_ratio, lower, upper)),
                Some((minimum_delta, maximum_delta)),
            ) => host_convergence_outcome(HostConvergenceInput {
                minimum_ratio: *minimum_ratio,
                maximum_ratio: *maximum_ratio,
                maximum_lower: *lower,
                maximum_upper: *upper,
                maximum_abs_log_ratio: config.size_max_host_abs_log_ratio,
                minimum_guest_host_delta_seconds: minimum_delta,
                maximum_guest_host_delta_seconds: maximum_delta,
                stream_span_bytes: stream_span,
                maximum_slope_ns_per_byte: config
                    .size_max_guest_host_slope_ns_per_byte,
            }),
            _ => HostConvergenceOutcome {
                pass: false,
                minimum_abs_log_ratio: f64::NAN,
                maximum_abs_log_ratio: f64::NAN,
                ci_contains_one: false,
                converges: false,
                within_bound: false,
                minimum_guest_host_delta_seconds: f64::NAN,
                maximum_guest_host_delta_seconds: f64::NAN,
                absolute_endpoint_slope_ns_per_byte: f64::NAN,
                slope_within_bound: false,
                failure_reason: "missing_endpoint".into(),
            },
        };
        let pass = observed == config.size_streams.len()
            && overhead_observed == overhead_expected
            && outcome.pass;
        failures += usize::from(!pass);
        let reason = if observed != config.size_streams.len() {
            format!(
                "observed_points={observed},expected_points={}",
                config.size_streams.len()
            )
        } else if overhead_observed != overhead_expected {
            format!(
                "overhead_observed_blocks={overhead_observed},expected_blocks={overhead_expected}"
            )
        } else {
            outcome.failure_reason.clone()
        };
        csv.record([
            fold.as_str(),
            config.size_streams.len().to_string().as_str(),
            observed.to_string().as_str(),
            minimum_stream.to_string().as_str(),
            minimum
                .map(|point| format!("{:.17}", point.0))
                .unwrap_or_else(|| "nan".into())
                .as_str(),
            format!("{:.17}", outcome.minimum_abs_log_ratio).as_str(),
            config.size_max_stream_bytes.to_string().as_str(),
            maximum
                .map(|point| format!("{:.17}", point.0))
                .unwrap_or_else(|| "nan".into())
                .as_str(),
            maximum
                .map(|point| format!("{:.17}", point.1))
                .unwrap_or_else(|| "nan".into())
                .as_str(),
            maximum
                .map(|point| format!("{:.17}", point.2))
                .unwrap_or_else(|| "nan".into())
                .as_str(),
            format!("{:.17}", outcome.maximum_abs_log_ratio).as_str(),
            format!("{:.9}", config.size_max_host_abs_log_ratio).as_str(),
            usize::from(outcome.ci_contains_one).to_string().as_str(),
            usize::from(outcome.converges).to_string().as_str(),
            usize::from(outcome.within_bound).to_string().as_str(),
            overhead_expected.to_string().as_str(),
            overhead_observed.to_string().as_str(),
            format!("{:.17}", outcome.minimum_guest_host_delta_seconds)
                .as_str(),
            format!("{:.17}", outcome.maximum_guest_host_delta_seconds)
                .as_str(),
            format!("{:.17}", outcome.absolute_endpoint_slope_ns_per_byte)
                .as_str(),
            format!("{:.9}", config.size_max_guest_host_slope_ns_per_byte)
                .as_str(),
            usize::from(outcome.slope_within_bound).to_string().as_str(),
            if pass { "pass" } else { "fail" },
            reason.as_str(),
        ])?;
    }
    Ok(failures)
}

fn evaluate_size_crossover(
    config: &Config,
    summaries: &[BTreeMap<String, String>],
    size_host_blocks: &[BTreeMap<String, String>],
) -> AppResult<usize> {
    let path = config.out.join(SIZE_CROSSOVER_ARTIFACT);
    let mut csv = CsvWriter::create(
        &path,
        &[
            "fold",
            "control",
            "expected_points",
            "observed_points",
            "configured_sign_change_envelope",
            "certified_sign_change_envelope",
            "lower_stream_bytes",
            "lower_pointwise_95_upper",
            "lower_holm_p",
            "lower_ci_below_one",
            "lower_holm_pass",
            "upper_stream_bytes",
            "upper_pointwise_95_lower",
            "upper_holm_p",
            "upper_ci_above_one",
            "upper_holm_pass",
            "strict_holm_alpha",
            "max_stream_bytes",
            "max_pointwise_95_lower",
            "result",
            "failure_reason",
        ],
    )?;
    let mut streams = config.size_streams.clone();
    streams.sort_unstable();
    let stream_set: BTreeSet<u64> = streams.iter().copied().collect();
    let mut points: BTreeMap<(Fold, String, u64), (f64, f64, f64)> =
        BTreeMap::new();
    for row in summaries
        .iter()
        .filter(|row| row.get("sweep").is_some_and(|value| value == "size"))
    {
        let control = field(row, "control")?;
        if !config
            .size_controls
            .iter()
            .any(|assigned| assigned.as_str() == control)
        {
            continue;
        }
        if field(row, "evidence_class")? != "fair_assigned_auxiliary" {
            continue;
        }
        let fold: Fold = field(row, "fold")?.parse()?;
        let stream = parse_field_u64(row, "stream_bytes")?;
        if !stream_set.contains(&stream) {
            return Err(format!(
                "size summary contains undeclared stream size {stream}"
            ));
        }
        let lower = validated_finite_field(row, "pointwise_95_lower")?;
        let upper = validated_finite_field(row, "pointwise_95_upper")?;
        let holm_p = validated_finite_field(row, "holm_p")?;
        if !(0.0..=1.0).contains(&holm_p) {
            return Err(format!(
                "size summary Holm p-value outside [0,1] for {}/{control}/{stream}: {holm_p}",
                fold.as_str()
            ));
        }
        if points
            .insert((fold, control.to_string(), stream), (lower, upper, holm_p))
            .is_some()
        {
            return Err(format!(
                "duplicate size crossover point {}/{control}/{stream}",
                fold.as_str()
            ));
        }
    }
    let mut failures = 0usize;
    let mut common: Option<BTreeSet<(u64, u64)>> = None;
    for fold in [Fold::Fnv, Fold::Crc32c] {
        for &assigned_control in &config.size_controls {
            let control = assigned_control.as_str();
            let observed = streams
                .iter()
                .filter(|stream| {
                    points.contains_key(&(fold, control.to_string(), **stream))
                })
                .count();
            let mut envelopes = BTreeSet::new();
            let assigned_left = points.get(&(
                fold,
                control.to_string(),
                config.size_crossover_lower_bytes,
            ));
            let assigned_right = points.get(&(
                fold,
                control.to_string(),
                config.size_crossover_upper_bytes,
            ));
            let lower_ci_below =
                assigned_left.is_some_and(|(_, upper, _)| *upper < 1.0);
            let lower_holm_pass =
                assigned_left.is_some_and(|(_, _, holm_p)| {
                    *holm_p < config.size_crossover_max_holm_p
                });
            let upper_ci_above =
                assigned_right.is_some_and(|(lower, _, _)| *lower > 1.0);
            let upper_holm_pass =
                assigned_right.is_some_and(|(_, _, holm_p)| {
                    *holm_p < config.size_crossover_max_holm_p
                });
            if lower_ci_below
                && lower_holm_pass
                && upper_ci_above
                && upper_holm_pass
            {
                envelopes.insert((
                    config.size_crossover_lower_bytes,
                    config.size_crossover_upper_bytes,
                ));
            }
            let max_stream = config.size_max_stream_bytes;
            let max_lower = points
                .get(&(fold, control.to_string(), max_stream))
                .map(|(lower, _, _)| *lower);
            let passed = observed == streams.len()
                && !envelopes.is_empty()
                && max_lower.is_some_and(|lower| lower > 1.0);
            if !passed {
                failures += 1;
            }
            let envelope_text = format!(
                "{}:{}",
                config.size_crossover_lower_bytes,
                config.size_crossover_upper_bytes
            );
            let reason = if observed != streams.len() {
                format!(
                    "observed_points={observed},expected_points={}",
                    streams.len()
                )
            } else if assigned_left.is_none() {
                "configured_lower_endpoint_missing".into()
            } else if !lower_ci_below {
                format!(
                    "configured_lower_{}_pointwise_95_upper_not_below_one",
                    config.size_crossover_lower_bytes
                )
            } else if !lower_holm_pass {
                format!(
                    "configured_lower_{}_holm_p_not_strictly_below_{:.9}",
                    config.size_crossover_lower_bytes,
                    config.size_crossover_max_holm_p
                )
            } else if assigned_right.is_none() {
                "configured_upper_endpoint_missing".into()
            } else if !upper_ci_above {
                format!(
                    "configured_upper_{}_pointwise_95_lower_not_above_one",
                    config.size_crossover_upper_bytes
                )
            } else if !upper_holm_pass {
                format!(
                    "configured_upper_{}_holm_p_not_strictly_below_{:.9}",
                    config.size_crossover_upper_bytes,
                    config.size_crossover_max_holm_p
                )
            } else if max_lower.is_none_or(|lower| lower <= 1.0) {
                "configured_maximum_lacks_lower_bound_above_one".into()
            } else {
                String::new()
            };
            csv.record([
                fold.as_str(),
                control,
                streams.len().to_string().as_str(),
                observed.to_string().as_str(),
                envelope_text.as_str(),
                usize::from(!envelopes.is_empty()).to_string().as_str(),
                config.size_crossover_lower_bytes.to_string().as_str(),
                assigned_left
                    .map(|(_, upper, _)| format!("{upper:.17}"))
                    .unwrap_or_else(|| "nan".into())
                    .as_str(),
                assigned_left
                    .map(|(_, _, holm_p)| format!("{holm_p:.17}"))
                    .unwrap_or_else(|| "nan".into())
                    .as_str(),
                usize::from(lower_ci_below).to_string().as_str(),
                usize::from(lower_holm_pass).to_string().as_str(),
                config.size_crossover_upper_bytes.to_string().as_str(),
                assigned_right
                    .map(|(lower, _, _)| format!("{lower:.17}"))
                    .unwrap_or_else(|| "nan".into())
                    .as_str(),
                assigned_right
                    .map(|(_, _, holm_p)| format!("{holm_p:.17}"))
                    .unwrap_or_else(|| "nan".into())
                    .as_str(),
                usize::from(upper_ci_above).to_string().as_str(),
                usize::from(upper_holm_pass).to_string().as_str(),
                format!("{:.9}", config.size_crossover_max_holm_p).as_str(),
                max_stream.to_string().as_str(),
                max_lower
                    .map(|value| format!("{value:.17}"))
                    .unwrap_or_else(|| "nan".into())
                    .as_str(),
                if passed { "pass" } else { "fail" },
                reason.as_str(),
            ])?;
            common = Some(match common {
                None => envelopes,
                Some(current) => {
                    current.intersection(&envelopes).copied().collect()
                }
            });
        }
    }
    write_size_common_envelopes(
        config,
        &common.unwrap_or_default(),
        "no_common_certified_sign_change_envelope",
    )?;
    failures +=
        evaluate_size_host_convergence(config, summaries, size_host_blocks)?;
    Ok(failures)
}

fn evaluate_geometry_robustness(
    config: &Config,
    summaries: &[BTreeMap<String, String>],
    runs: &[BTreeMap<String, String>],
) -> AppResult<usize> {
    let path = config.out.join(GEOMETRY_ROBUSTNESS_ARTIFACT);
    let mut csv = CsvWriter::create(
        &path,
        &[
            "label",
            "chunk_bytes",
            "capacity",
            "fold",
            "control",
            "geometric_mean_ratio",
            "cell_summary_rows",
            "run_status",
            "result",
            "failure_reason",
        ],
    )?;
    let mut run_rows = BTreeMap::new();
    for row in runs
        .iter()
        .filter(|row| row.get("sweep").is_some_and(|value| value == "geometry"))
    {
        let label = field(row, "label")?.to_string();
        if run_rows.insert(label.clone(), row).is_some() {
            return Err(format!("duplicate geometry run row {label}"));
        }
    }
    let mut summary_counts = BTreeMap::<String, usize>::new();
    let mut ratios = BTreeMap::<(String, Fold, String), f64>::new();
    for row in summaries
        .iter()
        .filter(|row| row.get("sweep").is_some_and(|value| value == "geometry"))
    {
        if field(row, "evidence_class")? != "fair_assigned_auxiliary" {
            continue;
        }
        let label = field(row, "label")?.to_string();
        *summary_counts.entry(label.clone()).or_default() += 1;
        let control = field(row, "control")?;
        if matches!(control, "pipe" | "tcp") {
            let fold: Fold = field(row, "fold")?.parse()?;
            let ratio = validated_finite_field(row, "geometric_mean_ratio")?;
            if ratios
                .insert((label.clone(), fold, control.to_string()), ratio)
                .is_some()
            {
                return Err(format!(
                    "duplicate geometry contrast {}/{}/{control}",
                    label,
                    fold.as_str()
                ));
            }
        }
    }
    let mut failures = 0usize;
    let expected_labels: BTreeSet<String> = config
        .geometry_chunks
        .iter()
        .flat_map(|chunk| {
            config.geometry_capacities.iter().map(move |capacity| {
                format!("chunk-{chunk}-capacity-{capacity}")
            })
        })
        .collect();
    if run_rows.keys().collect::<BTreeSet<_>>()
        != expected_labels.iter().collect::<BTreeSet<_>>()
    {
        return Err(format!(
            "geometry run rows do not exactly cover the predeclared full grid: observed={:?} expected={expected_labels:?}",
            run_rows.keys().collect::<BTreeSet<_>>()
        ));
    }
    let mut fair_cells = 0usize;
    for &chunk in &config.geometry_chunks {
        for &capacity in &config.geometry_capacities {
            let declared = chunk
                .checked_mul(capacity)
                .ok_or("geometry proposition transport bytes overflow")?;
            let label = format!("chunk-{chunk}-capacity-{capacity}");
            if declared > config.geometry_max_transport_bytes {
                if !config.geometry_diagnostic_outside_envelope {
                    let row = run_rows[&label];
                    let expected_reason = format!(
                        "declared_transport_bytes={declared}>fair_envelope_bytes={}",
                        config.geometry_max_transport_bytes
                    );
                    let exact_exclusion = field(row, "evidence_class")?
                        == "diagnostic_outside_fair_envelope"
                        && field(row, "status")? == "excluded_predeclared"
                        && field(row, "failure_reason")? == expected_reason
                        && field(row, "rc")? == "0"
                        && field(row, "timed_out")? == "0"
                        && field(row, "descendants_cleaned")? == "0"
                        && field(row, "wall_seconds")? == "0.000000000"
                        && field(row, "payload_sha256")?.is_empty()
                        && summary_counts.get(&label).copied().unwrap_or(0)
                            == 0;
                    failures += usize::from(!exact_exclusion);
                    csv.record([
                        label.as_str(),
                        chunk.to_string().as_str(),
                        capacity.to_string().as_str(),
                        "na",
                        "excluded_diagnostic",
                        "nan",
                        summary_counts
                            .get(&label)
                            .copied()
                            .unwrap_or(0)
                            .to_string()
                            .as_str(),
                        field(row, "status")?,
                        if exact_exclusion { "pass" } else { "fail" },
                        if exact_exclusion {
                            expected_reason.as_str()
                        } else {
                            "noncanonical_predeclared_exclusion"
                        },
                    ])?;
                }
                continue;
            }
            fair_cells += 1;
            let run_status = run_rows
                .get(&label)
                .and_then(|row| row.get("status"))
                .map(String::as_str)
                .unwrap_or("missing");
            let cell_rows = summary_counts.get(&label).copied().unwrap_or(0);
            let complete = run_status == "ok" && cell_rows == 8;
            for fold in [Fold::Fnv, Fold::Crc32c] {
                for control in ["pipe", "tcp"] {
                    let ratio = ratios
                        .get(&(label.clone(), fold, control.to_string()))
                        .copied();
                    let direction_gated =
                        chunk <= config.geometry_direction_scope_chunk_bytes;
                    let direction_ok = ratio.is_some_and(|value| value > 1.0);
                    let passed = complete
                        && ratio.is_some()
                        && (direction_ok || !direction_gated);
                    if !passed {
                        failures += 1;
                    }
                    let reason = if run_status != "ok" {
                        format!("run_status={run_status}")
                    } else if cell_rows != 8 {
                        format!("cell_summary_rows={cell_rows},expected=8")
                    } else if ratio.is_none() {
                        "geometric_mean_ratio_missing".into()
                    } else if direction_gated && !direction_ok {
                        "geometric_mean_ratio_not_above_one".into()
                    } else if !direction_gated && !direction_ok {
                        "descriptive_beyond_direction_scope".into()
                    } else {
                        String::new()
                    };
                    csv.record([
                        label.as_str(),
                        chunk.to_string().as_str(),
                        capacity.to_string().as_str(),
                        fold.as_str(),
                        control,
                        ratio
                            .map(|value| format!("{value:.17}"))
                            .unwrap_or_else(|| "nan".into())
                            .as_str(),
                        cell_rows.to_string().as_str(),
                        run_status,
                        if passed { "pass" } else { "fail" },
                        reason.as_str(),
                    ])?;
                }
            }
        }
    }
    if fair_cells == 0 {
        failures += 1;
        csv.record([
            "none",
            "0",
            "0",
            "na",
            "na",
            "nan",
            "0",
            "missing",
            "fail",
            "no_predeclared_geometry_cell_inside_fair_envelope",
        ])?;
    }
    Ok(failures)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the record this assembles names one campaign \
              field per argument, so folding them into a \
              struct would only move the same list"
)]
fn sweep_run_record(
    config: &Config,
    cell: &SweepCell,
    declared: u64,
    evidence_class: &str,
    status: &str,
    failure_reason: &str,
    rc: i32,
    timed_out: bool,
    descendants_cleaned: bool,
    wall: f64,
    payload_hash: &str,
    result_directory: &Path,
    stdout: &Path,
    stderr: &Path,
) -> Vec<String> {
    vec![
        cell.kind.into(),
        cell.label.clone(),
        cell.stream_bytes.to_string(),
        config.region_bytes.to_string(),
        cell.chunk_bytes.to_string(),
        cell.capacity.to_string(),
        declared.to_string(),
        config.geometry_max_transport_bytes.to_string(),
        evidence_class.into(),
        status.into(),
        failure_reason.into(),
        rc.to_string(),
        u8::from(timed_out).to_string(),
        u8::from(descendants_cleaned).to_string(),
        format!("{wall:.9}"),
        payload_hash.into(),
        result_directory.to_string_lossy().into_owned(),
        stdout.to_string_lossy().into_owned(),
        stderr.to_string_lossy().into_owned(),
    ]
}

fn primary_context(
    config: &Config,
    cell: &SweepCell,
    result_directory: &Path,
    input: &Path,
) -> AppResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let work_dir = config.out.join("primary-work").join(format!(
        "{}-{}",
        cell.kind,
        safe_label(&cell.label)
    ));
    let target_dir = work_dir.join("target");
    let input_seed = config.payload_seed ^ cell.seed;
    for (key, value) in [
        ("repo", path_arg(&config.repo)?),
        ("out", path_arg(result_directory)?),
        ("work_dir", path_arg(&work_dir)?),
        ("target_dir", path_arg(&target_dir)?),
        ("input", path_arg(input)?),
        ("input_seed", input_seed.to_string()),
        ("stream_bytes", cell.stream_bytes.to_string()),
        ("region_bytes", config.region_bytes.to_string()),
        ("chunk_bytes", cell.chunk_bytes.to_string()),
        ("capacity", cell.capacity.to_string()),
        ("blocks", cell.blocks.to_string()),
        ("rotations", config.primary_rotations.to_string()),
        ("warmups", config.primary_warmups.to_string()),
        ("seed", cell.seed.to_string()),
        ("cpus", join_numbers(&config.cpus)),
        ("arm_timeout_ms", config.arm_timeout.as_millis().to_string()),
        (
            "arm_timeout_seconds",
            config.arm_timeout.as_secs().to_string(),
        ),
        ("peer_timeout_ms", config.peer_timeout_ms.to_string()),
        (
            "readiness_timeout_ms",
            config.readiness_timeout_ms.to_string(),
        ),
        ("capability", config.capability.to_string()),
        ("runner", option_path(&config.runner, "runner")?),
        ("foldpipe", option_path(&config.foldpipe, "foldpipe")?),
        ("foldwindow", option_path(&config.foldwindow, "foldwindow")?),
        ("guest_wasm", option_path(&config.guest_wasm, "guest wasm")?),
        ("guest_aot", option_path(&config.guest_aot, "guest AOT")?),
    ] {
        map.insert(key.into(), value);
    }
    Ok(map)
}

fn expand_primary_args(
    template: &[String],
    context: &BTreeMap<String, String>,
) -> AppResult<Vec<String>> {
    let mut output = Vec::with_capacity(template.len());
    for argument in template {
        let mut expanded = argument.clone();
        for (key, value) in context {
            expanded = expanded.replace(&format!("{{{key}}}"), value);
        }
        if expanded.contains('{') || expanded.contains('}') {
            return Err(format!(
                "unresolved placeholder in primary argument {argument:?}"
            ));
        }
        output.push(expanded);
    }
    Ok(output)
}

fn safe_label(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn read_provenance_with_sha256(
    path: &Path,
) -> AppResult<(BTreeMap<String, String>, String)> {
    let bytes = fs::read(path)
        .map_err(|e| format!("read provenance {}: {e}", path.display()))?;
    let text = ::std::str::from_utf8(&bytes)
        .map_err(|_| format!("provenance {} is not UTF-8", path.display()))?;
    if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
        return Err(format!(
            "provenance {} is empty or has noncanonical line endings",
            path.display()
        ));
    }
    let mut values = BTreeMap::new();
    let mut opaque: Option<String> = None;
    let mut opaque_sections = BTreeSet::new();
    for line in text.lines() {
        if let Some(section) = opaque.as_deref() {
            if line == format!("{section}_end") {
                opaque = None;
            }
            continue;
        }
        if let Some(section) = canonical_provenance_marker(line, "_begin") {
            if !opaque_sections.insert(section.to_owned()) {
                return Err(format!(
                    "duplicate opaque provenance section {section:?} in {}",
                    path.display()
                ));
            }
            opaque = Some(section.to_owned());
            continue;
        }
        if canonical_provenance_marker(line, "_end").is_some() {
            return Err(format!(
                "unmatched opaque provenance end in {}",
                path.display()
            ));
        }
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            format!(
                "top-level provenance line lacks '=' in {}: {line:?}",
                path.display()
            )
        })?;
        if key.is_empty()
            || !key.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'_'
            })
        {
            return Err(format!(
                "top-level provenance key is noncanonical in {}: {key:?}",
                path.display()
            ));
        }
        if values.insert(key.to_string(), value.to_string()).is_some() {
            return Err(format!(
                "duplicate provenance key {key:?} in {}",
                path.display()
            ));
        }
    }
    if opaque.is_some() {
        return Err(format!(
            "unterminated opaque provenance section in {}",
            path.display()
        ));
    }
    Ok((values, sha256_hex(&bytes)))
}

fn read_provenance(path: &Path) -> AppResult<BTreeMap<String, String>> {
    read_provenance_with_sha256(path).map(|(values, _)| values)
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

fn provenance<'a>(
    values: &'a BTreeMap<String, String>,
    key: &str,
) -> AppResult<&'a str> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("nested provenance lacks mandatory key {key}"))
}

fn expect_provenance(
    values: &BTreeMap<String, String>,
    key: &str,
    expected: impl AsRef<str>,
) -> AppResult<()> {
    let expected = expected.as_ref();
    let observed = provenance(values, key)?;
    if observed == expected {
        Ok(())
    } else {
        Err(format!(
            "nested provenance {key}={observed:?}, expected {expected:?}"
        ))
    }
}

fn expect_provenance_entries(
    values: &BTreeMap<String, String>,
    expected: &[(&str, String)],
) -> AppResult<()> {
    for (key, value) in expected {
        expect_provenance(values, key, value)?;
    }
    Ok(())
}

fn expect_size_contract_provenance(
    config: &Config,
    values: &BTreeMap<String, String>,
) -> AppResult<()> {
    let observed = observed_final_contract(config)?;
    for key in SIZE_CONTRACT_PROVENANCE_KEYS {
        expect_provenance(
            values,
            key,
            observed.get(*key).ok_or_else(|| {
                format!("observed final contract lacks {key}")
            })?,
        )?;
    }
    Ok(())
}

fn canonical_regular_file(path: &Path, container: &Path) -> AppResult<PathBuf> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("stat nested evidence {}: {e}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "nested evidence is not a regular non-symlink file: {}",
            path.display()
        ));
    }
    let canonical = path.canonicalize().map_err(|e| {
        format!("canonicalize nested evidence {}: {e}", path.display())
    })?;
    if !canonical.starts_with(container) {
        return Err(format!(
            "nested evidence escapes canonical result directory: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn validate_nested_hashed_file(
    values: &BTreeMap<String, String>,
    path_key: &str,
    hash_key: &str,
    container: &Path,
) -> AppResult<PathBuf> {
    let path = PathBuf::from(provenance(values, path_key)?);
    let canonical = canonical_regular_file(&path, container)?;
    expect_provenance(values, hash_key, sha256_file(&canonical)?)?;
    Ok(canonical)
}

fn validate_nested_primary_timing_and_dynstat(
    config: &Config,
    values: &BTreeMap<String, String>,
) -> AppResult<String> {
    for (key, expected) in [
        ("timing_authority", "dynstat"),
        ("timing_schema", PRIMARY_DYNSTAT_TRIAL_SCHEMA),
        ("timing_clock", PRIMARY_DYNSTAT_CLOCK_ID),
        ("timing_boundary", PRIMARY_TRIAL_TIMING_BOUNDARY),
        ("timing_unit", "integer-nanoseconds"),
        ("timing_seconds", "derived-from-elapsed-ns-after-stop"),
        ("timing_oracle", "outside"),
        (
            "timing_failure_policy",
            "missing-or-zero-timing-is-retained-failure",
        ),
        ("timing_source_binding", PRIMARY_TRIAL_TIMING_SOURCE_BINDING),
        ("tcp_listener_preparation", PRIMARY_TCP_LISTENER_PREPARATION),
        ("tcp_readiness", PRIMARY_TCP_READINESS),
        ("evidence_replay", PRIMARY_EVIDENCE_REPLAY),
        ("provenance_self_read", PRIMARY_PROVENANCE_SELF_READ),
        ("eligibility_sealing", PRIMARY_ELIGIBILITY_SEALING),
        ("output_semantic_self_read", "1"),
        ("raw_to_summary_replay", "1"),
        ("schedule_canonical_self_read", "1"),
        ("trials_canonical_self_read", "1"),
        ("ratios_canonical_self_read", "1"),
        ("summary_canonical_self_read", "1"),
    ] {
        expect_provenance(values, key, expected)?;
    }

    let source_on_disk = config.repo.join(PRIMARY_DYNSTAT_SOURCE_RELATIVE);
    let metadata = fs::symlink_metadata(&source_on_disk).map_err(|e| {
        format!(
            "stat nested Primary dynstat source {}: {e}",
            source_on_disk.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "nested Primary dynstat source is not a regular non-symlink file: {}",
            source_on_disk.display()
        ));
    }
    let source = source_on_disk.canonicalize().map_err(|e| {
        format!(
            "canonicalize nested Primary dynstat source {}: {e}",
            source_on_disk.display()
        )
    })?;
    let repo = config
        .repo
        .canonicalize()
        .map_err(|e| format!("canonicalize auxiliary repository root: {e}"))?;
    if !source.starts_with(&repo) {
        return Err(format!(
            "nested Primary dynstat source escapes repository: {}",
            source.display()
        ));
    }
    let bytes = fs::read(&source).map_err(|e| {
        format!(
            "read nested Primary dynstat source {}: {e}",
            source.display()
        )
    })?;
    let hash = sha256_hex(&bytes);
    expect_provenance(values, "dynstat_source", path_arg(&source)?)?;
    for key in [
        "dynstat_source_embedded_sha256",
        "dynstat_source_disk_sha256",
        "dynstat_source_linked_sha256",
        "dynstat_source_sha256",
        "dynstat_source_finished_sha256",
    ] {
        expect_provenance(values, key, &hash)?;
    }
    for key in ["dynstat_source_bytes", "dynstat_source_finished_bytes"] {
        expect_provenance(values, key, bytes.len().to_string())?;
    }
    for key in [
        "dynstat_source_byte_exact",
        "dynstat_source_stable",
        "dynstat_source_byte_exact_start_finish",
    ] {
        expect_provenance(values, key, "1")?;
    }
    expect_provenance(
        values,
        "dynstat_executed_source_binding",
        PRIMARY_DYNSTAT_EXECUTED_SOURCE_BINDING,
    )?;
    Ok(hash)
}

/// Validates one nested Primary result and returns its path and freshness.
///
/// Provenance is parsed before any delegated summary bytes are read: the
/// provenance names the invocation the summary belongs to, so reading the
/// summary first would let a summary from another invocation answer for this
/// cell before anything had established which invocation wrote it.
fn validate_nested_primary_evidence(
    config: &Config,
    cell: &SweepCell,
    directory: &Path,
    input: &Path,
) -> AppResult<(PathBuf, bool)> {
    let result_metadata = fs::symlink_metadata(directory).map_err(|e| {
        format!("stat nested result directory {}: {e}", directory.display())
    })?;
    if result_metadata.file_type().is_symlink() || !result_metadata.is_dir() {
        return Err(format!(
            "nested result is not a non-symlink directory: {}",
            directory.display()
        ));
    }
    let result = directory.canonicalize().map_err(|e| {
        format!("canonicalize nested result {}: {e}", directory.display())
    })?;
    if !result.starts_with(&config.out) {
        return Err(format!(
            "nested result escapes auxiliary output: {}",
            result.display()
        ));
    }
    let provenance_path = canonical_regular_file(
        &result.join("epipe_primary.provenance.txt"),
        &result,
    )?;
    let values = read_provenance(&provenance_path)?;
    let context = primary_context(config, cell, directory, input)?;
    for (key, expected) in [
        ("repo", path_arg(&config.repo)?),
        ("output", path_arg(&result)?),
        ("work_dir", context["work_dir"].clone()),
        ("target_dir", context["target_dir"].clone()),
        ("artifact_mode", "accept".into()),
        ("profile", "production".into()),
        (
            "input",
            path_arg(&input.canonicalize().map_err(|e| {
                format!("canonicalize nested input {}: {e}", input.display())
            })?)?,
        ),
        ("input_seed", context["input_seed"].clone()),
        ("input_bytes", cell.stream_bytes.to_string()),
        ("stream_bytes", cell.stream_bytes.to_string()),
        ("region_request_bytes", cell.region_bytes.to_string()),
        ("normalized_region_bytes", cell.region_bytes.to_string()),
        ("chunk_bytes", cell.chunk_bytes.to_string()),
        ("credits", cell.capacity.to_string()),
        ("ring_capacity", cell.capacity.to_string()),
        ("pool_min_chunks", cell.capacity.to_string()),
        ("window_slots", cell.capacity.to_string()),
        (
            "requested_transport_buffer_bytes",
            cell.chunk_bytes
                .checked_mul(cell.capacity)
                .ok_or("nested transport geometry overflows")?
                .to_string(),
        ),
        ("blocks", cell.blocks.to_string()),
        ("repetitions", config.primary_rotations.to_string()),
        ("warmups", config.primary_warmups.to_string()),
        ("schedule_seed", cell.seed.to_string()),
        ("max_sign_flips", "1048576".into()),
        ("cpus", join_numbers(&config.cpus)),
        ("cpu_ids", format!("{:?}", config.cpus)),
        (
            PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY,
            PRIMARY_DELEGATED_PROVENANCE_SCHEMA.into(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[0],
            config.arm_timeout.as_millis().to_string(),
        ),
        (
            PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[1],
            config.peer_timeout_ms.to_string(),
        ),
        (PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[2], "5".into()),
        (PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS[3], "5000".into()),
        ("capability", config.capability.to_string()),
        ("analysis_complete", "1".into()),
        ("analysis_error_count", "0".into()),
        ("source_four_way_stable", "1".into()),
        ("transient_source_mutation_detected", "0".into()),
        ("cargo_metadata_pre_post_stable", "1".into()),
        ("source_snapshot_stable", "1".into()),
        ("driver_source_stable", "1".into()),
        ("input_stable", "1".into()),
        ("artifacts_stable", "1".into()),
        ("schedule_stable", "1".into()),
        ("integrity_complete", "1".into()),
        ("criterion", "integrity-only".into()),
        ("selected_criterion_satisfied", "1".into()),
        ("final_evidence_eligible", "0".into()),
        ("integrity_evidence_eligible", "1".into()),
    ] {
        expect_provenance(&values, key, expected)?;
    }
    let confirmatory_pass = canonical_binary_flag(
        "nested confirmatory_criterion_pass",
        provenance(&values, "confirmatory_criterion_pass")?,
    )?;
    let dynstat_source_sha256 =
        validate_nested_primary_timing_and_dynstat(config, &values)?;
    let watch_directories = canonical_decimal_u64(
        "nested source_mutation_watch_directories",
        provenance(&values, "source_mutation_watch_directories")?,
    )?;
    let watch_directory_cap = canonical_decimal_u64(
        "nested source_mutation_watch_directory_cap",
        provenance(&values, "source_mutation_watch_directory_cap")?,
    )?;
    if watch_directories == 0
        || watch_directory_cap == 0
        || watch_directories > watch_directory_cap
    {
        return Err(format!(
            "nested source watch set/cap invalid: directories={watch_directories} cap={watch_directory_cap}"
        ));
    }
    expect_provenance(&values, "source_mutation_fallback_self_test", "1")?;
    validate_nested_source_watch_mode(&values)?;
    let input_hash = sha256_file(input)?;
    expect_provenance(&values, "input_sha256", &input_hash)?;
    expect_provenance(&values, "input_sha256_finished", &input_hash)?;
    for fold in [Fold::Fnv, Fold::Crc32c] {
        expect_provenance(
            &values,
            &format!("input_{}_fold", fold.as_str()),
            format!("0x{:016x}", hash_fold_file(input, fold)?),
        )?;
    }
    expect_provenance(
        &values,
        "driver_source_embedded_sha256",
        provenance(&values, "driver_source_disk_sha256")?,
    )?;
    expect_provenance(
        &values,
        "driver_source_embedded_sha256",
        provenance(&values, "driver_source_finished_sha256")?,
    )?;
    expect_provenance(&values, "driver_source_byte_exact", "1")?;
    let primary_source = config
        .repo
        .join(
            "examples/cxl-experiments/runner/src/bin/epipe_primary_campaign.rs",
        )
        .canonicalize()
        .map_err(|e| format!("canonicalize primary driver source: {e}"))?;
    expect_provenance(&values, "driver_source", path_arg(&primary_source)?)?;
    expect_provenance(
        &values,
        "driver_source_embedded_sha256",
        sha256_file(&primary_source)?,
    )?;
    expect_provenance(
        &values,
        "driver_source_bytes",
        fs::metadata(&primary_source)
            .map_err(|e| format!("stat primary driver source: {e}"))?
            .len()
            .to_string(),
    )?;

    let artifacts_dir = result
        .join("epipe_primary.artifacts")
        .canonicalize()
        .map_err(|e| {
        format!("canonicalize nested artifact directory: {e}")
    })?;
    if !artifacts_dir.starts_with(&result) {
        return Err("nested artifact directory escapes result".into());
    }
    for (name, parent) in [
        ("driver", config.primary.as_ref()),
        ("runner", config.runner.as_ref()),
        ("foldpipe", config.foldpipe.as_ref()),
        ("foldwindow", config.foldwindow.as_ref()),
        ("wasm", config.guest_wasm.as_ref()),
        ("aot", config.guest_aot.as_ref()),
    ] {
        let nested = canonical_regular_file(
            &PathBuf::from(provenance(&values, name)?),
            &artifacts_dir,
        )?;
        let parent = parent
            .ok_or_else(|| format!("missing frozen parent artifact {name}"))?;
        let expected_hash = sha256_file(parent)?;
        expect_provenance(&values, &format!("{name}_sha256"), &expected_hash)?;
        if sha256_file(&nested)? != expected_hash {
            return Err(format!(
                "nested {name} is not byte-identical to parent frozen artifact"
            ));
        }
    }

    let schedule = canonical_regular_file(
        &result.join("epipe_primary_schedule.csv"),
        &result,
    )?;
    let schedule_hash = sha256_file(&schedule)?;
    expect_provenance(&values, "schedule_sha256", &schedule_hash)?;
    expect_provenance(&values, "schedule_sha256_finished", &schedule_hash)?;
    validate_nested_schedule_and_trials(
        config, cell, &result, &schedule, input,
    )?;

    for (path_key, initial_hash, final_name, final_hash) in [
        (
            "source_manifest",
            "source_manifest_sha256",
            "epipe_primary.sources.finished.sha256",
            "source_manifest_finished_sha256",
        ),
        (
            "source_snapshot_tree_manifest",
            "source_snapshot_tree_sha256",
            "epipe_primary.sources.tree.finished.sha256",
            "source_snapshot_tree_finished_sha256",
        ),
    ] {
        let initial = validate_nested_hashed_file(
            &values,
            path_key,
            initial_hash,
            &result,
        )?;
        let finished =
            canonical_regular_file(&result.join(final_name), &result)?;
        let finished_hash = sha256_file(&finished)?;
        expect_provenance(&values, final_hash, &finished_hash)?;
        if fs::read(&initial)
            .map_err(|e| format!("read nested initial manifest: {e}"))?
            != fs::read(&finished)
                .map_err(|e| format!("read nested finished manifest: {e}"))?
        {
            return Err(format!(
                "nested {path_key} changed during delegated run"
            ));
        }
    }
    let source_snapshot =
        PathBuf::from(provenance(&values, "source_snapshot")?);
    let source_snapshot_metadata = fs::symlink_metadata(&source_snapshot)
        .map_err(|e| format!("stat nested source snapshot: {e}"))?;
    if source_snapshot_metadata.file_type().is_symlink()
        || !source_snapshot_metadata.is_dir()
        || !source_snapshot
            .canonicalize()
            .map_err(|e| format!("canonicalize nested source snapshot: {e}"))?
            .starts_with(&result)
    {
        return Err(
            "nested source snapshot is not canonically contained".into()
        );
    }
    validate_nested_hashed_file(
        &values,
        "logs_manifest",
        "logs_manifest_sha256",
        &result,
    )?;
    for (file, key) in [
        ("epipe_primary_trials.csv", "trials_sha256"),
        ("epipe_primary_ratios.csv", "ratios_sha256"),
        (&config.primary_summary_name, "summary_sha256"),
    ] {
        let path = canonical_regular_file(&result.join(file), &result)?;
        expect_provenance(&values, key, sha256_file(&path)?)?;
    }
    validate_primary_integrity_eligibility(
        &result,
        &provenance_path,
        confirmatory_pass,
        &dynstat_source_sha256,
    )?;
    Ok((
        locate_primary_summary(&result, &config.primary_summary_name)?,
        confirmatory_pass,
    ))
}

fn validate_nested_source_watch_mode(
    values: &BTreeMap<String, String>,
) -> AppResult<()> {
    let mode = provenance(values, "source_mutation_watch_mode")?;
    if mode == PRIMARY_SOURCE_WATCH_MODE_INOTIFY {
        if values.contains_key("source_mutation_watch_fallback_reason") {
            return Err(
                "nested inotify mode unexpectedly records a fallback reason"
                    .into(),
            );
        }
        return Ok(());
    }
    if mode == PRIMARY_SOURCE_WATCH_MODE_FALLBACK {
        if values
            .get("source_mutation_watch_fallback_reason")
            .is_none_or(String::is_empty)
        {
            return Err(
                "nested identity/ctime fallback lacks a reason record".into()
            );
        }
        return Ok(());
    }
    Err(format!(
        "nested source mutation watch mode is unsupported: {mode:?}"
    ))
}

fn validate_primary_integrity_eligibility(
    result: &Path,
    provenance_path: &Path,
    expected_confirmatory_pass: bool,
    expected_dynstat_source_sha256: &str,
) -> AppResult<()> {
    if fs::symlink_metadata(result.join("ELIGIBLE")).is_ok() {
        return Err(
            "nested integrity-only primary emitted final ELIGIBLE sentinel"
                .into(),
        );
    }
    let eligible = canonical_regular_file(
        &result.join(PRIMARY_INTEGRITY_SENTINEL),
        result,
    )?;
    let text = fs::read_to_string(&eligible).map_err(|e| {
        format!("read primary integrity eligibility sentinel: {e}")
    })?;
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(
            "primary integrity eligibility sentinel has noncanonical line endings"
                .into(),
        );
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != PRIMARY_INTEGRITY_SENTINEL_LINES {
        return Err(format!(
            "primary integrity eligibility sentinel has {} lines, expected {}",
            lines.len(),
            PRIMARY_INTEGRITY_SENTINEL_LINES
        ));
    }
    let mut observed_keys = BTreeSet::new();
    for line in &lines[1..] {
        let (key, _) = line
            .split_once('=')
            .ok_or("primary integrity sentinel field lacks '='")?;
        if key.is_empty() || !observed_keys.insert(key) {
            return Err(
                "primary integrity sentinel field key is empty or duplicate"
                    .into(),
            );
        }
    }
    let mut hashes = BTreeMap::new();
    for (key, path) in [
        ("schedule_sha256", result.join("epipe_primary_schedule.csv")),
        ("summary_sha256", result.join("epipe_primary_summary.csv")),
        ("ratios_sha256", result.join("epipe_primary_ratios.csv")),
        ("trials_sha256", result.join("epipe_primary_trials.csv")),
        ("provenance_sha256", provenance_path.to_path_buf()),
    ] {
        let path = canonical_regular_file(&path, result)?;
        hashes.insert(key, sha256_file(&path)?);
    }
    let expected_lines = vec![
        PRIMARY_INTEGRITY_SENTINEL_HEADER.to_string(),
        "evidence_scope=nested-integrity-only".into(),
        "criterion=integrity-only".into(),
        "timing_authority=dynstat".into(),
        format!("timing_schema={PRIMARY_DYNSTAT_TRIAL_SCHEMA}"),
        format!("timing_clock={PRIMARY_DYNSTAT_CLOCK_ID}"),
        format!("timing_boundary={PRIMARY_TRIAL_TIMING_BOUNDARY}"),
        "elapsed_ns_authority=1".into(),
        "seconds_derived=1".into(),
        "oracle_outside_timing=1".into(),
        "output_semantic_self_read=1".into(),
        "raw_to_summary_replay=1".into(),
        format!("evidence_replay={PRIMARY_EVIDENCE_REPLAY}"),
        format!("provenance_self_read={PRIMARY_PROVENANCE_SELF_READ}"),
        format!("eligibility_sealing={PRIMARY_ELIGIBILITY_SEALING}"),
        format!(
            "dynstat_source_embedded_sha256={expected_dynstat_source_sha256}"
        ),
        "dynstat_source_byte_exact_start_finish=1".into(),
        format!("timing_source_binding={PRIMARY_TRIAL_TIMING_SOURCE_BINDING}"),
        format!("tcp_listener_preparation={PRIMARY_TCP_LISTENER_PREPARATION}"),
        format!("tcp_readiness={PRIMARY_TCP_READINESS}"),
        "artifact_mode=accept".into(),
        format!(
            "confirmatory_criterion_pass={}",
            usize::from(expected_confirmatory_pass)
        ),
        format!("schedule_sha256={}", hashes["schedule_sha256"]),
        format!("summary_sha256={}", hashes["summary_sha256"]),
        format!("ratios_sha256={}", hashes["ratios_sha256"]),
        format!("trials_sha256={}", hashes["trials_sha256"]),
        format!("provenance_sha256={}", hashes["provenance_sha256"]),
    ];
    for (index, (observed, expected)) in
        lines.iter().zip(&expected_lines).enumerate()
    {
        if *observed != expected {
            return Err(format!(
                "primary integrity sentinel line {} differs from the exact schema",
                index + 1
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct NestedScheduleRow {
    block: usize,
    outer: usize,
    warmup: bool,
    trial: usize,
    fold: Fold,
    rotation: usize,
    order: [Arm; 5],
}

fn primary_index(rng: &mut SplitMix64, upper: usize) -> usize {
    let upper = upper.to_u64();
    let zone = u64::MAX - u64::MAX % upper;
    loop {
        let value = rng.next();
        if value < zone {
            return (value % upper).to_usize();
        }
    }
}

fn primary_shuffle<T>(rng: &mut SplitMix64, values: &mut [T]) {
    for index in (1..values.len()).rev() {
        let other = primary_index(rng, index + 1);
        values.swap(index, other);
    }
}

fn expected_nested_schedule(
    config: &Config,
    cell: &SweepCell,
) -> AppResult<Vec<NestedScheduleRow>> {
    if !config.primary_rotations.is_multiple_of(ARMS.len()) {
        return Err("primary rotations must be a multiple of five".into());
    }
    let mut rng = SplitMix64::new(cell.seed);
    let mut rows = Vec::new();
    for block in 1..=cell.blocks {
        let mut per_fold = BTreeMap::new();
        for fold in [Fold::Fnv, Fold::Crc32c] {
            let mut order = ARMS;
            primary_shuffle(&mut rng, &mut order);
            let mut rotations = Vec::with_capacity(
                config.primary_warmups + config.primary_rotations,
            );
            for _ in 0..config.primary_warmups {
                rotations.push(primary_index(&mut rng, ARMS.len()));
            }
            for _ in 0..(config.primary_rotations / ARMS.len()) {
                rotations.extend(0..ARMS.len());
            }
            primary_shuffle(&mut rng, &mut rotations[config.primary_warmups..]);
            per_fold.insert(fold, (order, rotations));
        }
        for outer in 1..=config.primary_warmups + config.primary_rotations {
            let warmup = outer <= config.primary_warmups;
            let trial = if warmup {
                outer
            } else {
                outer - config.primary_warmups
            };
            for fold in [Fold::Fnv, Fold::Crc32c] {
                let (order, rotations) =
                    per_fold.get(&fold).expect("both folds inserted");
                rows.push(NestedScheduleRow {
                    block,
                    outer,
                    warmup,
                    trial,
                    fold,
                    rotation: rotations[outer - 1],
                    order: *order,
                });
            }
        }
    }
    Ok(rows)
}

fn read_csv_maps_exact(
    path: &Path,
    expected_header: &[&str],
) -> AppResult<Vec<BTreeMap<String, String>>> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read exact CSV {}: {e}", path.display()))?;
    if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
        return Err(format!(
            "exact CSV {} is empty or has noncanonical line endings",
            path.display()
        ));
    }
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| format!("CSV {} is empty", path.display()))?;
    let parsed = parse_csv_line(header)?;
    if parsed != expected_header {
        return Err(format!(
            "CSV {} header {:?}, expected {:?}",
            path.display(),
            parsed,
            expected_header
        ));
    }
    if canonical_csv_line(&parsed)? != header {
        return Err(format!(
            "CSV {} header is not byte-canonical",
            path.display()
        ));
    }
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let fields = parse_csv_line(line)?;
        if fields.len() != expected_header.len() {
            return Err(format!(
                "CSV {} line {} has {} fields, expected {}",
                path.display(),
                index + 2,
                fields.len(),
                expected_header.len()
            ));
        }
        if canonical_csv_line(&fields)? != line {
            return Err(format!(
                "CSV {} line {} is not byte-canonical",
                path.display(),
                index + 2,
            ));
        }
        rows.push(
            expected_header
                .iter()
                .map(|field| (*field).to_string())
                .zip(fields)
                .collect(),
        );
    }
    Ok(rows)
}

fn canonical_csv_line(fields: &[String]) -> AppResult<String> {
    let mut bytes = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            bytes.push(b',');
        }
        write_csv_field(&mut bytes, field).map_err(|error| {
            format!("serialize canonical CSV field: {error}")
        })?;
    }
    String::from_utf8(bytes)
        .map_err(|_| "canonical CSV serialization is not UTF-8".into())
}

fn validate_nested_schedule_and_trials(
    config: &Config,
    cell: &SweepCell,
    result: &Path,
    schedule_path: &Path,
    input: &Path,
) -> AppResult<()> {
    let expected = expected_nested_schedule(config, cell)?;
    let schedule = read_csv_maps_exact(
        schedule_path,
        &[
            "session",
            "outer_trial",
            "warmup",
            "trial",
            "fold",
            "rotation",
            "arm_order",
        ],
    )?;
    if schedule.len() != expected.len() {
        return Err(format!(
            "nested schedule has {} rows, expected {}",
            schedule.len(),
            expected.len()
        ));
    }
    for (actual, wanted) in schedule.iter().zip(&expected) {
        let order = wanted
            .order
            .iter()
            .map(|arm| arm.as_str())
            .collect::<Vec<_>>()
            .join("|");
        for (key, value) in [
            ("session", wanted.block.to_string()),
            ("outer_trial", wanted.outer.to_string()),
            ("warmup", u8::from(wanted.warmup).to_string()),
            ("trial", wanted.trial.to_string()),
            ("fold", wanted.fold.as_str().into()),
            ("rotation", wanted.rotation.to_string()),
            ("arm_order", order),
        ] {
            if field(actual, key)? != value {
                return Err(format!(
                    "nested schedule mismatch at session={} outer={} fold={} field={key}",
                    wanted.block,
                    wanted.outer,
                    wanted.fold.as_str()
                ));
            }
        }
    }
    let trials_path = canonical_regular_file(
        &result.join("epipe_primary_trials.csv"),
        result,
    )?;
    let trials = read_csv_maps_exact(&trials_path, &PRIMARY_TRIAL_HEADER)?;
    if trials.len() != expected.len() * ARMS.len() {
        return Err(format!(
            "nested trials has {} rows, expected {}",
            trials.len(),
            expected.len() * ARMS.len()
        ));
    }
    let requested = cell
        .chunk_bytes
        .checked_mul(cell.capacity)
        .ok_or("nested requested transport bytes overflow")?;
    let expected_folds = BTreeMap::from([
        (Fold::Fnv, hash_fold_file(input, Fold::Fnv)?),
        (Fold::Crc32c, hash_fold_file(input, Fold::Crc32c)?),
    ]);
    let input_sha256 = sha256_file(input)?;
    for (wanted, group) in expected.iter().zip(trials.as_chunks::<5>().0) {
        for (position, actual) in group.iter().enumerate() {
            let arm = wanted.order[(wanted.rotation + position) % 5];
            for (key, value) in [
                ("session", wanted.block.to_string()),
                ("trial", wanted.trial.to_string()),
                ("warmup", u8::from(wanted.warmup).to_string()),
                ("fold", wanted.fold.as_str().into()),
                ("rotation", wanted.rotation.to_string()),
                ("position", (position + 1).to_string()),
                ("arm", arm.as_str().into()),
                ("bytes", cell.stream_bytes.to_string()),
                ("status", "ok".into()),
                ("rc", "0".into()),
                ("outer_trial", wanted.outer.to_string()),
                ("signal", "0".into()),
                (
                    "expected_fold",
                    format!("0x{:016x}", expected_folds[&wanted.fold]),
                ),
            ] {
                if field(actual, key)? != value {
                    return Err(format!(
                        "nested trial mismatch session={} outer={} fold={} position={} field={key}",
                        wanted.block,
                        wanted.outer,
                        wanted.fold.as_str(),
                        position + 1
                    ));
                }
            }
            validate_primary_trial_timing(actual)?;
            if field(actual, "oracle")?.is_empty() {
                return Err(
                    "nested trial success lacks an oracle record".into()
                );
            }
            let run_tag_text = field(actual, "run_tag")?;
            let run_tag = run_tag_text
                .parse::<u64>()
                .map_err(|_| "nested trial run_tag is not u64".to_string())?;
            if run_tag == 0 || run_tag.to_string() != run_tag_text {
                return Err("nested trial run_tag is zero/noncanonical".into());
            }
            if !matches!(arm, Arm::Guest | Arm::Host) {
                let label = format!(
                    "b{}.o{}.t{}.w{}.{}.p{}.{}",
                    wanted.block,
                    wanted.outer,
                    wanted.trial,
                    usize::from(wanted.warmup),
                    wanted.fold.as_str(),
                    position + 1,
                    arm.as_str()
                );
                let material = format!(
                    "epipe-primary-v1\nseed={}\ninput={}\nlabel={label}\n",
                    cell.seed, input_sha256
                );
                let digest = sha256_hex(material.as_bytes());
                let derived =
                    u64::from_str_radix(&digest[..16], 16).map_err(|_| {
                        "cannot decode derived nested run tag".to_string()
                    })?;
                let derived = if derived == 0 { 1 } else { derived };
                if run_tag != derived {
                    return Err(format!(
                        "nested {} run_tag={run_tag}, expected derived {derived}",
                        arm.as_str()
                    ));
                }
            }
            let terminal_records = match arm {
                Arm::Guest | Arm::Host | Arm::Window | Arm::Pipe => 2,
                Arm::Tcp => 4,
            };
            let expected_oracle = format!(
                "driver-compared-structured-terminals:run={run_tag};bytes={};fold={}={};records={terminal_records}",
                cell.stream_bytes,
                wanted.fold.as_str(),
                expected_folds[&wanted.fold]
            );
            if field(actual, "oracle")? != expected_oracle {
                return Err(format!(
                    "nested {} oracle does not exactly bind structured terminals",
                    arm.as_str()
                ));
            }
            let requested_field = field(actual, "buffer_requested_bytes")?;
            let effective = field(actual, "buffer_effective_bytes")?;
            if matches!(arm, Arm::Window | Arm::Pipe | Arm::Tcp) {
                if requested_field != requested.to_string() {
                    return Err(format!(
                        "nested {} trial requested buffer differs from fair cell",
                        arm.as_str()
                    ));
                }
                let values = effective
                    .split('|')
                    .map(|value| {
                        value.parse::<u64>().map_err(|_| {
                            "invalid nested effective transport buffer"
                                .to_string()
                        })
                    })
                    .collect::<AppResult<Vec<_>>>()?;
                let expected_count = if arm == Arm::Tcp { 4 } else { 2 };
                if values.len() != expected_count
                    || match arm {
                        Arm::Window | Arm::Pipe => {
                            values.iter().any(|value| *value != requested)
                        }
                        Arm::Tcp => {
                            values.iter().any(|value| *value < requested)
                        }
                        Arm::Guest | Arm::Host => unreachable!(),
                    }
                {
                    return Err(format!(
                        "nested {} transport evidence has wrong cardinality/effective capacity; pipe/window require exact F_GET size and TCP requires no fallback below request",
                        arm.as_str()
                    ));
                }
            } else if !requested_field.is_empty() || !effective.is_empty() {
                return Err(format!(
                    "nested {} trial unexpectedly reports transport buffers",
                    arm.as_str()
                ));
            }
            let log = canonical_regular_file(
                Path::new(field(actual, "log")?),
                result,
            )?;
            if !log.starts_with(result.join("epipe_primary.logs")) {
                return Err(format!(
                    "nested trial log escapes log tree: {}",
                    log.display()
                ));
            }
        }
    }
    Ok(())
}

fn locate_primary_summary(
    directory: &Path,
    configured_name: &str,
) -> AppResult<PathBuf> {
    let configured = directory.join(configured_name);
    if configured.is_file() {
        return Ok(configured);
    }
    Err(format!(
        "canonical primary summary is missing: {}",
        configured.display()
    ))
}

fn append_primary_summary(
    output: &mut CsvWriter,
    cell: &SweepCell,
    directory: &Path,
    source: &Path,
    evidence_class: &str,
    expected_confirmatory_pass: bool,
) -> AppResult<()> {
    let rows = read_csv_maps_exact(
        source,
        &[
            "fold",
            "control",
            "replicate_blocks",
            "geometric_mean_ratio",
            "pointwise_95_lower",
            "pointwise_95_upper",
            "sign_flip_method",
            "sign_flip_draws",
            "raw_p",
            "holm_p",
            "session_trend_correlation",
            "lag1_correlation",
            "min_ratio",
            "max_ratio",
            "transport_confirmatory_cell",
            "transport_confirmatory_cell_pass",
            "confirmatory_criterion_pass",
        ],
    )?;
    if rows.len() != 8 {
        return Err(format!(
            "expected eight primary hypothesis rows, found {} in {}",
            rows.len(),
            source.display()
        ));
    }
    let mut keys = BTreeSet::new();
    let mut observed_confirmatory_pass = None;
    let mut passing_transport_cells = 0usize;
    let expected: BTreeSet<(String, String)> = ["fnv", "crc32c"]
        .into_iter()
        .flat_map(|fold| {
            ["host", "window", "pipe", "tcp"]
                .into_iter()
                .map(move |control| (fold.into(), control.into()))
        })
        .collect();
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        let fold = field(&row, "fold")?;
        let control = field(&row, "control")?;
        if !keys.insert((fold.to_string(), control.to_string())) {
            return Err(format!(
                "duplicate primary summary key {fold}/{control}"
            ));
        }
        let replicate_blocks =
            field(&row, "replicate_blocks")?.parse::<usize>().map_err(
                |_| "primary replicate_blocks is not an integer".to_string(),
            )?;
        if replicate_blocks != cell.blocks {
            return Err(format!(
                "primary replicate_blocks={replicate_blocks}, expected {}",
                cell.blocks
            ));
        }
        let ratio = validated_finite_field(&row, "geometric_mean_ratio")?;
        let lower = validated_finite_field(&row, "pointwise_95_lower")?;
        let upper = validated_finite_field(&row, "pointwise_95_upper")?;
        let minimum = validated_finite_field(&row, "min_ratio")?;
        let maximum = validated_finite_field(&row, "max_ratio")?;
        if minimum <= 0.0
            || lower <= 0.0
            || ratio <= 0.0
            || upper <= 0.0
            || maximum <= 0.0
            || lower > ratio
            || ratio > upper
            || minimum > maximum
        {
            return Err(format!(
                "invalid ratio geometry for {fold}/{control}: min={minimum} lower={lower} mean={ratio} upper={upper} max={maximum}"
            ));
        }
        let raw_p = validated_finite_field(&row, "raw_p")?;
        let holm_p = validated_finite_field(&row, "holm_p")?;
        for (name, p) in [("raw_p", raw_p), ("holm_p", holm_p)] {
            if !(0.0..=1.0).contains(&p) {
                return Err(format!(
                    "{name}={p} outside [0,1] for {fold}/{control}"
                ));
            }
        }
        let transport_cell = matches!(control, "pipe" | "tcp");
        if field(&row, "transport_confirmatory_cell")?
            != if transport_cell { "1" } else { "0" }
        {
            return Err(format!(
                "nested primary exported inconsistent confirmatory-cell identity for {fold}/{control}"
            ));
        }
        let cell_pass = canonical_binary_flag(
            "transport_confirmatory_cell_pass",
            field(&row, "transport_confirmatory_cell_pass")?,
        )?;
        let derived_cell_pass = transport_cell && lower > 1.0 && holm_p < 0.05;
        if cell_pass != derived_cell_pass {
            return Err(format!(
                "nested primary confirmatory-cell pass disagrees with lower bound/Holm p for {fold}/{control}"
            ));
        }
        passing_transport_cells += usize::from(cell_pass);
        let campaign_pass = canonical_binary_flag(
            "confirmatory_criterion_pass",
            field(&row, "confirmatory_criterion_pass")?,
        )?;
        if observed_confirmatory_pass
            .replace(campaign_pass)
            .is_some_and(|observed| observed != campaign_pass)
        {
            return Err(
                "nested primary summary has inconsistent campaign confirmatory flags"
                    .into(),
            );
        }
        records.push(vec![
            cell.kind.into(),
            cell.label.clone(),
            cell.stream_bytes.to_string(),
            cell.region_bytes.to_string(),
            cell.chunk_bytes.to_string(),
            cell.capacity.to_string(),
            evidence_class.into(),
            fold.into(),
            control.into(),
            field(&row, "replicate_blocks")?.into(),
            field(&row, "geometric_mean_ratio")?.into(),
            field(&row, "pointwise_95_lower")?.into(),
            field(&row, "pointwise_95_upper")?.into(),
            field(&row, "raw_p")?.into(),
            field(&row, "holm_p")?.into(),
            field(&row, "min_ratio")?.into(),
            field(&row, "max_ratio")?.into(),
            field(&row, "transport_confirmatory_cell")?.into(),
            field(&row, "transport_confirmatory_cell_pass")?.into(),
            field(&row, "confirmatory_criterion_pass")?.into(),
            directory.to_string_lossy().into_owned(),
        ]);
    }
    if keys != expected {
        return Err(format!(
            "primary hypothesis keys differ from the predeclared 2x4 matrix: {keys:?}"
        ));
    }
    let derived_confirmatory_pass = passing_transport_cells == 4;
    if observed_confirmatory_pass != Some(derived_confirmatory_pass)
        || expected_confirmatory_pass != derived_confirmatory_pass
    {
        return Err(format!(
            "nested primary confirmatory campaign flag differs: summary={observed_confirmatory_pass:?} provenance/sentinel={expected_confirmatory_pass} derived={derived_confirmatory_pass}"
        ));
    }
    for record in records {
        output.record(record)?;
    }
    Ok(())
}

#[derive(Default)]
struct GuestHostPair {
    guest_elapsed_ns: Option<u64>,
    host_elapsed_ns: Option<u64>,
}

fn median_integer_twice(values: &mut [i128]) -> AppResult<i128> {
    if values.is_empty() {
        return Err("median requires at least one integer observation".into());
    }
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        values[middle - 1]
            .checked_add(values[middle])
            .ok_or_else(|| "integer median numerator overflows i128".into())
    } else {
        values[middle]
            .checked_mul(2)
            .ok_or_else(|| "integer median numerator overflows i128".into())
    }
}

fn scaled_ns_to_seconds(numerator: i128, denominator: u64) -> f64 {
    numerator.to_f64_rounded() / denominator.to_f64_rounded() / 1_000_000_000.0
}

fn append_size_host_overhead_blocks(
    output: &mut CsvWriter,
    config: &Config,
    cell: &SweepCell,
    directory: &Path,
) -> AppResult<()> {
    let trials_path = canonical_regular_file(
        &directory.join("epipe_primary_trials.csv"),
        directory,
    )?;
    let trials_sha256 = sha256_file(&trials_path)?;
    let rows = read_csv_maps_exact(&trials_path, &PRIMARY_TRIAL_HEADER)?;
    let mut pairs = BTreeMap::<(usize, Fold, usize), GuestHostPair>::new();
    for row in &rows {
        if field(row, "warmup")? != "0" {
            continue;
        }
        let arm: Arm = field(row, "arm")?.parse()?;
        if !matches!(arm, Arm::Guest | Arm::Host) {
            continue;
        }
        let session =
            canonical_decimal_u64("size host session", field(row, "session")?)?
                .to_usize();
        let fold: Fold = field(row, "fold")?.parse()?;
        let outer = canonical_decimal_u64(
            "size host outer_trial",
            field(row, "outer_trial")?,
        )?
        .to_usize();
        let elapsed_ns = validate_primary_trial_timing(row)?;
        let pair = pairs.entry((session, fold, outer)).or_default();
        let slot = if arm == Arm::Guest {
            &mut pair.guest_elapsed_ns
        } else {
            &mut pair.host_elapsed_ns
        };
        if slot.replace(elapsed_ns).is_some() {
            return Err(format!(
                "duplicate size host timing session={session} fold={} outer={outer} arm={}",
                fold.as_str(),
                arm.as_str()
            ));
        }
    }
    let mut grouped = BTreeMap::<(usize, Fold), Vec<(u64, u64, i128)>>::new();
    for ((session, fold, _), pair) in pairs {
        let guest = pair
            .guest_elapsed_ns
            .ok_or("paired size timing lacks guest")?;
        let host = pair
            .host_elapsed_ns
            .ok_or("paired size timing lacks host")?;
        grouped.entry((session, fold)).or_default().push((
            guest,
            host,
            i128::from(guest) - i128::from(host),
        ));
    }
    for session in 1..=cell.blocks {
        for fold in [Fold::Fnv, Fold::Crc32c] {
            let pairs = grouped.remove(&(session, fold)).ok_or_else(|| {
                format!(
                    "missing size host timing block session={session} fold={}",
                    fold.as_str()
                )
            })?;
            if pairs.len() != config.primary_rotations {
                return Err(format!(
                    "size host timing block has {} pairs, expected {}",
                    pairs.len(),
                    config.primary_rotations
                ));
            }
            let mut guest = pairs
                .iter()
                .map(|pair| i128::from(pair.0))
                .collect::<Vec<_>>();
            let mut host = pairs
                .iter()
                .map(|pair| i128::from(pair.1))
                .collect::<Vec<_>>();
            let mut difference =
                pairs.iter().map(|pair| pair.2).collect::<Vec<_>>();
            let guest_twice_ns = median_integer_twice(&mut guest)?;
            let host_twice_ns = median_integer_twice(&mut host)?;
            let difference_twice_ns = median_integer_twice(&mut difference)?;
            output.record([
                cell.stream_bytes.to_string().as_str(),
                fold.as_str(),
                session.to_string().as_str(),
                pairs.len().to_string().as_str(),
                guest_twice_ns.to_string().as_str(),
                host_twice_ns.to_string().as_str(),
                difference_twice_ns.to_string().as_str(),
                format!("{:.17}", scaled_ns_to_seconds(guest_twice_ns, 2))
                    .as_str(),
                format!("{:.17}", scaled_ns_to_seconds(host_twice_ns, 2))
                    .as_str(),
                format!("{:.17}", scaled_ns_to_seconds(difference_twice_ns, 2))
                    .as_str(),
                directory.to_string_lossy().as_ref(),
                trials_sha256.as_str(),
            ])?;
        }
    }
    if !grouped.is_empty() {
        return Err(
            "size host timing contains undeclared session/fold groups".into()
        );
    }
    Ok(())
}

fn validated_finite_field(
    row: &BTreeMap<String, String>,
    name: &str,
) -> AppResult<f64> {
    let value = field(row, name)?
        .parse::<f64>()
        .map_err(|_| format!("primary {name} is not numeric"))?;
    if value.is_finite() {
        Ok(value)
    } else {
        Err(format!("primary {name} is not finite"))
    }
}
