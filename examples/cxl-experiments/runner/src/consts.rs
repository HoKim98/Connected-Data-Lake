//! Every constant this crate defines.

use crate::{Arm, Fold};

/// Every stream arm, in rotation order.
pub const ARMS: [Arm; 5] =
    [Arm::Guest, Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp];

/// Build variables the campaign audits read by their exact names.
pub(crate) const BUILD_VARIABLES: &[&str] = &[
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_HOME",
    "CARGO_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CC_ENABLE_DEBUG_OUTPUT",
    "CC_KNOWN_WRAPPER_CUSTOM",
    "CC_SHELL_ESCAPED_FLAGS",
    "CRATE_CC_NO_DEFAULTS",
    "CROSS_COMPILE",
    "LD_LIBRARY_PATH",
    "PATH",
    "RUSTC",
    "RUSTC_BOOTSTRAP",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "RUSTDOC",
    "RUSTDOCFLAGS",
    "RUSTFLAGS",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "WASI_SYSROOT",
    "WASM_MUSL_SYSROOT",
];

/// Keys of the `CARGO_BUILD_<KEY>` variables the campaign audits read.
pub(crate) const CARGO_BUILD_KEYS: &[&str] = &[
    "BUILD_DIR",
    "DEP_INFO_BASEDIR",
    "INCREMENTAL",
    "JOBS",
    "PIPELINING",
    "RUSTC",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "RUSTDOC",
    "RUSTDOCFLAGS",
    "RUSTFLAGS",
    "TARGET",
    "TARGET_DIR",
];

/// Profiles of the `CARGO_PROFILE_<PROFILE>_<KEY>` variables the campaign
/// audits read.
pub(crate) const CARGO_PROFILES: &[&str] =
    &["BENCH", "DEV", "NOSTD", "PRODUCTION", "PROFILE", "RELEASE"];

/// Keys of the `CARGO_PROFILE_<PROFILE>_<KEY>` variables the campaign audits
/// read.
pub(crate) const CARGO_PROFILE_KEYS: &[&str] = &[
    "CODEGEN_UNITS",
    "DEBUG",
    "DEBUG_ASSERTIONS",
    "INCREMENTAL",
    "LTO",
    "OPT_LEVEL",
    "OVERFLOW_CHECKS",
    "PANIC",
    "RPATH",
    "SPLIT_DEBUGINFO",
    "STRIP",
];

/// Keys of the `CARGO_TARGET_<TRIPLE>_<KEY>` variables the campaign audits
/// read.
pub(crate) const CARGO_TARGET_KEYS: &[&str] =
    &["AR", "LINKER", "RUNNER", "RUSTDOCFLAGS", "RUSTFLAGS"];

/// The copy-transport arms the guest arm is contrasted with.
pub const CONTROLS: [Arm; 4] = [Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp];

/// CRC32C state of the empty stream, and the final inversion mask.
pub(crate) const CRC32C_MASK: u32 = 0xffff_ffff;

/// Reflected CRC32C (Castagnoli) polynomial.
pub(crate) const CRC32C_POLYNOMIAL: u32 = 0x82f6_3b78;

/// 32-bit FNV-1a offset basis.
pub(crate) const FNV32_OFFSET: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
pub(crate) const FNV32_PRIME: u32 = 0x0100_0193;

/// 64-bit FNV-1a offset basis.
pub(crate) const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a prime.
pub(crate) const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Every payload fold, in schedule order.
pub const FOLDS: [Fold; 2] = [Fold::Fnv, Fold::Crc32c];

/// The experiment runner manifest, relative to the repository root.
pub const MANIFEST: &str = "examples/cxl-experiments/runner/Cargo.toml";

/// Native tool variables the campaign audits read bare, behind `HOST_` and
/// `TARGET_`, and behind every triple of [`TRIPLES`].
pub const NATIVE_TOOLS: &[&str] = &[
    "AR",
    "ARFLAGS",
    "CC",
    "CFLAGS",
    "CPP",
    "CPPFLAGS",
    "CXX",
    "CXXFLAGS",
    "CXXSTDLIB",
    "LD",
    "LDFLAGS",
    "NM",
    "NVCC",
    "NVFLAGS",
    "OBJCOPY",
    "OBJDUMP",
    "RANLIB",
    "RANLIBFLAGS",
    "STRIP",
];

/// Schema of the delegated runtime provenance the Primary driver records.
pub const PRIMARY_DELEGATED_PROVENANCE_SCHEMA: &str = "epipe-primary-delegated-runtime-v1:arm_timeout_ms,peer_timeout_ms,poll_ms,kill_grace_ms";

/// Provenance key naming [`PRIMARY_DELEGATED_PROVENANCE_SCHEMA`].
pub const PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY: &str =
    "delegated_runtime_provenance_schema";

/// Delegated runtime provenance keys, in schema order.
pub const PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS: &[&str] = &[
    "arm_timeout_ms",
    "peer_timeout_ms",
    "poll_ms",
    "kill_grace_ms",
];

/// How the Primary driver binds the dynstat source it executes.
pub const PRIMARY_DYNSTAT_EXECUTED_SOURCE_BINDING: &str =
    "start-and-finish-disk-reads-plus-static-path-dependency";

/// Flag options of the Primary driver command line.
pub const PRIMARY_FLAG_OPTIONS: &[&str] =
    &["--accept-artifacts", "--build-artifacts"];

/// Source-watch mode of the identity and ctime fallback.
pub const PRIMARY_SOURCE_WATCH_MODE_FALLBACK: &str = "identity-ctime-fallback";

/// Source-watch mode of inotify plus identity and ctime.
pub const PRIMARY_SOURCE_WATCH_MODE_INOTIFY: &str = "inotify+identity-ctime";

/// Value-taking options of the Primary driver command line.
pub const PRIMARY_VALUE_OPTIONS: &[&str] = &[
    "--repo",
    "--output",
    "--target-dir",
    "--work-dir",
    "--profile",
    "--cpus",
    "--placement",
    "--producer-cpus",
    "--consumer-cpus",
    "--channel-credits",
    "--stream-bytes",
    "--region-bytes",
    "--chunk-bytes",
    "--credits",
    "--ring-capacity",
    "--pool-min-chunks",
    "--window-slots",
    "--blocks",
    "--repetitions",
    "--warmups",
    "--seed",
    "--input-seed",
    "--max-sign-flips",
    "--max-source-watch-directories",
    "--criterion",
    "--arm-timeout-ms",
    "--peer-timeout-ms",
    "--poll-ms",
    "--kill-grace-ms",
    "--build-timeout-ms",
    "--capability",
    "--runner",
    "--foldpipe",
    "--foldwindow",
    "--wasm",
    "--aot",
    "--input",
    "--cargo",
    "--rustc",
    "--tcp-bind",
    "--source-path",
];

/// Bytes of one read of a folded or digested stream.
pub(crate) const READ_BYTES: usize = 1 << 20;

/// Spins a staging-window peer waits through before it reports a stalled
/// peer.
pub const SPIN_CAP: u64 = 2_000_000_000;

/// Target triples of the per-target variables the campaign audits read.
pub(crate) const TRIPLES: &[&str] = &[
    "aarch64-unknown-linux-gnu",
    "armv7-unknown-linux-gnueabihf",
    "polyasm32-unknown-unknown",
    "wasm32-unknown-unknown",
    "x86_64-unknown-linux-gnu",
];

/// Constants of the auxiliary campaign.
pub mod auxiliary {
    use std::time::Duration;

    pub const PRIMARY_INTEGRITY_SENTINEL: &str = "INTEGRITY_ELIGIBLE";

    pub const PRIMARY_INTEGRITY_SENTINEL_HEADER: &str =
        "EPIPE_PRIMARY_INTEGRITY_ELIGIBLE_V1";

    pub const PRIMARY_DYNSTAT_SOURCE_RELATIVE: &str =
        "crates/dynstat/src/lib.rs";

    pub const PRIMARY_TRIAL_TIMING_BOUNDARY: &str =
        "prepared-before-first-peer-spawn-through-declared-peer-completion";

    pub const PRIMARY_TRIAL_TIMING_SOURCE_BINDING: &str =
        "primary-linked-embedded-byte-exact-start-finish";

    pub const PRIMARY_EVIDENCE_REPLAY: &str =
        "strict-canonical-raw-to-elapsed-ns-analysis";

    pub const PRIMARY_PROVENANCE_SELF_READ: &str =
        "strict-top-level-semantic-schema";

    pub const PRIMARY_ELIGIBILITY_SEALING: &str =
        "semantic-replay-and-hash-recheck";

    pub const PRIMARY_TCP_LISTENER_PREPARATION: &str =
        "parent-bound-inherited-fd-before-timing";

    pub const PRIMARY_TCP_READINESS: &str =
        "kernel-listening-before-timing-no-polling";

    pub const PRIMARY_INTEGRITY_SENTINEL_LINES: usize = 27;

    pub const PRIMARY_CONTRACT_PROVENANCE_KEYS: &[&str] = &[
        "primary_nested_trial_columns",
        "primary_timing_authority",
        "primary_timing_schema",
        "primary_timing_clock",
        "primary_timing_boundary",
        "primary_timing_unit",
        "primary_timing_status",
        "primary_timing_oracle",
        "primary_timing_seconds",
        "primary_timing_source_binding",
        "primary_output_semantic_self_read",
        "primary_raw_to_summary_replay",
        "primary_evidence_replay",
        "primary_provenance_self_read",
        "primary_eligibility_sealing",
        "primary_dynstat_source_stability",
        "primary_tcp_listener_preparation",
        "primary_tcp_readiness",
        "primary_integrity_sentinel",
        "primary_integrity_sentinel_lines",
        "primary_integrity_hashes",
    ];

    pub const SIZE_CONTRACT_PROVENANCE_KEYS: &[&str] = &[
        "size_streams",
        "size_blocks",
        "size_crossover_lower_bytes",
        "size_crossover_upper_bytes",
        "size_crossover_max_holm_p",
        "size_max_stream_bytes",
        "size_controls",
    ];

    pub const FINAL_CONTRACT_RELATIVE: &str =
        "examples/cxl-experiments/runner/config/epipe-auxiliary.conf";

    pub const AUXILIARY_EVIDENCE_MANIFEST: &str =
        "validate_v25_guest_auxiliary.evidence.csv";

    pub const AUXILIARY_ELIGIBILITY_SENTINEL: &str = "ELIGIBLE";

    pub const AUXILIARY_ELIGIBILITY_HEADER: &str =
        "EPIPE_AUXILIARY_ELIGIBLE_V1";

    pub const AUXILIARY_ELIGIBILITY_LINES: usize = 22;

    pub const LANDLOCK_MIN_ABI: i32 = 1;

    pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

    pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;

    pub const LANDLOCK_RULE_SCHEMA: &str = "landlock-v1;handled=write-file;allow=evidence-work-subtree,/dev/null;deny-by-absence=/sys/fs/cgroup;inherited-writable-cgroup-fds=zero";

    pub const PROFILE_HEADER: [&str; 21] = [
        "evidence_scope",
        "block",
        "fold",
        "rotation",
        "position",
        "arm",
        "wall_seconds",
        "user_seconds",
        "system_seconds",
        "max_rss_kib",
        "major_faults",
        "minor_faults",
        "voluntary_context_switches",
        "involuntary_context_switches",
        "fs_inputs",
        "fs_outputs",
        "bytes",
        "status",
        "failure_reason",
        "rc",
        "time_exit_status",
    ];

    pub const PROFILE_CGROUP_MEMORY_HEADER: [&str; 36] = [
        "evidence_scope",
        "block",
        "fold",
        "rotation",
        "position",
        "arm",
        "bytes",
        "unit",
        "sample_attempts",
        "pre_scope_observations",
        "complete_snapshots",
        "lifecycle_incomplete",
        "integrity_errors",
        "first_integrity_error",
        "cgroup_path",
        "parent_unrestricted_cgroup_write_open_control",
        "peak_bytes",
        "max_current_bytes",
        "swap_peak_bytes",
        "max_members",
        "pids_peak",
        "cgroup_major_faults",
        "low_events",
        "high_events",
        "max_events",
        "oom_events",
        "oom_kill_events",
        "oom_group_kill_events",
        "swap_high_events",
        "swap_max_events",
        "completion_observed",
        "completion_sample_floor",
        "release_written",
        "cgroup_removed",
        "status",
        "failure_reason",
    ];

    pub const PROFILE_SCHEDULE_HEADER: [&str; 7] = [
        "evidence_scope",
        "block",
        "fold",
        "rotation",
        "position",
        "arm",
        "stream_bytes",
    ];

    pub const PROFILE_TERMINAL_HEADER: [&str; 13] = [
        "evidence_scope",
        "block",
        "fold",
        "rotation",
        "position",
        "arm",
        "scope_run_tag",
        "run_tag",
        "observed_bytes",
        "expected_fold_value",
        "terminal_records",
        "payload_sha256",
        "payload_stable",
    ];

    pub const PROFILE_INPUT_RESIDENCY_HEADER: [&str; 33] = [
        "evidence_scope",
        "schedule_index",
        "block",
        "fold",
        "rotation",
        "position",
        "arm",
        "stream_bytes",
        "payload_path",
        "device",
        "inode",
        "length_bytes",
        "page_size_bytes",
        "page_count",
        "mapped_bytes",
        "locked_bytes",
        "vmlck_baseline_bytes",
        "vmlck_pinned_bytes",
        "vmlck_restored_bytes",
        "resident_pages_before",
        "resident_pages_after",
        "fd_identity_stable",
        "path_identity_stable",
        "payload_sha256_before",
        "payload_sha256_after",
        "expected_fold_value",
        "observed_fold_value_after",
        "mlock_succeeded",
        "munlock_succeeded",
        "munmap_succeeded",
        "vmlck_restored",
        "result",
        "failure_reason",
    ];

    pub const PROFILE_MEMORY_CONTROL_HEADER: [&str; 38] = [
        "control",
        "requested_total_bytes",
        "child_allocations",
        "unit",
        "sample_interval_ms",
        "sample_attempts",
        "pre_scope_observations",
        "complete_snapshots",
        "lifecycle_incomplete",
        "integrity_errors",
        "first_integrity_error",
        "cgroup_path",
        "parent_unrestricted_cgroup_write_open_control",
        "peak_bytes",
        "baseline_peak_bytes",
        "peak_delta_bytes",
        "max_members",
        "pids_peak",
        "cgroup_major_faults",
        "swap_peak_bytes",
        "low_events",
        "high_events",
        "max_events",
        "oom_events",
        "oom_kill_events",
        "oom_group_kill_events",
        "swap_high_events",
        "swap_max_or_fail_events",
        "completion_observed",
        "completion_sample_floor",
        "release_written",
        "cgroup_removed",
        "rc",
        "timed_out",
        "descendants_cleaned",
        "status",
        "failure_reason",
        "control_pass",
    ];

    pub const PROFILE_LANDLOCK_CONTROL_HEADER: [&str; 18] = [
        "control",
        "landlock_abi",
        "minimum_abi",
        "handled_access",
        "rule_schema",
        "rule_sha256",
        "write_root",
        "inherited_writable_cgroup_fds_zero",
        "allowed_evidence_write",
        "app_slice_cgroup_write_denied",
        "own_scope_cgroup_write_denied",
        "parent_unrestricted_own_scope_write_open",
        "scope_snapshot_valid",
        "rc",
        "timed_out",
        "descendants_cleaned",
        "status",
        "control_pass",
    ];

    pub const FUTEX_HEADER: [&str; 17] = [
        "case",
        "rc",
        "timed_out",
        "descendants_cleaned",
        "run_tag",
        "input_sha256",
        "observed_bytes",
        "expected_fold_value",
        "terminal_records",
        "futex_wait_calls",
        "successful_futex_wait_calls",
        "futex_wake_calls",
        "source_lock_matches",
        "source_atomic_matches",
        "result",
        "failure_reason",
        "trace",
    ];

    pub const PRIMARY_SUMMARY_HEADER: [&str; 21] = [
        "sweep",
        "label",
        "stream_bytes",
        "region_bytes",
        "chunk_bytes",
        "capacity",
        "evidence_class",
        "fold",
        "control",
        "replicate_blocks",
        "geometric_mean_ratio",
        "pointwise_95_lower",
        "pointwise_95_upper",
        "raw_p",
        "holm_p",
        "min_ratio",
        "max_ratio",
        "transport_confirmatory_cell",
        "transport_confirmatory_cell_pass",
        "confirmatory_criterion_pass",
        "result_directory",
    ];

    pub const SWEEP_RUN_HEADER: [&str; 19] = [
        "sweep",
        "label",
        "stream_bytes",
        "region_bytes",
        "chunk_bytes",
        "capacity",
        "declared_transport_bytes",
        "fair_envelope_bytes",
        "evidence_class",
        "status",
        "failure_reason",
        "rc",
        "timed_out",
        "descendants_cleaned",
        "wall_seconds",
        "payload_sha256",
        "result_directory",
        "stdout",
        "stderr",
    ];

    pub const PRIMARY_TRIAL_HEADER: [&str; 26] = [
        "session",
        "trial",
        "warmup",
        "fold",
        "rotation",
        "position",
        "arm",
        "timing_schema",
        "timing_clock",
        "timing_boundary",
        "timing_status",
        "start_ns",
        "stop_ns",
        "elapsed_ns",
        "seconds_derived",
        "bytes",
        "status",
        "rc",
        "outer_trial",
        "signal",
        "oracle",
        "expected_fold",
        "buffer_requested_bytes",
        "buffer_effective_bytes",
        "log",
        "run_tag",
    ];

    pub const SIZE_HOST_BLOCK_HEADER: [&str; 12] = [
        "stream_bytes",
        "fold",
        "session",
        "paired_trials",
        "median_guest_elapsed_ns_twice",
        "median_host_elapsed_ns_twice",
        "median_guest_minus_host_elapsed_ns_twice",
        "median_guest_seconds",
        "median_host_seconds",
        "median_guest_minus_host_seconds",
        "result_directory",
        "trials_sha256",
    ];

    pub const SIZE_HOST_CONVERGENCE_HEADER: [&str; 24] = [
        "fold",
        "expected_points",
        "observed_points",
        "minimum_stream_bytes",
        "minimum_geometric_mean_ratio",
        "minimum_abs_log_ratio",
        "maximum_stream_bytes",
        "maximum_geometric_mean_ratio",
        "maximum_pointwise_95_lower",
        "maximum_pointwise_95_upper",
        "maximum_abs_log_ratio",
        "max_allowed_abs_log_ratio",
        "ci_contains_one",
        "converges",
        "within_bound",
        "overhead_expected_blocks",
        "overhead_observed_blocks",
        "minimum_median_guest_host_delta_seconds",
        "maximum_median_guest_host_delta_seconds",
        "absolute_endpoint_slope_ns_per_byte",
        "max_allowed_slope_ns_per_byte",
        "slope_within_bound",
        "result",
        "failure_reason",
    ];

    pub const SIZE_CROSSOVER_ARTIFACT: &str =
        "validate_v25_guest_size_crossover.csv";

    pub const SIZE_CROSSOVER_COMMON_ARTIFACT: &str =
        "validate_v25_guest_size_crossover_common.csv";

    pub const SIZE_HOST_CONVERGENCE_ARTIFACT: &str =
        "validate_v25_guest_size_host_convergence.csv";

    pub const GEOMETRY_ROBUSTNESS_ARTIFACT: &str =
        "validate_v25_guest_geometry_robustness.csv";

    pub const DEFAULT_PRIMARY_ARGS: &[&str] = &[
        "--repo",
        "{repo}",
        "--output",
        "{out}",
        "--work-dir",
        "{work_dir}",
        "--target-dir",
        "{target_dir}",
        "--cpus",
        "{cpus}",
        "--input",
        "{input}",
        "--input-seed",
        "{input_seed}",
        "--stream-bytes",
        "{stream_bytes}",
        "--region-bytes",
        "{region_bytes}",
        "--chunk-bytes",
        "{chunk_bytes}",
        "--credits",
        "{capacity}",
        "--ring-capacity",
        "{capacity}",
        "--pool-min-chunks",
        "{capacity}",
        "--window-slots",
        "{capacity}",
        "--blocks",
        "{blocks}",
        "--repetitions",
        "{rotations}",
        "--warmups",
        "{warmups}",
        "--seed",
        "{seed}",
        "--arm-timeout-ms",
        "{arm_timeout_ms}",
        "--peer-timeout-ms",
        "{peer_timeout_ms}",
        "--poll-ms",
        "5",
        "--kill-grace-ms",
        "5000",
        "--capability",
        "{capability}",
        "--runner",
        "{runner}",
        "--foldpipe",
        "{foldpipe}",
        "--foldwindow",
        "{foldwindow}",
        "--wasm",
        "{guest_wasm}",
        "--aot",
        "{guest_aot}",
        "--accept-artifacts",
        "--criterion",
        "integrity-only",
    ];

    pub const ACTIVE_PROCESS_GROUP_SLOTS: usize = 128;

    pub const PROCESS_TERM_GRACE: Duration = Duration::from_secs(1);

    pub const PROCESS_KILL_GRACE: Duration = Duration::from_secs(2);

    pub const PROCESS_CLEANUP_POLL: Duration = Duration::from_millis(10);

    pub const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

    pub const CODEGEN_VARIABLES: &[&[u8]] = &[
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
        b"CARGO_HOME",
        b"CARGO_INCREMENTAL",
        b"CARGO_TARGET_DIR",
        b"CRATE_CC_NO_DEFAULTS",
        b"CC_ENABLE_DEBUG_OUTPUT",
        b"CC_KNOWN_WRAPPER_CUSTOM",
        b"CC_SHELL_ESCAPED_FLAGS",
        b"CROSS_COMPILE",
        b"WASI_SYSROOT",
        b"WASM_MUSL_SYSROOT",
    ];

    pub const PROFILE_PROPOSITION_HEADER: [&str; 12] = [
        "evidence_scope",
        "declared_streams",
        "expected_samples_per_size",
        "observed_sizes",
        "conservative_max_pair_slope_bytes_per_byte",
        "max_allowed_pair_slope",
        "largest_stream_bytes",
        "largest_max_rss_kib",
        "largest_rss_to_stream_ratio",
        "max_allowed_largest_rss_ratio",
        "profile_proposition_pass",
        "failure_reason",
    ];

    pub const PROFILE_CGROUP_PROPOSITION_HEADER: [&str; 13] = [
        "evidence_scope",
        "metric",
        "declared_streams",
        "expected_samples_per_size",
        "observed_sizes",
        "conservative_max_pair_slope_bytes_per_byte",
        "max_allowed_pair_slope",
        "largest_stream_bytes",
        "largest_max_kib",
        "largest_to_stream_ratio",
        "max_allowed_largest_ratio",
        "profile_cgroup_proposition_pass",
        "failure_reason",
    ];
}

/// Constants of the capability campaign.
pub mod capability {
    use std::time::Duration;

    pub const EXPERIMENT_NAME: &str =
        "V24 Rust guest capability fail-closed campaign";

    pub const RESULT_CSV: &str = "epipe_capability_campaign.csv";

    pub const PROVENANCE: &str = "epipe_capability_campaign.provenance.txt";

    pub const SOURCE_MANIFEST: &str =
        "epipe_capability_campaign.sources.sha256";

    pub const SOURCE_MANIFEST_FINISHED: &str =
        "epipe_capability_campaign.sources.finished.sha256";

    pub const SOURCE_SNAPSHOT: &str =
        "epipe_capability_campaign.sources.snapshot";

    pub const LOCAL_PATH_CLOSURE: &str =
        "epipe_capability_campaign.local-path-closure.csv";

    pub const LOCAL_PATH_CLOSURE_FINISHED: &str =
        "epipe_capability_campaign.local-path-closure.finished.csv";

    pub const LOG_DIRECTORY: &str = "epipe_capability_campaign.logs";

    pub const ARTIFACT_DIRECTORY: &str = "epipe_capability_campaign.artifacts";

    pub const EVENTS_LOG: &str = "epipe_capability_campaign.events.log";

    pub const SELF_SOURCE_RELATIVE: &str =
        "examples/cxl-experiments/runner/src/bin/epipe_capability_campaign.rs";

    pub const REQUIRED_RUNNER_PACKAGE: &str = "demo-cxl-guest-runner";

    pub const REQUIRED_RUNNER_ARTIFACT: &str = "cxl-guest-runner";

    pub const REQUIRED_GUEST_PACKAGE: &str = "demo-epipe-guest";

    pub const REQUIRED_GUEST_ARTIFACT: &str = "demo_epipe_guest.wasm";

    pub const REQUIRED_GUEST_MANIFEST: &str =
        "contrib/demo-epipe-guest/Cargo.toml";

    pub const REQUIRED_GUEST_SOURCE: &str =
        "contrib/demo-epipe-guest/src/lib.rs";

    pub const LEGACY_GUEST_ROOT: &str = "contrib/demo-cxl-guest";

    pub const MAX_SINGLE_TIMEOUT_MS: u64 = 29 * 60 * 1_000;

    pub const MAX_CLEANUP_INTERVAL_MS: u64 = 60 * 1_000;

    pub const MAX_PROGRESS_INTERVAL_MS: u64 = 30 * 60 * 1_000;

    pub const POSITIVE_PAIR_CLEANUP_PHASES: u64 = 5;

    pub const SINGLE_GROUP_CLEANUP_PHASES: u64 = 3;

    pub const BUILD_OVERRIDE_VARIABLES: &[&[u8]] = &[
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

    pub const NATIVE_TOOL_STEMS: &[&[u8]] = &[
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

    pub const ACTIVE_GROUP_SLOTS: usize = 2;

    pub const DROP_CLEANUP_GRACE: Duration = Duration::from_secs(5);

    pub const DROP_CLEANUP_POLL: Duration = Duration::from_millis(2);

    pub const TERMINAL_MARKER: &[u8] = b"EPIPE_TERMINAL";

    pub const REJECTION_MARKER: &[u8] = b"EPIPE_REJECTION";
}

/// Constants of the Primary campaign.
pub mod primary {
    use std::time::Duration;

    pub const DRIVER_SOURCE_RELATIVE: &str =
        "examples/cxl-experiments/runner/src/bin/epipe_primary_campaign.rs";

    pub const FINAL_CONTRACT_RELATIVE: &str =
        "examples/cxl-experiments/runner/config/epipe-primary.conf";

    pub const DYNSTAT_SOURCE_RELATIVE: &str = "crates/dynstat/src/lib.rs";

    pub const RUSTC_VERSION_PROVENANCE_KEY: &str = "rustc_vv_sha256";

    pub const CARGO_VERSION_PROVENANCE_KEY: &str = "cargo_vv_sha256";

    pub const TRIAL_TIMING_BOUNDARY: &str =
        "prepared-before-first-peer-spawn-through-declared-peer-completion";

    pub const TRIAL_TIMING_UNIT: &str = "integer-nanoseconds";

    pub const TRIAL_TIMING_SECONDS: &str = "derived-from-elapsed-ns-after-stop";

    pub const TRIAL_TIMING_ORACLE: &str = "outside";

    pub const TRIAL_TIMING_FAILURE_POLICY: &str =
        "missing-or-zero-timing-is-retained-failure";

    pub const TRIAL_CSV_HEADER: &str = "session,trial,warmup,fold,rotation,position,arm,timing_schema,timing_clock,timing_boundary,timing_status,start_ns,stop_ns,elapsed_ns,seconds_derived,bytes,status,rc,outer_trial,signal,oracle,expected_fold,buffer_requested_bytes,buffer_effective_bytes,log,run_tag";

    pub const SCHEDULE_CSV_HEADER: &str =
        "session,outer_trial,warmup,trial,fold,rotation,arm_order";

    pub const MAX_OBSERVATION_DURATION: Duration = Duration::from_secs(1740);

    pub const MAX_OBSERVATION_WITH_CLEANUP: Duration =
        Duration::from_secs(1800);

    pub const LANCZOS_COEFFICIENTS: [f64; 9] = [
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
}
