//! Every constant this crate defines.

use crate::shared::Campaign;

/// The C library directory descriptor of the working directory.
pub const AT_FDCWD: ::libc::c_int = cfg_select! {
    target_os = "macos" => -2,
    _ => -100,
};

/// The thirty-row campaign: serial against batch eDMA beside the serial
/// practical path.
pub const BATCH_CAMPAIGN: Campaign = Campaign {
    namespace: "lakehouse-q6-20260724-r09",
    persistent_volume_claim: "iceberg-q6-sf100-r09",
    rejected_prior_resources: &[
        "iceberg-q6-sf100-r03",
        "iceberg-q6-sf100-r05",
        "iceberg-q6-sf100-r08",
    ],
    oracle_result_return_depth: 1,
};

/// The registered path schedule of the batch campaign's six core cycles:
/// serial and batch eDMA alternating, each cycle mirroring the order of the
/// one before.
pub const BATCH_CORE_PATHS: [&str; 12] = [
    "B-wasm-serial",
    "C-wasm-batch",
    "C-wasm-batch",
    "B-wasm-serial",
    "B-wasm-serial",
    "C-wasm-batch",
    "C-wasm-batch",
    "B-wasm-serial",
    "B-wasm-serial",
    "C-wasm-batch",
    "C-wasm-batch",
    "B-wasm-serial",
];

/// The registered path schedule of the batch campaign's six practical
/// cycles of all three paths.
pub const BATCH_PRACTICAL_PATHS: [&str; 18] = [
    "A-compute-pulls-data",
    "B-wasm-serial",
    "C-wasm-batch",
    "B-wasm-serial",
    "C-wasm-batch",
    "A-compute-pulls-data",
    "C-wasm-batch",
    "A-compute-pulls-data",
    "B-wasm-serial",
    "C-wasm-batch",
    "B-wasm-serial",
    "A-compute-pulls-data",
    "A-compute-pulls-data",
    "C-wasm-batch",
    "B-wasm-serial",
    "B-wasm-serial",
    "A-compute-pulls-data",
    "C-wasm-batch",
];

/// The phase of a bound Kubernetes volume or volume claim.
pub const BOUND: &str = "Bound";

/// Every registered capture campaign.
pub const CAMPAIGNS: [Campaign; 2] = [BATCH_CAMPAIGN, OFFLOAD_CAMPAIGN];

/// The file name of the capture admission.
pub const CAPTURE_ADMISSION_FILE: &str = "CAPTURE-ADMISSION.json";

/// The schema of the capture admission.
pub const CAPTURE_ADMISSION_SCHEMA: &str = "lakehouse.capture-admission.v1";

/// The published key naming that image's exact content fingerprint.
pub const CAPTURE_CLIENT_IMAGE_ID_KEY: &str = "client_image_id";

/// The published key naming the exact client image one capture ran.
pub const CAPTURE_CLIENT_IMAGE_KEY: &str = "client_image";

/// Identity keys one capture supplies beside the frozen publication.
///
/// The client image reference and its fingerprint name the image a single
/// capture ran, so the campaign-wide table leaves them to the capture. Each
/// capture freezes them too: the collector turns a placeholder in either
/// away, and reads the sha256 identity out of the fingerprint.
pub const CAPTURE_ENVIRONMENT_KEYS: &[&str] =
    &[CAPTURE_CLIENT_IMAGE_KEY, CAPTURE_CLIENT_IMAGE_ID_KEY];

/// The phases of a capture round, in campaign order.
pub const CAPTURE_ROUND_PHASES: [&str; 6] = [
    "materialization",
    "deployment",
    "opening",
    "freeze",
    "measurement",
    "final-capture-closure",
];

/// The schema of the capture-rounds template.
pub const CAPTURE_ROUNDS_TEMPLATE_SCHEMA: &str =
    "lakehouse.capture-rounds-template.v1";

/// The packet source every capture reads its counters from.
pub const CAPTURE_SOURCE: &str = "linux-af-packet-sock-raw-eth0";

/// The schema of the observation one analytical client run prints.
pub const CLIENT_OBSERVATION_SCHEMA: &str = "lakehouse.client-observation.v2";

/// The C library identifier of the monotonic clock.
pub const CLOCK_MONOTONIC: ::libc::clockid_t = cfg_select! {
    target_os = "macos" => 6,
    _ => 1,
};

/// The value of a ledger status that closes a round.
pub const CLOSED: &str = "closed";

/// The time-ledger labels of a capture round's coding charge, each one the
/// spelling of one ledger template.
pub const CODING_CHARGE_LABELS: [&str; 4] = [
    "- Coding charge:",
    "- Total coding charged:",
    "- Coding charged:",
    "- Coding-dominant interval charged:",
];

/// The network interface whose counters every capture reads.
pub const COUNTER_INTERFACE: &str = "eth0";

/// The kube context a run takes when its configuration names none.
pub const DEFAULT_KUBE_CONTEXT: &str = "default";

/// The schema of the frozen dossier config and its template.
pub const DOSSIER_CONFIG_SCHEMA: &str = "lakehouse.dossier-config.v1";

/// The file name of the final environment observation.
pub const ENVIRONMENT_FINAL_FILE: &str = "environment-final.json";

/// The schema of the controller's final environment observation.
pub const ENVIRONMENT_FINAL_OBSERVATION_SCHEMA: &str =
    "lakehouse.environment-final-observation.v1";

/// The schema of the final environment dossier.
pub const ENVIRONMENT_FINAL_SCHEMA: &str = "lakehouse.environment-final.v1";

/// The schema of one record's flow guard.
pub const FLOW_GUARD_SCHEMA: &str = "lakehouse.flow-guard.v4";

/// The schema of one invocation round.
pub const INVOCATION_ROUND_SCHEMA: &str = "lakehouse.invocation-round.v1";

/// The C library operation of an exclusive file lock.
pub const LOCK_EX: ::libc::c_int = 2;

/// The C library flag of a file lock that answers at once.
pub const LOCK_NB: ::libc::c_int = 4;

/// The C library operation that releases a file lock.
pub const LOCK_UN: ::libc::c_int = 8;

/// The host master link speed, in bits per second.
pub const MASTER_LINK_SPEED_BPS: u64 = 100_000_000_000;

/// The widest realtime/monotonic clock bracket, in nanoseconds.
pub const MAX_BRACKET_WIDTH_NS: u64 = 5_000_000;

/// The widest gap between two consecutive counter samples, in nanoseconds.
pub const MAX_SAMPLE_GAP_NS: u64 = 250_000_000;

/// Nanoseconds in one second.
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

/// The scope of a peer observation that covers the timed active flow.
pub const OBSERVATION_SCOPE: &str = "timed-active-flow";

/// The twelve-row offload campaign: compute-pulls-data against Wasm+eDMA.
/// Its namespace also runs the three- and fifteen-row bandwidth-sweep
/// sheets.
pub const OFFLOAD_CAMPAIGN: Campaign = Campaign {
    namespace: "lakehouse-q6-20260725-r10",
    persistent_volume_claim: "iceberg-q6-sf100-r10",
    rejected_prior_resources: &[
        "iceberg-q6-sf100-r03",
        "iceberg-q6-sf100-r05",
        "iceberg-q6-sf100-r08",
        "iceberg-q6-sf100-r09",
    ],
    oracle_result_return_depth: 8,
};

/// The schema of the opening gate and its dossier.
pub const OPENING_GATE_SCHEMA: &str = "lakehouse.opening-gate.v1";

/// The C library open flag that closes the descriptor on exec.
pub const O_CLOEXEC: ::libc::c_int = cfg_select! {
    target_os = "macos" => 0x100_0000,
    _ => 0x8_0000,
};

/// The C library open flag that stops on a symbolic link.
pub const O_NOFOLLOW: ::libc::c_int = cfg_select! {
    target_os = "macos" => 256,
    all(target_arch = "aarch64", target_os = "linux") => 0x8000,
    _ => 0x2_0000,
};

/// The registered path schedule of six paired cycles: compute-pulls-data
/// and Wasm+eDMA alternating, each cycle mirroring the order of the one
/// before.
pub const PAIRED_PATHS: [&str; 12] = [
    "A-compute-pulls-data",
    "C-wasm-edma",
    "C-wasm-edma",
    "A-compute-pulls-data",
    "A-compute-pulls-data",
    "C-wasm-edma",
    "C-wasm-edma",
    "A-compute-pulls-data",
    "A-compute-pulls-data",
    "C-wasm-edma",
    "C-wasm-edma",
    "A-compute-pulls-data",
];

/// The schema of the prefreeze oracle.
pub const PREFREEZE_ORACLE_SCHEMA: &str = "lakehouse.prefreeze-oracle.v1";

/// The exact number of identities a published environment map carries.
///
/// A published map is the frozen table widened by the per-capture keys, so the
/// count answers from the two tables in place of a literal beside them.
pub const PUBLISHED_ENVIRONMENT_IDENTITY_COUNT: usize =
    15 + CAPTURE_ENVIRONMENT_KEYS.len();

/// The aggregate of the registered Q6-derived operation.
pub const Q6_AGGREGATE: &str = "sum(l_extendedprice * l_discount)";

/// The identity of the registered Q6-derived operation.
pub const Q6_OPERATION_ID: &str = "tpch-q6-derived";

/// The columns the registered Q6-derived operation projects.
pub const Q6_PROJECTION: [&str; 2] = ["l_extendedprice", "l_discount"];

/// The result type of the registered Q6-derived operation.
pub const Q6_RESULT_TYPE: &str = "DECIMAL(38,4) canonical scaled integer";

/// The columns the fixed scan plan reads, in plan order.
pub const Q6_SCAN_COLUMNS: [&str; 4] =
    ["l_shipdate", "l_discount", "l_quantity", "l_extendedprice"];

/// The schema of one raw record.
pub const RAW_RECORD_SCHEMA: &str = "lakehouse.raw-record.v2";

/// The registered admission checks of one raw record: its
/// `admission_checks` map carries exactly these keys, each one true.
pub const RECORD_ADMISSION_CHECKS: [&str; 22] = [
    "run_sheet_match",
    "fixed_hosts",
    "direct_pod_ip",
    "no_service",
    "no_snat",
    "no_dnat",
    "eth0_counter",
    "route_to_100g_master",
    "warmup_atomic_complete",
    "warmup_immediate",
    "warmup_separate_process",
    "warmup_same_path",
    "end_to_end_boundary_order",
    "sample_sequence_valid",
    "sample_gap_valid",
    "counters_valid",
    "no_unrelated_flow",
    "packet_classification",
    "scalar_equal",
    "bc_operation_pact_valid",
    "process_success",
    "round_ledger_opened",
];

/// The C library rename flag that stops on an existing destination.
#[cfg(target_os = "linux")]
pub const RENAME_NOREPLACE: ::libc::c_uint = 1;

/// The capacity the experiment volume claim requests, in bytes.
pub const REQUESTED_CAPACITY_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// The file name of the final resource observation.
pub const RESOURCE_FINAL_FILE: &str = "resource-final.json";

/// The schema of the controller's final resource observation.
pub const RESOURCE_FINAL_OBSERVATION_SCHEMA: &str =
    "lakehouse.resource-final-observation.v1";

/// The schema of the final resource dossier.
pub const RESOURCE_FINAL_SCHEMA: &str = "lakehouse.resource-final.v1";

/// The seconds one capture round lasts, and the most coding time one round
/// charges.
pub const ROUND_SECONDS: f64 = 3600.0;

/// The period the counter sampler targets, in nanoseconds.
pub const SAMPLE_TARGET_PERIOD_NS: u64 = 100_000_000;

/// The seconds ahead of a round's hard stop at which the round stops taking
/// new work.
pub const STOP_NEW_WORK_MARGIN_SECONDS: f64 = 120.0;

/// The transport name of a TCP flow.
pub const TCP: &str = "tcp";

/// The directory of the out-of-band Result Return trace artifacts the
/// client and the server register when their command lines name none.
pub const TRACE_ROOT: &str = "/tmp/lakehouse-trace";

/// The schema of one warm-up.
pub const WARMUP_SCHEMA: &str = "lakehouse.warmup.v3";

const _: () = const {
    assert!(AT_FDCWD == ::libc::AT_FDCWD);
    assert!(CLOCK_MONOTONIC == ::libc::CLOCK_MONOTONIC);
    assert!(LOCK_EX == ::libc::LOCK_EX);
    assert!(LOCK_NB == ::libc::LOCK_NB);
    assert!(LOCK_UN == ::libc::LOCK_UN);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(O_NOFOLLOW == ::libc::O_NOFOLLOW);
};

#[cfg(target_os = "linux")]
const _: () = const {
    assert!(RENAME_NOREPLACE == ::libc::RENAME_NOREPLACE);
};
