use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    os::unix::ffi::OsStrExt,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use lakehouse_q6_evidence::{
    CAPTURE_CLIENT_IMAGE_ID_KEY, CAPTURE_CLIENT_IMAGE_KEY,
    FrozenEnvironmentIdentities, PUBLISHED_ENVIRONMENT_IDENTITY_COUNT,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

const SAMPLE_TARGET_PERIOD_NS: u64 = 100_000_000;
const MAX_SAMPLE_GAP_NS: u64 = 250_000_000;
const MASTER_LINK_SPEED_BPS: u64 = 100_000_000_000;
const RESOURCE_FINAL_FILE: &str = "resource-final.json";
const ENVIRONMENT_FINAL_FILE: &str = "environment-final.json";
const CAPTURE_ADMISSION_FILE: &str = "CAPTURE-ADMISSION.json";
const DEFAULT_KUBE_CONTEXT: &str = "default";

#[derive(Debug, Parser)]
#[command(about = "Fail-closed LAKEHOUSE Q6 evidence runner and validator")]
struct Cli {
    /// Node registered for the analytical client.
    #[arg(long, env = "Q6_CLIENT_NODE")]
    client_node: Option<String>,

    /// Node registered for the storage server.
    #[arg(long, env = "Q6_STORAGE_NODE")]
    storage_node: Option<String>,

    /// Frozen `iceberg_rust` software identity.
    #[arg(long, env = "Q6_IDENTITY_ICEBERG_RUST")]
    identity_iceberg_rust: Option<String>,

    /// Frozen `iceberg_datafusion` software identity.
    #[arg(long, env = "Q6_IDENTITY_ICEBERG_DATAFUSION")]
    identity_iceberg_datafusion: Option<String>,

    /// Frozen `datafusion` software identity.
    #[arg(long, env = "Q6_IDENTITY_DATAFUSION")]
    identity_datafusion: Option<String>,

    /// Frozen `arrow` software identity.
    #[arg(long, env = "Q6_IDENTITY_ARROW")]
    identity_arrow: Option<String>,

    /// Frozen `parquet` software identity.
    #[arg(long, env = "Q6_IDENTITY_PARQUET")]
    identity_parquet: Option<String>,

    /// Frozen `wasmtime` software identity.
    #[arg(long, env = "Q6_IDENTITY_WASMTIME")]
    identity_wasmtime: Option<String>,

    /// Frozen `versitygw` software identity.
    #[arg(long, env = "Q6_IDENTITY_VERSITYGW")]
    identity_versitygw: Option<String>,

    /// Frozen `kubernetes` software identity.
    #[arg(long, env = "Q6_IDENTITY_KUBERNETES")]
    identity_kubernetes: Option<String>,

    /// Frozen `rook` software identity.
    #[arg(long, env = "Q6_IDENTITY_ROOK")]
    identity_rook: Option<String>,

    /// Frozen `ceph` software identity.
    #[arg(long, env = "Q6_IDENTITY_CEPH")]
    identity_ceph: Option<String>,

    /// Frozen `rust` software identity.
    #[arg(long, env = "Q6_IDENTITY_RUST")]
    identity_rust: Option<String>,

    /// Frozen `client_os` software identity.
    #[arg(long, env = "Q6_IDENTITY_CLIENT_OS")]
    identity_client_os: Option<String>,

    /// Frozen `client_kernel` software identity.
    #[arg(long, env = "Q6_IDENTITY_CLIENT_KERNEL")]
    identity_client_kernel: Option<String>,

    /// Frozen `storage_os` software identity.
    #[arg(long, env = "Q6_IDENTITY_STORAGE_OS")]
    identity_storage_os: Option<String>,

    /// Frozen `storage_kernel` software identity.
    #[arg(long, env = "Q6_IDENTITY_STORAGE_KERNEL")]
    identity_storage_kernel: Option<String>,

    /// Kubeconfig every controller observation is made through.
    ///
    /// It selects the cluster, so the multi-node schedule is reproducible on
    /// any operator's cluster instead of one workstation. An empty or absent
    /// value falls back to kubectl's own default, `$HOME/.kube/config`.
    #[arg(long, env = "KUBECONFIG")]
    kubeconfig: Option<String>,

    /// Home directory holding kubectl's default `.kube/config`.
    #[arg(long, env = "HOME")]
    home: Option<String>,

    /// Kubectl context every controller observation is made through.
    ///
    /// It selects the context for the same reason `--kubeconfig` selects the
    /// configuration: the multi-node schedule names its compute nodes with
    /// `kubectl get nodes -l node-role.kubernetes.io/kiss=Compute`, so pinning
    /// one cluster's context would hold the schedule to one cluster. An empty
    /// value answers the default.
    #[arg(long, env = "KUBE_CONTEXT", default_value = DEFAULT_KUBE_CONTEXT)]
    kube_context: String,

    /// Node this command runs on, from the Kubernetes downward API.
    #[arg(long, env = "NODE_NAME")]
    node_name: Option<String>,

    /// Pod this command runs in, from the Kubernetes downward API.
    #[arg(long, env = "POD_NAME")]
    pod_name: Option<String>,

    /// Host name of the pod this command runs in.
    #[arg(long, env = "HOSTNAME")]
    hostname: Option<String>,

    /// UID of the pod this command runs in, from the Kubernetes downward API.
    #[arg(long, env = "POD_UID")]
    pod_uid: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    /// Answers the registered cluster and the pod this command runs in.
    fn site(&self) -> Site {
        let identities = || {
            Some(FrozenEnvironmentIdentities {
                iceberg_rust: self.identity_iceberg_rust.clone()?,
                iceberg_datafusion: self.identity_iceberg_datafusion.clone()?,
                datafusion: self.identity_datafusion.clone()?,
                arrow: self.identity_arrow.clone()?,
                parquet: self.identity_parquet.clone()?,
                wasmtime: self.identity_wasmtime.clone()?,
                versitygw: self.identity_versitygw.clone()?,
                kubernetes: self.identity_kubernetes.clone()?,
                rook: self.identity_rook.clone()?,
                ceph: self.identity_ceph.clone()?,
                rust: self.identity_rust.clone()?,
                client_os: self.identity_client_os.clone()?,
                client_kernel: self.identity_client_kernel.clone()?,
                storage_os: self.identity_storage_os.clone()?,
                storage_kernel: self.identity_storage_kernel.clone()?,
            })
        };
        let home = self.home.clone().unwrap_or_default();
        Site {
            client_node: self.client_node.clone(),
            storage_node: self.storage_node.clone(),
            identities: identities(),
            kubeconfig: self
                .kubeconfig
                .clone()
                .filter(|kubeconfig| !kubeconfig.is_empty())
                .unwrap_or_else(|| format!("{home}/.kube/config")),
            kube_context: Some(self.kube_context.clone())
                .filter(|context| !context.is_empty())
                .unwrap_or_else(|| String::from(DEFAULT_KUBE_CONTEXT)),
            node_name: self.node_name.clone(),
            pod_name: self.pod_name.clone(),
            hostname: self.hostname.clone(),
            pod_uid: self.pod_uid.clone(),
        }
    }
}

/// The registered cluster every check answers against, the kubectl access
/// that observes it, and the pod this command runs in.
#[derive(Clone, Debug, Default)]
struct Site {
    client_node: Option<String>,
    storage_node: Option<String>,
    identities: Option<FrozenEnvironmentIdentities>,
    kubeconfig: String,
    kube_context: String,
    node_name: Option<String>,
    pod_name: Option<String>,
    hostname: Option<String>,
    pod_uid: Option<String>,
}

impl Site {
    /// Answers the node registered for the analytical client.
    fn client_node(&self) -> &str {
        self.client_node
            .as_deref()
            .expect("configure Q6_CLIENT_NODE in .env")
    }

    /// Answers the node registered for the storage server.
    fn storage_node(&self) -> &str {
        self.storage_node
            .as_deref()
            .expect("configure Q6_STORAGE_NODE in .env")
    }

    /// Answers the software identities frozen before the first warm-up.
    fn identities(&self) -> &FrozenEnvironmentIdentities {
        self.identities
            .as_ref()
            .expect("configure experiment software identities in .env")
    }

    /// Answers the pod name: `POD_NAME`, else the host name.
    fn pod_name(&self) -> Option<&str> {
        self.pod_name.as_deref().or(self.hostname.as_deref())
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate the immutable thirty-row schedule.
    ValidateRunSheet {
        #[arg(long)]
        run_sheet: PathBuf,
    },
    /// Atomically publish the immutable frozen configuration from its
    /// registered template and an admitted prefreeze oracle.
    PublishFrozenConfig {
        #[arg(long)]
        template: PathBuf,

        #[arg(long)]
        prefreeze_oracle: PathBuf,

        #[arg(long)]
        evidence_dir: PathBuf,
    },
    /// Probe the direct client-to-storage path and atomically publish the
    /// immutable opening gate on the analytical client's monotonic clock.
    PublishOpeningGate(PublishOpeningGateArgs),
    /// Sample the analytical client's monotonic clock and atomically publish
    /// one immutable measurement invocation-round object.
    PublishInvocationRound(PublishInvocationRoundArgs),
    /// Run a contiguous schedule prefix using distinct warm-up/timed processes.
    Run(RunArgs),
    /// Validate controller observations and closed capture ledgers, stamp them
    /// on the analytical client's monotonic clock, and publish capture closure.
    FinalizeCapture(FinalizeCaptureArgs),
    /// Observe the frozen Kubernetes resources from the controller and publish
    /// the two typed final-observation inputs without replacement.
    ObserveController(ObserveControllerArgs),
    /// Revalidate every immutable artifact currently present in an evidence
    /// dir.
    ValidateEvidence {
        #[arg(long)]
        run_sheet: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        evidence_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
struct PublishOpeningGateArgs {
    /// Strict frozen-config template containing the registered placement and
    /// network controls. The opening timestamp is derived by this command.
    #[arg(long)]
    template: PathBuf,

    #[arg(long)]
    evidence_dir: PathBuf,

    /// Fresh controller observation of the client PodIP.
    #[arg(long)]
    observed_client_pod_ip: String,

    /// Fresh controller observation of the storage PodIP.
    #[arg(long)]
    observed_storage_pod_ip: String,

    /// Fresh host route observation on the analytical-client node.
    #[arg(long)]
    observed_host_route_output_interface: String,

    /// Fresh host master-interface observation on the analytical-client node.
    #[arg(long)]
    observed_host_master_interface: String,

    /// Fresh host master-link speed observation in bits per second.
    #[arg(long)]
    observed_host_master_link_speed_bps: u64,

    /// Fresh controller observation; must be false for direct PodIP use.
    #[arg(long, action = ::clap::ArgAction::Set, required = true)]
    observed_service_used: bool,

    /// Fresh path observation; must be false for the admitted direct path.
    #[arg(long, action = ::clap::ArgAction::Set, required = true)]
    observed_snat: bool,

    /// Fresh path observation; must be false for the admitted direct path.
    #[arg(long, action = ::clap::ArgAction::Set, required = true)]
    observed_dnat: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[arg(long)]
    run_sheet: PathBuf,

    #[arg(long)]
    config: PathBuf,

    /// Immutable evidence for the current one-hour invocation round.
    #[arg(long)]
    round_evidence: PathBuf,

    #[arg(long)]
    evidence_dir: PathBuf,

    #[arg(long)]
    client: PathBuf,

    /// A constant client argument. Identity/path/output arguments are
    /// injected.
    #[arg(long, action = ::clap::ArgAction::Append, allow_hyphen_values = true)]
    client_arg: Vec<String>,

    /// Maximum number of new timed records in this invocation.
    #[arg(long, default_value_t = 30)]
    max_records: usize,
}

#[derive(Debug, Args)]
struct PublishInvocationRoundArgs {
    #[arg(long)]
    config: PathBuf,

    #[arg(long)]
    evidence_dir: PathBuf,

    /// Campaign root containing the already-opened time ledger.
    #[arg(long)]
    ledger_root: PathBuf,

    #[arg(long)]
    round_id: String,

    #[arg(long)]
    ledger_path: String,
}

#[derive(Debug, Args)]
struct FinalizeCaptureArgs {
    #[arg(long)]
    run_sheet: PathBuf,

    #[arg(long)]
    config: PathBuf,

    #[arg(long)]
    evidence_dir: PathBuf,

    /// Campaign root against which capture-ledger paths are resolved.
    #[arg(long)]
    ledger_root: PathBuf,

    /// Controller-supplied round IDs, phases, and closed-ledger paths.
    #[arg(long)]
    rounds_template: PathBuf,

    /// Controller observation completed after the final measurement.
    #[arg(long)]
    resource_template: PathBuf,

    /// Controller environment observation completed after the final
    /// measurement.
    #[arg(long)]
    environment_template: PathBuf,
}

#[derive(Debug, Args)]
struct ObserveControllerArgs {
    #[arg(long)]
    run_sheet: PathBuf,

    #[arg(long)]
    config: PathBuf,

    #[arg(long)]
    evidence_dir: PathBuf,

    /// Output outside the immutable evidence root.
    #[arg(long)]
    resource_output: PathBuf,

    /// Output outside the immutable evidence root.
    #[arg(long)]
    environment_output: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RunRow {
    global_order: u32,
    record_id: String,
    experiment: String,
    cycle: u32,
    position: u32,
    path: String,
    max_in_flight_depth: Option<u32>,
    warmup_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RangeEntry {
    ordinal: u64,
    file: String,
    offset_bytes: u64,
    length_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct FrozenPlan {
    snapshot_id: String,
    schema_id: i32,
    partition_spec_id: i32,
    planned_files: Vec<String>,
    projected_columns: Vec<String>,
    query_parameters: ::serde_json::Value,
    expected_storage_input_sequence: Vec<RangeEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct FrozenOperation {
    logical_operation_id: String,
    query_parameters: ::serde_json::Value,
    projection: Vec<String>,
    predicate: ::serde_json::Value,
    aggregate: String,
    result_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenEngine {
    datafusion_partitions: u32,
    iceberg_scan_task_granularity: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenPlacement {
    client_node: String,
    storage_node: String,
    client_pod_name: String,
    client_pod_uid: String,
    storage_pod_name: String,
    storage_pod_uid: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenNetwork {
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    counter_interface: String,
    counter_ifindex: u32,
    host_route_output_interface: String,
    host_master_interface: String,
    host_master_link_speed_bps: u64,
    route_mapping_evidence: String,
    service_used: bool,
    snat_observed: bool,
    dnat_observed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct FrozenRoundPolicy {
    max_total_seconds: f64,
    stop_new_work_margin_seconds: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvocationRoundEvidence {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    round_id: String,
    ledger_path: String,
    ledger_opened_before_actions: bool,
    round_start_monotonic_seconds: f64,
    stop_new_work_monotonic_seconds: f64,
    hard_stop_monotonic_seconds: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenResourceIsolation {
    namespace: String,
    namespace_uid: String,
    persistent_volume_claim: String,
    pvc_uid: String,
    pv_name: String,
    pv_uid: String,
    storage_class: String,
    access_mode: String,
    requested_capacity_bytes: u64,
    namespace_created_new: bool,
    pvc_created_new: bool,
    secret_created_new: bool,
    only_storage_pod_mounts_pvc: bool,
    client_has_no_volume_mount: bool,
    rejected_prior_resources_not_reused: bool,
    rejected_prior_resources: Vec<String>,
    evidence_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenEnvironment {
    frozen_before_first_warmup: bool,
    evidence_file: String,
    identities: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenOpeningGate {
    resolved_before_first_warmup: bool,
    observed_monotonic_ns: u64,
    evidence_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenPrefreezeOracle {
    evidence_file: String,
    sha256: String,
    record_id: String,
    started_monotonic_ns: u64,
    completed_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpeningGateEvidence {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    resolved_before_first_warmup: bool,
    observed_monotonic_ns: u64,
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    counter_interface: String,
    counter_ifindex: u32,
    host_route_output_interface: String,
    host_master_interface: String,
    host_master_link_speed_bps: u64,
    service_used: bool,
    snat_observed: bool,
    dnat_observed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FrozenConfig {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    published_at_utc: String,
    published_monotonic_ns: u64,
    frozen_before_first_warmup: bool,
    expected_canonical_scaled_integer: String,
    placement: FrozenPlacement,
    network: FrozenNetwork,
    engine: FrozenEngine,
    plan: FrozenPlan,
    operation: FrozenOperation,
    round_policy: FrozenRoundPolicy,
    resource_isolation: FrozenResourceIsolation,
    environment: FrozenEnvironment,
    opening_gate: FrozenOpeningGate,
    prefreeze_oracle: FrozenPrefreezeOracle,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceFinalObservation {
    schema_version: String,
    controller_observation_complete: bool,
    observed_after_record_id: String,
    observed_after_raw_sha256: String,
    client_node: String,
    storage_node: String,
    client_pod_uid: String,
    storage_pod_uid: String,
    namespace: String,
    namespace_uid: String,
    persistent_volume_claim: String,
    rejected_prior_resources: Vec<String>,
    pvc_uid: String,
    pv_name: String,
    pv_uid: String,
    storage_class: String,
    access_mode: String,
    requested_capacity_bytes: u64,
    client_pod_restart_count: u64,
    storage_pod_restart_count: u64,
    pvc_mounted_by_pod_uids: Vec<String>,
    storage_unchanged_during_capture: bool,
    no_restart: bool,
    no_migration: bool,
    no_remount: bool,
    only_storage_pod_mounted_pvc: bool,
    client_had_no_volume_mount: bool,
    cleanup_request_recorded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentFinalObservation {
    schema_version: String,
    controller_observation_complete: bool,
    observed_after_record_id: String,
    observed_after_raw_sha256: String,
    identities: BTreeMap<String, String>,
    remained_fixed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRoundsTemplate {
    schema_version: String,
    capture_rounds: Vec<CaptureRoundRegistration>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRoundRegistration {
    round_id: String,
    phase: String,
    ledger_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceFinalEvidence {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    observed_monotonic_ns: u64,
    client_node: String,
    storage_node: String,
    client_pod_uid: String,
    storage_pod_uid: String,
    namespace: String,
    namespace_uid: String,
    persistent_volume_claim: String,
    rejected_prior_resources: Vec<String>,
    pvc_uid: String,
    pv_name: String,
    pv_uid: String,
    storage_class: String,
    access_mode: String,
    requested_capacity_bytes: u64,
    client_pod_restart_count: u64,
    storage_pod_restart_count: u64,
    pvc_mounted_by_pod_uids: Vec<String>,
    storage_unchanged_during_capture: bool,
    no_restart: bool,
    no_migration: bool,
    no_remount: bool,
    only_storage_pod_mounted_pvc: bool,
    client_had_no_volume_mount: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentFinalEvidence {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    observed_monotonic_ns: u64,
    identities: BTreeMap<String, String>,
    remained_fixed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRoundEvidence {
    round_id: String,
    phase: String,
    ledger_path: String,
    start_utc: String,
    end_utc: String,
    start_monotonic_seconds: f64,
    end_monotonic_seconds: f64,
    coding_charge_seconds: f64,
    exempt_experiment_runtime_seconds: f64,
    coding_charge_within_3600_seconds: bool,
    background_handoff: bool,
    result_access_deferred: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureFrozenConfig {
    file: String,
    sha256: String,
    published_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRecord {
    global_order: u32,
    record_id: String,
    raw_file: String,
    complete: bool,
    admitted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureResourceIsolation {
    namespace: String,
    persistent_volume_claim: String,
    rejected_prior_resources: Vec<String>,
    storage_unchanged_during_capture: bool,
    no_restart: bool,
    no_migration: bool,
    no_remount: bool,
    cleanup_request_recorded: bool,
    final_evidence_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureEnvironment {
    remained_fixed: bool,
    final_evidence_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureOpeningGate {
    resolved_before_first_warmup: bool,
    observed_monotonic_ns: u64,
    counter_interface: String,
    counter_ifindex: u32,
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    host_route_output_interface: String,
    host_master_interface: String,
    host_master_link_speed_bps: u64,
    final_evidence_file: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureAdmissionEvidence {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    created_at_utc: String,
    frozen_config: CaptureFrozenConfig,
    run_sheet_row_count: usize,
    record_ids: Vec<String>,
    records: Vec<CaptureRecord>,
    capture_rounds: Vec<CaptureRoundEvidence>,
    resource_isolation: CaptureResourceIsolation,
    environment: CaptureEnvironment,
    opening_gate: CaptureOpeningGate,
    admission_checks: BTreeMap<String, bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenConfigTemplate {
    schema_version: String,
    frozen_before_first_warmup: bool,
    placement: FrozenPlacement,
    network: FrozenNetwork,
    operation: FrozenOperation,
    round_policy: FrozenRoundPolicy,
    resource_isolation: FrozenResourceIsolation,
    environment: FrozenEnvironment,
    opening_gate: FrozenOpeningGate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefreezeOracle {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    record_id: String,
    phase: String,
    started_monotonic_ns: u64,
    completed_monotonic_ns: u64,
    client_node: String,
    client_pod_name: String,
    client_pod_uid: String,
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    counter_interface: String,
    counter_ifindex: u32,
    datafusion_partitions: usize,
    iceberg_scan_task_granularity: String,
    result_return_depth: u32,
    result_return_scalar_only: bool,
    trace_collected_out_of_bound: bool,
    af_packet_capture_ready: bool,
    #[serde(default)]
    flow_guard: Option<FlowGuard>,
    whole_data_file_plan_verified: bool,
    direct_client_peer_verified: bool,
    direct_server_peer_verified: bool,
    scalar_equality_verified: bool,
    expected_canonical_scaled_integer: String,
    plan: FrozenPlan,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PrimitiveCounter {
    #[serde(default)]
    sequence: Option<u64>,
    rx_bytes: u64,
    tx_bytes: u64,
    monotonic_ns: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct PrimitiveBoundary {
    start: PrimitiveCounter,
    end: PrimitiveCounter,
    elapsed_ns: u64,
    #[serde(default)]
    rx_delta_bytes: Option<u64>,
    #[serde(default)]
    tx_delta_bytes: Option<u64>,
    traffic_bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct PrimitiveScalar {
    signed_scale_4_i64: i64,
    scale: i8,
}

impl PrimitiveScalar {
    fn canonical_string(&self) -> Result<String> {
        if self.scale != 4 {
            bail!("client scalar scale is not four");
        }
        Ok(self.signed_scale_4_i64.to_string())
    }
}

#[derive(Clone, Debug, Deserialize)]
struct PrimitivePlan {
    verified: bool,
    snapshot_id: String,
    schema_id: i32,
    partition_spec_id: i32,
    planned_files: Vec<String>,
    projected_columns: Vec<String>,
    query_parameters: ::serde_json::Value,
    expected_storage_input_sequence: Vec<RangeEntry>,
}

#[derive(Clone, Debug, Deserialize)]
struct ClientObservation {
    #[serde(default)]
    schema_version: Option<String>,
    record_id: String,
    experiment: String,
    cycle: u32,
    position: u32,
    path: String,
    #[serde(alias = "depth")]
    max_in_flight_depth: Option<u32>,
    #[serde(default)]
    process_instance_id: Option<String>,
    #[serde(default)]
    planning_started_monotonic_ns: Option<u64>,
    #[serde(default)]
    plan_verification_completed_monotonic_ns: Option<u64>,
    #[serde(default)]
    action_started_monotonic_ns: Option<u64>,
    #[serde(default)]
    plan: Option<PrimitivePlan>,
    #[serde(default)]
    planned_files: Vec<String>,
    endpoint: String,
    interface: String,
    #[serde(default)]
    counter_ifindex: Option<u32>,
    partitions: u32,
    iceberg_scan_task_granularity: String,
    boundary: PrimitiveBoundary,
    samples: Vec<PrimitiveCounter>,
    canonical_scalar: PrimitiveScalar,
    #[serde(default)]
    client_socket_peer_ip: Option<String>,
    #[serde(default)]
    server_observed_peer_ip: Option<String>,
    #[serde(default)]
    client_socket_peer_observation_scope: Option<String>,
    #[serde(default)]
    server_observed_peer_observation_scope: Option<String>,
    #[serde(default)]
    submission_sequence: Vec<RangeEntry>,
    #[serde(default)]
    completion_order: Vec<u64>,
    #[serde(default)]
    flow_guard: Option<FlowGuard>,
    #[serde(default)]
    result_return_scalar_only: Option<bool>,
    #[serde(default)]
    trace_collected_after_boundary: Option<bool>,
    #[serde(default)]
    trace_collection_started_monotonic_ns: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedFlow {
    transport: String,
    peer_ip: String,
    peer_port: u16,
    packet_count: u64,
    first_realtime_ns: u64,
    last_realtime_ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockBracket {
    monotonic_before_ns: u64,
    realtime_before_ns: u64,
    boundary_monotonic_ns: u64,
    realtime_after_ns: u64,
    monotonic_after_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketCountBreakdown {
    kind: String,
    count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketClassification {
    allowed_ipv4_tcp_transport_packets: u64,
    non_application_control_packets: u64,
    rejected_packets: u64,
    non_application_control_by_type: Vec<PacketCountBreakdown>,
    rejected_by_reason: Vec<PacketCountBreakdown>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowedPeer {
    role: String,
    peer_ip: String,
    peer_port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowGuard {
    schema_version: String,
    record_id: String,
    phase: String,
    interface: String,
    ifindex: u32,
    start_monotonic_ns: u64,
    end_monotonic_ns: u64,
    timestamp_clock: String,
    start_clock_bracket: ClockBracket,
    end_clock_bracket: ClockBracket,
    allowed_peers: Vec<AllowedPeer>,
    observed_flows: Vec<ObservedFlow>,
    packet_classification: PacketClassification,
    capture_source: String,
    capture_complete: bool,
    capture_drops: u64,
    captured_packets: u64,
    processed_packets: u64,
    packet_statistics_snapshots: u64,
    in_window_packets: u64,
    pre_window_packets: u64,
    post_window_packets: u64,
    ambiguous_window_packets: u64,
    timestamp_error_packets: u64,
    timestamp_missing_packets: u64,
    timestamp_duplicate_packets: u64,
    timestamp_malformed_packets: u64,
    control_truncated_packets: u64,
    clock_alignment_valid: bool,
    no_unrelated_flow: bool,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EvidencePlan {
    verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_completed_monotonic_ns: Option<u64>,
    snapshot_id: String,
    schema_id: i32,
    partition_spec_id: i32,
    planned_files: Vec<String>,
    projected_columns: Vec<String>,
    query_parameters: ::serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_storage_input_sequence: Option<Vec<RangeEntry>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WarmupEvidence {
    schema_version: String,
    warmup_id: String,
    record_id: String,
    path: String,
    process_instance_id: String,
    started_monotonic_ns: u64,
    plan: EvidencePlan,
    operation: RecordOperation,
    client_node: String,
    storage_node: String,
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    counter_interface: String,
    counter_ifindex: u32,
    engine: FrozenEngine,
    measurement_start_monotonic_ns: u64,
    planning_started_monotonic_ns: u64,
    plan_verification_completed_monotonic_ns: u64,
    action_started_monotonic_ns: u64,
    measurement_end_monotonic_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_return_scalar_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collected_after_boundary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collection_started_monotonic_ns: Option<u64>,
    canonical_scaled_integer: String,
    exit_code: i32,
    completed_monotonic_ns: u64,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sample {
    sequence: u64,
    monotonic_ns: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Measurement {
    clock: String,
    sample_target_period_ns: u64,
    max_sample_gap_ns: u64,
    start_before_planning: bool,
    plan_verified_before_action: bool,
    end_at_scalar_arrival: bool,
    start: Sample,
    end: Sample,
    samples: Vec<Sample>,
    elapsed_ns: u64,
    rx_delta_bytes: u64,
    tx_delta_bytes: u64,
    traffic_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordRound {
    round_id: String,
    ledger_path: String,
    evidence_file: String,
    ledger_opened_before_actions: bool,
    round_start_monotonic_seconds: f64,
    stop_new_work_monotonic_seconds: f64,
    hard_stop_monotonic_seconds: f64,
    experiment_invocation_started_monotonic_ns: u64,
    experiment_process_launched_monotonic_ns: u64,
    record_completed_monotonic_ns: u64,
    experiment_runtime_seconds: f64,
    experiment_runtime_exempt_from_coding_charge: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordPlacement {
    client_node: String,
    storage_node: String,
    client_pod_name: String,
    client_pod_uid: String,
    storage_pod_name: String,
    storage_pod_uid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordNetwork {
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
    active_endpoint: String,
    client_socket_peer_ip: String,
    server_observed_peer_ip: String,
    service_used: bool,
    snat_observed: bool,
    dnat_observed: bool,
    counter_namespace: String,
    counter_interface: String,
    counter_ifindex: u32,
    host_route_output_interface: String,
    host_master_interface: String,
    host_master_link_speed_bps: u64,
    route_mapping_evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordWarmup {
    warmup_id: String,
    evidence_file: String,
    complete: bool,
    admitted: bool,
    path: String,
    process_instance_id: String,
    started_monotonic_ns: u64,
    completed_monotonic_ns: u64,
    timed_process_started_monotonic_ns: u64,
    same_endpoints: bool,
    no_intervening_workload: bool,
    scalar_equal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordOperation {
    logical_operation_id: String,
    query_parameters: ::serde_json::Value,
    projection: Vec<String>,
    predicate: ::serde_json::Value,
    aggregate: String,
    result_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    submission_sequence: Vec<RangeEntry>,
    max_in_flight_depth: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Observation {
    process_instance_id: String,
    planning_started_monotonic_ns: u64,
    plan_verification_completed_monotonic_ns: u64,
    action_started_monotonic_ns: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    completion_order: Vec<u64>,
    client_socket_peer_observation_scope: String,
    server_observed_peer_observation_scope: String,
    no_unrelated_flow: bool,
    unrelated_flow_evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_return_scalar_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collected_after_boundary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collection_started_monotonic_ns: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordResult {
    canonical_scaled_integer: String,
    canonical_scalar: CanonicalScalarEvidence,
    scalar_arrival_monotonic_ns: u64,
    matches_expected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CanonicalScalarEvidence {
    signed_scale_4_i64: i64,
    scale: i8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RawRecord {
    schema_version: String,
    record_id: String,
    global_order: u32,
    experiment: String,
    cycle: u32,
    position: u32,
    path: String,
    record_state: String,
    complete: bool,
    completed_at_utc: String,
    admitted: bool,
    admission_failures: Vec<String>,
    round: RecordRound,
    placement: RecordPlacement,
    network: RecordNetwork,
    engine: FrozenEngine,
    warmup: RecordWarmup,
    plan: EvidencePlan,
    operation: RecordOperation,
    observation: Observation,
    measurement: Measurement,
    result: RecordResult,
    admission_checks: BTreeMap<String, bool>,
}

struct ProcessOutput {
    status: ExitStatus,
    process_instance_id: String,
    spawned_monotonic_ns: u64,
    completed_monotonic_ns: u64,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct RunnerLock {
    file: File,
}

impl Drop for RunnerLock {
    fn drop(&mut self) {
        let _ =
            unsafe { ::libc::flock(self.file.as_raw_fd(), ::libc::LOCK_UN) };
    }
}

fn acquire_runner_lock(evidence_dir: &Path) -> Result<RunnerLock> {
    let path = evidence_dir.join(".runner.lock");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(::libc::O_NOFOLLOW | ::libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| {
            format!("open evidence runner lock {}", path.display())
        })?;
    let result = unsafe {
        ::libc::flock(file.as_raw_fd(), ::libc::LOCK_EX | ::libc::LOCK_NB)
    };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .context("another evidence runner owns the active lock");
    }
    file.set_len(0)?;
    writeln!(
        file,
        "pid={} process_start_ticks={} monotonic_ns={}",
        ::std::process::id(),
        process_start_ticks(::std::process::id())?
            .context("current process has no proc start time")?,
        monotonic_ns()?
    )?;
    file.sync_all()?;
    File::open(path.parent().context("runner lock path has no parent")?)?
        .sync_all()?;
    Ok(RunnerLock { file })
}

fn process_start_ticks(pid: u32) -> Result<Option<u64>> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("read process identity {}", path.display())
            });
        }
    };
    let after_name = text
        .rsplit_once(") ")
        .context("process stat has no command terminator")?
        .1;
    let start = after_name
        .split_ascii_whitespace()
        .nth(19)
        .context("process stat omits start time")?
        .parse()
        .context("process stat start time is invalid")?;
    Ok(Some(start))
}

fn monotonic_ns() -> Result<u64> {
    let mut value = ::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let status =
        unsafe { ::libc::clock_gettime(::libc::CLOCK_MONOTONIC, &mut value) };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let seconds =
        u64::try_from(value.tv_sec).context("negative monotonic seconds")?;
    let nanoseconds = u64::try_from(value.tv_nsec)
        .context("negative monotonic nanoseconds")?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|base| base.checked_add(nanoseconds))
        .context("monotonic clock overflow")
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let file =
        File::open(path).with_context(|| format!("open {}", path.display()))?;
    ::serde_json::from_reader(file)
        .with_context(|| format!("parse {}", path.display()))
}

fn load_run_sheet(path: &Path) -> Result<Vec<RunRow>> {
    let mut reader = ::csv::ReaderBuilder::new()
        .has_headers(true)
        .from_path(path)
        .with_context(|| format!("open run sheet {}", path.display()))?;
    let rows = reader
        .deserialize()
        .collect::<::std::result::Result<Vec<RunRow>, _>>()
        .with_context(|| format!("parse run sheet {}", path.display()))?;
    validate_run_sheet(&rows)?;
    Ok(rows)
}

fn validate_run_sheet(rows: &[RunRow]) -> Result<()> {
    match rows.len() {
        30 => validate_run_sheet_r09(rows),
        12 => {
            if rows.first().and_then(|row| row.record_id.split('-').nth(1))
                == Some("r11")
            {
                validate_run_sheet_r11_tier(rows)
            } else {
                validate_run_sheet_r10(rows)
            }
        }
        15 => validate_run_sheet_r11_tier(rows),
        3 => validate_run_sheet_r11_native_sync(rows),
        count => bail!(
            "run sheet has {count} rows, expected exactly 3, 12, 15, or 30"
        ),
    }
}

/// The r11 native fabric-class cell: three D-sync-query records in cycles
/// seven through nine on the unshaped anchor path (tier token "native").
fn validate_run_sheet_r11_native_sync(rows: &[RunRow]) -> Result<()> {
    let mut record_ids = HashSet::new();
    let mut warmup_ids = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let order = u32::try_from(index + 1)?;
        let cycle = order + 6;
        if row.global_order != order
            || row.experiment != "practical"
            || row.cycle != cycle
            || row.position != 1
            || row.path != "D-sync-query"
            || row.max_in_flight_depth.is_some()
        {
            bail!(
                "r11 native sync sheet schedule mismatch at global_order {order}"
            );
        }
        if !record_ids.insert(&row.record_id)
            || !warmup_ids.insert(&row.warmup_id)
        {
            bail!("r11 native sync sheet contains a duplicate identity");
        }
        let suffix = format!("r11-native-c{cycle:02}-p1-D");
        if row.record_id != format!("R{order:03}-{suffix}")
            || row.warmup_id != format!("W{order:03}-{suffix}")
        {
            bail!(
                "r11 native sync sheet immutable identifier mismatch at order {order}"
            );
        }
    }
    Ok(())
}

/// One r11 shaped-tier schedule: the six r10-style alternating paired cycles
/// (twelve rows) followed by three D-sync-query records in cycles seven
/// through nine. The tier token is fixed across the sheet and embedded in
/// every immutable identifier.
fn validate_run_sheet_r11_tier(rows: &[RunRow]) -> Result<()> {
    let tier = rows
        .first()
        .and_then(|row| row.record_id.split('-').nth(2))
        .context("r11 run sheet is missing a tier token")?
        .to_owned();
    if !matches!(tier.as_str(), "1g" | "250m" | "100m" | "fabric" | "loaded") {
        bail!("r11 run sheet has unknown tier token {tier}");
    }
    // The loaded-fabric contention cell is paired-only: the synchronization
    // arm's crossover question is answered on the idle fabric, so the loaded
    // sheet carries exactly the six saturated paired cycles.
    let expected_rows = if tier == "loaded" { 12 } else { 15 };
    if rows.len() != expected_rows {
        bail!("r11 {tier} run sheet must carry {expected_rows} rows");
    }
    let paired_paths = [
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
    let mut record_ids = HashSet::new();
    let mut warmup_ids = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let order = u32::try_from(index + 1)?;
        let (cycle, position, path) = if index < 12 {
            (
                u32::try_from(index / 2 + 1)?,
                u32::try_from(index % 2 + 1)?,
                paired_paths[index],
            )
        } else {
            (u32::try_from(index - 5)?, 1, "D-sync-query")
        };
        if row.global_order != order
            || row.experiment != "practical"
            || row.cycle != cycle
            || row.position != position
            || row.path != path
        {
            bail!("r11 run sheet schedule mismatch at global_order {order}");
        }
        if !record_ids.insert(&row.record_id)
            || !warmup_ids.insert(&row.warmup_id)
        {
            bail!("r11 run sheet contains a duplicate identity");
        }
        let expected_depth = if path == "C-wasm-edma" { Some(8) } else { None };
        if row.max_in_flight_depth != expected_depth {
            bail!("r11 run sheet depth mismatch at global_order {order}");
        }
        let path_code = match path {
            "C-wasm-edma" => "C",
            "D-sync-query" => "D",
            _ => "A",
        };
        let suffix = format!("r11-{tier}-c{cycle:02}-p{position}-{path_code}");
        if row.record_id != format!("R{order:03}-{suffix}")
            || row.warmup_id != format!("W{order:03}-{suffix}")
        {
            bail!(
                "r11 run sheet immutable identifier mismatch at order {order}"
            );
        }
    }
    Ok(())
}

fn validate_run_sheet_r10(rows: &[RunRow]) -> Result<()> {
    let paths = [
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
    let mut record_ids = HashSet::new();
    let mut warmup_ids = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let order = u32::try_from(index + 1)?;
        let cycle = u32::try_from(index / 2 + 1)?;
        let position = u32::try_from(index % 2 + 1)?;
        let path = paths[index];
        if row.global_order != order
            || row.experiment != "practical"
            || row.cycle != cycle
            || row.position != position
            || row.path != path
        {
            bail!("r10 run sheet schedule mismatch at global_order {order}");
        }
        if !record_ids.insert(&row.record_id)
            || !warmup_ids.insert(&row.warmup_id)
        {
            bail!("r10 run sheet contains a duplicate identity");
        }
        let expected_depth = if path == "C-wasm-edma" { Some(8) } else { None };
        if row.max_in_flight_depth != expected_depth {
            bail!("r10 run sheet depth mismatch at global_order {order}");
        }
        let path_code = if path == "C-wasm-edma" { "C" } else { "A" };
        let suffix = format!("network-c{cycle:02}-p{position}-{path_code}");
        if row.record_id != format!("R{order:03}-{suffix}")
            || row.warmup_id != format!("W{order:03}-{suffix}")
        {
            bail!(
                "r10 run sheet immutable identifier mismatch at order {order}"
            );
        }
    }
    Ok(())
}

fn validate_run_sheet_r09(rows: &[RunRow]) -> Result<()> {
    if rows.len() != 30 {
        bail!("run sheet has {} rows, expected exactly 30", rows.len());
    }
    let core_paths = [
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
    let practical_paths = [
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
    let mut record_ids = HashSet::new();
    let mut warmup_ids = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let order = u32::try_from(index + 1)?;
        if row.global_order != order {
            bail!("run sheet global_order is not contiguous at row {order}");
        }
        if !record_ids.insert(&row.record_id) {
            bail!("duplicate record_id {}", row.record_id);
        }
        if !warmup_ids.insert(&row.warmup_id) {
            bail!("duplicate warmup_id {}", row.warmup_id);
        }
        let (experiment, cycle, position, path) = if index < 12 {
            (
                "core",
                u32::try_from(index / 2 + 1)?,
                u32::try_from(index % 2 + 1)?,
                core_paths[index],
            )
        } else {
            let practical_index = index - 12;
            (
                "practical",
                u32::try_from(practical_index / 3 + 1)?,
                u32::try_from(practical_index % 3 + 1)?,
                practical_paths[practical_index],
            )
        };
        if row.experiment != experiment
            || row.cycle != cycle
            || row.position != position
            || row.path != path
        {
            bail!("run sheet schedule mismatch at global_order {order}");
        }
        let expected_depth = match path {
            "A-compute-pulls-data" => None,
            "B-wasm-serial" => Some(1),
            "C-wasm-batch" => Some(8),
            _ => unreachable!(),
        };
        if row.max_in_flight_depth != expected_depth {
            bail!("run sheet depth mismatch at global_order {order}");
        }
        let path_code = match path {
            "A-compute-pulls-data" => "A",
            "B-wasm-serial" => "B",
            "C-wasm-batch" => "C",
            _ => unreachable!(),
        };
        let suffix =
            format!("{experiment}-c{cycle:02}-p{position}-{path_code}");
        if row.record_id != format!("R{order:03}-{suffix}")
            || row.warmup_id != format!("W{order:03}-{suffix}")
        {
            bail!("run sheet immutable identifier mismatch at order {order}");
        }
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CampaignProfile {
    LegacyR09,
    NetworkR10,
}

fn resource_campaign(
    isolation: &FrozenResourceIsolation,
) -> Result<CampaignProfile> {
    let profile = match (
        isolation.namespace.as_str(),
        isolation.persistent_volume_claim.as_str(),
        isolation
            .rejected_prior_resources
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
    ) {
        (
            "lakehouse-q6-20260724-r09",
            "iceberg-q6-sf100-r09",
            [
                "iceberg-q6-sf100-r03",
                "iceberg-q6-sf100-r05",
                "iceberg-q6-sf100-r08",
            ],
        ) => CampaignProfile::LegacyR09,
        (
            "lakehouse-q6-20260725-r10",
            "iceberg-q6-sf100-r10",
            [
                "iceberg-q6-sf100-r03",
                "iceberg-q6-sf100-r05",
                "iceberg-q6-sf100-r08",
                "iceberg-q6-sf100-r09",
            ],
        ) => CampaignProfile::NetworkR10,
        _ => {
            bail!(
                "resource namespace, PVC, or rejected-prior set differs from a registered campaign"
            )
        }
    };
    Ok(profile)
}

fn validate_config_for_run_sheet(
    config: &FrozenConfig,
    rows: &[RunRow],
) -> Result<()> {
    let profile = resource_campaign(&config.resource_isolation)?;
    match (profile, rows.len()) {
        (CampaignProfile::LegacyR09, 30)
        | (CampaignProfile::NetworkR10, 3)
        | (CampaignProfile::NetworkR10, 12)
        | (CampaignProfile::NetworkR10, 15) => Ok(()),
        _ => bail!("frozen resource campaign and run sheet do not match"),
    }
}

fn validate_config(config: &FrozenConfig, site: &Site) -> Result<()> {
    if config.schema_version != "lakehouse.evidence-config.v1" {
        bail!("unsupported frozen config schema");
    }
    if !config.complete
        || !config.admitted
        || !config.admission_failures.is_empty()
        || config.published_monotonic_ns == 0
        || !config.published_at_utc.ends_with('Z')
        || ::chrono::DateTime::parse_from_rfc3339(&config.published_at_utc)
            .is_err()
    {
        bail!("frozen config publication/admission metadata is invalid");
    }
    if !config.frozen_before_first_warmup
        || !config.environment.frozen_before_first_warmup
    {
        bail!("config/environment was not frozen before the first warm-up");
    }
    config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("expected scalar is not a signed scale-4 i64")?;
    if config.placement.client_node != site.client_node()
        || config.placement.storage_node != site.storage_node()
    {
        bail!("frozen config contains the wrong fixed hosts");
    }
    for (name, value) in [
        ("client pod name", config.placement.client_pod_name.as_str()),
        ("client pod UID", config.placement.client_pod_uid.as_str()),
        (
            "storage pod name",
            config.placement.storage_pod_name.as_str(),
        ),
        ("storage pod UID", config.placement.storage_pod_uid.as_str()),
        (
            "route evidence path",
            config.network.route_mapping_evidence.as_str(),
        ),
    ] {
        reject_placeholder(name, value)?;
    }
    let client_ip: IpAddr = config
        .network
        .client_pod_ip
        .parse()
        .context("client PodIP is not a literal IP")?;
    let storage_ip: IpAddr = config
        .network
        .storage_pod_ip
        .parse()
        .context("storage PodIP is not a literal IP")?;
    if client_ip == storage_ip {
        bail!("client and storage PodIPs are equal");
    }
    validate_direct_endpoint(&config.network.s3_endpoint, storage_ip)?;
    validate_direct_endpoint(
        &config.network.result_return_endpoint,
        storage_ip,
    )?;
    if config.network.counter_interface != "eth0"
        || config.network.counter_ifindex == 0
    {
        bail!("frozen client-pod counter identity is invalid");
    }
    if config.network.service_used
        || config.network.snat_observed
        || config.network.dnat_observed
    {
        bail!("frozen network reports a forbidden network intermediary");
    }
    reject_placeholder(
        "host route output interface",
        &config.network.host_route_output_interface,
    )?;
    reject_placeholder(
        "host master interface",
        &config.network.host_master_interface,
    )?;
    if config.network.host_master_link_speed_bps != MASTER_LINK_SPEED_BPS {
        bail!("frozen host master link is not exactly 100 Gbit/s");
    }
    if config.engine.datafusion_partitions != 16
        || config.engine.iceberg_scan_task_granularity != "whole-data-file"
    {
        bail!("frozen engine controls are not exact");
    }
    if config.round_policy.max_total_seconds != 3600.0
        || config.round_policy.stop_new_work_margin_seconds != 120.0
    {
        bail!("frozen round policy is not the registered one-hour policy");
    }
    let isolation = &config.resource_isolation;
    if isolation.storage_class != "ceph-filesystem"
        || isolation.access_mode != "ReadWriteMany"
        || isolation.requested_capacity_bytes != 274_877_906_944
        || !isolation.namespace_created_new
        || !isolation.pvc_created_new
        || !isolation.secret_created_new
        || !isolation.only_storage_pod_mounts_pvc
        || !isolation.client_has_no_volume_mount
        || !isolation.rejected_prior_resources_not_reused
    {
        bail!(
            "resource-isolation oracle is absent or differs from registration"
        );
    }
    resource_campaign(isolation)?;
    reject_placeholder(
        "resource-isolation namespace UID",
        &isolation.namespace_uid,
    )?;
    reject_placeholder("resource-isolation PVC UID", &isolation.pvc_uid)?;
    reject_placeholder("resource-isolation PV name", &isolation.pv_name)?;
    reject_placeholder("resource-isolation PV UID", &isolation.pv_uid)?;
    reject_placeholder(
        "resource-isolation evidence",
        &isolation.evidence_file,
    )?;
    reject_placeholder(
        "frozen-environment evidence",
        &config.environment.evidence_file,
    )?;
    if !config.opening_gate.resolved_before_first_warmup
        || config.opening_gate.observed_monotonic_ns == 0
        || config.opening_gate.observed_monotonic_ns
            > config.published_monotonic_ns
    {
        bail!("opening gate was not resolved before frozen publication");
    }
    reject_placeholder(
        "opening-gate evidence",
        &config.opening_gate.evidence_file,
    )?;
    reject_placeholder(
        "prefreeze-oracle evidence",
        &config.prefreeze_oracle.evidence_file,
    )?;
    reject_placeholder(
        "prefreeze-oracle record id",
        &config.prefreeze_oracle.record_id,
    )?;
    if !is_lower_hex_sha256(&config.prefreeze_oracle.sha256)
        || config.prefreeze_oracle.started_monotonic_ns == 0
        || config.prefreeze_oracle.started_monotonic_ns
            >= config.prefreeze_oracle.completed_monotonic_ns
        || config.prefreeze_oracle.completed_monotonic_ns
            > config.published_monotonic_ns
    {
        bail!("prefreeze-oracle frozen identity is invalid");
    }
    let expected_environment: BTreeMap<_, _> = site
        .identities()
        .pairs()
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    if expected_environment.iter().any(|(key, value)| {
        config.environment.identities.get(key) != Some(value)
    }) || config.environment.identities.len()
        != PUBLISHED_ENVIRONMENT_IDENTITY_COUNT
    {
        bail!("frozen environment identity map is not exact");
    }
    let client_image = config
        .environment
        .identities
        .get(CAPTURE_CLIENT_IMAGE_KEY)
        .context("frozen environment omits exact client image reference")?;
    let client_image_id = config
        .environment
        .identities
        .get(CAPTURE_CLIENT_IMAGE_ID_KEY)
        .context("frozen environment omits exact client image ID")?;
    reject_placeholder("exact client image reference", client_image)?;
    reject_placeholder("exact client image ID", client_image_id)?;
    let digest = client_image_id
        .rsplit_once("sha256:")
        .map(|(_, digest)| digest)
        .context("exact client image ID has no SHA-256 identity")?;
    if digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("exact client image ID has an invalid SHA-256 identity");
    }
    validate_frozen_plan(&config.plan)?;
    validate_frozen_operation(&config.operation)?;
    Ok(())
}

fn reject_placeholder(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.contains('<')
        || value.contains('>')
        || value.to_ascii_lowercase().contains("pending")
        || value.to_ascii_lowercase().contains("placeholder")
    {
        bail!("{name} is empty or a placeholder");
    }
    Ok(())
}

fn validate_frozen_evidence_files(
    config: &FrozenConfig,
    evidence_dir: &Path,
    site: &Site,
) -> Result<()> {
    let canonical_root = fs::canonicalize(evidence_dir).context(
        "canonicalize evidence root before frozen-evidence validation",
    )?;
    for (name, relative) in [
        ("route", config.network.route_mapping_evidence.as_str()),
        (
            "resource-isolation",
            config.resource_isolation.evidence_file.as_str(),
        ),
        ("environment", config.environment.evidence_file.as_str()),
    ] {
        let path = Path::new(relative);
        if path.is_absolute()
            || path.components().any(|component| {
                !matches!(component, ::std::path::Component::Normal(_))
            })
        {
            bail!(
                "{name} evidence path is not a safe evidence-root-relative path"
            );
        }
        let joined = evidence_dir.join(path);
        let canonical_file = fs::canonicalize(&joined).with_context(|| {
            format!("{name} evidence file is absent under evidence root")
        })?;
        if !canonical_file.starts_with(&canonical_root) {
            bail!("{name} evidence resolves outside evidence root");
        }
        let metadata = fs::metadata(&canonical_file).with_context(|| {
            format!("{name} evidence file is absent under evidence root")
        })?;
        if !metadata.is_file() || metadata.len() == 0 {
            bail!("{name} evidence file is empty or not a regular file");
        }
        let text = fs::read_to_string(&canonical_file)
            .with_context(|| format!("{name} evidence is not UTF-8 text"))?;
        let required: Vec<&str> = if name == "route" {
            vec![
                config.network.client_pod_ip.as_str(),
                config.network.storage_pod_ip.as_str(),
                config.network.s3_endpoint.as_str(),
                config.network.result_return_endpoint.as_str(),
                config.network.counter_interface.as_str(),
                config.network.host_route_output_interface.as_str(),
                config.network.host_master_interface.as_str(),
                "100000000000",
            ]
        } else if name == "resource-isolation" {
            let isolation = &config.resource_isolation;
            let mut required = vec![
                isolation.namespace.as_str(),
                isolation.persistent_volume_claim.as_str(),
                isolation.storage_class.as_str(),
                site.storage_node(),
                isolation.namespace_uid.as_str(),
                isolation.pvc_uid.as_str(),
                isolation.pv_name.as_str(),
                isolation.pv_uid.as_str(),
            ];
            required.extend(
                isolation
                    .rejected_prior_resources
                    .iter()
                    .map(String::as_str),
            );
            required
        } else {
            config
                .environment
                .identities
                .values()
                .map(String::as_str)
                .collect()
        };
        if required.iter().any(|value| !text.contains(value)) {
            bail!("{name} evidence omits a frozen identity");
        }
    }
    validate_opening_gate_evidence(config, evidence_dir)?;
    validate_prefreeze_oracle_evidence(config, evidence_dir)?;
    Ok(())
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn direct_confined_evidence_file(
    evidence_dir: &Path,
    relative: &str,
    name: &str,
) -> Result<PathBuf> {
    let relative_path = Path::new(relative);
    if relative_path.is_absolute()
        || relative_path.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        bail!("{name} path is not a safe evidence-root-relative path");
    }
    let root = fs::canonicalize(evidence_dir)
        .with_context(|| format!("canonicalize {name} evidence root"))?;
    let joined = evidence_dir.join(relative_path);
    let metadata = fs::symlink_metadata(&joined)
        .with_context(|| format!("{name} is absent under evidence root"))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
    {
        bail!("{name} is empty, a symlink, or not a regular file");
    }
    let canonical = fs::canonicalize(&joined)
        .with_context(|| format!("canonicalize {name}"))?;
    if !canonical.starts_with(&root) {
        bail!("{name} resolves outside evidence root");
    }
    Ok(canonical)
}

fn validate_prefreeze_oracle_evidence(
    config: &FrozenConfig,
    evidence_dir: &Path,
) -> Result<()> {
    let path = direct_confined_evidence_file(
        evidence_dir,
        &config.prefreeze_oracle.evidence_file,
        "prefreeze-oracle evidence",
    )?;
    let bytes = fs::read(&path).context("read prefreeze-oracle evidence")?;
    if sha256_hex(&bytes) != config.prefreeze_oracle.sha256 {
        bail!("prefreeze-oracle digest differs from frozen identity");
    }
    let oracle: PrefreezeOracle = ::serde_json::from_slice(&bytes)
        .context("parse prefreeze-oracle evidence")?;
    validate_bound_prefreeze_oracle(&oracle, config)
}

fn validate_bound_prefreeze_oracle(
    oracle: &PrefreezeOracle,
    config: &FrozenConfig,
) -> Result<()> {
    if oracle.schema_version != "lakehouse.prefreeze-oracle.v1"
        || !oracle.complete
        || !oracle.admitted
        || !oracle.admission_failures.is_empty()
        || oracle.record_id != config.prefreeze_oracle.record_id
        || oracle.phase != "oracle"
        || oracle.started_monotonic_ns
            != config.prefreeze_oracle.started_monotonic_ns
        || oracle.completed_monotonic_ns
            != config.prefreeze_oracle.completed_monotonic_ns
        || oracle.started_monotonic_ns == 0
        || oracle.started_monotonic_ns >= oracle.completed_monotonic_ns
        || oracle.completed_monotonic_ns > config.published_monotonic_ns
    {
        bail!("prefreeze oracle is incomplete or has a different identity");
    }
    if oracle.client_node != config.placement.client_node
        || oracle.client_pod_name != config.placement.client_pod_name
        || oracle.client_pod_uid != config.placement.client_pod_uid
        || oracle.client_pod_ip != config.network.client_pod_ip
        || oracle.storage_pod_ip != config.network.storage_pod_ip
        || oracle.s3_endpoint != config.network.s3_endpoint
        || oracle.result_return_endpoint
            != config.network.result_return_endpoint
        || oracle.counter_interface != config.network.counter_interface
        || oracle.counter_ifindex != config.network.counter_ifindex
        || !oracle.direct_client_peer_verified
        || !oracle.direct_server_peer_verified
    {
        bail!("prefreeze oracle differs from the frozen direct peer route");
    }
    if oracle.datafusion_partitions
        != usize::try_from(config.engine.datafusion_partitions)?
        || oracle.iceberg_scan_task_granularity
            != config.engine.iceberg_scan_task_granularity
        || oracle.result_return_depth
            != match resource_campaign(&config.resource_isolation)? {
                CampaignProfile::LegacyR09 => 1,
                CampaignProfile::NetworkR10 => 8,
            }
        || !oracle.result_return_scalar_only
        || !oracle.trace_collected_out_of_bound
        || !oracle.af_packet_capture_ready
        || !oracle.whole_data_file_plan_verified
        || !oracle.scalar_equality_verified
    {
        bail!("prefreeze oracle engine or admission controls differ");
    }
    if oracle.plan != config.plan {
        bail!("frozen plan and storage-input sequence differ from oracle");
    }
    if oracle.expected_canonical_scaled_integer
        != config.expected_canonical_scaled_integer
        || oracle
            .expected_canonical_scaled_integer
            .parse::<i64>()
            .is_err()
    {
        bail!("frozen scalar differs from the admitted oracle");
    }
    {
        let flow = oracle
            .flow_guard
            .as_ref()
            .context("prefreeze oracle has no strict flow guard")?;
        validate_flow_guard(flow)?;
        let s3 = endpoint_socket_addr(&config.network.s3_endpoint)
            .context("frozen S3 endpoint is not a socket address")?;
        let result_return =
            endpoint_socket_addr(&config.network.result_return_endpoint)
                .context(
                    "frozen Result Return endpoint is not a socket address",
                )?;
        let expected = vec![
            AllowedPeer {
                role: "s3".to_owned(),
                peer_ip: s3.ip().to_string(),
                peer_port: s3.port(),
            },
            AllowedPeer {
                role: "result-return".to_owned(),
                peer_ip: result_return.ip().to_string(),
                peer_port: result_return.port(),
            },
        ];
        if !flow.admitted
            || !flow.admission_failures.is_empty()
            || flow.record_id != oracle.record_id
            || flow.phase != "oracle"
            || flow.interface != config.network.counter_interface
            || flow.ifindex != config.network.counter_ifindex
            || flow.start_monotonic_ns < oracle.started_monotonic_ns
            || flow.end_monotonic_ns > oracle.completed_monotonic_ns
            || flow.allowed_peers != expected
            || !observed_flows_are_exact(flow, &expected)
            || !packet_classification_is_valid(flow)
        {
            bail!("prefreeze oracle flow guard differs from frozen peers");
        }
    }
    Ok(())
}

fn validate_opening_gate_evidence(
    config: &FrozenConfig,
    evidence_dir: &Path,
) -> Result<()> {
    let relative = Path::new(&config.opening_gate.evidence_file);
    if relative.is_absolute()
        || relative.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        bail!("opening-gate evidence path is not evidence-root-relative");
    }
    let root = fs::canonicalize(evidence_dir)?;
    let path = evidence_dir.join(relative);
    let canonical = fs::canonicalize(&path)
        .context("opening-gate evidence is absent under evidence root")?;
    let metadata = fs::symlink_metadata(&path)?;
    if !canonical.starts_with(&root)
        || !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
    {
        bail!("opening-gate evidence is not a direct confined file");
    }
    let value: OpeningGateEvidence = read_json(&path)?;
    if value.schema_version != "lakehouse.opening-gate.v1"
        || !value.complete
        || !value.admitted
        || !value.admission_failures.is_empty()
        || !value.resolved_before_first_warmup
        || value.observed_monotonic_ns
            != config.opening_gate.observed_monotonic_ns
        || value.observed_monotonic_ns > config.published_monotonic_ns
        || value.client_pod_ip != config.network.client_pod_ip
        || value.storage_pod_ip != config.network.storage_pod_ip
        || value.s3_endpoint != config.network.s3_endpoint
        || value.result_return_endpoint != config.network.result_return_endpoint
        || value.counter_interface != config.network.counter_interface
        || value.counter_ifindex != config.network.counter_ifindex
        || value.host_route_output_interface
            != config.network.host_route_output_interface
        || value.host_master_interface != config.network.host_master_interface
        || value.host_master_link_speed_bps
            != config.network.host_master_link_speed_bps
        || value.service_used != config.network.service_used
        || value.snat_observed != config.network.snat_observed
        || value.dnat_observed != config.network.dnat_observed
    {
        bail!("opening-gate evidence differs from frozen network controls");
    }
    Ok(())
}

fn validate_frozen_config_path(
    config_path: &Path,
    evidence_dir: &Path,
) -> Result<()> {
    let actual = fs::canonicalize(config_path)
        .context("canonicalize frozen config path")?;
    let expected = fs::canonicalize(evidence_dir.join("FROZEN-CONFIG.json"))
        .context("canonicalize evidence-root/FROZEN-CONFIG.json")?;
    if actual != expected {
        bail!("frozen config is not exact evidence-root/FROZEN-CONFIG.json");
    }
    Ok(())
}

fn round_evidence_relative(round_id: &str) -> String {
    format!("rounds/{round_id}.json")
}

fn validate_invocation_round_registration(
    round_id: &str,
    ledger_path: &str,
) -> Result<()> {
    reject_placeholder("invocation round id", round_id)?;
    reject_placeholder("invocation ledger path", ledger_path)?;
    if round_id == "."
        || round_id == ".."
        || !round_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
        || Path::new(round_id).components().count() != 1
        || Path::new(ledger_path).is_absolute()
        || Path::new(ledger_path).components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
        || Path::new(ledger_path)
            .extension()
            .and_then(|value| value.to_str())
            != Some("md")
    {
        bail!("invocation round ID or ledger path is not a safe registration");
    }
    Ok(())
}

fn validate_invocation_round(
    value: &InvocationRoundEvidence,
    policy: &FrozenRoundPolicy,
) -> Result<()> {
    if value.schema_version != "lakehouse.invocation-round.v1"
        || !value.complete
        || !value.admitted
        || !value.admission_failures.is_empty()
        || !value.ledger_opened_before_actions
    {
        bail!("invocation round is incomplete or inadmissible");
    }
    validate_invocation_round_registration(
        &value.round_id,
        &value.ledger_path,
    )?;
    for time in [
        value.round_start_monotonic_seconds,
        value.stop_new_work_monotonic_seconds,
        value.hard_stop_monotonic_seconds,
    ] {
        if !time.is_finite() || time <= 0.0 {
            bail!("invocation round has an invalid monotonic boundary");
        }
    }
    let expected_hard =
        value.round_start_monotonic_seconds + policy.max_total_seconds;
    let expected_stop = expected_hard - policy.stop_new_work_margin_seconds;
    if (value.hard_stop_monotonic_seconds - expected_hard).abs() > 1e-6
        || (value.stop_new_work_monotonic_seconds - expected_stop).abs() > 1e-6
        || value.stop_new_work_monotonic_seconds
            >= value.hard_stop_monotonic_seconds
    {
        bail!("invocation round boundaries differ from frozen policy");
    }
    Ok(())
}

fn build_measurement_invocation_round(
    round_id: &str,
    ledger_path: &str,
    sampled_monotonic_ns: u64,
    policy: &FrozenRoundPolicy,
) -> Result<InvocationRoundEvidence> {
    validate_invocation_round_registration(round_id, ledger_path)?;
    if sampled_monotonic_ns == 0
        || policy.max_total_seconds != 3600.0
        || policy.stop_new_work_margin_seconds != 120.0
    {
        bail!("measurement invocation policy or clock sample is not exact");
    }
    let start = sampled_monotonic_ns as f64 / 1_000_000_000.0;
    let value = InvocationRoundEvidence {
        schema_version: "lakehouse.invocation-round.v1".to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        round_id: round_id.to_owned(),
        ledger_path: ledger_path.to_owned(),
        ledger_opened_before_actions: true,
        round_start_monotonic_seconds: start,
        stop_new_work_monotonic_seconds: start + 3480.0,
        hard_stop_monotonic_seconds: start + 3600.0,
    };
    validate_invocation_round(&value, policy)?;
    Ok(value)
}

fn validate_invocation_round_path(
    path: &Path,
    evidence_dir: &Path,
    value: &InvocationRoundEvidence,
) -> Result<()> {
    let actual = fs::canonicalize(path)
        .context("canonicalize invocation-round evidence")?;
    let expected = fs::canonicalize(
        evidence_dir.join(round_evidence_relative(&value.round_id)),
    )
    .context("canonicalize fixed invocation-round evidence")?;
    let metadata = fs::symlink_metadata(path)?;
    if actual != expected
        || !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
    {
        bail!("invocation round is not its exact direct evidence-root file");
    }
    Ok(())
}

fn validate_measurement_round_ledger(
    round_id: &str,
    ledger_path: &str,
    ledger_root: &Path,
    config: &FrozenConfig,
    site: &Site,
) -> Result<()> {
    validate_invocation_round_registration(round_id, ledger_path)?;
    let number = round_id
        .strip_prefix("round-")
        .filter(|number| {
            !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
        .context("measurement invocation round ID is not round-<integer>")?;
    let expected_ledger = format!("TIME-LEDGER-ROUND-{number}.md");
    if ledger_path != expected_ledger {
        bail!("measurement invocation ledger does not match its round ID");
    }
    let ledger = direct_confined_evidence_file(
        ledger_root,
        ledger_path,
        "measurement invocation ledger",
    )?;
    let text = fs::read_to_string(ledger)?;
    let status = ledger_text(&text, "- Status:")?;
    let expected_status = format!("Round {number} active");
    if status != expected_status
        && !status.starts_with(&format!("{expected_status};"))
    {
        bail!("measurement invocation ledger is not the active exact round");
    }
    for required in [
        site.kubeconfig.as_str(),
        site.kube_context.as_str(),
        config.placement.client_node.as_str(),
        config.placement.storage_node.as_str(),
    ] {
        if !text.contains(required) {
            bail!("measurement invocation ledger omits a registered identity");
        }
    }
    Ok(())
}

fn validate_round_publisher_layout(
    args: &PublishInvocationRoundArgs,
) -> Result<()> {
    let ledger_root = fs::canonicalize(&args.ledger_root)
        .context("canonicalize invocation ledger root")?;
    let evidence_metadata = fs::symlink_metadata(&args.evidence_dir)
        .context("inspect invocation evidence root")?;
    let evidence_dir = fs::canonicalize(&args.evidence_dir)
        .context("canonicalize invocation evidence root")?;
    let expected = ledger_root
        .join("evidence/final")
        .canonicalize()
        .context("canonicalize campaign evidence/final")?;
    if !evidence_metadata.file_type().is_dir()
        || evidence_metadata.file_type().is_symlink()
        || evidence_dir != expected
    {
        bail!(
            "invocation publisher evidence root is not campaign evidence/final"
        );
    }
    let rounds = args.evidence_dir.join("rounds");
    let metadata = fs::symlink_metadata(&rounds)
        .context("inspect immutable invocation-round directory")?;
    let canonical_rounds = fs::canonicalize(&rounds)?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || canonical_rounds != evidence_dir.join("rounds")
    {
        bail!(
            "invocation-round directory is not the direct immutable directory"
        );
    }
    Ok(())
}

fn publish_invocation_round_value(
    evidence_dir: &Path,
    value: &InvocationRoundEvidence,
    policy: &FrozenRoundPolicy,
) -> Result<PathBuf> {
    validate_invocation_round(value, policy)?;
    let path = evidence_dir.join(round_evidence_relative(&value.round_id));
    atomic_publish_new(&path, value)?;
    let published: InvocationRoundEvidence = read_json(&path)?;
    if published != *value {
        bail!("published invocation round failed exact read-back");
    }
    validate_invocation_round_path(&path, evidence_dir, &published)?;
    Ok(path)
}

fn publish_invocation_round(
    args: &PublishInvocationRoundArgs,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(&args.config, "frozen config")?;
    validate_frozen_config_path(&args.config, &args.evidence_dir)?;
    validate_round_publisher_layout(args)?;
    let config: FrozenConfig = read_json(&args.config)?;
    validate_config(&config, site)?;
    validate_analytical_client_execution_identity(
        &config,
        site.node_name.as_deref(),
        site.hostname.as_deref(),
        site.pod_uid.as_deref(),
        site,
    )?;
    validate_live_counter_interface(&config.network)?;
    validate_measurement_round_ledger(
        &args.round_id,
        &args.ledger_path,
        &args.ledger_root,
        &config,
        site,
    )?;
    let _runner_lock = acquire_runner_lock(&args.evidence_dir)?;
    let sampled_monotonic_ns = monotonic_ns()?;
    let value = build_measurement_invocation_round(
        &args.round_id,
        &args.ledger_path,
        sampled_monotonic_ns,
        &config.round_policy,
    )?;
    let path = publish_invocation_round_value(
        &args.evidence_dir,
        &value,
        &config.round_policy,
    )?;
    println!("published_invocation_round={}", path.display());
    Ok(())
}

fn direct_endpoint_socket(
    endpoint: &str,
    expected_ip: IpAddr,
) -> Result<SocketAddr> {
    reject_placeholder("endpoint", endpoint)?;
    let authority = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint);
    if authority.contains('/') {
        bail!("endpoint {endpoint:?} contains a non-authority path");
    }
    let socket: SocketAddr = authority.parse().with_context(|| {
        format!("endpoint {endpoint:?} is not literal IP:port")
    })?;
    if socket.ip() != expected_ip || socket.port() == 0 {
        bail!("endpoint {endpoint:?} does not directly address storage PodIP");
    }
    Ok(socket)
}

fn validate_direct_endpoint(endpoint: &str, expected_ip: IpAddr) -> Result<()> {
    direct_endpoint_socket(endpoint, expected_ip).map(|_| ())
}

fn validate_frozen_plan(plan: &FrozenPlan) -> Result<()> {
    reject_placeholder("snapshot id", &plan.snapshot_id)?;
    if plan.planned_files.is_empty()
        || plan.projected_columns.is_empty()
        || plan.expected_storage_input_sequence.is_empty()
    {
        bail!("frozen plan contains an empty required sequence");
    }
    let parameters = ::serde_json::json!({
        "shipdate_lower_inclusive": "1994-01-01",
        "shipdate_upper_exclusive": "1995-01-01",
        "discount_lower_inclusive": "0.05",
        "discount_upper_inclusive": "0.07",
        "quantity_upper_exclusive": "24"
    });
    if plan.projected_columns
        != ["l_shipdate", "l_discount", "l_quantity", "l_extendedprice"]
        || plan.query_parameters != parameters
    {
        bail!("frozen plan is not the registered projection/parameter set");
    }
    if !plan.planned_files.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("frozen planned files are not strictly ordered and unique");
    }
    let file_set: BTreeSet<_> = plan.planned_files.iter().collect();
    for (index, range) in
        plan.expected_storage_input_sequence.iter().enumerate()
    {
        if range.ordinal != u64::try_from(index)? {
            bail!("frozen range ordinals are not contiguous");
        }
        if range.length_bytes == 0 || !file_set.contains(&range.file) {
            bail!("frozen range is empty or names an unplanned file");
        }
        range
            .offset_bytes
            .checked_add(range.length_bytes)
            .context("frozen range overflows")?;
    }
    Ok(())
}

fn validate_frozen_operation(operation: &FrozenOperation) -> Result<()> {
    let parameters = ::serde_json::json!({
        "shipdate_lower_inclusive": "1994-01-01",
        "shipdate_upper_exclusive": "1995-01-01",
        "discount_lower_inclusive": "0.05",
        "discount_upper_inclusive": "0.07",
        "quantity_upper_exclusive": "24"
    });
    if operation.logical_operation_id != "tpch-q6-derived"
        || operation.query_parameters != parameters
        || operation.predicate != parameters
        || operation.projection != ["l_extendedprice", "l_discount"]
        || operation.aggregate != "sum(l_extendedprice * l_discount)"
        || operation.result_type != "DECIMAL(38,4) canonical scaled integer"
    {
        bail!(
            "frozen operation is not the exact registered Q6-derived operation"
        );
    }
    Ok(())
}

fn checked_client_args(args: &[String]) -> Result<()> {
    let forbidden = [
        "--record-id",
        "--experiment",
        "--cycle",
        "--position",
        "--path",
        "--output",
        "--evidence-config",
        "--partitions",
        "--phase",
    ];
    for value in args {
        if forbidden
            .iter()
            .any(|flag| value == flag || value.starts_with(&format!("{flag}=")))
        {
            bail!("runner-owned client argument {value:?} was supplied");
        }
    }
    Ok(())
}

fn seconds_to_ns(value: f64) -> Result<u64> {
    if !value.is_finite() || value <= 0.0 {
        bail!("invalid monotonic seconds");
    }
    let nanos = value * 1_000_000_000.0;
    if nanos > u64::MAX as f64 {
        bail!("monotonic seconds overflow");
    }
    Ok(nanos.floor() as u64)
}

fn validate_experiment_invocation_start(
    round: &InvocationRoundEvidence,
    invocation_started_monotonic_ns: u64,
) -> Result<()> {
    let round_start_ns = seconds_to_ns(round.round_start_monotonic_seconds)?;
    let stop_new_work_ns =
        seconds_to_ns(round.stop_new_work_monotonic_seconds)?;
    if invocation_started_monotonic_ns < round_start_ns
        || invocation_started_monotonic_ns >= stop_new_work_ns
    {
        bail!("experiment invocation was not started before stop-new-work");
    }
    Ok(())
}

fn validate_exempt_experiment_timing(
    invocation_started_monotonic_ns: u64,
    process_launched_monotonic_ns: u64,
    completed_monotonic_ns: u64,
    runtime_seconds: f64,
) -> Result<()> {
    if process_launched_monotonic_ns < invocation_started_monotonic_ns
        || completed_monotonic_ns < process_launched_monotonic_ns
        || !runtime_seconds.is_finite()
        || runtime_seconds < 0.0
    {
        bail!("experiment timing or pre-stop launch is invalid");
    }
    let recomputed = completed_monotonic_ns
        .checked_sub(process_launched_monotonic_ns)
        .context("experiment completion predates launch")?
        as f64
        / 1_000_000_000.0;
    if (runtime_seconds - recomputed).abs() > 1e-6 {
        bail!("experiment runtime differs from monotonic boundaries");
    }
    Ok(())
}

fn run_client(
    args: &RunArgs,
    row: &RunRow,
    phase: &str,
) -> Result<ProcessOutput> {
    let mut command = Command::new(&args.client);
    command
        .args(&args.client_arg)
        .arg("--record-id")
        .arg(&row.record_id)
        .arg("--experiment")
        .arg(&row.experiment)
        .arg("--cycle")
        .arg(row.cycle.to_string())
        .arg("--position")
        .arg(row.position.to_string())
        .arg("--path")
        .arg(&row.path)
        .arg("--evidence-config")
        .arg(&args.config)
        .arg("--output")
        .arg("-")
        .arg("--phase")
        .arg(phase)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().with_context(|| {
        format!("spawn client for {} {phase}", row.record_id)
    })?;
    let spawned_monotonic_ns = monotonic_ns()?;
    let pid = child.id();
    let stdout = child.stdout.take().context("client stdout was not piped")?;
    let stderr = child.stderr.take().context("client stderr was not piped")?;
    let stdout_reader = thread::spawn(move || read_all(stdout));
    let stderr_reader = thread::spawn(move || read_all(stderr));
    let status = child.wait()?;
    let completed_monotonic_ns = monotonic_ns()?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow!("client stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow!("client stderr reader panicked"))??;
    Ok(ProcessOutput {
        status,
        process_instance_id: format!(
            "pid-{pid}-spawn-monotonic-{spawned_monotonic_ns}"
        ),
        spawned_monotonic_ns,
        completed_monotonic_ns,
        stdout,
        stderr,
    })
}

fn read_all(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn parse_observation(output: &ProcessOutput) -> Result<ClientObservation> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "client exited {}: {}",
            output.status,
            stderr.trim().chars().take(1000).collect::<String>()
        );
    }
    let mut deserializer =
        ::serde_json::Deserializer::from_slice(&output.stdout);
    let observation = ClientObservation::deserialize(&mut deserializer)
        .context("client stdout is not one observation JSON object")?;
    deserializer
        .end()
        .context("client stdout contains trailing non-whitespace data")?;
    Ok(observation)
}

fn parse_warmup_observation(
    output: &ProcessOutput,
    row: &RunRow,
) -> Result<ClientObservation> {
    parse_observation(output).with_context(|| {
        format!("warm-up {} client observation failed", row.warmup_id)
    })
}

fn primitive_plan_matches(
    observation: &ClientObservation,
    config: &FrozenConfig,
) -> bool {
    let Some(plan) = &observation.plan else {
        return false;
    };
    plan.verified
        && plan.snapshot_id == config.plan.snapshot_id
        && plan.schema_id == config.plan.schema_id
        && plan.partition_spec_id == config.plan.partition_spec_id
        && plan.planned_files == config.plan.planned_files
        && plan.projected_columns == config.plan.projected_columns
        && plan.query_parameters == config.plan.query_parameters
        && plan.expected_storage_input_sequence
            == config.plan.expected_storage_input_sequence
        && (observation.planned_files.is_empty()
            || observation.planned_files == config.plan.planned_files)
}

fn observation_identity_matches(
    observation: &ClientObservation,
    row: &RunRow,
) -> bool {
    observation.schema_version.as_deref()
        == Some("lakehouse.client-observation.v2")
        && observation.record_id == row.record_id
        && observation.experiment == row.experiment
        && observation.cycle == row.cycle
        && observation.position == row.position
        && observation.path == row.path
        && observation.max_in_flight_depth == row.max_in_flight_depth
}

fn evidence_plan(
    observation: Option<&ClientObservation>,
    config: &FrozenConfig,
    include_ranges: bool,
) -> EvidencePlan {
    EvidencePlan {
        verified: observation
            .is_some_and(|value| primitive_plan_matches(value, config)),
        verification_completed_monotonic_ns: observation
            .and_then(|value| value.plan_verification_completed_monotonic_ns),
        snapshot_id: config.plan.snapshot_id.clone(),
        schema_id: config.plan.schema_id,
        partition_spec_id: config.plan.partition_spec_id,
        planned_files: config.plan.planned_files.clone(),
        projected_columns: config.plan.projected_columns.clone(),
        query_parameters: config.plan.query_parameters.clone(),
        expected_storage_input_sequence: include_ranges
            .then(|| config.plan.expected_storage_input_sequence.clone()),
    }
}

fn build_warmup(
    row: &RunRow,
    config: &FrozenConfig,
    output: &ProcessOutput,
    observation: Option<&ClientObservation>,
    flow_guard_admitted: bool,
) -> WarmupEvidence {
    let mut failures = Vec::new();
    let success = output.status.success();
    if !success {
        failures.push("process_success".to_owned());
    }
    if !observation
        .is_some_and(|value| observation_identity_matches(value, row))
    {
        failures.push("run_sheet_match".to_owned());
    }
    if !observation.is_some_and(|value| primitive_plan_matches(value, config)) {
        failures.push("plan_verified".to_owned());
    }
    if !observation.is_some_and(|value| {
        value.partitions == config.engine.datafusion_partitions
            && value.iceberg_scan_task_granularity
                == config.engine.iceberg_scan_task_granularity
    }) {
        failures.push("engine_controls".to_owned());
    }
    if !observation.is_some_and(|value| {
        matches!(
            (
                value.planning_started_monotonic_ns,
                value.plan_verification_completed_monotonic_ns,
                value.action_started_monotonic_ns,
            ),
            (Some(planning), Some(verified), Some(action))
                if value.boundary.start.monotonic_ns < planning
                    && planning <= verified
                    && verified < action
                    && action < value.boundary.end.monotonic_ns
        )
    }) {
        failures.push("end_to_end_boundary_order".to_owned());
    }
    let operation_trace_valid = observation.is_some_and(|value| {
        if client_side_path(&row.path) {
            value.submission_sequence.is_empty()
                && value.completion_order.is_empty()
        } else {
            value.submission_sequence
                == config.plan.expected_storage_input_sequence
                && completion_is_permutation(
                    &value.submission_sequence,
                    &value.completion_order,
                )
        }
    });
    if !operation_trace_valid {
        failures.push("operation_trace".to_owned());
    }
    if !observation
        .is_some_and(|value| result_return_trace_contract_matches(row, value))
    {
        failures.push("result_return_boundary".to_owned());
    }
    let scalar = observation
        .and_then(|value| value.canonical_scalar.canonical_string().ok())
        .unwrap_or_default();
    if scalar != config.expected_canonical_scaled_integer {
        failures.push("scalar_equal".to_owned());
    }
    if !flow_guard_admitted {
        failures.push("flow_guard".to_owned());
    }
    let process_instance_id = observation
        .and_then(|value| value.process_instance_id.clone())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| output.process_instance_id.clone());
    let admitted = failures.is_empty();
    WarmupEvidence {
        schema_version: "lakehouse.warmup.v3".to_owned(),
        warmup_id: row.warmup_id.clone(),
        record_id: row.record_id.clone(),
        path: row.path.clone(),
        process_instance_id,
        started_monotonic_ns: output.spawned_monotonic_ns,
        plan: evidence_plan(observation, config, true),
        operation: RecordOperation {
            logical_operation_id: config.operation.logical_operation_id.clone(),
            query_parameters: config.operation.query_parameters.clone(),
            projection: config.operation.projection.clone(),
            predicate: config.operation.predicate.clone(),
            aggregate: config.operation.aggregate.clone(),
            result_type: config.operation.result_type.clone(),
            submission_sequence: if client_side_path(&row.path) {
                Vec::new()
            } else {
                config.plan.expected_storage_input_sequence.clone()
            },
            max_in_flight_depth: row.max_in_flight_depth,
        },
        client_node: config.placement.client_node.clone(),
        storage_node: config.placement.storage_node.clone(),
        client_pod_ip: config.network.client_pod_ip.clone(),
        storage_pod_ip: config.network.storage_pod_ip.clone(),
        s3_endpoint: config.network.s3_endpoint.clone(),
        result_return_endpoint: config.network.result_return_endpoint.clone(),
        counter_interface: observation
            .map(|value| value.interface.clone())
            .unwrap_or_default(),
        counter_ifindex: observation
            .and_then(|value| value.counter_ifindex)
            .unwrap_or(0),
        engine: observation.map_or_else(
            || FrozenEngine {
                datafusion_partitions: 0,
                iceberg_scan_task_granularity: String::new(),
            },
            |value| FrozenEngine {
                datafusion_partitions: value.partitions,
                iceberg_scan_task_granularity: value
                    .iceberg_scan_task_granularity
                    .clone(),
            },
        ),
        measurement_start_monotonic_ns: observation
            .map(|value| value.boundary.start.monotonic_ns)
            .unwrap_or(0),
        planning_started_monotonic_ns: observation
            .and_then(|value| value.planning_started_monotonic_ns)
            .unwrap_or(0),
        plan_verification_completed_monotonic_ns: observation
            .and_then(|value| value.plan_verification_completed_monotonic_ns)
            .unwrap_or(0),
        action_started_monotonic_ns: observation
            .and_then(|value| value.action_started_monotonic_ns)
            .unwrap_or(0),
        measurement_end_monotonic_ns: observation
            .map(|value| value.boundary.end.monotonic_ns)
            .unwrap_or(0),
        result_return_scalar_only: observation
            .and_then(|value| value.result_return_scalar_only),
        trace_collected_after_boundary: observation
            .and_then(|value| value.trace_collected_after_boundary),
        trace_collection_started_monotonic_ns: observation
            .and_then(|value| value.trace_collection_started_monotonic_ns),
        canonical_scaled_integer: scalar,
        exit_code: output.status.code().unwrap_or(-1),
        completed_monotonic_ns: output.completed_monotonic_ns,
        complete: true,
        admitted,
        admission_failures: failures,
    }
}

fn samples_from_primitive(observation: &ClientObservation) -> Vec<Sample> {
    observation
        .samples
        .iter()
        .enumerate()
        .map(|(index, sample)| Sample {
            sequence: u64::try_from(index).unwrap_or(u64::MAX),
            monotonic_ns: sample.monotonic_ns,
            rx_bytes: sample.rx_bytes,
            tx_bytes: sample.tx_bytes,
        })
        .collect()
}

fn validate_samples(
    observation: &ClientObservation,
) -> (Measurement, bool, bool, bool) {
    let samples = samples_from_primitive(observation);
    let fallback = Sample {
        sequence: 0,
        monotonic_ns: 0,
        rx_bytes: 0,
        tx_bytes: 0,
    };
    let start = samples.first().copied().unwrap_or(fallback);
    let end = samples.last().copied().unwrap_or(fallback);
    let sequence_valid = samples.len() >= 2
        && samples.iter().enumerate().all(|(index, sample)| {
            sample.sequence == u64::try_from(index).unwrap_or(u64::MAX)
                && observation.samples[index]
                    .sequence
                    .is_none_or(|value| value == sample.sequence)
        })
        && start.monotonic_ns == observation.boundary.start.monotonic_ns
        && start.rx_bytes == observation.boundary.start.rx_bytes
        && start.tx_bytes == observation.boundary.start.tx_bytes
        && end.monotonic_ns == observation.boundary.end.monotonic_ns
        && end.rx_bytes == observation.boundary.end.rx_bytes
        && end.tx_bytes == observation.boundary.end.tx_bytes;
    let gap_valid = samples.windows(2).all(|pair| {
        pair[1].monotonic_ns > pair[0].monotonic_ns
            && pair[1].monotonic_ns - pair[0].monotonic_ns <= MAX_SAMPLE_GAP_NS
    });
    let counters_valid = samples.windows(2).all(|pair| {
        pair[1].rx_bytes >= pair[0].rx_bytes
            && pair[1].tx_bytes >= pair[0].tx_bytes
    });
    let elapsed_ns = end.monotonic_ns.saturating_sub(start.monotonic_ns);
    let rx_delta_bytes = end.rx_bytes.saturating_sub(start.rx_bytes);
    let tx_delta_bytes = end.tx_bytes.saturating_sub(start.tx_bytes);
    let traffic_bytes = rx_delta_bytes.saturating_add(tx_delta_bytes);
    let derived_valid = observation.boundary.elapsed_ns == elapsed_ns
        && observation.boundary.traffic_bytes == traffic_bytes
        && observation
            .boundary
            .rx_delta_bytes
            .is_none_or(|value| value == rx_delta_bytes)
        && observation
            .boundary
            .tx_delta_bytes
            .is_none_or(|value| value == tx_delta_bytes);
    (
        Measurement {
            clock: "CLOCK_MONOTONIC".to_owned(),
            sample_target_period_ns: SAMPLE_TARGET_PERIOD_NS,
            max_sample_gap_ns: MAX_SAMPLE_GAP_NS,
            start_before_planning: observation
                .planning_started_monotonic_ns
                .is_some_and(|value| start.monotonic_ns < value),
            plan_verified_before_action: matches!(
                (
                    observation.plan_verification_completed_monotonic_ns,
                    observation.action_started_monotonic_ns,
                ),
                (Some(verified), Some(action)) if verified < action
            ),
            end_at_scalar_arrival: true,
            start,
            end,
            samples,
            elapsed_ns,
            rx_delta_bytes,
            tx_delta_bytes,
            traffic_bytes,
        },
        sequence_valid,
        gap_valid,
        counters_valid && derived_valid,
    )
}

fn completion_is_permutation(
    submission: &[RangeEntry],
    completion: &[u64],
) -> bool {
    if submission.len() != completion.len() {
        return false;
    }
    let submitted: BTreeSet<_> =
        submission.iter().map(|entry| entry.ordinal).collect();
    let completed: BTreeSet<_> = completion.iter().copied().collect();
    submitted.len() == submission.len()
        && completed.len() == completion.len()
        && submitted == completed
}

/// Paths whose execution completes inside the analytical client with no
/// Result Return flow: the compute-pulls-data reference and the r11
/// synchronize-then-query arm. Every other path is a storage-side offload.
fn client_side_path(path: &str) -> bool {
    matches!(path, "A-compute-pulls-data" | "D-sync-query")
}

fn result_return_trace_contract_matches(
    row: &RunRow,
    observation: &ClientObservation,
) -> bool {
    if client_side_path(&row.path) {
        observation.result_return_scalar_only.is_none()
            && observation.trace_collected_after_boundary.is_none()
            && observation.trace_collection_started_monotonic_ns.is_none()
    } else {
        observation.result_return_scalar_only == Some(true)
            && observation.trace_collected_after_boundary == Some(true)
            && observation
                .trace_collection_started_monotonic_ns
                .is_some_and(|value| {
                    value > observation.boundary.end.monotonic_ns
                })
    }
}

fn endpoint_ip(endpoint: &str) -> Option<IpAddr> {
    let authority = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint)
        .split('/')
        .next()?;
    authority.parse::<SocketAddr>().ok().map(|value| value.ip())
}

fn endpoint_socket_addr(endpoint: &str) -> Option<SocketAddr> {
    let authority = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint)
        .split('/')
        .next()?;
    authority.parse().ok()
}

fn expected_allowed_peers(
    row: &RunRow,
    config: &FrozenConfig,
) -> Option<Vec<AllowedPeer>> {
    let s3 = endpoint_socket_addr(&config.network.s3_endpoint)?;
    let result_return =
        endpoint_socket_addr(&config.network.result_return_endpoint)?;
    let peer = |role: &str, socket: SocketAddr| AllowedPeer {
        role: role.to_owned(),
        peer_ip: socket.ip().to_string(),
        peer_port: socket.port(),
    };
    Some(if client_side_path(&row.path) {
        vec![peer("s3", s3)]
    } else {
        vec![
            peer("s3-planning", s3),
            peer("result-return", result_return),
        ]
    })
}

fn sorted_unique_positive_breakdown(entries: &[PacketCountBreakdown]) -> bool {
    entries.iter().all(|entry| {
        entry.count > 0
            && !entry.kind.is_empty()
            && entry.kind.trim() == entry.kind
    }) && entries.windows(2).all(|pair| pair[0].kind < pair[1].kind)
}

fn checked_breakdown_sum(entries: &[PacketCountBreakdown]) -> Option<u64> {
    entries
        .iter()
        .try_fold(0_u64, |sum, entry| sum.checked_add(entry.count))
}

fn observed_flow_breakdown_is_sorted_unique(flows: &[ObservedFlow]) -> bool {
    flows.windows(2).all(|pair| {
        (
            pair[0].transport.as_str(),
            pair[0].peer_ip.as_str(),
            pair[0].peer_port,
        ) < (
            pair[1].transport.as_str(),
            pair[1].peer_ip.as_str(),
            pair[1].peer_port,
        )
    })
}

fn packet_classification_is_valid(value: &FlowGuard) -> bool {
    let classification = &value.packet_classification;
    let allowed = value
        .observed_flows
        .iter()
        .try_fold(0_u64, |sum, flow| sum.checked_add(flow.packet_count));
    let control =
        checked_breakdown_sum(&classification.non_application_control_by_type);
    let rejected = checked_breakdown_sum(&classification.rejected_by_reason);
    let total = classification
        .allowed_ipv4_tcp_transport_packets
        .checked_add(classification.non_application_control_packets)
        .and_then(|sum| sum.checked_add(classification.rejected_packets));

    allowed == Some(classification.allowed_ipv4_tcp_transport_packets)
        && classification.allowed_ipv4_tcp_transport_packets > 0
        && control == Some(classification.non_application_control_packets)
        && rejected == Some(classification.rejected_packets)
        && sorted_unique_positive_breakdown(
            &classification.non_application_control_by_type,
        )
        && sorted_unique_positive_breakdown(
            &classification.rejected_by_reason,
        )
        // The r09 campaign's packet capture found no non-application control
        // class to permit, so its allowlist is deliberately empty.
        && classification.non_application_control_packets == 0
        && classification.non_application_control_by_type.is_empty()
        && classification.rejected_packets == 0
        && classification.rejected_by_reason.is_empty()
        && value.observed_flows.iter().all(|flow| flow.packet_count > 0)
        && observed_flow_breakdown_is_sorted_unique(&value.observed_flows)
        && total == Some(value.in_window_packets)
}

fn clock_bracket_is_valid(value: &ClockBracket) -> bool {
    const MAX_BRACKET_WIDTH_NS: u64 = 5_000_000;
    value.monotonic_before_ns > 0
        && value.realtime_before_ns > 0
        && value.monotonic_before_ns <= value.boundary_monotonic_ns
        && value.boundary_monotonic_ns <= value.monotonic_after_ns
        && value.realtime_before_ns <= value.realtime_after_ns
        && value
            .monotonic_after_ns
            .checked_sub(value.monotonic_before_ns)
            .is_some_and(|width| width <= MAX_BRACKET_WIDTH_NS)
        && value
            .realtime_after_ns
            .checked_sub(value.realtime_before_ns)
            .is_some_and(|width| width <= MAX_BRACKET_WIDTH_NS)
}

fn flow_clock_alignment_is_valid(value: &FlowGuard) -> bool {
    let start = &value.start_clock_bracket;
    let end = &value.end_clock_bracket;
    if value.timestamp_clock != "CLOCK_REALTIME"
        || !value.clock_alignment_valid
        || !clock_bracket_is_valid(start)
        || !clock_bracket_is_valid(end)
        || start.boundary_monotonic_ns != value.start_monotonic_ns
        || end.boundary_monotonic_ns != value.end_monotonic_ns
        || start.realtime_after_ns >= end.realtime_before_ns
    {
        return false;
    }
    let lower_bounds = [
        i128::from(start.realtime_after_ns)
            - i128::from(start.monotonic_after_ns),
        i128::from(end.realtime_after_ns) - i128::from(end.monotonic_after_ns),
    ];
    let upper_bounds = [
        i128::from(start.realtime_before_ns)
            - i128::from(start.monotonic_before_ns),
        i128::from(end.realtime_before_ns)
            - i128::from(end.monotonic_before_ns),
    ];
    lower_bounds.iter().copied().max().unwrap_or_default()
        <= upper_bounds.iter().copied().min().unwrap_or_default()
}

fn capture_accounting_is_valid(value: &FlowGuard) -> bool {
    let timestamp_errors = value
        .timestamp_missing_packets
        .checked_add(value.timestamp_duplicate_packets)
        .and_then(|sum| sum.checked_add(value.timestamp_malformed_packets))
        .and_then(|sum| sum.checked_add(value.control_truncated_packets));
    let partitioned = value
        .in_window_packets
        .checked_add(value.pre_window_packets)
        .and_then(|sum| sum.checked_add(value.post_window_packets))
        .and_then(|sum| sum.checked_add(value.ambiguous_window_packets))
        .and_then(|sum| sum.checked_add(value.timestamp_error_packets));
    value.capture_complete
        && value.capture_drops == 0
        && value.captured_packets > 0
        && value.packet_statistics_snapshots >= 3
        && value.processed_packets == value.captured_packets
        && timestamp_errors == Some(value.timestamp_error_packets)
        && partitioned == Some(value.processed_packets)
        && value.ambiguous_window_packets == 0
        && value.timestamp_error_packets == 0
        && value.in_window_packets > 0
        && flow_clock_alignment_is_valid(value)
}

fn allowed_peer_shape_is_valid(peers: &[AllowedPeer]) -> bool {
    let roles: Vec<_> = peers.iter().map(|peer| peer.role.as_str()).collect();
    let roles_are_exact = roles == ["s3"]
        || roles == ["s3-planning", "result-return"]
        || roles == ["s3", "result-return"];
    roles_are_exact
        && peers.iter().all(|peer| {
            peer.peer_port > 0
                && peer
                    .peer_ip
                    .parse::<::std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.to_string() == peer.peer_ip)
        })
        && peers.windows(2).all(|pair| {
            (pair[0].peer_ip.as_str(), pair[0].peer_port)
                != (pair[1].peer_ip.as_str(), pair[1].peer_port)
        })
}

fn observed_flows_are_exact(
    candidate: &FlowGuard,
    expected: &[AllowedPeer],
) -> bool {
    !candidate.observed_flows.is_empty()
        && candidate.observed_flows.len() == expected.len()
        && observed_flow_breakdown_is_sorted_unique(&candidate.observed_flows)
        && candidate.observed_flows.iter().all(|flow| {
            flow.transport == "tcp"
                && flow.packet_count > 0
                && flow
                    .peer_ip
                    .parse::<::std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.to_string() == flow.peer_ip)
                && expected.iter().any(|peer| {
                    flow.peer_ip == peer.peer_ip
                        && flow.peer_port == peer.peer_port
                })
                && flow.first_realtime_ns <= flow.last_realtime_ns
                && flow.first_realtime_ns
                    > candidate.start_clock_bracket.realtime_after_ns
                && flow.last_realtime_ns
                    < candidate.end_clock_bracket.realtime_before_ns
        })
        && expected.iter().all(|peer| {
            candidate.observed_flows.iter().any(|flow| {
                flow.peer_ip == peer.peer_ip && flow.peer_port == peer.peer_port
            })
        })
}

fn finalize_flow_guard(
    candidate: &FlowGuard,
    row: &RunRow,
    phase: &str,
    observation: &ClientObservation,
    config: &FrozenConfig,
) -> FlowGuard {
    let expected_peers = expected_allowed_peers(row, config);
    let checks = BTreeMap::from([
        (
            "identity".to_owned(),
            candidate.schema_version == "lakehouse.flow-guard.v4"
                && candidate.record_id == row.record_id
                && candidate.phase == phase,
        ),
        (
            "boundary".to_owned(),
            candidate.start_monotonic_ns
                == observation.boundary.start.monotonic_ns
                && candidate.end_monotonic_ns
                    == observation.boundary.end.monotonic_ns
                && candidate.start_monotonic_ns < candidate.end_monotonic_ns
                && flow_clock_alignment_is_valid(candidate),
        ),
        (
            "interface".to_owned(),
            candidate.interface == "eth0"
                && observation.interface == "eth0"
                && candidate.ifindex > 0
                && Some(candidate.ifindex) == observation.counter_ifindex
                && candidate.interface == config.network.counter_interface
                && candidate.ifindex == config.network.counter_ifindex,
        ),
        (
            "capture".to_owned(),
            capture_accounting_is_valid(candidate)
                && candidate.capture_source == "linux-af-packet-sock-raw-eth0",
        ),
        (
            "allowed_peers".to_owned(),
            expected_peers.as_ref().is_some_and(|expected| {
                candidate.allowed_peers == *expected
                    && allowed_peer_shape_is_valid(expected)
            }),
        ),
        (
            "observed_flows".to_owned(),
            expected_peers.as_ref().is_some_and(|expected| {
                observed_flows_are_exact(candidate, expected)
            }),
        ),
        (
            "packet_classification".to_owned(),
            packet_classification_is_valid(candidate),
        ),
        ("no_unrelated_flow".to_owned(), candidate.no_unrelated_flow),
    ]);
    let failures: Vec<_> = checks
        .iter()
        .filter_map(|(name, pass)| (!*pass).then_some(name.clone()))
        .collect();
    let mut value = candidate.clone();
    value.complete = true;
    value.admitted = failures.is_empty();
    value.admission_failures = failures;
    value
}

fn validate_flow_guard(value: &FlowGuard) -> Result<()> {
    if value.schema_version != "lakehouse.flow-guard.v4" {
        bail!("unsupported flow-guard schema");
    }
    if !value.complete {
        bail!("final flow guard is not complete");
    }
    if value.admitted != value.admission_failures.is_empty() {
        bail!("flow-guard admitted/failure invariant is invalid");
    }
    if value.admitted
        && (value.interface != "eth0"
            || value.ifindex == 0
            || value.start_monotonic_ns >= value.end_monotonic_ns
            || value.capture_source != "linux-af-packet-sock-raw-eth0"
            || !capture_accounting_is_valid(value)
            || !value.no_unrelated_flow
            || !allowed_peer_shape_is_valid(&value.allowed_peers)
            || !observed_flows_are_exact(value, &value.allowed_peers)
            || !packet_classification_is_valid(value))
    {
        bail!("admitted flow guard does not reproduce its capture gates");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_bound_flow_guard(
    value: &FlowGuard,
    row: &RunRow,
    phase: &str,
    start_monotonic_ns: u64,
    end_monotonic_ns: u64,
    interface: &str,
    ifindex: u32,
    config: &FrozenConfig,
) -> Result<()> {
    validate_flow_guard(value)?;
    let expected = expected_allowed_peers(row, config)
        .context("frozen allowed endpoints are not socket addresses")?;
    let storage_ip = config
        .network
        .storage_pod_ip
        .parse::<::std::net::Ipv4Addr>()
        .context("frozen storage PodIP is not IPv4")?;
    if expected.iter().any(|peer| {
        peer.peer_ip.parse::<::std::net::Ipv4Addr>().ok() != Some(storage_ip)
    }) || !value.admitted
        || !value.admission_failures.is_empty()
        || value.record_id != row.record_id
        || value.phase != phase
        || value.start_monotonic_ns != start_monotonic_ns
        || value.end_monotonic_ns != end_monotonic_ns
        || value.interface != interface
        || value.ifindex != ifindex
        || interface != config.network.counter_interface
        || ifindex != config.network.counter_ifindex
        || value.allowed_peers != expected
        || !observed_flows_are_exact(value, &expected)
        || !packet_classification_is_valid(value)
    {
        bail!("flow artifact is not rebound to the frozen active endpoint");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_raw(
    row: &RunRow,
    config: &FrozenConfig,
    round: &InvocationRoundEvidence,
    experiment_invocation_started_monotonic_ns: u64,
    warmup: &WarmupEvidence,
    output: &ProcessOutput,
    observation: &ClientObservation,
    flow_guard: &FlowGuard,
    flow_evidence_file: &str,
    site: &Site,
) -> RawRecord {
    let (measurement, sequence_valid, gap_valid, counters_valid) =
        validate_samples(observation);
    let scalar = observation
        .canonical_scalar
        .canonical_string()
        .unwrap_or_default();
    let storage_ip = config.network.storage_pod_ip.parse::<IpAddr>().ok();
    let client_ip = config.network.client_pod_ip.parse::<IpAddr>().ok();
    let expected_active = if client_side_path(&row.path) {
        &config.network.s3_endpoint
    } else {
        &config.network.result_return_endpoint
    };
    let process_instance_id = observation
        .process_instance_id
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| output.process_instance_id.clone());
    let plan_verified = primitive_plan_matches(observation, config);
    let plan_time = observation.plan_verification_completed_monotonic_ns;
    let bc = !client_side_path(&row.path);
    let bc_contract = if bc {
        observation.submission_sequence
            == config.plan.expected_storage_input_sequence
            && completion_is_permutation(
                &observation.submission_sequence,
                &observation.completion_order,
            )
            && observation.max_in_flight_depth == row.max_in_flight_depth
            && result_return_trace_contract_matches(row, observation)
    } else {
        observation.submission_sequence.is_empty()
            && observation.completion_order.is_empty()
            && observation.max_in_flight_depth.is_none()
            && result_return_trace_contract_matches(row, observation)
    };
    let client_peer = observation
        .client_socket_peer_ip
        .clone()
        .unwrap_or_default();
    let server_peer = observation
        .server_observed_peer_ip
        .clone()
        .unwrap_or_default();
    let endpoint_is_direct = storage_ip.is_some()
        && endpoint_ip(expected_active) == storage_ip
        && endpoint_ip(&observation.endpoint) == storage_ip
        && client_peer.parse::<IpAddr>().ok() == storage_ip;
    let server_peer_valid = server_peer.parse::<IpAddr>().ok() == client_ip;
    let active_peer_provenance =
        observation.client_socket_peer_observation_scope.as_deref()
            == Some("timed-active-flow")
            && observation
                .server_observed_peer_observation_scope
                .as_deref()
                == Some("timed-active-flow");
    let unrelated_flow_evidence = flow_guard.admitted
        && reject_placeholder("unrelated-flow evidence", flow_evidence_file)
            .is_ok();
    let ifindex = observation.counter_ifindex.unwrap_or(0);
    let scalar_equal = scalar == config.expected_canonical_scaled_integer;
    let experiment_runtime_seconds = output
        .completed_monotonic_ns
        .saturating_sub(output.spawned_monotonic_ns)
        as f64
        / 1_000_000_000.0;
    let warmup_immediate =
        warmup.completed_monotonic_ns < output.spawned_monotonic_ns;
    let separate_process = warmup.process_instance_id != process_instance_id;

    let checks = BTreeMap::from([
        (
            "run_sheet_match".to_owned(),
            observation_identity_matches(observation, row),
        ),
        (
            "fixed_hosts".to_owned(),
            config.placement.client_node == site.client_node()
                && config.placement.storage_node == site.storage_node(),
        ),
        (
            "direct_pod_ip".to_owned(),
            endpoint_is_direct && server_peer_valid && active_peer_provenance,
        ),
        ("no_service".to_owned(), !config.network.service_used),
        (
            "no_snat".to_owned(),
            !config.network.snat_observed
                && server_peer_valid
                && active_peer_provenance,
        ),
        (
            "no_dnat".to_owned(),
            !config.network.dnat_observed
                && endpoint_is_direct
                && active_peer_provenance,
        ),
        (
            "eth0_counter".to_owned(),
            observation.interface == "eth0" && ifindex > 0,
        ),
        (
            "route_to_100g_master".to_owned(),
            config.network.host_master_link_speed_bps == MASTER_LINK_SPEED_BPS
                && !config.network.route_mapping_evidence.trim().is_empty(),
        ),
        (
            "warmup_atomic_complete".to_owned(),
            warmup.complete && warmup.admitted,
        ),
        ("warmup_immediate".to_owned(), warmup_immediate),
        ("warmup_separate_process".to_owned(), separate_process),
        ("warmup_same_path".to_owned(), warmup.path == row.path),
        (
            "end_to_end_boundary_order".to_owned(),
            plan_verified
                && matches!(
                    (
                        observation.planning_started_monotonic_ns,
                        plan_time,
                        observation.action_started_monotonic_ns,
                    ),
                    (Some(planning), Some(verified), Some(action))
                        if measurement.start.monotonic_ns < planning
                            && planning <= verified
                            && verified < action
                            && action < measurement.end.monotonic_ns
                )
                && observation.partitions
                    == config.engine.datafusion_partitions
                && observation.iceberg_scan_task_granularity
                    == config.engine.iceberg_scan_task_granularity,
        ),
        ("sample_sequence_valid".to_owned(), sequence_valid),
        ("sample_gap_valid".to_owned(), gap_valid),
        ("counters_valid".to_owned(), counters_valid),
        (
            "no_unrelated_flow".to_owned(),
            flow_guard.no_unrelated_flow && unrelated_flow_evidence,
        ),
        (
            "packet_classification".to_owned(),
            packet_classification_is_valid(flow_guard),
        ),
        ("scalar_equal".to_owned(), scalar_equal),
        ("bc_operation_contract_valid".to_owned(), bc_contract),
        ("process_success".to_owned(), output.status.success()),
        (
            "round_ledger_opened".to_owned(),
            round.ledger_opened_before_actions
                && validate_experiment_invocation_start(
                    round,
                    experiment_invocation_started_monotonic_ns,
                )
                .is_ok()
                && validate_exempt_experiment_timing(
                    experiment_invocation_started_monotonic_ns,
                    output.spawned_monotonic_ns,
                    output.completed_monotonic_ns,
                    experiment_runtime_seconds,
                )
                .is_ok()
                && warmup.started_monotonic_ns
                    >= experiment_invocation_started_monotonic_ns,
        ),
    ]);
    // Keep the set closed: a source edit cannot silently add or remove a gate.
    debug_assert_eq!(checks.len(), 22);
    let failures: Vec<_> = checks
        .iter()
        .filter_map(|(name, value)| (!*value).then_some(name.clone()))
        .collect();
    let admitted = failures.is_empty();
    RawRecord {
        schema_version: "lakehouse.raw-record.v2".to_owned(),
        record_id: row.record_id.clone(),
        global_order: row.global_order,
        experiment: row.experiment.clone(),
        cycle: row.cycle,
        position: row.position,
        path: row.path.clone(),
        record_state: "complete".to_owned(),
        complete: true,
        completed_at_utc: Utc::now()
            .to_rfc3339_opts(SecondsFormat::Nanos, true),
        admitted,
        admission_failures: failures,
        round: RecordRound {
            round_id: round.round_id.clone(),
            ledger_path: round.ledger_path.clone(),
            evidence_file: round_evidence_relative(&round.round_id),
            ledger_opened_before_actions: round.ledger_opened_before_actions,
            round_start_monotonic_seconds: round.round_start_monotonic_seconds,
            stop_new_work_monotonic_seconds: round
                .stop_new_work_monotonic_seconds,
            hard_stop_monotonic_seconds: round.hard_stop_monotonic_seconds,
            experiment_invocation_started_monotonic_ns,
            experiment_process_launched_monotonic_ns: output
                .spawned_monotonic_ns,
            record_completed_monotonic_ns: output.completed_monotonic_ns,
            experiment_runtime_seconds,
            experiment_runtime_exempt_from_coding_charge: true,
        },
        placement: RecordPlacement {
            client_node: config.placement.client_node.clone(),
            storage_node: config.placement.storage_node.clone(),
            client_pod_name: config.placement.client_pod_name.clone(),
            client_pod_uid: config.placement.client_pod_uid.clone(),
            storage_pod_name: config.placement.storage_pod_name.clone(),
            storage_pod_uid: config.placement.storage_pod_uid.clone(),
        },
        network: RecordNetwork {
            client_pod_ip: config.network.client_pod_ip.clone(),
            storage_pod_ip: config.network.storage_pod_ip.clone(),
            s3_endpoint: config.network.s3_endpoint.clone(),
            result_return_endpoint: config
                .network
                .result_return_endpoint
                .clone(),
            active_endpoint: expected_active.clone(),
            client_socket_peer_ip: client_peer,
            server_observed_peer_ip: server_peer,
            service_used: config.network.service_used,
            snat_observed: config.network.snat_observed,
            dnat_observed: config.network.dnat_observed,
            counter_namespace: "client-pod".to_owned(),
            counter_interface: observation.interface.clone(),
            counter_ifindex: ifindex,
            host_route_output_interface: config
                .network
                .host_route_output_interface
                .clone(),
            host_master_interface: config.network.host_master_interface.clone(),
            host_master_link_speed_bps: config
                .network
                .host_master_link_speed_bps,
            route_mapping_evidence: config
                .network
                .route_mapping_evidence
                .clone(),
        },
        engine: FrozenEngine {
            datafusion_partitions: observation.partitions,
            iceberg_scan_task_granularity: observation
                .iceberg_scan_task_granularity
                .clone(),
        },
        warmup: RecordWarmup {
            warmup_id: warmup.warmup_id.clone(),
            evidence_file: format!("warmup/{}.json", warmup.warmup_id),
            complete: warmup.complete,
            admitted: warmup.admitted,
            path: warmup.path.clone(),
            process_instance_id: warmup.process_instance_id.clone(),
            started_monotonic_ns: warmup.started_monotonic_ns,
            completed_monotonic_ns: warmup.completed_monotonic_ns,
            timed_process_started_monotonic_ns: output.spawned_monotonic_ns,
            same_endpoints: true,
            no_intervening_workload: true,
            scalar_equal: warmup.canonical_scaled_integer
                == config.expected_canonical_scaled_integer,
        },
        plan: evidence_plan(Some(observation), config, true),
        operation: RecordOperation {
            logical_operation_id: config.operation.logical_operation_id.clone(),
            query_parameters: config.operation.query_parameters.clone(),
            projection: config.operation.projection.clone(),
            predicate: config.operation.predicate.clone(),
            aggregate: config.operation.aggregate.clone(),
            result_type: config.operation.result_type.clone(),
            submission_sequence: observation.submission_sequence.clone(),
            max_in_flight_depth: row.max_in_flight_depth,
        },
        observation: Observation {
            process_instance_id,
            planning_started_monotonic_ns: observation
                .planning_started_monotonic_ns
                .unwrap_or(0),
            plan_verification_completed_monotonic_ns: observation
                .plan_verification_completed_monotonic_ns
                .unwrap_or(0),
            action_started_monotonic_ns: observation
                .action_started_monotonic_ns
                .unwrap_or(0),
            completion_order: observation.completion_order.clone(),
            client_socket_peer_observation_scope: observation
                .client_socket_peer_observation_scope
                .clone()
                .unwrap_or_default(),
            server_observed_peer_observation_scope: observation
                .server_observed_peer_observation_scope
                .clone()
                .unwrap_or_default(),
            no_unrelated_flow: flow_guard.no_unrelated_flow,
            unrelated_flow_evidence: flow_evidence_file.to_owned(),
            result_return_scalar_only: observation.result_return_scalar_only,
            trace_collected_after_boundary: observation
                .trace_collected_after_boundary,
            trace_collection_started_monotonic_ns: observation
                .trace_collection_started_monotonic_ns,
        },
        measurement: measurement.clone(),
        result: RecordResult {
            canonical_scaled_integer: scalar.clone(),
            canonical_scalar: CanonicalScalarEvidence {
                signed_scale_4_i64: scalar.parse::<i64>().unwrap_or_default(),
                scale: 4,
            },
            scalar_arrival_monotonic_ns: measurement.end.monotonic_ns,
            matches_expected: scalar_equal,
        },
        admission_checks: checks,
    }
}

fn validate_warmup_object(
    value: &WarmupEvidence,
    row: &RunRow,
    config: &FrozenConfig,
    site: &Site,
) -> Result<()> {
    if value.schema_version != "lakehouse.warmup.v3"
        || value.warmup_id != row.warmup_id
        || value.record_id != row.record_id
        || value.path != row.path
        || value.client_node != site.client_node()
        || value.storage_node != site.storage_node()
        || value.client_pod_ip != config.network.client_pod_ip
        || value.storage_pod_ip != config.network.storage_pod_ip
        || value.s3_endpoint != config.network.s3_endpoint
        || value.result_return_endpoint != config.network.result_return_endpoint
        || value.counter_interface != config.network.counter_interface
        || value.counter_ifindex != config.network.counter_ifindex
        || value.started_monotonic_ns <= config.published_monotonic_ns
        || value.started_monotonic_ns > value.measurement_start_monotonic_ns
        || value.measurement_start_monotonic_ns
            >= value.planning_started_monotonic_ns
        || value.planning_started_monotonic_ns
            > value.plan_verification_completed_monotonic_ns
        || value.plan_verification_completed_monotonic_ns
            >= value.action_started_monotonic_ns
        || value.action_started_monotonic_ns
            >= value.measurement_end_monotonic_ns
        || value.measurement_end_monotonic_ns >= value.completed_monotonic_ns
        || value.started_monotonic_ns >= value.completed_monotonic_ns
        || !value.complete
    {
        bail!("warm-up identity or fixed placement is invalid");
    }
    if value.admitted != value.admission_failures.is_empty() {
        bail!("warm-up admitted/failure invariant is invalid");
    }
    if value.admitted
        && (!value.plan.verified
            || value.plan.verification_completed_monotonic_ns
                != Some(value.plan_verification_completed_monotonic_ns)
            || value.engine.datafusion_partitions != 16
            || value.engine != config.engine
            || value.exit_code != 0
            || value.canonical_scaled_integer
                != config.expected_canonical_scaled_integer)
    {
        bail!("admitted warm-up fails a mandatory condition");
    }
    let expected_submission = if client_side_path(&row.path) {
        Vec::new()
    } else {
        config.plan.expected_storage_input_sequence.clone()
    };
    if value.plan.expected_storage_input_sequence.as_ref()
        != Some(&config.plan.expected_storage_input_sequence)
        || value.operation.logical_operation_id
            != config.operation.logical_operation_id
        || value.operation.query_parameters != config.operation.query_parameters
        || value.operation.projection != config.operation.projection
        || value.operation.predicate != config.operation.predicate
        || value.operation.aggregate != config.operation.aggregate
        || value.operation.result_type != config.operation.result_type
        || value.operation.submission_sequence != expected_submission
        || value.operation.max_in_flight_depth != row.max_in_flight_depth
    {
        bail!("warm-up plan range or operation differs from frozen control");
    }
    let result_return_valid = if client_side_path(&row.path) {
        value.result_return_scalar_only.is_none()
            && value.trace_collected_after_boundary.is_none()
            && value.trace_collection_started_monotonic_ns.is_none()
    } else {
        value.result_return_scalar_only == Some(true)
            && value.trace_collected_after_boundary == Some(true)
            && value
                .trace_collection_started_monotonic_ns
                .is_some_and(|time| time > value.measurement_end_monotonic_ns)
    };
    if !result_return_valid {
        bail!("warm-up Result Return or post-boundary trace is invalid");
    }
    Ok(())
}

fn required_check_names() -> BTreeSet<&'static str> {
    [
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
        "bc_operation_contract_valid",
        "process_success",
        "round_ledger_opened",
    ]
    .into_iter()
    .collect()
}

fn validate_raw_object(
    value: &RawRecord,
    row: &RunRow,
    config: &FrozenConfig,
    round: &InvocationRoundEvidence,
    warmup: &WarmupEvidence,
    site: &Site,
) -> Result<()> {
    if value.schema_version != "lakehouse.raw-record.v2"
        || value.record_id != row.record_id
        || value.global_order != row.global_order
        || value.experiment != row.experiment
        || value.cycle != row.cycle
        || value.position != row.position
        || value.path != row.path
        || value.record_state != "complete"
        || !value.complete
    {
        bail!("raw record identity/state does not match run sheet");
    }
    ::chrono::DateTime::parse_from_rfc3339(&value.completed_at_utc)
        .context("raw completion time is not RFC3339")?;
    if value.result.canonical_scalar.scale != 4
        || value.result.canonical_scalar.signed_scale_4_i64.to_string()
            != value.result.canonical_scaled_integer
    {
        bail!("raw canonical scalar type, scale, or value is invalid");
    }
    if !value.completed_at_utc.ends_with('Z') {
        bail!("raw completion time is not expressed as UTC Z");
    }
    validate_warmup_object(warmup, row, config, site)?;
    if value.warmup.warmup_id != warmup.warmup_id
        || value.warmup.process_instance_id != warmup.process_instance_id
        || value.warmup.started_monotonic_ns != warmup.started_monotonic_ns
        || value.warmup.completed_monotonic_ns != warmup.completed_monotonic_ns
        || value.observation.process_instance_id == warmup.process_instance_id
    {
        bail!("raw record warm-up/process identity is invalid");
    }
    if value
        .admission_checks
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != required_check_names()
    {
        bail!("raw record admission-check key set is not exact");
    }
    let failures: Vec<_> = value
        .admission_checks
        .iter()
        .filter_map(|(name, pass)| (!*pass).then_some(name.clone()))
        .collect();
    if value.admission_failures != failures
        || value.admitted != failures.is_empty()
    {
        bail!("raw admitted/failure invariant is invalid");
    }
    if value.placement.client_node != site.client_node()
        || value.placement.storage_node != site.storage_node()
        || value.placement.client_pod_name != config.placement.client_pod_name
        || value.placement.client_pod_uid != config.placement.client_pod_uid
        || value.placement.storage_pod_name != config.placement.storage_pod_name
        || value.placement.storage_pod_uid != config.placement.storage_pod_uid
    {
        bail!("raw placement differs from frozen placement");
    }
    let storage_ip = config.network.storage_pod_ip.parse::<IpAddr>()?;
    let client_ip = config.network.client_pod_ip.parse::<IpAddr>()?;
    let expected_active = if client_side_path(&row.path) {
        &config.network.s3_endpoint
    } else {
        &config.network.result_return_endpoint
    };
    if value.network.client_pod_ip != config.network.client_pod_ip
        || value.network.storage_pod_ip != config.network.storage_pod_ip
        || value.network.s3_endpoint != config.network.s3_endpoint
        || value.network.result_return_endpoint
            != config.network.result_return_endpoint
        || value.network.active_endpoint != *expected_active
        || value.network.client_socket_peer_ip.parse::<IpAddr>().ok()
            != Some(storage_ip)
        || value.network.server_observed_peer_ip.parse::<IpAddr>().ok()
            != Some(client_ip)
        || value.network.service_used
        || value.network.snat_observed
        || value.network.dnat_observed
        || value.network.counter_namespace != "client-pod"
        || value.network.counter_interface != config.network.counter_interface
        || value.network.counter_ifindex != config.network.counter_ifindex
        || value.network.host_route_output_interface
            != config.network.host_route_output_interface
        || value.network.host_master_interface
            != config.network.host_master_interface
        || value.network.host_master_link_speed_bps != MASTER_LINK_SPEED_BPS
        || value.network.route_mapping_evidence
            != config.network.route_mapping_evidence
    {
        bail!("raw network evidence differs from the frozen direct route");
    }
    validate_direct_endpoint(&value.network.active_endpoint, storage_ip)?;
    if !value.warmup.complete
        || !value.warmup.admitted
        || value.warmup.path != row.path
        || !value.warmup.same_endpoints
        || !value.warmup.no_intervening_workload
        || !value.warmup.scalar_equal
        || value.warmup.completed_monotonic_ns
            >= value.warmup.timed_process_started_monotonic_ns
    {
        bail!("raw warm-up linkage is invalid");
    }
    if !value.plan.verified
        || value.plan.snapshot_id != config.plan.snapshot_id
        || value.plan.schema_id != config.plan.schema_id
        || value.plan.partition_spec_id != config.plan.partition_spec_id
        || value.plan.planned_files != config.plan.planned_files
        || value.plan.projected_columns != config.plan.projected_columns
        || value.plan.query_parameters != config.plan.query_parameters
        || value.plan.expected_storage_input_sequence.as_ref()
            != Some(&config.plan.expected_storage_input_sequence)
    {
        bail!("raw plan differs from frozen verified plan");
    }
    if value.operation.logical_operation_id
        != config.operation.logical_operation_id
        || value.operation.query_parameters != config.operation.query_parameters
        || value.operation.projection != config.operation.projection
        || value.operation.predicate != config.operation.predicate
        || value.operation.aggregate != config.operation.aggregate
        || value.operation.result_type != config.operation.result_type
    {
        bail!("raw operation differs from frozen operation");
    }
    if ::serde_json::to_value(&value.operation)?
        != ::serde_json::to_value(&warmup.operation)?
    {
        bail!("timed raw operation differs from its warm-up operation");
    }
    let invocation_start_ns =
        value.round.experiment_invocation_started_monotonic_ns;
    let launch_ns = value.round.experiment_process_launched_monotonic_ns;
    let completed_ns = value.round.record_completed_monotonic_ns;
    if value.round.round_id != round.round_id
        || value.round.ledger_path != round.ledger_path
        || value.round.evidence_file != round_evidence_relative(&round.round_id)
        || value.round.ledger_opened_before_actions
            != round.ledger_opened_before_actions
        || value.round.round_start_monotonic_seconds
            != round.round_start_monotonic_seconds
        || value.round.stop_new_work_monotonic_seconds
            != round.stop_new_work_monotonic_seconds
        || value.round.hard_stop_monotonic_seconds
            != round.hard_stop_monotonic_seconds
        || validate_experiment_invocation_start(round, invocation_start_ns)
            .is_err()
        || validate_exempt_experiment_timing(
            invocation_start_ns,
            launch_ns,
            completed_ns,
            value.round.experiment_runtime_seconds,
        )
        .is_err()
        || value.warmup.started_monotonic_ns < invocation_start_ns
        || !value.round.experiment_runtime_exempt_from_coding_charge
        || launch_ns != value.warmup.timed_process_started_monotonic_ns
    {
        bail!("raw record differs from its invocation-round evidence");
    }
    if value.measurement.clock != "CLOCK_MONOTONIC"
        || value.measurement.sample_target_period_ns != SAMPLE_TARGET_PERIOD_NS
        || value.measurement.max_sample_gap_ns != MAX_SAMPLE_GAP_NS
        || !value.measurement.start_before_planning
        || !value.measurement.plan_verified_before_action
        || !value.measurement.end_at_scalar_arrival
        || value.plan.verification_completed_monotonic_ns
            != Some(value.observation.plan_verification_completed_monotonic_ns)
        || value.measurement.start.monotonic_ns
            >= value.observation.planning_started_monotonic_ns
        || value.observation.planning_started_monotonic_ns
            > value.observation.plan_verification_completed_monotonic_ns
        || value.observation.plan_verification_completed_monotonic_ns
            >= value.observation.action_started_monotonic_ns
        || value.observation.action_started_monotonic_ns
            >= value.measurement.end.monotonic_ns
        || value.engine != config.engine
    {
        bail!("raw measurement boundary controls are invalid");
    }
    let samples = &value.measurement.samples;
    if samples.len() < 2
        || samples
            .iter()
            .enumerate()
            .any(|(index, sample)| sample.sequence != index as u64)
        || samples.first() != Some(&value.measurement.start)
        || samples.last() != Some(&value.measurement.end)
    {
        bail!("raw sample boundary/sequence is invalid");
    }
    for pair in samples.windows(2) {
        let gap = pair[1]
            .monotonic_ns
            .checked_sub(pair[0].monotonic_ns)
            .context("raw sample timestamp did not increase")?;
        if gap > MAX_SAMPLE_GAP_NS
            || pair[1].rx_bytes < pair[0].rx_bytes
            || pair[1].tx_bytes < pair[0].tx_bytes
        {
            bail!("raw sample gap/counter invariant is invalid");
        }
    }
    let elapsed = value
        .measurement
        .end
        .monotonic_ns
        .checked_sub(value.measurement.start.monotonic_ns)
        .context("raw measurement time moved backward")?;
    let rx = value
        .measurement
        .end
        .rx_bytes
        .checked_sub(value.measurement.start.rx_bytes)
        .context("raw rx counter moved backward")?;
    let tx = value
        .measurement
        .end
        .tx_bytes
        .checked_sub(value.measurement.start.tx_bytes)
        .context("raw tx counter moved backward")?;
    if value.measurement.elapsed_ns != elapsed
        || value.measurement.rx_delta_bytes != rx
        || value.measurement.tx_delta_bytes != tx
        || value.measurement.traffic_bytes != rx + tx
    {
        bail!("raw derived measurement is not exactly reconstructible");
    }
    if value.result.scalar_arrival_monotonic_ns
        != value.measurement.end.monotonic_ns
        || value.result.matches_expected
            != (value.result.canonical_scaled_integer
                == config.expected_canonical_scaled_integer)
    {
        bail!("raw scalar boundary/equality is invalid");
    }
    if value.observation.client_socket_peer_observation_scope
        != "timed-active-flow"
        || value.observation.server_observed_peer_observation_scope
            != "timed-active-flow"
        || !value.observation.no_unrelated_flow
        || reject_placeholder(
            "raw unrelated-flow evidence",
            &value.observation.unrelated_flow_evidence,
        )
        .is_err()
    {
        bail!("raw active-flow provenance or traffic guard is invalid");
    }
    if client_side_path(&row.path) {
        if !value.operation.submission_sequence.is_empty()
            || !value.observation.completion_order.is_empty()
            || value.operation.max_in_flight_depth.is_some()
            || value.observation.result_return_scalar_only.is_some()
            || value.observation.trace_collected_after_boundary.is_some()
            || value
                .observation
                .trace_collection_started_monotonic_ns
                .is_some()
        {
            bail!("path A contains B/C operation observations");
        }
    } else if value.operation.submission_sequence
        != config.plan.expected_storage_input_sequence
        || !completion_is_permutation(
            &value.operation.submission_sequence,
            &value.observation.completion_order,
        )
        || value.operation.max_in_flight_depth != row.max_in_flight_depth
        || value.observation.result_return_scalar_only != Some(true)
        || value.observation.trace_collected_after_boundary != Some(true)
        || value
            .observation
            .trace_collection_started_monotonic_ns
            .is_none_or(|time| time <= value.measurement.end.monotonic_ns)
    {
        bail!("B/C operation sequence or completion permutation is invalid");
    }
    let recomputed = BTreeMap::from([
        ("run_sheet_match", true),
        ("fixed_hosts", true),
        ("direct_pod_ip", true),
        ("no_service", true),
        ("no_snat", true),
        ("no_dnat", true),
        ("eth0_counter", true),
        ("route_to_100g_master", true),
        ("warmup_atomic_complete", true),
        ("warmup_immediate", true),
        ("warmup_separate_process", true),
        ("warmup_same_path", true),
        ("end_to_end_boundary_order", true),
        ("sample_sequence_valid", true),
        ("sample_gap_valid", true),
        ("counters_valid", true),
        (
            "no_unrelated_flow",
            value.observation.no_unrelated_flow
                && reject_placeholder(
                    "raw unrelated-flow evidence",
                    &value.observation.unrelated_flow_evidence,
                )
                .is_ok(),
        ),
        ("packet_classification", true),
        (
            "scalar_equal",
            value.result.canonical_scaled_integer
                == config.expected_canonical_scaled_integer,
        ),
        ("bc_operation_contract_valid", true),
        (
            "process_success",
            value
                .admission_checks
                .get("process_success")
                .copied()
                .unwrap_or(false),
        ),
        ("round_ledger_opened", true),
    ]);
    for (name, expected) in recomputed {
        if value.admission_checks.get(name) != Some(&expected) {
            bail!("raw admission check {name} is inconsistent with evidence");
        }
    }
    Ok(())
}

fn validate_raw_invariants(value: &RawRecord, row: &RunRow) -> Result<()> {
    if value.schema_version != "lakehouse.raw-record.v2"
        || value.record_id != row.record_id
        || value.global_order != row.global_order
        || value.experiment != row.experiment
        || value.cycle != row.cycle
        || value.position != row.position
        || value.path != row.path
        || value.record_state != "complete"
        || !value.complete
    {
        bail!("raw record minimum identity/state invariant is invalid");
    }
    if value
        .admission_checks
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != required_check_names()
    {
        bail!("raw record admission-check key set is not exact");
    }
    let failures: Vec<_> = value
        .admission_checks
        .iter()
        .filter_map(|(name, pass)| (!*pass).then_some(name.clone()))
        .collect();
    if value.admission_failures != failures
        || value.admitted != failures.is_empty()
    {
        bail!("raw admitted/failure invariant is invalid");
    }
    Ok(())
}

fn atomic_publish<T: Serialize>(final_path: &Path, value: &T) -> Result<()> {
    atomic_publish_new(final_path, value)
}

fn serialized_json_line<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = ::serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn rename_noreplace(source: &Path, destination: &Path) -> Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .context("immutable partial path contains NUL")?;
    let destination = CString::new(destination.as_os_str().as_bytes())
        .context("immutable final path contains NUL")?;
    // Linux renameat2 with RENAME_NOREPLACE is the publication primitive
    // registered by the evidence contract. It atomically moves the complete
    // partial inode and refuses an existing destination.
    let result = unsafe {
        ::libc::renameat2(
            ::libc::AT_FDCWD,
            source.as_ptr(),
            ::libc::AT_FDCWD,
            destination.as_ptr(),
            ::libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .context("rename immutable partial with RENAME_NOREPLACE");
    }
    Ok(())
}

fn atomic_publish_new<T: Serialize>(
    final_path: &Path,
    value: &T,
) -> Result<()> {
    let file_name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("immutable final filename is not UTF-8")?;
    let partial_path =
        final_path.with_file_name(format!("{file_name}.partial"));
    let expected = serialized_json_line(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial_path)
        .with_context(|| format!("create {}", partial_path.display()))?;
    let publish = (|| -> Result<()> {
        file.write_all(&expected)?;
        file.sync_all()?;
        drop(file);
        rename_noreplace(&partial_path, final_path).with_context(|| {
            format!(
                "atomically publish new immutable final {}",
                final_path.display()
            )
        })?;
        if fs::read(final_path)? != expected {
            bail!("immutable final failed exact byte read-back");
        }
        File::open(
            final_path
                .parent()
                .context("immutable final path has no parent")?,
        )?
        .sync_all()?;
        Ok(())
    })();
    if publish.is_err() {
        let _ = fs::remove_file(&partial_path);
    }
    publish
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("inspect path entry {}", path.display())),
    }
}

fn publish_or_verify_exact<T: Serialize>(
    final_path: &Path,
    value: &T,
) -> Result<()> {
    let file_name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("immutable final filename is not UTF-8")?;
    let partial_path =
        final_path.with_file_name(format!("{file_name}.partial"));
    let final_exists = path_entry_exists(final_path)?;
    let partial_exists = path_entry_exists(&partial_path)?;
    if final_exists && partial_exists {
        bail!(
            "immutable support object has both final and partial names: {}",
            final_path.display()
        );
    }
    let expected = serialized_json_line(value)?;
    if final_exists {
        require_direct_regular_file(final_path, "immutable support object")?;
        if fs::read(final_path)? != expected {
            bail!(
                "existing immutable support object is not byte-identical: {}",
                final_path.display()
            );
        }
        return Ok(());
    }
    if partial_exists {
        require_direct_regular_file(
            &partial_path,
            "immutable support partial object",
        )?;
        if fs::read(&partial_path)? != expected {
            bail!(
                "existing immutable support partial is not byte-identical: {}",
                partial_path.display()
            );
        }
        File::open(&partial_path)?.sync_all()?;
        rename_noreplace(&partial_path, final_path)?;
        if fs::read(final_path)? != expected {
            bail!("resumed immutable support failed exact byte read-back");
        }
        File::open(
            final_path
                .parent()
                .context("immutable support path has no parent")?,
        )?
        .sync_all()?;
        return Ok(());
    }
    atomic_publish_new(final_path, value)
}

fn require_direct_regular_file(path: &Path, name: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {name} {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
    {
        bail!("{name} is empty, a symlink, or not a regular file");
    }
    Ok(())
}

fn validate_analytical_client_execution_identity(
    config: &FrozenConfig,
    node_name: Option<&str>,
    pod_name: Option<&str>,
    pod_uid: Option<&str>,
    site: &Site,
) -> Result<()> {
    validate_analytical_client_placement_identity(
        &config.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )
}

fn validate_analytical_client_placement_identity(
    placement: &FrozenPlacement,
    node_name: Option<&str>,
    pod_name: Option<&str>,
    pod_uid: Option<&str>,
    site: &Site,
) -> Result<()> {
    if node_name != Some(placement.client_node.as_str())
        || pod_name != Some(placement.client_pod_name.as_str())
        || pod_uid != Some(placement.client_pod_uid.as_str())
        || placement.client_node != site.client_node()
    {
        bail!("command is not executing in the frozen analytical-client pod");
    }
    Ok(())
}

fn validate_finalizer_layout(args: &FinalizeCaptureArgs) -> Result<()> {
    let ledger_root = fs::canonicalize(&args.ledger_root)
        .context("canonicalize capture ledger root")?;
    let evidence_dir = fs::canonicalize(&args.evidence_dir)
        .context("canonicalize capture evidence root")?;
    let expected_evidence = ledger_root
        .join("evidence/final")
        .canonicalize()
        .context("canonicalize campaign evidence/final")?;
    let run_sheet = fs::canonicalize(&args.run_sheet)
        .context("canonicalize capture run sheet")?;
    let expected_run_sheet = ledger_root
        .join("RUN-SHEET.csv")
        .canonicalize()
        .context("canonicalize campaign RUN-SHEET.csv")?;
    if evidence_dir != expected_evidence || run_sheet != expected_run_sheet {
        bail!(
            "capture finalizer inputs do not share the analyzer's campaign root"
        );
    }
    Ok(())
}

fn validate_finalizer_template_locations(
    args: &FinalizeCaptureArgs,
) -> Result<()> {
    let evidence_dir = fs::canonicalize(&args.evidence_dir)?;
    for (name, template) in [
        ("capture-round", &args.rounds_template),
        ("final-resource", &args.resource_template),
        ("final-environment", &args.environment_template),
    ] {
        if fs::canonicalize(template)?.starts_with(&evidence_dir) {
            bail!(
                "{name} controller template is inside immutable evidence root"
            );
        }
    }
    Ok(())
}

fn json_string<'a>(
    value: &'a ::serde_json::Value,
    pointer: &str,
    name: &str,
) -> Result<&'a str> {
    value
        .pointer(pointer)
        .and_then(::serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("Kubernetes observation omits {name}"))
}

fn json_array<'a>(
    value: &'a ::serde_json::Value,
    pointer: &str,
    name: &str,
) -> Result<&'a Vec<::serde_json::Value>> {
    value
        .pointer(pointer)
        .and_then(::serde_json::Value::as_array)
        .with_context(|| format!("Kubernetes observation omits {name}"))
}

fn ensure_not_deleting(value: &::serde_json::Value, name: &str) -> Result<()> {
    if value
        .pointer("/metadata/deletionTimestamp")
        .is_some_and(|value| !value.is_null())
    {
        bail!("observed {name} is being deleted");
    }
    Ok(())
}

fn named_list_item<'a>(
    list: &'a ::serde_json::Value,
    name: &str,
    kind: &str,
) -> Result<&'a ::serde_json::Value> {
    let matches = json_array(list, "/items", kind)?
        .iter()
        .filter(|item| {
            item.pointer("/metadata/name")
                .and_then(::serde_json::Value::as_str)
                == Some(name)
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        bail!(
            "Kubernetes observation must contain exactly one {kind} named {name}"
        );
    }
    Ok(matches[0])
}

fn parse_kubernetes_bytes(value: &str) -> Result<u64> {
    let split = value
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(value.len());
    if split == 0 {
        bail!("Kubernetes byte quantity has no integer magnitude");
    }
    let magnitude: u64 = value[..split]
        .parse()
        .context("invalid Kubernetes byte quantity magnitude")?;
    let multiplier = match &value[split..] {
        "" => 1_u64,
        "Ki" => 1_u64 << 10,
        "Mi" => 1_u64 << 20,
        "Gi" => 1_u64 << 30,
        "Ti" => 1_u64 << 40,
        "K" => 1_000_u64,
        "M" => 1_000_000_u64,
        "G" => 1_000_000_000_u64,
        "T" => 1_000_000_000_000_u64,
        suffix => bail!("unsupported Kubernetes byte quantity suffix {suffix}"),
    };
    magnitude
        .checked_mul(multiplier)
        .context("Kubernetes byte quantity overflow")
}

fn pod_container_names(
    pod: &::serde_json::Value,
    pointer: &str,
) -> Result<BTreeSet<String>> {
    json_array(pod, pointer, pointer)?
        .iter()
        .map(|container| {
            json_string(container, "/name", "container name").map(str::to_owned)
        })
        .collect()
}

fn pod_restart_count(pod: &::serde_json::Value) -> Result<u64> {
    let required = pod_container_names(pod, "/spec/containers")?;
    let statuses =
        json_array(pod, "/status/containerStatuses", "container statuses")?;
    let observed = statuses
        .iter()
        .map(|status| {
            json_string(status, "/name", "container status name")
                .map(str::to_owned)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if observed != required
        || statuses.iter().any(|status| {
            status.pointer("/ready") != Some(&::serde_json::Value::Bool(true))
                || json_string(status, "/imageID", "container image ID")
                    .is_err()
        })
    {
        bail!("Pod container status set or readiness is not exact");
    }
    let mut total = 0_u64;
    for pointer in [
        "/status/initContainerStatuses",
        "/status/containerStatuses",
        "/status/ephemeralContainerStatuses",
    ] {
        let Some(statuses) = pod.pointer(pointer) else {
            continue;
        };
        let statuses = statuses
            .as_array()
            .with_context(|| format!("Pod status {pointer} is not an array"))?;
        for status in statuses {
            total = total
                .checked_add(
                    status
                        .pointer("/restartCount")
                        .and_then(::serde_json::Value::as_u64)
                        .context("Pod status omits restartCount")?,
                )
                .context("Pod restart count overflow")?;
        }
    }
    Ok(total)
}

fn validate_ready_pod(
    pod: &::serde_json::Value,
    name: &str,
    uid: &str,
    node: &str,
    pod_ip: &str,
) -> Result<u64> {
    ensure_not_deleting(pod, name)?;
    if json_string(pod, "/metadata/name", "Pod name")? != name
        || json_string(pod, "/metadata/uid", "Pod UID")? != uid
        || json_string(pod, "/spec/nodeName", "Pod node")? != node
        || json_string(pod, "/status/podIP", "Pod IP")? != pod_ip
        || json_string(pod, "/status/phase", "Pod phase")? != "Running"
    {
        bail!("Pod {name} differs from frozen placement");
    }
    let ready = json_array(pod, "/status/conditions", "Pod conditions")?
        .iter()
        .filter(|condition| {
            condition
                .pointer("/type")
                .and_then(::serde_json::Value::as_str)
                == Some("Ready")
        })
        .collect::<Vec<_>>();
    if ready.len() != 1
        || ready[0]
            .pointer("/status")
            .and_then(::serde_json::Value::as_str)
            != Some("True")
    {
        bail!("Pod {name} does not have one true Ready condition");
    }
    pod_restart_count(pod)
}

fn pod_claim_mounts(
    pod: &::serde_json::Value,
    claim: &str,
) -> Result<Vec<bool>> {
    let mut volume_names = BTreeSet::new();
    let Some(volumes) = pod.pointer("/spec/volumes") else {
        return Ok(Vec::new());
    };
    for volume in volumes.as_array().context("Pod volumes is not an array")? {
        if volume
            .pointer("/persistentVolumeClaim/claimName")
            .and_then(::serde_json::Value::as_str)
            == Some(claim)
        {
            volume_names.insert(
                json_string(volume, "/name", "PVC volume name")?.to_owned(),
            );
        }
    }
    let mut mounts = Vec::new();
    for pointer in [
        "/spec/initContainers",
        "/spec/containers",
        "/spec/ephemeralContainers",
    ] {
        let Some(containers) = pod.pointer(pointer) else {
            continue;
        };
        for container in containers
            .as_array()
            .with_context(|| format!("Pod {pointer} is not an array"))?
        {
            let Some(volume_mounts) = container.pointer("/volumeMounts") else {
                continue;
            };
            for mount in volume_mounts
                .as_array()
                .context("Pod volumeMounts is not an array")?
            {
                if volume_names.contains(json_string(
                    mount,
                    "/name",
                    "volumeMount name",
                )?) {
                    mounts.push(
                        mount
                            .pointer("/readOnly")
                            .and_then(::serde_json::Value::as_bool)
                            .unwrap_or(false),
                    );
                }
            }
        }
    }
    if !volume_names.is_empty() && mounts.is_empty() {
        bail!("Pod declares the PVC without mounting it");
    }
    Ok(mounts)
}

fn pod_has_any_volume_mount(pod: &::serde_json::Value) -> Result<bool> {
    for pointer in [
        "/spec/initContainers",
        "/spec/containers",
        "/spec/ephemeralContainers",
    ] {
        let Some(containers) = pod.pointer(pointer) else {
            continue;
        };
        for container in containers
            .as_array()
            .with_context(|| format!("Pod {pointer} is not an array"))?
        {
            if container
                .pointer("/volumeMounts")
                .and_then(::serde_json::Value::as_array)
                .is_some_and(|mounts| !mounts.is_empty())
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn pod_container_image_identity(
    pod: &::serde_json::Value,
    container_name: &str,
) -> Result<(String, String)> {
    let containers = json_array(pod, "/spec/containers", "Pod containers")?
        .iter()
        .filter(|container| {
            container
                .pointer("/name")
                .and_then(::serde_json::Value::as_str)
                == Some(container_name)
        })
        .collect::<Vec<_>>();
    let statuses =
        json_array(pod, "/status/containerStatuses", "Pod container statuses")?
            .iter()
            .filter(|status| {
                status
                    .pointer("/name")
                    .and_then(::serde_json::Value::as_str)
                    == Some(container_name)
            })
            .collect::<Vec<_>>();
    if containers.len() != 1 || statuses.len() != 1 {
        bail!("Pod does not contain one exact {container_name} image identity");
    }
    Ok((
        json_string(containers[0], "/image", "container image reference")?
            .to_owned(),
        json_string(statuses[0], "/imageID", "container image ID")?.to_owned(),
    ))
}

fn image_has_version(image: &str, version: &str) -> bool {
    [format!(":{version}"), format!(":v{version}")]
        .iter()
        .any(|needle| {
            image.find(needle).is_some_and(|offset| {
                let end = offset + needle.len();
                end == image.len() || image.as_bytes().get(end) == Some(&b'@')
            })
        })
}

struct ControllerSnapshots<'a> {
    namespace: &'a ::serde_json::Value,
    pvcs: &'a ::serde_json::Value,
    pv: &'a ::serde_json::Value,
    storage_class: &'a ::serde_json::Value,
    pods: &'a ::serde_json::Value,
    client_node: &'a ::serde_json::Value,
    storage_node: &'a ::serde_json::Value,
    kubernetes_version: &'a ::serde_json::Value,
    rook_operator: &'a ::serde_json::Value,
    ceph_cluster: &'a ::serde_json::Value,
}

fn controller_observations_from_snapshots(
    config: &FrozenConfig,
    final_record_id: &str,
    final_raw_sha256: &str,
    snapshots: &ControllerSnapshots<'_>,
) -> Result<(ResourceFinalObservation, EnvironmentFinalObservation)> {
    let isolation = &config.resource_isolation;
    let placement = &config.placement;
    ensure_not_deleting(snapshots.namespace, "namespace")?;
    if json_string(snapshots.namespace, "/metadata/name", "namespace name")?
        != isolation.namespace
        || json_string(snapshots.namespace, "/metadata/uid", "namespace UID")?
            != isolation.namespace_uid
    {
        bail!("namespace differs from frozen resource isolation");
    }

    let pvc = named_list_item(
        snapshots.pvcs,
        &isolation.persistent_volume_claim,
        "PVC",
    )?;
    ensure_not_deleting(pvc, "PVC")?;
    for rejected in &isolation.rejected_prior_resources {
        if json_array(snapshots.pvcs, "/items", "PVC list")?
            .iter()
            .any(|item| {
                item.pointer("/metadata/name")
                    .and_then(::serde_json::Value::as_str)
                    == Some(rejected)
            })
        {
            bail!("a rejected prior PVC is present in the active namespace");
        }
    }
    let access_modes =
        json_array(pvc, "/spec/accessModes", "PVC access modes")?
            .iter()
            .map(|mode| {
                mode.as_str()
                    .context("PVC access mode is not a string")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>>>()?;
    if json_string(pvc, "/metadata/uid", "PVC UID")? != isolation.pvc_uid
        || json_string(pvc, "/spec/volumeName", "PVC PV name")?
            != isolation.pv_name
        || json_string(pvc, "/spec/storageClassName", "PVC storage class")?
            != isolation.storage_class
        || access_modes != [isolation.access_mode.clone()]
        || parse_kubernetes_bytes(json_string(
            pvc,
            "/spec/resources/requests/storage",
            "PVC requested capacity",
        )?)? != isolation.requested_capacity_bytes
        || json_string(pvc, "/status/phase", "PVC phase")? != "Bound"
    {
        bail!("PVC differs from frozen resource isolation");
    }

    ensure_not_deleting(snapshots.pv, "PV")?;
    let pv_access_modes =
        json_array(snapshots.pv, "/spec/accessModes", "PV access modes")?
            .iter()
            .map(|mode| {
                mode.as_str()
                    .context("PV access mode is not a string")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>>>()?;
    if json_string(snapshots.pv, "/metadata/name", "PV name")?
        != isolation.pv_name
        || json_string(snapshots.pv, "/metadata/uid", "PV UID")?
            != isolation.pv_uid
        || json_string(
            snapshots.pv,
            "/spec/storageClassName",
            "PV storage class",
        )? != isolation.storage_class
        || pv_access_modes != [isolation.access_mode.clone()]
        || json_string(
            snapshots.pv,
            "/spec/claimRef/namespace",
            "PV claim namespace",
        )? != isolation.namespace
        || json_string(snapshots.pv, "/spec/claimRef/name", "PV claim name")?
            != isolation.persistent_volume_claim
        || json_string(snapshots.pv, "/spec/claimRef/uid", "PV claim UID")?
            != isolation.pvc_uid
        || json_string(snapshots.pv, "/status/phase", "PV phase")? != "Bound"
    {
        bail!("PV differs from frozen resource isolation");
    }
    if json_string(
        snapshots.storage_class,
        "/metadata/name",
        "StorageClass name",
    )? != isolation.storage_class
    {
        bail!("StorageClass differs from frozen resource isolation");
    }

    let client = named_list_item(
        snapshots.pods,
        &placement.client_pod_name,
        "client Pod",
    )?;
    let storage = named_list_item(
        snapshots.pods,
        &placement.storage_pod_name,
        "storage Pod",
    )?;
    let client_restarts = validate_ready_pod(
        client,
        &placement.client_pod_name,
        &placement.client_pod_uid,
        &placement.client_node,
        &config.network.client_pod_ip,
    )?;
    let storage_restarts = validate_ready_pod(
        storage,
        &placement.storage_pod_name,
        &placement.storage_pod_uid,
        &placement.storage_node,
        &config.network.storage_pod_ip,
    )?;
    if client_restarts != 0 || storage_restarts != 0 {
        bail!("a frozen Pod restarted during capture");
    }
    let (client_image, client_image_id) =
        pod_container_image_identity(client, "client")?;
    if config.environment.identities.get(CAPTURE_CLIENT_IMAGE_KEY)
        != Some(&client_image)
        || config
            .environment
            .identities
            .get(CAPTURE_CLIENT_IMAGE_ID_KEY)
            != Some(&client_image_id)
    {
        bail!("client container image differs from the frozen identity");
    }
    let client_no_mount = !pod_has_any_volume_mount(client)?;
    let storage_mounts =
        pod_claim_mounts(storage, &isolation.persistent_volume_claim)?;
    if !client_no_mount
        || storage_mounts.is_empty()
        || storage_mounts.iter().any(|read_only| !read_only)
    {
        bail!("frozen client/storage mount placement is not exact");
    }
    let mut pvc_mounted_by_pod_uids = Vec::new();
    for pod in json_array(snapshots.pods, "/items", "Pod list")? {
        if !pod_claim_mounts(pod, &isolation.persistent_volume_claim)?
            .is_empty()
        {
            pvc_mounted_by_pod_uids.push(
                json_string(pod, "/metadata/uid", "PVC-mounted Pod UID")?
                    .to_owned(),
            );
        }
    }
    pvc_mounted_by_pod_uids.sort();
    if pvc_mounted_by_pod_uids != [placement.storage_pod_uid.clone()] {
        bail!("the frozen PVC is mounted by an unexpected Pod");
    }

    for (node, expected_name, os_key, kernel_key) in [
        (
            snapshots.client_node,
            placement.client_node.as_str(),
            "client_os",
            "client_kernel",
        ),
        (
            snapshots.storage_node,
            placement.storage_node.as_str(),
            "storage_os",
            "storage_kernel",
        ),
    ] {
        if json_string(node, "/metadata/name", "node name")? != expected_name
            || !json_string(node, "/status/nodeInfo/osImage", "node OS")?
                .starts_with(&config.environment.identities[os_key])
            || !json_string(
                node,
                "/status/nodeInfo/kernelVersion",
                "node kernel",
            )?
            .starts_with(&config.environment.identities[kernel_key])
        {
            bail!("node environment differs from frozen identity");
        }
    }
    let server_version = json_string(
        snapshots.kubernetes_version,
        "/serverVersion/gitVersion",
        "Kubernetes server version",
    )?;
    if server_version.strip_prefix('v')
        != Some(config.environment.identities["kubernetes"].as_str())
    {
        bail!("Kubernetes server differs from frozen identity");
    }
    let rook_images = json_array(
        snapshots.rook_operator,
        "/spec/template/spec/containers",
        "Rook operator containers",
    )?;
    if rook_images.len() != 1
        || !image_has_version(
            json_string(&rook_images[0], "/image", "Rook operator image")?,
            &config.environment.identities["rook"],
        )
    {
        bail!("Rook operator differs from frozen identity");
    }
    let ceph_image = json_string(
        snapshots.ceph_cluster,
        "/spec/cephVersion/image",
        "Ceph cluster image",
    )?;
    if !image_has_version(ceph_image, &config.environment.identities["ceph"]) {
        bail!("Ceph cluster differs from frozen identity");
    }
    let storage_containers =
        json_array(storage, "/spec/containers", "storage Pod containers")?;
    let versity = storage_containers
        .iter()
        .filter(|container| {
            container
                .pointer("/name")
                .and_then(::serde_json::Value::as_str)
                == Some("versitygw-readonly")
        })
        .collect::<Vec<_>>();
    let storage_statuses = json_array(
        storage,
        "/status/containerStatuses",
        "storage Pod container statuses",
    )?;
    let versity_status = storage_statuses
        .iter()
        .filter(|status| {
            status
                .pointer("/name")
                .and_then(::serde_json::Value::as_str)
                == Some("versitygw-readonly")
        })
        .collect::<Vec<_>>();
    if versity.len() != 1 {
        bail!("storage Pod does not contain exactly one VersityGW container");
    }
    if versity_status.len() != 1 {
        bail!(
            "storage Pod does not contain exactly one VersityGW runtime status"
        );
    }
    if !image_has_version(
        json_string(versity_status[0], "/imageID", "VersityGW runtime image")?,
        &config.environment.identities["versitygw"],
    ) {
        bail!("VersityGW differs from frozen identity");
    }

    let resource = ResourceFinalObservation {
        schema_version: "lakehouse.resource-final-observation.v1".to_owned(),
        controller_observation_complete: true,
        observed_after_record_id: final_record_id.to_owned(),
        observed_after_raw_sha256: final_raw_sha256.to_owned(),
        client_node: placement.client_node.clone(),
        storage_node: placement.storage_node.clone(),
        client_pod_uid: placement.client_pod_uid.clone(),
        storage_pod_uid: placement.storage_pod_uid.clone(),
        namespace: isolation.namespace.clone(),
        namespace_uid: isolation.namespace_uid.clone(),
        persistent_volume_claim: isolation.persistent_volume_claim.clone(),
        rejected_prior_resources: isolation.rejected_prior_resources.clone(),
        pvc_uid: isolation.pvc_uid.clone(),
        pv_name: isolation.pv_name.clone(),
        pv_uid: isolation.pv_uid.clone(),
        storage_class: isolation.storage_class.clone(),
        access_mode: isolation.access_mode.clone(),
        requested_capacity_bytes: isolation.requested_capacity_bytes,
        client_pod_restart_count: client_restarts,
        storage_pod_restart_count: storage_restarts,
        pvc_mounted_by_pod_uids,
        storage_unchanged_during_capture: true,
        no_restart: true,
        no_migration: true,
        no_remount: true,
        only_storage_pod_mounted_pvc: true,
        client_had_no_volume_mount: true,
        // Creating this immutable controller observation records the cleanup
        // request for the exact bound namespace and PVC; it does not delete it.
        cleanup_request_recorded: true,
    };
    let environment = EnvironmentFinalObservation {
        schema_version: "lakehouse.environment-final-observation.v1".to_owned(),
        controller_observation_complete: true,
        observed_after_record_id: final_record_id.to_owned(),
        observed_after_raw_sha256: final_raw_sha256.to_owned(),
        identities: config.environment.identities.clone(),
        remained_fixed: true,
    };
    validate_resource_final_observation(
        &resource,
        config,
        final_record_id,
        final_raw_sha256,
    )?;
    validate_environment_final_observation(
        &environment,
        config,
        final_record_id,
        final_raw_sha256,
    )?;
    Ok((resource, environment))
}

fn kubectl_json(
    arguments: &[&str],
    site: &Site,
) -> Result<::serde_json::Value> {
    let output = Command::new("kubectl")
        .args([
            "--kubeconfig",
            site.kubeconfig.as_str(),
            "--context",
            site.kube_context.as_str(),
        ])
        .args(arguments)
        .output()
        .context("execute controller kubectl observation")?;
    if !output.status.success() {
        bail!(
            "controller kubectl observation failed with status {}",
            output.status
        );
    }
    ::serde_json::from_slice(&output.stdout)
        .context("parse controller kubectl JSON observation")
}

fn validate_controller_output_locations(
    args: &ObserveControllerArgs,
) -> Result<()> {
    let evidence_root = fs::canonicalize(&args.evidence_dir)?;
    let mut resolved_outputs = Vec::new();
    for output in [&args.resource_output, &args.environment_output] {
        let parent = output
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(parent)
            .context("canonicalize controller observation output parent")?;
        let file_name = output
            .file_name()
            .context("controller observation output has no filename")?;
        let resolved = parent.join(file_name);
        if resolved.starts_with(&evidence_root) {
            bail!("controller observation output is inside immutable evidence");
        }
        resolved_outputs.push(resolved);
    }
    if resolved_outputs[0] == resolved_outputs[1] {
        bail!("controller observation outputs are not distinct");
    }
    Ok(())
}

fn observe_controller(args: &ObserveControllerArgs, site: &Site) -> Result<()> {
    require_direct_regular_file(&args.run_sheet, "run sheet")?;
    require_direct_regular_file(&args.config, "frozen config")?;
    validate_frozen_config_path(&args.config, &args.evidence_dir)?;
    validate_controller_output_locations(args)?;
    let rows = load_run_sheet(&args.run_sheet)?;
    let config: FrozenConfig = read_json(&args.config)?;
    validate_config(&config, site)?;
    validate_config_for_run_sheet(&config, &rows)?;
    validate_frozen_evidence_files(&config, &args.evidence_dir, site)?;
    validate_complete_record_set(&rows, &config, &args.evidence_dir, site)?;
    let final_row = rows.last().context("run sheet has no final record")?;
    let final_raw_bytes = fs::read(
        args.evidence_dir
            .join("raw")
            .join(format!("{}.json", final_row.record_id)),
    )?;
    let final_raw_sha256 = sha256_hex(&final_raw_bytes);

    let namespace = kubectl_json(
        &[
            "get",
            "namespace",
            &config.resource_isolation.namespace,
            "-o",
            "json",
        ],
        site,
    )?;
    let pvcs = kubectl_json(
        &[
            "-n",
            &config.resource_isolation.namespace,
            "get",
            "pvc",
            "-o",
            "json",
        ],
        site,
    )?;
    let pv = kubectl_json(
        &[
            "get",
            "pv",
            &config.resource_isolation.pv_name,
            "-o",
            "json",
        ],
        site,
    )?;
    let storage_class = kubectl_json(
        &[
            "get",
            "storageclass",
            &config.resource_isolation.storage_class,
            "-o",
            "json",
        ],
        site,
    )?;
    let rook_namespace = json_string(
        &storage_class,
        "/parameters/clusterID",
        "Rook cluster namespace",
    )?
    .to_owned();
    let pods = kubectl_json(
        &[
            "-n",
            &config.resource_isolation.namespace,
            "get",
            "pods",
            "-o",
            "json",
        ],
        site,
    )?;
    let client_node = kubectl_json(
        &["get", "node", &config.placement.client_node, "-o", "json"],
        site,
    )?;
    let storage_node = kubectl_json(
        &["get", "node", &config.placement.storage_node, "-o", "json"],
        site,
    )?;
    let kubernetes_version = kubectl_json(&["version", "-o", "json"], site)?;
    let rook_operator = kubectl_json(
        &[
            "-n",
            &rook_namespace,
            "get",
            "deployment",
            "rook-ceph-operator",
            "-o",
            "json",
        ],
        site,
    )?;
    let ceph_clusters = kubectl_json(
        &["-n", &rook_namespace, "get", "cephcluster", "-o", "json"],
        site,
    )?;
    let ceph_cluster_items =
        json_array(&ceph_clusters, "/items", "Ceph cluster list")?;
    if ceph_cluster_items.len() != 1 {
        bail!("Rook namespace does not contain exactly one Ceph cluster");
    }
    let ceph_cluster_name = json_string(
        &ceph_cluster_items[0],
        "/metadata/name",
        "Ceph cluster name",
    )?
    .to_owned();
    let ceph_cluster = kubectl_json(
        &[
            "-n",
            &rook_namespace,
            "get",
            "cephcluster",
            &ceph_cluster_name,
            "-o",
            "json",
        ],
        site,
    )?;
    let snapshots = ControllerSnapshots {
        namespace: &namespace,
        pvcs: &pvcs,
        pv: &pv,
        storage_class: &storage_class,
        pods: &pods,
        client_node: &client_node,
        storage_node: &storage_node,
        kubernetes_version: &kubernetes_version,
        rook_operator: &rook_operator,
        ceph_cluster: &ceph_cluster,
    };
    let (resource, environment) = controller_observations_from_snapshots(
        &config,
        &final_row.record_id,
        &final_raw_sha256,
        &snapshots,
    )?;
    publish_or_verify_exact(&args.resource_output, &resource)?;
    publish_or_verify_exact(&args.environment_output, &environment)?;
    let resource_readback: ResourceFinalObservation =
        read_json(&args.resource_output)?;
    let environment_readback: EnvironmentFinalObservation =
        read_json(&args.environment_output)?;
    if resource_readback != resource || environment_readback != environment {
        bail!("controller observation failed exact read-back");
    }
    println!(
        "published_controller_observations={},{}",
        args.resource_output.display(),
        args.environment_output.display()
    );
    Ok(())
}

fn validate_preregistration(
    ledger_root: &Path,
    config: &FrozenConfig,
) -> Result<()> {
    let path = ledger_root.join("PRE-REGISTRATION.md");
    require_direct_regular_file(&path, "pre-registration")?;
    let text = fs::read_to_string(path)?;
    if text.contains("<OPENING-GATE:PENDING") {
        bail!("pre-registration still contains an unresolved opening gate");
    }
    for required in [
        config.network.client_pod_ip.as_str(),
        config.network.storage_pod_ip.as_str(),
        config.network.s3_endpoint.as_str(),
        config.network.result_return_endpoint.as_str(),
        config.resource_isolation.namespace.as_str(),
        config.resource_isolation.persistent_volume_claim.as_str(),
    ] {
        if !text.contains(required) {
            bail!("pre-registration omits a resolved frozen identity");
        }
    }
    Ok(())
}

fn validate_resource_final_observation(
    value: &ResourceFinalObservation,
    config: &FrozenConfig,
    final_record_id: &str,
    final_raw_sha256: &str,
) -> Result<()> {
    let isolation = &config.resource_isolation;
    let placement = &config.placement;
    if value.schema_version != "lakehouse.resource-final-observation.v1"
        || !value.controller_observation_complete
        || value.observed_after_record_id != final_record_id
        || value.observed_after_raw_sha256 != final_raw_sha256
        || value.client_node != placement.client_node
        || value.storage_node != placement.storage_node
        || value.client_pod_uid != placement.client_pod_uid
        || value.storage_pod_uid != placement.storage_pod_uid
        || value.namespace != isolation.namespace
        || value.namespace_uid != isolation.namespace_uid
        || value.persistent_volume_claim != isolation.persistent_volume_claim
        || value.rejected_prior_resources != isolation.rejected_prior_resources
        || value.pvc_uid != isolation.pvc_uid
        || value.pv_name != isolation.pv_name
        || value.pv_uid != isolation.pv_uid
        || value.storage_class != isolation.storage_class
        || value.access_mode != isolation.access_mode
        || value.requested_capacity_bytes != isolation.requested_capacity_bytes
        || value.client_pod_restart_count != 0
        || value.storage_pod_restart_count != 0
        || value.pvc_mounted_by_pod_uids != [placement.storage_pod_uid.clone()]
        || !value.storage_unchanged_during_capture
        || !value.no_restart
        || !value.no_migration
        || !value.no_remount
        || !value.only_storage_pod_mounted_pvc
        || !value.client_had_no_volume_mount
        || !value.cleanup_request_recorded
    {
        bail!(
            "controller final-resource observation differs from frozen state"
        );
    }
    Ok(())
}

fn validate_environment_final_observation(
    value: &EnvironmentFinalObservation,
    config: &FrozenConfig,
    final_record_id: &str,
    final_raw_sha256: &str,
) -> Result<()> {
    if value.schema_version != "lakehouse.environment-final-observation.v1"
        || !value.controller_observation_complete
        || value.observed_after_record_id != final_record_id
        || value.observed_after_raw_sha256 != final_raw_sha256
        || !value.remained_fixed
        || value.identities != config.environment.identities
    {
        bail!(
            "controller final-environment observation differs from frozen state"
        );
    }
    Ok(())
}

fn resource_final_evidence(
    value: &ResourceFinalObservation,
    observed_monotonic_ns: u64,
) -> ResourceFinalEvidence {
    ResourceFinalEvidence {
        schema_version: "lakehouse.resource-final.v1".to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        observed_monotonic_ns,
        client_node: value.client_node.clone(),
        storage_node: value.storage_node.clone(),
        client_pod_uid: value.client_pod_uid.clone(),
        storage_pod_uid: value.storage_pod_uid.clone(),
        namespace: value.namespace.clone(),
        namespace_uid: value.namespace_uid.clone(),
        persistent_volume_claim: value.persistent_volume_claim.clone(),
        rejected_prior_resources: value.rejected_prior_resources.clone(),
        pvc_uid: value.pvc_uid.clone(),
        pv_name: value.pv_name.clone(),
        pv_uid: value.pv_uid.clone(),
        storage_class: value.storage_class.clone(),
        access_mode: value.access_mode.clone(),
        requested_capacity_bytes: value.requested_capacity_bytes,
        client_pod_restart_count: value.client_pod_restart_count,
        storage_pod_restart_count: value.storage_pod_restart_count,
        pvc_mounted_by_pod_uids: value.pvc_mounted_by_pod_uids.clone(),
        storage_unchanged_during_capture: value
            .storage_unchanged_during_capture,
        no_restart: value.no_restart,
        no_migration: value.no_migration,
        no_remount: value.no_remount,
        only_storage_pod_mounted_pvc: value.only_storage_pod_mounted_pvc,
        client_had_no_volume_mount: value.client_had_no_volume_mount,
    }
}

fn environment_final_evidence(
    value: &EnvironmentFinalObservation,
    observed_monotonic_ns: u64,
) -> EnvironmentFinalEvidence {
    EnvironmentFinalEvidence {
        schema_version: "lakehouse.environment-final.v1".to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        observed_monotonic_ns,
        identities: value.identities.clone(),
        remained_fixed: value.remained_fixed,
    }
}

fn ledger_text<'a>(text: &'a str, label: &str) -> Result<&'a str> {
    let matches = text
        .lines()
        .filter_map(|line| line.strip_prefix(label))
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        bail!(
            "ledger must contain exactly one {label}; observed {}",
            matches.len()
        );
    }
    let value = matches[0].trim();
    let value =
        if value.len() >= 2 && value.starts_with('`') && value.ends_with('`') {
            &value[1..value.len() - 1]
        } else {
            value
        };
    if value.is_empty() {
        bail!("ledger field {label} is empty");
    }
    Ok(value)
}

fn ledger_number_value(value: &str, label: &str) -> Result<f64> {
    let tokens = value.split_ascii_whitespace().collect::<Vec<_>>();
    if tokens.len() != 2 || tokens[1] != "s" {
        bail!("ledger number at {label} must be exactly '<number> s'");
    }
    tokens[0]
        .parse()
        .with_context(|| format!("invalid ledger number at {label}"))
}

fn ledger_number(text: &str, label: &str) -> Result<f64> {
    ledger_number_value(ledger_text(text, label)?, label)
}

fn ledger_number_any(text: &str, labels: &[&str]) -> Result<f64> {
    let mut observed = Vec::new();
    for label in labels {
        for line in text.lines() {
            if line.strip_prefix(label).is_some() {
                observed.push(*label);
            }
        }
    }
    if observed.len() != 1 {
        bail!(
            "ledger must contain exactly one registered charged-time label; observed {}",
            observed.len()
        );
    }
    ledger_number(text, observed[0])
}

fn ledger_yes(text: &str, label: &str) -> Result<bool> {
    let value = ledger_text(text, label)?;
    if value == "yes" {
        Ok(true)
    } else if value == "no" {
        Ok(false)
    } else {
        bail!("ledger has malformed yes/no value at {label}")
    }
}

fn parse_utc_z(value: &str, name: &str) -> Result<DateTime<Utc>> {
    if !value.ends_with('Z') {
        bail!("{name} is not an RFC3339 UTC Z timestamp");
    }
    Ok(DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("{name} is not an RFC3339 UTC Z timestamp"))?
        .with_timezone(&Utc))
}

fn validate_utc_z(value: &str, name: &str) -> Result<()> {
    parse_utc_z(value, name).map(|_| ())
}

fn ledger_status_is_closed(value: &str) -> bool {
    if value == "closed" {
        return true;
    }
    let Some(rest) = value.strip_prefix("Round ") else {
        return false;
    };
    let Some((number, closure)) = rest.split_once(' ') else {
        return false;
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    closure == "closed" || closure.starts_with("closed;")
}

fn capture_round_from_ledger(
    registration: &CaptureRoundRegistration,
    ledger_root: &Path,
) -> Result<(CaptureRoundEvidence, PathBuf)> {
    if registration.round_id.trim().is_empty()
        || !matches!(
            registration.phase.as_str(),
            "materialization"
                | "deployment"
                | "opening"
                | "freeze"
                | "measurement"
                | "final-capture-closure"
        )
    {
        bail!("capture-round registration has an invalid identity or phase");
    }
    reject_placeholder("capture-round ID", &registration.round_id)?;
    reject_placeholder("capture-round ledger path", &registration.ledger_path)?;
    let path = direct_confined_evidence_file(
        ledger_root,
        &registration.ledger_path,
        "capture-round ledger",
    )?;
    let text =
        fs::read_to_string(&path).context("read capture-round ledger")?;
    if !ledger_status_is_closed(ledger_text(&text, "- Status:")?) {
        bail!("capture-round ledger is not closed");
    }
    let start_utc = ledger_text(&text, "- Start UTC:")?.to_owned();
    let end_utc = ledger_text(&text, "- End UTC:")?.to_owned();
    let parsed_start_utc = parse_utc_z(&start_utc, "capture-round start")?;
    let parsed_end_utc = parse_utc_z(&end_utc, "capture-round end")?;
    let start_monotonic_seconds =
        ledger_number(&text, "- Start monotonic time:")?;
    let end_monotonic_seconds = ledger_number(&text, "- End monotonic time:")?;
    let coding_charge_seconds = ledger_number_any(
        &text,
        &[
            "- Coding charge:",
            "- Total coding charged:",
            "- Coding charged:",
            "- Coding-dominant interval charged:",
        ],
    )?;
    let exempt_experiment_runtime_seconds =
        ledger_number(&text, "- Exempt experiment runtime:")?;
    let background_handoff =
        ledger_yes(&text, "- Background workload handed off:")?;
    let result_access_deferred = ledger_yes(
        &text,
        "- Background result access deferred to a later round:",
    )?;
    if !start_monotonic_seconds.is_finite()
        || !end_monotonic_seconds.is_finite()
        || !coding_charge_seconds.is_finite()
        || !exempt_experiment_runtime_seconds.is_finite()
        || start_monotonic_seconds <= 0.0
        || end_monotonic_seconds < start_monotonic_seconds
        || parsed_end_utc < parsed_start_utc
        || coding_charge_seconds < 0.0
        || coding_charge_seconds > 3600.0
        || exempt_experiment_runtime_seconds < 0.0
        || (background_handoff && !result_access_deferred)
    {
        bail!("capture-round ledger has an inadmissible time or handoff state");
    }
    Ok((
        CaptureRoundEvidence {
            round_id: registration.round_id.clone(),
            phase: registration.phase.clone(),
            ledger_path: registration.ledger_path.clone(),
            start_utc,
            end_utc,
            start_monotonic_seconds,
            end_monotonic_seconds,
            coding_charge_seconds,
            exempt_experiment_runtime_seconds,
            coding_charge_within_3600_seconds: true,
            background_handoff,
            result_access_deferred,
        },
        path,
    ))
}

fn final_json_filenames(dir: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for item in
        fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?
    {
        let item = item?;
        if !item.file_type()?.is_file() {
            bail!("non-file entry in immutable evidence directory");
        }
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("non-UTF-8 evidence filename"))?;
        if name.ends_with(".json") {
            names.insert(name);
        } else if !name.ends_with(".partial") {
            bail!("unexpected immutable evidence file {name}");
        }
    }
    Ok(names)
}

fn validate_complete_record_set(
    rows: &[RunRow],
    config: &FrozenConfig,
    evidence_dir: &Path,
    site: &Site,
) -> Result<(u64, BTreeMap<String, String>)> {
    let prefix = existing_prefix(rows, config, evidence_dir, site)?;
    if prefix != rows.len() {
        bail!(
            "capture finalization requires all {} admitted records",
            rows.len()
        );
    }
    validate_bc_identity(rows, evidence_dir)?;
    validate_scalar_equivalence(rows, evidence_dir, config)?;

    let expected_raw = rows
        .iter()
        .map(|row| format!("{}.json", row.record_id))
        .collect::<BTreeSet<_>>();
    let expected_warmup = rows
        .iter()
        .map(|row| format!("{}.json", row.warmup_id))
        .collect::<BTreeSet<_>>();
    let expected_flow = rows
        .iter()
        .flat_map(|row| {
            [
                format!("warmup-{}.json", row.warmup_id),
                format!("timed-{}.json", row.record_id),
            ]
        })
        .collect::<BTreeSet<_>>();
    if final_json_filenames(&evidence_dir.join("raw"))? != expected_raw
        || final_json_filenames(&evidence_dir.join("warmup"))?
            != expected_warmup
        || final_json_filenames(&evidence_dir.join("flow"))? != expected_flow
    {
        bail!("raw, warm-up, or flow final JSON set is not exact");
    }

    let mut measurement_rounds = BTreeMap::new();
    let mut previous_end = None;
    let mut last_end = 0;
    for row in rows {
        let raw: RawRecord = read_json(
            &evidence_dir
                .join("raw")
                .join(format!("{}.json", row.record_id)),
        )?;
        if let Some(end) = previous_end
            && raw.warmup.completed_monotonic_ns <= end
        {
            bail!("a warm-up did not complete after the prior measurement");
        }
        previous_end = Some(raw.measurement.end.monotonic_ns);
        last_end = raw.measurement.end.monotonic_ns;
        if let Some(existing) = measurement_rounds
            .insert(raw.round.round_id.clone(), raw.round.ledger_path.clone())
            && existing != raw.round.ledger_path
        {
            bail!("one measurement round names multiple ledger paths");
        }
    }
    if last_end == 0 || measurement_rounds.is_empty() {
        bail!("capture has no final measurement or measurement round");
    }
    let expected_round_files = measurement_rounds
        .keys()
        .map(|round_id| format!("{round_id}.json"))
        .collect::<BTreeSet<_>>();
    if final_json_filenames(&evidence_dir.join("rounds"))?
        != expected_round_files
    {
        bail!("invocation-round JSON set is not exactly the measurement set");
    }
    Ok((last_end, measurement_rounds))
}

fn capture_rounds_from_template(
    template: &CaptureRoundsTemplate,
    ledger_root: &Path,
    measurement_rounds: &BTreeMap<String, String>,
) -> Result<Vec<CaptureRoundEvidence>> {
    if template.schema_version != "lakehouse.capture-rounds-template.v1"
        || template.capture_rounds.is_empty()
    {
        bail!("capture-round template is absent or has the wrong schema");
    }
    let mut result = Vec::with_capacity(template.capture_rounds.len());
    let mut ids = BTreeSet::new();
    let mut ledgers = BTreeSet::new();
    let mut canonical_ledgers = BTreeSet::new();
    let mut observed_measurement_rounds = BTreeMap::new();
    let mut previous_end = None;
    let mut previous_end_utc = None;
    let mut closure_started = false;
    for registration in &template.capture_rounds {
        if !ids.insert(registration.round_id.clone())
            || !ledgers.insert(registration.ledger_path.clone())
        {
            bail!("capture-round template contains a duplicate ID or ledger");
        }
        let (round, canonical_ledger) =
            capture_round_from_ledger(registration, ledger_root)?;
        if !canonical_ledgers.insert(canonical_ledger) {
            bail!("capture-round template aliases one canonical ledger");
        }
        if previous_end.is_some_and(|end| round.start_monotonic_seconds < end) {
            bail!("capture-round ledgers are not chronological");
        }
        let round_start_utc =
            parse_utc_z(&round.start_utc, "capture-round chronological start")?;
        let round_end_utc =
            parse_utc_z(&round.end_utc, "capture-round chronological end")?;
        if previous_end_utc.is_some_and(|end| round_start_utc < end) {
            bail!("capture-round ledger UTC intervals are not chronological");
        }
        previous_end = Some(round.end_monotonic_seconds);
        previous_end_utc = Some(round_end_utc);
        if round.phase == "final-capture-closure" {
            closure_started = true;
        } else if closure_started {
            bail!("a non-closure round follows final capture closure");
        }
        if round.phase == "measurement" {
            observed_measurement_rounds
                .insert(round.round_id.clone(), round.ledger_path.clone());
        }
        result.push(round);
    }
    if !closure_started
        || result
            .last()
            .is_none_or(|round| round.phase != "final-capture-closure")
        || &observed_measurement_rounds != measurement_rounds
    {
        bail!(
            "capture rounds do not end in closure or exactly cover measurement rounds"
        );
    }
    Ok(result)
}

fn validate_record_runtimes_against_capture_rounds(
    rows: &[RunRow],
    evidence_dir: &Path,
    rounds: &[CaptureRoundEvidence],
) -> Result<()> {
    let measurement_rounds = rounds
        .iter()
        .filter(|round| round.phase == "measurement")
        .map(|round| (round.round_id.as_str(), round))
        .collect::<BTreeMap<_, _>>();
    let mut runtime_sums = BTreeMap::<&str, f64>::new();
    for row in rows {
        let raw: RawRecord = read_json(
            &evidence_dir
                .join("raw")
                .join(format!("{}.json", row.record_id)),
        )?;
        let round = measurement_rounds
            .get(raw.round.round_id.as_str())
            .context("raw record references an absent measurement ledger")?;
        let runtime = raw.round.experiment_runtime_seconds;
        if raw.round.ledger_path != round.ledger_path
            || !runtime.is_finite()
            || runtime < 0.0
            || runtime > round.exempt_experiment_runtime_seconds + 1e-6
        {
            bail!("raw experiment runtime differs from its capture ledger");
        }
        *runtime_sums.entry(round.round_id.as_str()).or_default() += runtime;
    }
    for (round_id, runtime) in runtime_sums {
        if runtime
            > measurement_rounds[round_id].exempt_experiment_runtime_seconds
                + 1e-6
        {
            bail!("measurement-round runtimes exceed the ledger exemption");
        }
    }
    Ok(())
}

fn capture_admission_check_names(
    row_count: usize,
) -> Result<BTreeSet<&'static str>> {
    let record_count_check = match row_count {
        30 => "thirty_unique_records",
        12 => "twelve_unique_records",
        count => bail!("unsupported capture row count {count}"),
    };
    let operation_identity_check = match row_count {
        30 => "bc_operation_identity",
        12 => "offload_operation_identity",
        _ => unreachable!(),
    };
    Ok([
        record_count_check,
        "all_records_complete",
        "all_records_admitted",
        "all_round_ledgers_present",
        "all_rounds_within_limit",
        "fixed_route_all_records",
        "scalar_equivalence",
        operation_identity_check,
        "sample_contract_all_records",
        "opening_gate_resolved",
        "resource_isolation",
        "environment_freeze",
        "no_restart_migration_remount",
        "frozen_oracle",
    ]
    .into_iter()
    .collect())
}

fn validate_capture_admission_evidence(
    value: &CaptureAdmissionEvidence,
    rows: &[RunRow],
    config: &FrozenConfig,
    last_measurement_end_ns: u64,
    resource: &ResourceFinalEvidence,
    environment: &EnvironmentFinalEvidence,
) -> Result<()> {
    validate_utc_z(&value.created_at_utc, "capture-admission creation time")?;
    if value.schema_version != "lakehouse.capture-admission.v1"
        || !value.complete
        || !value.admitted
        || !value.admission_failures.is_empty()
        || value.run_sheet_row_count != rows.len()
        || value.record_ids
            != rows
                .iter()
                .map(|row| row.record_id.clone())
                .collect::<Vec<_>>()
        || value.records.len() != rows.len()
        || value.records.iter().zip(rows).any(|(record, row)| {
            record.global_order != row.global_order
                || record.record_id != row.record_id
                || record.raw_file != format!("raw/{}.json", row.record_id)
                || !record.complete
                || !record.admitted
        })
        || value
            .admission_checks
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            != capture_admission_check_names(rows.len())?
        || value.admission_checks.values().any(|pass| !pass)
        || value.frozen_config.file != "FROZEN-CONFIG.json"
        || !is_lower_hex_sha256(&value.frozen_config.sha256)
        || value.frozen_config.published_monotonic_ns
            != config.published_monotonic_ns
        || resource.observed_monotonic_ns <= last_measurement_end_ns
        || environment.observed_monotonic_ns <= last_measurement_end_ns
        || value.resource_isolation.final_evidence_file != RESOURCE_FINAL_FILE
        || value.environment.final_evidence_file != ENVIRONMENT_FINAL_FILE
        || value.opening_gate.final_evidence_file
            != config.opening_gate.evidence_file
    {
        bail!(
            "capture-admission object is incomplete or internally inconsistent"
        );
    }
    Ok(())
}

fn existing_support_object<T: DeserializeOwned>(
    final_path: &Path,
) -> Result<Option<T>> {
    let file_name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("immutable support filename is not UTF-8")?;
    let partial_path =
        final_path.with_file_name(format!("{file_name}.partial"));
    let final_exists = path_entry_exists(final_path)?;
    let partial_exists = path_entry_exists(&partial_path)?;
    if final_exists && partial_exists {
        bail!(
            "immutable support object has both final and partial names: {}",
            final_path.display()
        );
    }
    let existing = if final_exists {
        Some(final_path)
    } else if partial_exists {
        Some(partial_path.as_path())
    } else {
        None
    };
    let Some(existing) = existing else {
        return Ok(None);
    };
    require_direct_regular_file(existing, "existing immutable support object")?;
    Ok(Some(read_json(existing)?))
}

fn validate_final_target_state(evidence_dir: &Path) -> Result<()> {
    for file in [RESOURCE_FINAL_FILE, ENVIRONMENT_FINAL_FILE] {
        let final_path = evidence_dir.join(file);
        let partial_path = evidence_dir.join(format!("{file}.partial"));
        if path_entry_exists(&final_path)? && path_entry_exists(&partial_path)?
        {
            bail!(
                "capture support target has both final and partial names: {file}"
            );
        }
    }
    for path in [
        evidence_dir.join(CAPTURE_ADMISSION_FILE),
        evidence_dir.join(format!("{CAPTURE_ADMISSION_FILE}.partial")),
    ] {
        if path_entry_exists(&path)? {
            bail!(
                "capture admission already exists or is partially published: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn finalize_capture(args: &FinalizeCaptureArgs, site: &Site) -> Result<()> {
    require_direct_regular_file(&args.run_sheet, "run sheet")?;
    require_direct_regular_file(&args.config, "frozen config")?;
    validate_finalizer_layout(args)?;
    validate_frozen_config_path(&args.config, &args.evidence_dir)?;
    require_direct_regular_file(
        &args.rounds_template,
        "capture-round template",
    )?;
    require_direct_regular_file(
        &args.resource_template,
        "controller final-resource observation",
    )?;
    require_direct_regular_file(
        &args.environment_template,
        "controller final-environment observation",
    )?;
    validate_finalizer_template_locations(args)?;
    let rows = load_run_sheet(&args.run_sheet)?;
    let config_bytes = fs::read(&args.config)?;
    let config: FrozenConfig = ::serde_json::from_slice(&config_bytes)
        .context("parse frozen config")?;
    validate_config(&config, site)?;
    validate_config_for_run_sheet(&config, &rows)?;
    validate_frozen_evidence_files(&config, &args.evidence_dir, site)?;
    validate_preregistration(&args.ledger_root, &config)?;
    validate_analytical_client_execution_identity(
        &config,
        site.node_name.as_deref(),
        site.hostname.as_deref(),
        site.pod_uid.as_deref(),
        site,
    )?;
    validate_live_counter_interface(&config.network)?;
    let _runner_lock = acquire_runner_lock(&args.evidence_dir)?;
    validate_final_target_state(&args.evidence_dir)?;

    let (last_measurement_end_ns, measurement_rounds) =
        validate_complete_record_set(&rows, &config, &args.evidence_dir, site)?;
    let rounds_template: CaptureRoundsTemplate =
        read_json(&args.rounds_template)?;
    let capture_rounds = capture_rounds_from_template(
        &rounds_template,
        &args.ledger_root,
        &measurement_rounds,
    )?;
    validate_record_runtimes_against_capture_rounds(
        &rows,
        &args.evidence_dir,
        &capture_rounds,
    )?;
    let resource_observation: ResourceFinalObservation =
        read_json(&args.resource_template)?;
    let environment_observation: EnvironmentFinalObservation =
        read_json(&args.environment_template)?;
    let final_row = rows.last().context("run sheet has no final record")?;
    let final_raw_bytes = fs::read(
        args.evidence_dir
            .join("raw")
            .join(format!("{}.json", final_row.record_id)),
    )?;
    let final_raw_sha256 = sha256_hex(&final_raw_bytes);
    validate_resource_final_observation(
        &resource_observation,
        &config,
        &final_row.record_id,
        &final_raw_sha256,
    )?;
    validate_environment_final_observation(
        &environment_observation,
        &config,
        &final_row.record_id,
        &final_raw_sha256,
    )?;
    validate_live_counter_interface(&config.network)?;

    // A retry reuses the stamped time in an already published support object,
    // reconstructs its exact canonical bytes, and refuses any difference.
    // A missing support object receives a new client CLOCK_MONOTONIC stamp.
    let resource_path = args.evidence_dir.join(RESOURCE_FINAL_FILE);
    let environment_path = args.evidence_dir.join(ENVIRONMENT_FINAL_FILE);
    let existing_resource: Option<ResourceFinalEvidence> =
        existing_support_object(&resource_path)?;
    let existing_environment: Option<EnvironmentFinalEvidence> =
        existing_support_object(&environment_path)?;
    let resource_observed_monotonic_ns = match &existing_resource {
        Some(value) => value.observed_monotonic_ns,
        None => monotonic_ns()?,
    };
    let environment_observed_monotonic_ns = match &existing_environment {
        Some(value) => value.observed_monotonic_ns,
        None => monotonic_ns()?,
    };
    if resource_observed_monotonic_ns <= last_measurement_end_ns
        || environment_observed_monotonic_ns <= last_measurement_end_ns
    {
        bail!(
            "final observations do not postdate the final client measurement"
        );
    }
    let resource = resource_final_evidence(
        &resource_observation,
        resource_observed_monotonic_ns,
    );
    let environment = environment_final_evidence(
        &environment_observation,
        environment_observed_monotonic_ns,
    );
    let admission_checks = capture_admission_check_names(rows.len())?
        .into_iter()
        .map(|name| (name.to_owned(), true))
        .collect();
    let capture = CaptureAdmissionEvidence {
        schema_version: "lakehouse.capture-admission.v1".to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        created_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
        frozen_config: CaptureFrozenConfig {
            file: "FROZEN-CONFIG.json".to_owned(),
            sha256: sha256_hex(&config_bytes),
            published_monotonic_ns: config.published_monotonic_ns,
        },
        run_sheet_row_count: rows.len(),
        record_ids: rows.iter().map(|row| row.record_id.clone()).collect(),
        records: rows
            .iter()
            .map(|row| CaptureRecord {
                global_order: row.global_order,
                record_id: row.record_id.clone(),
                raw_file: format!("raw/{}.json", row.record_id),
                complete: true,
                admitted: true,
            })
            .collect(),
        capture_rounds,
        resource_isolation: CaptureResourceIsolation {
            namespace: resource.namespace.clone(),
            persistent_volume_claim: resource.persistent_volume_claim.clone(),
            rejected_prior_resources: resource.rejected_prior_resources.clone(),
            storage_unchanged_during_capture: resource
                .storage_unchanged_during_capture,
            no_restart: resource.no_restart,
            no_migration: resource.no_migration,
            no_remount: resource.no_remount,
            cleanup_request_recorded: resource_observation
                .cleanup_request_recorded,
            final_evidence_file: RESOURCE_FINAL_FILE.to_owned(),
        },
        environment: CaptureEnvironment {
            remained_fixed: environment.remained_fixed,
            final_evidence_file: ENVIRONMENT_FINAL_FILE.to_owned(),
        },
        opening_gate: CaptureOpeningGate {
            resolved_before_first_warmup: config
                .opening_gate
                .resolved_before_first_warmup,
            observed_monotonic_ns: config.opening_gate.observed_monotonic_ns,
            counter_interface: config.network.counter_interface.clone(),
            counter_ifindex: config.network.counter_ifindex,
            client_pod_ip: config.network.client_pod_ip.clone(),
            storage_pod_ip: config.network.storage_pod_ip.clone(),
            s3_endpoint: config.network.s3_endpoint.clone(),
            result_return_endpoint: config
                .network
                .result_return_endpoint
                .clone(),
            host_route_output_interface: config
                .network
                .host_route_output_interface
                .clone(),
            host_master_interface: config.network.host_master_interface.clone(),
            host_master_link_speed_bps: config
                .network
                .host_master_link_speed_bps,
            final_evidence_file: config.opening_gate.evidence_file.clone(),
        },
        admission_checks,
    };
    validate_capture_admission_evidence(
        &capture,
        &rows,
        &config,
        last_measurement_end_ns,
        &resource,
        &environment,
    )?;

    publish_or_verify_exact(&resource_path, &resource)?;
    let published_resource: ResourceFinalEvidence = read_json(&resource_path)?;
    if published_resource != resource {
        bail!("published final-resource evidence failed read-back");
    }
    publish_or_verify_exact(&environment_path, &environment)?;
    let published_environment: EnvironmentFinalEvidence =
        read_json(&environment_path)?;
    if published_environment != environment {
        bail!("published final-environment evidence failed read-back");
    }
    atomic_publish_new(
        &args.evidence_dir.join(CAPTURE_ADMISSION_FILE),
        &capture,
    )?;
    let published_capture: CaptureAdmissionEvidence =
        read_json(&args.evidence_dir.join(CAPTURE_ADMISSION_FILE))?;
    if published_capture != capture {
        bail!("published capture-admission evidence failed exact read-back");
    }
    validate_capture_admission_evidence(
        &published_capture,
        &rows,
        &config,
        last_measurement_end_ns,
        &published_resource,
        &published_environment,
    )?;
    println!(
        "published_capture_admission={}",
        args.evidence_dir.join(CAPTURE_ADMISSION_FILE).display()
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpeningGateObservation {
    client_pod_ip: String,
    storage_pod_ip: String,
    counter_ifindex: u32,
    host_route_output_interface: String,
    host_master_interface: String,
    host_master_link_speed_bps: u64,
    service_used: bool,
    snat_observed: bool,
    dnat_observed: bool,
}

fn validate_opening_gate_template(
    template: &FrozenConfigTemplate,
    site: &Site,
) -> Result<()> {
    if template.schema_version != "lakehouse.evidence-config.v1"
        || !template.frozen_before_first_warmup
        || !template.opening_gate.resolved_before_first_warmup
        || template.placement.client_node != site.client_node()
        || template.placement.storage_node != site.storage_node()
    {
        bail!("opening-gate template identity or freeze policy is invalid");
    }
    for (name, value) in [
        (
            "client pod name",
            template.placement.client_pod_name.as_str(),
        ),
        ("client pod UID", template.placement.client_pod_uid.as_str()),
        (
            "storage pod name",
            template.placement.storage_pod_name.as_str(),
        ),
        (
            "storage pod UID",
            template.placement.storage_pod_uid.as_str(),
        ),
        (
            "host route output interface",
            template.network.host_route_output_interface.as_str(),
        ),
        (
            "host master interface",
            template.network.host_master_interface.as_str(),
        ),
        (
            "opening-gate evidence",
            template.opening_gate.evidence_file.as_str(),
        ),
    ] {
        reject_placeholder(name, value)?;
    }
    if template.opening_gate.evidence_file != "frozen/opening-gate.json" {
        bail!("opening gate is not registered at frozen/opening-gate.json");
    }
    let client_ip: IpAddr = template
        .network
        .client_pod_ip
        .parse()
        .context("opening-gate client PodIP is not a literal IP")?;
    let storage_ip: IpAddr = template
        .network
        .storage_pod_ip
        .parse()
        .context("opening-gate storage PodIP is not a literal IP")?;
    if client_ip == storage_ip {
        bail!("opening-gate client and storage PodIPs are equal");
    }
    let s3 = direct_endpoint_socket(&template.network.s3_endpoint, storage_ip)?;
    let result_return = direct_endpoint_socket(
        &template.network.result_return_endpoint,
        storage_ip,
    )?;
    let expected_s3 = format!("http://{}", SocketAddr::new(storage_ip, 7070));
    let expected_result_return =
        format!("http://{}", SocketAddr::new(storage_ip, 9000));
    if s3 == result_return
        || template.network.s3_endpoint != expected_s3
        || template.network.result_return_endpoint != expected_result_return
    {
        bail!("opening-gate direct endpoint URLs or ports are not exact");
    }
    if template.network.counter_interface != "eth0"
        || template.network.counter_ifindex == 0
        || template.network.host_master_link_speed_bps != MASTER_LINK_SPEED_BPS
        || template.network.service_used
        || template.network.snat_observed
        || template.network.dnat_observed
    {
        bail!("opening-gate template network controls are not exact");
    }
    Ok(())
}

fn validate_opening_gate_observation(
    template: &FrozenConfigTemplate,
    observation: &OpeningGateObservation,
    site: &Site,
) -> Result<()> {
    validate_opening_gate_template(template, site)?;
    if observation.client_pod_ip != template.network.client_pod_ip
        || observation.storage_pod_ip != template.network.storage_pod_ip
        || observation.counter_ifindex != template.network.counter_ifindex
        || observation.host_route_output_interface
            != template.network.host_route_output_interface
        || observation.host_master_interface
            != template.network.host_master_interface
        || observation.host_master_link_speed_bps
            != template.network.host_master_link_speed_bps
        || observation.host_master_link_speed_bps != MASTER_LINK_SPEED_BPS
        || observation.service_used
        || observation.snat_observed
        || observation.dnat_observed
    {
        bail!("fresh opening-gate observation differs from registration");
    }
    Ok(())
}

fn opening_gate_value(
    template: &FrozenConfigTemplate,
    observation: &OpeningGateObservation,
    observed_monotonic_ns: u64,
    site: &Site,
) -> Result<OpeningGateEvidence> {
    validate_opening_gate_observation(template, observation, site)?;
    if observed_monotonic_ns == 0
        || observed_monotonic_ns <= template.opening_gate.observed_monotonic_ns
    {
        bail!("opening-gate monotonic observation is stale or zero");
    }
    Ok(OpeningGateEvidence {
        schema_version: "lakehouse.opening-gate.v1".to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        resolved_before_first_warmup: true,
        observed_monotonic_ns,
        client_pod_ip: observation.client_pod_ip.clone(),
        storage_pod_ip: observation.storage_pod_ip.clone(),
        s3_endpoint: template.network.s3_endpoint.clone(),
        result_return_endpoint: template.network.result_return_endpoint.clone(),
        counter_interface: template.network.counter_interface.clone(),
        counter_ifindex: observation.counter_ifindex,
        host_route_output_interface: observation
            .host_route_output_interface
            .clone(),
        host_master_interface: observation.host_master_interface.clone(),
        host_master_link_speed_bps: observation.host_master_link_speed_bps,
        service_used: observation.service_used,
        snat_observed: observation.snat_observed,
        dnat_observed: observation.dnat_observed,
    })
}

fn validate_opening_gate_against_template(
    template: &FrozenConfigTemplate,
    value: &OpeningGateEvidence,
    site: &Site,
) -> Result<()> {
    let observation = OpeningGateObservation {
        client_pod_ip: value.client_pod_ip.clone(),
        storage_pod_ip: value.storage_pod_ip.clone(),
        counter_ifindex: value.counter_ifindex,
        host_route_output_interface: value.host_route_output_interface.clone(),
        host_master_interface: value.host_master_interface.clone(),
        host_master_link_speed_bps: value.host_master_link_speed_bps,
        service_used: value.service_used,
        snat_observed: value.snat_observed,
        dnat_observed: value.dnat_observed,
    };
    validate_opening_gate_observation(template, &observation, site)?;
    if value.schema_version != "lakehouse.opening-gate.v1"
        || !value.complete
        || !value.admitted
        || !value.admission_failures.is_empty()
        || !value.resolved_before_first_warmup
        || value.observed_monotonic_ns == 0
        || value.observed_monotonic_ns
            <= template.opening_gate.observed_monotonic_ns
        || value.s3_endpoint != template.network.s3_endpoint
        || value.result_return_endpoint
            != template.network.result_return_endpoint
        || value.counter_interface != template.network.counter_interface
        || value.service_used
        || value.snat_observed
        || value.dnat_observed
    {
        bail!("opening-gate evidence differs from its strict template");
    }
    Ok(())
}

fn opening_gate_output_path(
    template: &FrozenConfigTemplate,
    evidence_dir: &Path,
) -> Result<PathBuf> {
    let root_metadata = fs::symlink_metadata(evidence_dir)
        .context("inspect opening-gate evidence root")?;
    if !root_metadata.file_type().is_dir()
        || root_metadata.file_type().is_symlink()
    {
        bail!("opening-gate evidence root is not a direct directory");
    }
    let relative = Path::new(&template.opening_gate.evidence_file);
    if relative.is_absolute()
        || relative.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        bail!("opening-gate output path is not evidence-root-relative");
    }
    let mut current = evidence_dir.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let ::std::path::Component::Normal(name) = component else {
                bail!("opening-gate output parent is not normal");
            };
            current.push(name);
            let metadata =
                fs::symlink_metadata(&current).with_context(|| {
                    format!(
                        "inspect opening-gate output parent {}",
                        current.display()
                    )
                })?;
            if !metadata.file_type().is_dir()
                || metadata.file_type().is_symlink()
            {
                bail!("opening-gate output parent is not a direct directory");
            }
        }
    }
    let canonical_root = fs::canonicalize(evidence_dir)?;
    let canonical_parent = fs::canonicalize(&current)?;
    if !canonical_parent.starts_with(&canonical_root) {
        bail!("opening-gate output parent escapes evidence root");
    }
    Ok(evidence_dir.join(relative))
}

fn ensure_opening_output_absent(output: &Path) -> Result<()> {
    let output_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("opening-gate output filename is not UTF-8")?;
    let partial = output.with_file_name(format!("{output_name}.partial"));
    if path_entry_exists(output)? || path_entry_exists(&partial)? {
        bail!("immutable opening-gate final or partial already exists");
    }
    Ok(())
}

fn current_interface_index(interface: &str) -> Result<u32> {
    reject_placeholder("counter interface", interface)?;
    if interface.contains('/') {
        bail!("counter interface is not a single sysfs name");
    }
    let path = PathBuf::from("/sys/class/net")
        .join(interface)
        .join("ifindex");
    let text = fs::read_to_string(&path).with_context(|| {
        format!("read current ifindex from {}", path.display())
    })?;
    let index: u32 = text.trim().parse().with_context(|| {
        format!("parse current ifindex from {}", path.display())
    })?;
    if index == 0 {
        bail!("current interface has zero ifindex");
    }
    Ok(index)
}

fn validate_live_counter_interface(network: &FrozenNetwork) -> Result<()> {
    let live = current_interface_index(&network.counter_interface)?;
    if live != network.counter_ifindex {
        bail!("live counter interface differs from frozen ifindex");
    }
    Ok(())
}

fn route_selected_local_ip(endpoint: SocketAddr) -> Result<IpAddr> {
    let bind: SocketAddr = if endpoint.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).context("bind direct-route probe")?;
    socket
        .connect(endpoint)
        .with_context(|| format!("resolve direct route to {endpoint}"))?;
    Ok(socket.local_addr()?.ip())
}

fn probe_direct_endpoint(
    endpoint: SocketAddr,
    expected_client_ip: IpAddr,
) -> Result<()> {
    if route_selected_local_ip(endpoint)? != expected_client_ip {
        bail!(
            "direct endpoint route does not select the registered client PodIP"
        );
    }
    let stream = TcpStream::connect_timeout(&endpoint, Duration::from_secs(3))
        .with_context(|| format!("connect fresh direct endpoint {endpoint}"))?;
    if stream.peer_addr()? != endpoint
        || stream.local_addr()?.ip() != expected_client_ip
    {
        bail!("connected endpoint is not the registered direct PodIP path");
    }
    Ok(())
}

fn publish_opening_gate(
    args: &PublishOpeningGateArgs,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(&args.template, "opening-gate template")?;
    let template: FrozenConfigTemplate = read_json(&args.template)?;
    validate_opening_gate_template(&template, site)?;
    let output = opening_gate_output_path(&template, &args.evidence_dir)?;
    ensure_opening_output_absent(&output)?;
    let pod_name = site.pod_name();
    validate_analytical_client_placement_identity(
        &template.placement,
        site.node_name.as_deref(),
        pod_name,
        site.pod_uid.as_deref(),
        site,
    )?;
    let observation = OpeningGateObservation {
        client_pod_ip: args.observed_client_pod_ip.clone(),
        storage_pod_ip: args.observed_storage_pod_ip.clone(),
        counter_ifindex: current_interface_index("eth0")?,
        host_route_output_interface: args
            .observed_host_route_output_interface
            .clone(),
        host_master_interface: args.observed_host_master_interface.clone(),
        host_master_link_speed_bps: args.observed_host_master_link_speed_bps,
        service_used: args.observed_service_used,
        snat_observed: args.observed_snat,
        dnat_observed: args.observed_dnat,
    };
    validate_opening_gate_observation(&template, &observation, site)?;
    let client_ip: IpAddr = observation.client_pod_ip.parse()?;
    let storage_ip: IpAddr = observation.storage_pod_ip.parse()?;
    let s3 = direct_endpoint_socket(&template.network.s3_endpoint, storage_ip)?;
    let result_return = direct_endpoint_socket(
        &template.network.result_return_endpoint,
        storage_ip,
    )?;
    probe_direct_endpoint(s3, client_ip)?;
    probe_direct_endpoint(result_return, client_ip)?;
    validate_analytical_client_placement_identity(
        &template.placement,
        site.node_name.as_deref(),
        pod_name,
        site.pod_uid.as_deref(),
        site,
    )?;
    if current_interface_index("eth0")? != observation.counter_ifindex {
        bail!("counter interface identity changed during opening probes");
    }
    validate_opening_gate_observation(&template, &observation, site)?;
    let value =
        opening_gate_value(&template, &observation, monotonic_ns()?, site)?;
    atomic_publish_new(&output, &value)?;
    let readback: OpeningGateEvidence = read_json(&output)?;
    if readback != value {
        bail!("published opening gate failed exact typed read-back");
    }
    validate_opening_gate_against_template(&template, &readback, site)?;
    println!("published_opening_gate={}", output.display());
    println!("observed_monotonic_ns={}", readback.observed_monotonic_ns);
    Ok(())
}

fn publish_frozen_config(
    template_path: &Path,
    prefreeze_oracle_path: &Path,
    evidence_dir: &Path,
    site: &Site,
) -> Result<()> {
    let pod_name = site.pod_name();
    publish_frozen_config_with_identity(
        template_path,
        prefreeze_oracle_path,
        evidence_dir,
        site.node_name.as_deref(),
        pod_name,
        site.pod_uid.as_deref(),
        site,
    )
}

fn publish_frozen_config_with_identity(
    template_path: &Path,
    prefreeze_oracle_path: &Path,
    evidence_dir: &Path,
    node_name: Option<&str>,
    pod_name: Option<&str>,
    pod_uid: Option<&str>,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(template_path, "frozen-config template")?;
    let template: FrozenConfigTemplate = read_json(template_path)?;
    if template.schema_version != "lakehouse.evidence-config.v1"
        || !template.frozen_before_first_warmup
    {
        bail!("frozen-config template schema or freeze gate is invalid");
    }
    validate_analytical_client_placement_identity(
        &template.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )?;
    validate_live_counter_interface(&template.network)?;
    let canonical_root = fs::canonicalize(evidence_dir)
        .context("canonicalize frozen-config evidence root")?;
    let oracle_metadata = fs::symlink_metadata(prefreeze_oracle_path)
        .context("inspect prefreeze-oracle input")?;
    if !oracle_metadata.file_type().is_file()
        || oracle_metadata.file_type().is_symlink()
        || oracle_metadata.len() == 0
    {
        bail!("prefreeze-oracle input is empty, a symlink, or not a file");
    }
    let canonical_oracle = fs::canonicalize(prefreeze_oracle_path)
        .context("canonicalize prefreeze-oracle input")?;
    let relative_oracle = canonical_oracle
        .strip_prefix(&canonical_root)
        .context("prefreeze-oracle input is outside evidence root")?;
    if relative_oracle.components().any(|component| {
        !matches!(component, ::std::path::Component::Normal(_))
    }) {
        bail!("prefreeze-oracle input has a non-normal relative path");
    }
    let relative_oracle = relative_oracle
        .to_str()
        .context("prefreeze-oracle relative path is not UTF-8")?
        .to_owned();
    let oracle_bytes =
        fs::read(&canonical_oracle).context("read prefreeze-oracle input")?;
    let oracle: PrefreezeOracle = ::serde_json::from_slice(&oracle_bytes)
        .context("parse prefreeze-oracle input")?;
    let opening_gate_path = opening_gate_output_path(&template, evidence_dir)?;
    require_direct_regular_file(
        &opening_gate_path,
        "published opening-gate evidence",
    )?;
    let opening_gate_evidence: OpeningGateEvidence =
        read_json(&opening_gate_path)?;
    validate_opening_gate_against_template(
        &template,
        &opening_gate_evidence,
        site,
    )?;
    validate_analytical_client_placement_identity(
        &template.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )?;
    validate_live_counter_interface(&template.network)?;
    let published_monotonic_ns = monotonic_ns()?;
    if opening_gate_evidence.observed_monotonic_ns > published_monotonic_ns {
        bail!("opening gate was not observed before frozen publication");
    }
    let datafusion_partitions = u32::try_from(oracle.datafusion_partitions)
        .context("oracle partition count exceeds frozen-config range")?;
    let config = FrozenConfig {
        schema_version: template.schema_version,
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        published_at_utc: Utc::now()
            .to_rfc3339_opts(SecondsFormat::Nanos, true),
        published_monotonic_ns,
        frozen_before_first_warmup: template.frozen_before_first_warmup,
        expected_canonical_scaled_integer: oracle
            .expected_canonical_scaled_integer
            .clone(),
        placement: template.placement,
        network: template.network,
        engine: FrozenEngine {
            datafusion_partitions,
            iceberg_scan_task_granularity: oracle
                .iceberg_scan_task_granularity
                .clone(),
        },
        plan: oracle.plan.clone(),
        operation: template.operation,
        round_policy: template.round_policy,
        resource_isolation: template.resource_isolation,
        environment: template.environment,
        opening_gate: FrozenOpeningGate {
            resolved_before_first_warmup: true,
            observed_monotonic_ns: opening_gate_evidence.observed_monotonic_ns,
            evidence_file: template.opening_gate.evidence_file,
        },
        prefreeze_oracle: FrozenPrefreezeOracle {
            evidence_file: relative_oracle,
            sha256: sha256_hex(&oracle_bytes),
            record_id: oracle.record_id.clone(),
            started_monotonic_ns: oracle.started_monotonic_ns,
            completed_monotonic_ns: oracle.completed_monotonic_ns,
        },
    };
    validate_config(&config, site)?;
    validate_frozen_evidence_files(&config, evidence_dir, site)?;
    let final_path = evidence_dir.join("FROZEN-CONFIG.json");
    if fs::symlink_metadata(&final_path).is_ok() {
        bail!("immutable frozen config already exists");
    }
    atomic_publish_new(&final_path, &config)?;
    println!("published_frozen_config={}", final_path.display());
    Ok(())
}

fn validate_linked_flows(
    evidence_dir: &Path,
    row: &RunRow,
    raw: &RawRecord,
    warmup_evidence: &WarmupEvidence,
    config: &FrozenConfig,
) -> Result<()> {
    let expected_timed = format!("flow/timed-{}.json", row.record_id);
    if raw.observation.unrelated_flow_evidence != expected_timed {
        bail!("raw record does not name its exact immutable flow artifact");
    }
    let warmup_path = evidence_dir
        .join("flow")
        .join(format!("warmup-{}.json", row.warmup_id));
    let timed_path = evidence_dir.join(&expected_timed);
    let warmup: FlowGuard = read_json(&warmup_path)?;
    let timed: FlowGuard = read_json(&timed_path)?;
    validate_bound_flow_guard(
        &warmup,
        row,
        "warmup",
        warmup_evidence.measurement_start_monotonic_ns,
        warmup_evidence.measurement_end_monotonic_ns,
        &warmup_evidence.counter_interface,
        warmup_evidence.counter_ifindex,
        config,
    )?;
    validate_bound_flow_guard(
        &timed,
        row,
        "timed",
        raw.measurement.start.monotonic_ns,
        raw.measurement.end.monotonic_ns,
        &raw.network.counter_interface,
        raw.network.counter_ifindex,
        config,
    )?;
    Ok(())
}

fn load_record_round(
    evidence_dir: &Path,
    raw: &RawRecord,
    config: &FrozenConfig,
) -> Result<InvocationRoundEvidence> {
    let expected_relative = round_evidence_relative(&raw.round.round_id);
    if raw.round.evidence_file != expected_relative {
        bail!("raw record names a noncanonical invocation-round artifact");
    }
    let path = evidence_dir.join(&expected_relative);
    let round: InvocationRoundEvidence = read_json(&path)?;
    validate_invocation_round(&round, &config.round_policy)?;
    validate_invocation_round_path(&path, evidence_dir, &round)?;
    if round.round_id != raw.round.round_id {
        bail!("raw record and invocation-round identity differ");
    }
    Ok(round)
}

fn existing_prefix(
    rows: &[RunRow],
    config: &FrozenConfig,
    evidence_dir: &Path,
    site: &Site,
) -> Result<usize> {
    let mut prefix = 0;
    let mut found_gap = false;
    for row in rows {
        let warmup_path = evidence_dir
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        let raw_path = evidence_dir
            .join("raw")
            .join(format!("{}.json", row.record_id));
        match (warmup_path.exists(), raw_path.exists()) {
            (false, false) => found_gap = true,
            (true, true) if !found_gap => {
                let warmup: WarmupEvidence = read_json(&warmup_path)?;
                let raw: RawRecord = read_json(&raw_path)?;
                validate_raw_invariants(&raw, row)?;
                if !warmup.admitted || !raw.admitted {
                    bail!(
                        "completed inadmissible row {} rejects capture",
                        row.record_id
                    );
                }
                let round = load_record_round(evidence_dir, &raw, config)?;
                validate_linked_flows(
                    evidence_dir,
                    row,
                    &raw,
                    &warmup,
                    config,
                )?;
                validate_raw_object(&raw, row, config, &round, &warmup, site)?;
                prefix += 1;
            }
            (true, false) => {
                bail!(
                    "orphan warm-up {} forbids a delayed timed process",
                    row.warmup_id
                );
            }
            (false, true) => {
                bail!("raw record {} has no warm-up", row.record_id);
            }
            (true, true) => {
                bail!("completed artifact appears after a schedule gap");
            }
        }
    }
    Ok(prefix)
}

fn validate_bc_identity(rows: &[RunRow], evidence_dir: &Path) -> Result<()> {
    let mut baseline: Option<(String, ::serde_json::Value)> = None;
    for row in rows {
        let path = evidence_dir
            .join("raw")
            .join(format!("{}.json", row.record_id));
        if !path.exists() {
            continue;
        }
        let record: RawRecord = read_json(&path)?;
        if matches!(
            record.path.as_str(),
            "B-wasm-serial" | "C-wasm-batch" | "C-wasm-edma"
        ) {
            let mut operation = ::serde_json::to_value(&record.operation)?;
            operation
                .as_object_mut()
                .context("offload operation is not an object")?
                .remove("max_in_flight_depth");
            if let Some((baseline_id, baseline_operation)) = &baseline {
                if &operation != baseline_operation {
                    bail!(
                        "offload operation identity differs between {baseline_id} and {}",
                        record.record_id
                    );
                }
            } else {
                baseline = Some((record.record_id.clone(), operation));
            }
        }
    }
    Ok(())
}

fn validate_scalar_equivalence(
    rows: &[RunRow],
    evidence_dir: &Path,
    config: &FrozenConfig,
) -> Result<()> {
    let expected = config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("frozen scalar is not a signed scale-4 i64")?;
    let mut scalars = Vec::with_capacity(rows.len());
    for row in rows {
        let record: RawRecord = read_json(
            &evidence_dir
                .join("raw")
                .join(format!("{}.json", row.record_id)),
        )?;
        if record.result.canonical_scalar.scale != 4
            || record.result.canonical_scalar.signed_scale_4_i64 != expected
            || record.result.canonical_scaled_integer != expected.to_string()
        {
            bail!("record typed scalar differs from the frozen scalar");
        }
        scalars.push(record.result.canonical_scalar.signed_scale_4_i64);
    }
    validate_scalar_cycle_groups(rows, &scalars)
}

fn validate_scalar_cycle_groups(
    rows: &[RunRow],
    scalars: &[i64],
) -> Result<()> {
    if scalars.len() != rows.len() {
        bail!("scalar record count differs from the run sheet");
    }
    let mut cycles =
        BTreeMap::<u32, (usize, BTreeSet<String>, BTreeSet<i64>)>::new();
    for (row, scalar) in rows.iter().zip(scalars) {
        if row.experiment == "practical" {
            let entry = cycles.entry(row.cycle).or_default();
            entry.0 += 1;
            entry.1.insert(row.path.clone());
            entry.2.insert(*scalar);
        }
    }
    let (paired_expected, has_paired, has_sync): (
        BTreeSet<String>,
        bool,
        bool,
    ) = match rows.len() {
        30 => (
            [
                "A-compute-pulls-data".to_owned(),
                "B-wasm-serial".to_owned(),
                "C-wasm-batch".to_owned(),
            ]
            .into_iter()
            .collect(),
            true,
            false,
        ),
        12 => (
            ["A-compute-pulls-data".to_owned(), "C-wasm-edma".to_owned()]
                .into_iter()
                .collect(),
            true,
            false,
        ),
        15 => (
            ["A-compute-pulls-data".to_owned(), "C-wasm-edma".to_owned()]
                .into_iter()
                .collect(),
            true,
            true,
        ),
        3 => (BTreeSet::new(), false, true),
        count => {
            bail!("unsupported scalar-equivalence row count {count}")
        }
    };
    let sync_expected: BTreeSet<String> =
        ["D-sync-query".to_owned()].into_iter().collect();
    let expected_cycles =
        usize::from(has_paired) * 6 + usize::from(has_sync) * 3;
    if cycles.len() != expected_cycles {
        bail!("practical typed-scalar cycle groups are absent or unequal");
    }
    for (cycle, (count, paths, scalars)) in &cycles {
        let expected = if (1..=6).contains(cycle) && has_paired {
            &paired_expected
        } else if (7..=9).contains(cycle) && has_sync {
            &sync_expected
        } else {
            bail!("practical cycle {cycle} is outside the registered schedule");
        };
        if *count != expected.len() || paths != expected || scalars.len() != 1 {
            bail!(
                "practical typed-scalar path group {cycle} is absent or unequal"
            );
        }
    }
    Ok(())
}

fn run(args: RunArgs, site: &Site) -> Result<()> {
    let experiment_invocation_started_monotonic_ns = monotonic_ns()?;
    checked_client_args(&args.client_arg)?;
    if args.max_records == 0 {
        bail!("max-records must be positive");
    }
    let rows = load_run_sheet(&args.run_sheet)?;
    validate_frozen_config_path(&args.config, &args.evidence_dir)?;
    let config: FrozenConfig = read_json(&args.config)?;
    validate_config(&config, site)?;
    validate_config_for_run_sheet(&config, &rows)?;
    validate_frozen_evidence_files(&config, &args.evidence_dir, site)?;
    validate_analytical_client_execution_identity(
        &config,
        site.node_name.as_deref(),
        site.hostname.as_deref(),
        site.pod_uid.as_deref(),
        site,
    )?;
    validate_live_counter_interface(&config.network)?;
    let round: InvocationRoundEvidence = read_json(&args.round_evidence)?;
    validate_invocation_round(&round, &config.round_policy)?;
    validate_invocation_round_path(
        &args.round_evidence,
        &args.evidence_dir,
        &round,
    )?;
    validate_experiment_invocation_start(
        &round,
        experiment_invocation_started_monotonic_ns,
    )?;
    fs::create_dir_all(args.evidence_dir.join("warmup"))?;
    fs::create_dir_all(args.evidence_dir.join("raw"))?;
    fs::create_dir_all(args.evidence_dir.join("flow"))?;
    let _runner_lock = acquire_runner_lock(&args.evidence_dir)?;
    let prefix = existing_prefix(&rows, &config, &args.evidence_dir, site)?;
    let upper = (prefix + args.max_records).min(rows.len());
    for row in &rows[prefix..upper] {
        let warmup_output = run_client(&args, row, "warmup")?;
        let warmup_observation =
            Some(parse_warmup_observation(&warmup_output, row)?);
        let warmup_flow = warmup_observation.as_ref().and_then(|observation| {
            observation.flow_guard.as_ref().map(|candidate| {
                finalize_flow_guard(
                    candidate,
                    row,
                    "warmup",
                    observation,
                    &config,
                )
            })
        });
        if let Some(flow) = &warmup_flow {
            validate_flow_guard(flow)?;
            let path = args
                .evidence_dir
                .join("flow")
                .join(format!("warmup-{}.json", row.warmup_id));
            atomic_publish(&path, flow)?;
        }
        let warmup = build_warmup(
            row,
            &config,
            &warmup_output,
            warmup_observation.as_ref(),
            warmup_flow.as_ref().is_some_and(|flow| flow.admitted),
        );
        validate_warmup_object(&warmup, row, &config, site)?;
        let warmup_path = args
            .evidence_dir
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        atomic_publish(&warmup_path, &warmup)?;
        if !warmup.admitted {
            bail!(
                "warm-up {} is inadmissible: {:?}; timed process not started",
                row.warmup_id,
                warmup.admission_failures
            );
        }

        let timed_output = run_client(&args, row, "timed")?;
        let observation = parse_observation(&timed_output)?;
        let flow = observation
            .flow_guard
            .as_ref()
            .map(|candidate| {
                finalize_flow_guard(
                    candidate,
                    row,
                    "timed",
                    &observation,
                    &config,
                )
            })
            .context("timed client observation has no structured flow guard")?;
        validate_flow_guard(&flow)?;
        let flow_relative = format!("flow/timed-{}.json", row.record_id);
        atomic_publish(&args.evidence_dir.join(&flow_relative), &flow)?;
        let raw = build_raw(
            row,
            &config,
            &round,
            experiment_invocation_started_monotonic_ns,
            &warmup,
            &timed_output,
            &observation,
            &flow,
            &flow_relative,
            site,
        );
        validate_raw_invariants(&raw, row)?;
        if raw.admitted {
            validate_raw_object(&raw, row, &config, &round, &warmup, site)?;
        }
        let raw_path = args
            .evidence_dir
            .join("raw")
            .join(format!("{}.json", row.record_id));
        atomic_publish(&raw_path, &raw)?;
        if !raw.admitted {
            bail!(
                "timed record {} is inadmissible: {:?}; capture rejected",
                row.record_id,
                raw.admission_failures
            );
        }
    }
    validate_bc_identity(&rows, &args.evidence_dir)?;
    if upper == rows.len() {
        validate_scalar_equivalence(&rows, &args.evidence_dir, &config)?;
    }
    Ok(())
}

fn validate_evidence(
    run_sheet: &Path,
    config_path: &Path,
    evidence_dir: &Path,
    site: &Site,
) -> Result<()> {
    let rows = load_run_sheet(run_sheet)?;
    validate_frozen_config_path(config_path, evidence_dir)?;
    let config: FrozenConfig = read_json(config_path)?;
    validate_config(&config, site)?;
    validate_config_for_run_sheet(&config, &rows)?;
    validate_frozen_evidence_files(&config, evidence_dir, site)?;
    let prefix = existing_prefix(&rows, &config, evidence_dir, site)?;
    validate_bc_identity(&rows, evidence_dir)?;
    if prefix == rows.len() {
        validate_scalar_equivalence(&rows, evidence_dir, &config)?;
    }
    println!("validated_contiguous_admitted_records={prefix}");
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let site = cli.site();
    match cli.command {
        Commands::ValidateRunSheet { run_sheet } => {
            let rows = load_run_sheet(&run_sheet)?;
            println!("validated_run_sheet_rows={}", rows.len());
            Ok(())
        }
        Commands::PublishFrozenConfig {
            template,
            prefreeze_oracle,
            evidence_dir,
        } => publish_frozen_config(
            &template,
            &prefreeze_oracle,
            &evidence_dir,
            &site,
        ),
        Commands::PublishOpeningGate(args) => {
            publish_opening_gate(&args, &site)
        }
        Commands::PublishInvocationRound(args) => {
            publish_invocation_round(&args, &site)
        }
        Commands::Run(args) => run(args, &site),
        Commands::FinalizeCapture(args) => finalize_capture(&args, &site),
        Commands::ObserveController(args) => observe_controller(&args, &site),
        Commands::ValidateEvidence {
            run_sheet,
            config,
            evidence_dir,
        } => validate_evidence(&run_sheet, &config, &evidence_dir, &site),
    }
}

#[cfg(test)]
mod tests {
    use lakehouse_q6_evidence::CAPTURE_ENVIRONMENT_KEYS;

    use super::*;

    /// The registered cluster the checks below answer against.
    fn site() -> Site {
        Site {
            client_node: Some("client-node".to_owned()),
            storage_node: Some("storage-node".to_owned()),
            identities: Some(FrozenEnvironmentIdentities {
                iceberg_rust: "0.10.0".to_owned(),
                iceberg_datafusion: "0.10.0".to_owned(),
                datafusion: "53.1.0".to_owned(),
                arrow: "58.1.0".to_owned(),
                parquet: "58.1.0".to_owned(),
                wasmtime: "45.0.3".to_owned(),
                versitygw: "1.4.1".to_owned(),
                kubernetes: "1.34.3".to_owned(),
                rook: "1.19.0".to_owned(),
                ceph: "19.2.1".to_owned(),
                rust: "1.98.0-nightly".to_owned(),
                client_os: "Ubuntu 24.04".to_owned(),
                client_kernel: "6.14.0-35".to_owned(),
                storage_os: "Ubuntu 24.04.4".to_owned(),
                storage_kernel: "6.17.0-35".to_owned(),
            }),
            kubeconfig: "/home/operator/.kube/config".to_owned(),
            kube_context: DEFAULT_KUBE_CONTEXT.to_owned(),
            ..Site::default()
        }
    }

    fn r11_tier_rows(tier: &str) -> Vec<RunRow> {
        let paired = [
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
        (0..15u32)
            .map(|index| {
                let order = index + 1;
                let (cycle, position, path) = if index < 12 {
                    (index / 2 + 1, index % 2 + 1, paired[index as usize])
                } else {
                    (index - 5, 1, "D-sync-query")
                };
                let code = match path {
                    "C-wasm-edma" => "C",
                    "D-sync-query" => "D",
                    _ => "A",
                };
                let suffix =
                    format!("r11-{tier}-c{cycle:02}-p{position}-{code}");
                RunRow {
                    global_order: order,
                    record_id: format!("R{order:03}-{suffix}"),
                    experiment: "practical".to_owned(),
                    cycle,
                    position,
                    path: path.to_owned(),
                    max_in_flight_depth: (path == "C-wasm-edma").then_some(8),
                    warmup_id: format!("W{order:03}-{suffix}"),
                }
            })
            .collect()
    }

    #[test]
    fn r11_tier_run_sheets_validate_for_every_registered_tier() {
        for tier in ["1g", "250m", "100m"] {
            validate_run_sheet(&r11_tier_rows(tier)).unwrap();
        }
    }

    #[test]
    fn r11_run_sheet_rejects_an_unregistered_tier_token() {
        let rows = r11_tier_rows("10g");
        assert!(validate_run_sheet(&rows).is_err());
    }

    #[test]
    fn r11_loaded_sheet_validates_paired_only_and_rejects_other_shapes() {
        let mut rows = r11_tier_rows("loaded");
        rows.truncate(12);
        validate_run_sheet(&rows).unwrap();
        assert!(validate_run_sheet(&r11_tier_rows("loaded")).is_err());
        let mut short = r11_tier_rows("fabric");
        short.truncate(12);
        assert!(validate_run_sheet(&short).is_err());
    }

    #[test]
    fn r11_run_sheet_rejects_a_sync_row_inside_the_paired_block() {
        let mut rows = r11_tier_rows("1g");
        rows[3].path = "D-sync-query".to_owned();
        rows[3].max_in_flight_depth = None;
        assert!(validate_run_sheet(&rows).is_err());
    }

    #[test]
    fn r11_native_sync_sheet_validates_and_rejects_shaped_tokens() {
        let rows: Vec<RunRow> = (0..3u32)
            .map(|index| {
                let order = index + 1;
                let cycle = order + 6;
                let suffix = format!("r11-native-c{cycle:02}-p1-D");
                RunRow {
                    global_order: order,
                    record_id: format!("R{order:03}-{suffix}"),
                    experiment: "practical".to_owned(),
                    cycle,
                    position: 1,
                    path: "D-sync-query".to_owned(),
                    max_in_flight_depth: None,
                    warmup_id: format!("W{order:03}-{suffix}"),
                }
            })
            .collect();
        validate_run_sheet(&rows).unwrap();
        let mut wrong = rows.clone();
        wrong[0].record_id = "R001-r11-1g-c07-p1-D".to_owned();
        assert!(validate_run_sheet(&wrong).is_err());
    }

    #[test]
    fn r11_sync_rows_are_client_side_for_every_record_contract() {
        assert!(client_side_path("D-sync-query"));
        assert!(client_side_path("A-compute-pulls-data"));
        assert!(!client_side_path("C-wasm-edma"));
        assert!(!client_side_path("B-wasm-serial"));
    }

    fn rows() -> Vec<RunRow> {
        let paths = [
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
        paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                let global_order = u32::try_from(index + 1).unwrap();
                let (experiment, cycle, position) = if index < 12 {
                    (
                        "core",
                        u32::try_from(index / 2 + 1).unwrap(),
                        u32::try_from(index % 2 + 1).unwrap(),
                    )
                } else {
                    let practical = index - 12;
                    (
                        "practical",
                        u32::try_from(practical / 3 + 1).unwrap(),
                        u32::try_from(practical % 3 + 1).unwrap(),
                    )
                };
                RunRow {
                    global_order,
                    record_id: format!(
                        "R{global_order:03}-{experiment}-c{cycle:02}-p{position}-{}",
                        path.chars().next().unwrap()
                    ),
                    experiment: experiment.to_owned(),
                    cycle,
                    position,
                    path: (*path).to_owned(),
                    max_in_flight_depth: match *path {
                        "A-compute-pulls-data" => None,
                        "B-wasm-serial" => Some(1),
                        "C-wasm-batch" => Some(8),
                        _ => unreachable!(),
                    },
                    warmup_id: format!(
                        "W{global_order:03}-{experiment}-c{cycle:02}-p{position}-{}",
                        path.chars().next().unwrap()
                    ),
                }
            })
            .collect()
    }

    fn rows_r10() -> Vec<RunRow> {
        let paths = [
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
        paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                let global_order = u32::try_from(index + 1).unwrap();
                let cycle = u32::try_from(index / 2 + 1).unwrap();
                let position = u32::try_from(index % 2 + 1).unwrap();
                let path_code = if *path == "C-wasm-edma" { "C" } else { "A" };
                RunRow {
                    global_order,
                    record_id: format!(
                        "R{global_order:03}-network-c{cycle:02}-p{position}-{path_code}"
                    ),
                    experiment: "practical".to_owned(),
                    cycle,
                    position,
                    path: (*path).to_owned(),
                    max_in_flight_depth: if *path == "C-wasm-edma" {
                        Some(8)
                    } else {
                        None
                    },
                    warmup_id: format!(
                        "W{global_order:03}-network-c{cycle:02}-p{position}-{path_code}"
                    ),
                }
            })
            .collect()
    }

    fn config() -> FrozenConfig {
        let file = "s3://lakehouse/data/part-000.parquet".to_owned();
        FrozenConfig {
            schema_version: "lakehouse.evidence-config.v1".to_owned(),
            complete: true,
            admitted: true,
            admission_failures: Vec::new(),
            published_at_utc: "2026-07-24T00:00:00Z".to_owned(),
            published_monotonic_ns: 50,
            frozen_before_first_warmup: true,
            expected_canonical_scaled_integer: "170000".to_owned(),
            placement: FrozenPlacement {
                client_node: site().client_node().to_owned(),
                storage_node: site().storage_node().to_owned(),
                client_pod_name: "client-pod".to_owned(),
                client_pod_uid: "client-uid".to_owned(),
                storage_pod_name: "storage-pod".to_owned(),
                storage_pod_uid: "storage-uid".to_owned(),
            },
            network: FrozenNetwork {
                client_pod_ip: "10.1.0.1".to_owned(),
                storage_pod_ip: "10.1.0.2".to_owned(),
                s3_endpoint: "http://10.1.0.2:7070".to_owned(),
                result_return_endpoint: "http://10.1.0.2:9000".to_owned(),
                counter_interface: "eth0".to_owned(),
                counter_ifindex: 2,
                host_route_output_interface: "master".to_owned(),
                host_master_interface: "master".to_owned(),
                host_master_link_speed_bps: MASTER_LINK_SPEED_BPS,
                route_mapping_evidence: "evidence/route.json".to_owned(),
                service_used: false,
                snat_observed: false,
                dnat_observed: false,
            },
            engine: FrozenEngine {
                datafusion_partitions: 16,
                iceberg_scan_task_granularity: "whole-data-file".to_owned(),
            },
            plan: FrozenPlan {
                snapshot_id: "123".to_owned(),
                schema_id: 0,
                partition_spec_id: 0,
                planned_files: vec![file.clone()],
                projected_columns: vec![
                    "l_shipdate".to_owned(),
                    "l_discount".to_owned(),
                    "l_quantity".to_owned(),
                    "l_extendedprice".to_owned(),
                ],
                query_parameters: ::serde_json::json!({
                    "shipdate_lower_inclusive": "1994-01-01",
                    "shipdate_upper_exclusive": "1995-01-01",
                    "discount_lower_inclusive": "0.05",
                    "discount_upper_inclusive": "0.07",
                    "quantity_upper_exclusive": "24"
                }),
                expected_storage_input_sequence: vec![RangeEntry {
                    ordinal: 0,
                    file,
                    offset_bytes: 0,
                    length_bytes: 4096,
                }],
            },
            operation: FrozenOperation {
                logical_operation_id: "tpch-q6-derived".to_owned(),
                query_parameters: ::serde_json::json!({
                    "shipdate_lower_inclusive": "1994-01-01",
                    "shipdate_upper_exclusive": "1995-01-01",
                    "discount_lower_inclusive": "0.05",
                    "discount_upper_inclusive": "0.07",
                    "quantity_upper_exclusive": "24"
                }),
                projection: vec![
                    "l_extendedprice".to_owned(),
                    "l_discount".to_owned(),
                ],
                predicate: ::serde_json::json!({
                    "shipdate_lower_inclusive": "1994-01-01",
                    "shipdate_upper_exclusive": "1995-01-01",
                    "discount_lower_inclusive": "0.05",
                    "discount_upper_inclusive": "0.07",
                    "quantity_upper_exclusive": "24"
                }),
                aggregate: "sum(l_extendedprice * l_discount)".to_owned(),
                result_type: "DECIMAL(38,4) canonical scaled integer"
                    .to_owned(),
            },
            round_policy: FrozenRoundPolicy {
                max_total_seconds: 3600.0,
                stop_new_work_margin_seconds: 120.0,
            },
            resource_isolation: FrozenResourceIsolation {
                namespace: "lakehouse-q6-20260724-r09".to_owned(),
                namespace_uid: "namespace-uid".to_owned(),
                persistent_volume_claim: "iceberg-q6-sf100-r09".to_owned(),
                pvc_uid: "pvc-uid".to_owned(),
                pv_name: "pv-name".to_owned(),
                pv_uid: "pv-uid".to_owned(),
                storage_class: "ceph-filesystem".to_owned(),
                access_mode: "ReadWriteMany".to_owned(),
                requested_capacity_bytes: 274_877_906_944,
                namespace_created_new: true,
                pvc_created_new: true,
                secret_created_new: true,
                only_storage_pod_mounts_pvc: true,
                client_has_no_volume_mount: true,
                rejected_prior_resources_not_reused: true,
                rejected_prior_resources: vec![
                    "iceberg-q6-sf100-r03".to_owned(),
                    "iceberg-q6-sf100-r05".to_owned(),
                    "iceberg-q6-sf100-r08".to_owned(),
                ],
                evidence_file: "frozen/resource.json".to_owned(),
            },
            environment: FrozenEnvironment {
                frozen_before_first_warmup: true,
                evidence_file: "frozen/environment.json".to_owned(),
                identities: site()
                    .identities()
                    .pairs()
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value.to_owned()))
                    .chain(
                        CAPTURE_ENVIRONMENT_KEYS
                            .iter()
                            .map(|key| (*key).to_owned())
                            .zip([
                                "lakehouse/client:r09".to_owned(),
                                format!("sha256:{}", "c".repeat(64)),
                            ]),
                    )
                    .collect(),
            },
            opening_gate: FrozenOpeningGate {
                resolved_before_first_warmup: true,
                observed_monotonic_ns: 1,
                evidence_file: "frozen/opening-gate.json".to_owned(),
            },
            prefreeze_oracle: FrozenPrefreezeOracle {
                evidence_file: "frozen/prefreeze-oracle.json".to_owned(),
                sha256: "0".repeat(64),
                record_id: "prefreeze-oracle-r09-final".to_owned(),
                started_monotonic_ns: 10,
                completed_monotonic_ns: 20,
            },
        }
    }

    fn config_r10() -> FrozenConfig {
        let mut config = config();
        config.published_at_utc = "2026-07-25T00:00:00Z".to_owned();
        config.expected_canonical_scaled_integer = "123304268884637".to_owned();
        config.resource_isolation.namespace =
            "lakehouse-q6-20260725-r10".to_owned();
        config.resource_isolation.persistent_volume_claim =
            "iceberg-q6-sf100-r10".to_owned();
        config
            .resource_isolation
            .rejected_prior_resources
            .push("iceberg-q6-sf100-r09".to_owned());
        config.prefreeze_oracle.record_id =
            "prefreeze-oracle-r10-final".to_owned();
        config
    }

    fn observation(row: &RunRow, config: &FrozenConfig) -> ClientObservation {
        ClientObservation {
            schema_version: Some("lakehouse.client-observation.v2".to_owned()),
            record_id: row.record_id.clone(),
            experiment: row.experiment.clone(),
            cycle: row.cycle,
            position: row.position,
            path: row.path.clone(),
            max_in_flight_depth: row.max_in_flight_depth,
            process_instance_id: Some("process-1".to_owned()),
            planning_started_monotonic_ns: Some(110),
            plan_verification_completed_monotonic_ns: Some(150),
            action_started_monotonic_ns: Some(180),
            plan: Some(PrimitivePlan {
                verified: true,
                snapshot_id: config.plan.snapshot_id.clone(),
                schema_id: config.plan.schema_id,
                partition_spec_id: config.plan.partition_spec_id,
                planned_files: config.plan.planned_files.clone(),
                projected_columns: config.plan.projected_columns.clone(),
                query_parameters: config.plan.query_parameters.clone(),
                expected_storage_input_sequence: config
                    .plan
                    .expected_storage_input_sequence
                    .clone(),
            }),
            planned_files: config.plan.planned_files.clone(),
            endpoint: config.network.result_return_endpoint.clone(),
            interface: "eth0".to_owned(),
            counter_ifindex: Some(2),
            partitions: 16,
            iceberg_scan_task_granularity: "whole-data-file".to_owned(),
            boundary: PrimitiveBoundary {
                start: PrimitiveCounter {
                    sequence: Some(0),
                    rx_bytes: 10,
                    tx_bytes: 20,
                    monotonic_ns: 100,
                },
                end: PrimitiveCounter {
                    sequence: Some(1),
                    rx_bytes: 30,
                    tx_bytes: 40,
                    monotonic_ns: 200,
                },
                elapsed_ns: 100,
                rx_delta_bytes: Some(20),
                tx_delta_bytes: Some(20),
                traffic_bytes: 40,
            },
            samples: vec![
                PrimitiveCounter {
                    sequence: Some(0),
                    rx_bytes: 10,
                    tx_bytes: 20,
                    monotonic_ns: 100,
                },
                PrimitiveCounter {
                    sequence: Some(1),
                    rx_bytes: 30,
                    tx_bytes: 40,
                    monotonic_ns: 200,
                },
            ],
            canonical_scalar: PrimitiveScalar {
                signed_scale_4_i64: 170000,
                scale: 4,
            },
            client_socket_peer_ip: Some("10.1.0.2".to_owned()),
            server_observed_peer_ip: Some("10.1.0.1".to_owned()),
            client_socket_peer_observation_scope: Some(
                "timed-active-flow".to_owned(),
            ),
            server_observed_peer_observation_scope: Some(
                "timed-active-flow".to_owned(),
            ),
            submission_sequence: config
                .plan
                .expected_storage_input_sequence
                .clone(),
            completion_order: vec![0],
            flow_guard: None,
            result_return_scalar_only: Some(true),
            trace_collected_after_boundary: Some(true),
            trace_collection_started_monotonic_ns: Some(201),
        }
    }

    fn flow(row: &RunRow, config: &FrozenConfig) -> FlowGuard {
        let allowed_peers = expected_allowed_peers(row, config).unwrap();
        let observed_flows = allowed_peers
            .iter()
            .map(|peer| ObservedFlow {
                transport: "tcp".to_owned(),
                peer_ip: peer.peer_ip.clone(),
                peer_port: peer.peer_port,
                packet_count: 1,
                first_realtime_ns: 1_020,
                last_realtime_ns: 1_080,
            })
            .collect::<Vec<_>>();
        let allowed_packet_count = u64::try_from(observed_flows.len()).unwrap();
        FlowGuard {
            schema_version: "lakehouse.flow-guard.v4".to_owned(),
            record_id: row.record_id.clone(),
            phase: "timed".to_owned(),
            interface: "eth0".to_owned(),
            ifindex: 2,
            start_monotonic_ns: 100,
            end_monotonic_ns: 200,
            timestamp_clock: "CLOCK_REALTIME".to_owned(),
            start_clock_bracket: ClockBracket {
                monotonic_before_ns: 99,
                realtime_before_ns: 1_000,
                boundary_monotonic_ns: 100,
                realtime_after_ns: 1_001,
                monotonic_after_ns: 101,
            },
            end_clock_bracket: ClockBracket {
                monotonic_before_ns: 199,
                realtime_before_ns: 1_100,
                boundary_monotonic_ns: 200,
                realtime_after_ns: 1_101,
                monotonic_after_ns: 201,
            },
            allowed_peers,
            observed_flows,
            packet_classification: PacketClassification {
                allowed_ipv4_tcp_transport_packets: allowed_packet_count,
                non_application_control_packets: 0,
                rejected_packets: 0,
                non_application_control_by_type: Vec::new(),
                rejected_by_reason: Vec::new(),
            },
            capture_source: "linux-af-packet-sock-raw-eth0".to_owned(),
            capture_complete: true,
            capture_drops: 0,
            captured_packets: allowed_packet_count,
            processed_packets: allowed_packet_count,
            packet_statistics_snapshots: 3,
            in_window_packets: allowed_packet_count,
            pre_window_packets: 0,
            post_window_packets: 0,
            ambiguous_window_packets: 0,
            timestamp_error_packets: 0,
            timestamp_missing_packets: 0,
            timestamp_duplicate_packets: 0,
            timestamp_malformed_packets: 0,
            control_truncated_packets: 0,
            clock_alignment_valid: true,
            no_unrelated_flow: true,
            complete: false,
            admitted: false,
            admission_failures: Vec::new(),
        }
    }

    fn prefreeze_oracle(config: &FrozenConfig) -> PrefreezeOracle {
        let allowed_peers = vec![
            AllowedPeer {
                role: "s3".to_owned(),
                peer_ip: config.network.storage_pod_ip.clone(),
                peer_port: 7070,
            },
            AllowedPeer {
                role: "result-return".to_owned(),
                peer_ip: config.network.storage_pod_ip.clone(),
                peer_port: 9000,
            },
        ];
        let observed_flows = allowed_peers
            .iter()
            .map(|peer| ObservedFlow {
                transport: "tcp".to_owned(),
                peer_ip: peer.peer_ip.clone(),
                peer_port: peer.peer_port,
                packet_count: 1,
                first_realtime_ns: 1_002,
                last_realtime_ns: 1_007,
            })
            .collect::<Vec<_>>();
        PrefreezeOracle {
            schema_version: "lakehouse.prefreeze-oracle.v1".to_owned(),
            complete: true,
            admitted: true,
            admission_failures: Vec::new(),
            record_id: config.prefreeze_oracle.record_id.clone(),
            phase: "oracle".to_owned(),
            started_monotonic_ns: 10,
            completed_monotonic_ns: 20,
            client_node: config.placement.client_node.clone(),
            client_pod_name: config.placement.client_pod_name.clone(),
            client_pod_uid: config.placement.client_pod_uid.clone(),
            client_pod_ip: config.network.client_pod_ip.clone(),
            storage_pod_ip: config.network.storage_pod_ip.clone(),
            s3_endpoint: config.network.s3_endpoint.clone(),
            result_return_endpoint: config
                .network
                .result_return_endpoint
                .clone(),
            counter_interface: config.network.counter_interface.clone(),
            counter_ifindex: config.network.counter_ifindex,
            datafusion_partitions: 16,
            iceberg_scan_task_granularity: "whole-data-file".to_owned(),
            result_return_depth: match resource_campaign(
                &config.resource_isolation,
            )
            .unwrap()
            {
                CampaignProfile::LegacyR09 => 1,
                CampaignProfile::NetworkR10 => 8,
            },
            result_return_scalar_only: true,
            trace_collected_out_of_bound: true,
            af_packet_capture_ready: true,
            flow_guard: Some(FlowGuard {
                schema_version: "lakehouse.flow-guard.v4".to_owned(),
                record_id: config.prefreeze_oracle.record_id.clone(),
                phase: "oracle".to_owned(),
                interface: config.network.counter_interface.clone(),
                ifindex: config.network.counter_ifindex,
                start_monotonic_ns: 11,
                end_monotonic_ns: 19,
                timestamp_clock: "CLOCK_REALTIME".to_owned(),
                start_clock_bracket: ClockBracket {
                    monotonic_before_ns: 10,
                    realtime_before_ns: 1_000,
                    boundary_monotonic_ns: 11,
                    realtime_after_ns: 1_001,
                    monotonic_after_ns: 12,
                },
                end_clock_bracket: ClockBracket {
                    monotonic_before_ns: 18,
                    realtime_before_ns: 1_008,
                    boundary_monotonic_ns: 19,
                    realtime_after_ns: 1_009,
                    monotonic_after_ns: 20,
                },
                allowed_peers,
                observed_flows,
                packet_classification: PacketClassification {
                    allowed_ipv4_tcp_transport_packets: 2,
                    non_application_control_packets: 0,
                    rejected_packets: 0,
                    non_application_control_by_type: Vec::new(),
                    rejected_by_reason: Vec::new(),
                },
                capture_source: "linux-af-packet-sock-raw-eth0".to_owned(),
                capture_complete: true,
                capture_drops: 0,
                captured_packets: 2,
                processed_packets: 2,
                packet_statistics_snapshots: 3,
                in_window_packets: 2,
                pre_window_packets: 0,
                post_window_packets: 0,
                ambiguous_window_packets: 0,
                timestamp_error_packets: 0,
                timestamp_missing_packets: 0,
                timestamp_duplicate_packets: 0,
                timestamp_malformed_packets: 0,
                control_truncated_packets: 0,
                clock_alignment_valid: true,
                no_unrelated_flow: true,
                complete: true,
                admitted: true,
                admission_failures: Vec::new(),
            }),
            whole_data_file_plan_verified: true,
            direct_client_peer_verified: true,
            direct_server_peer_verified: true,
            scalar_equality_verified: true,
            expected_canonical_scaled_integer: config
                .expected_canonical_scaled_integer
                .clone(),
            plan: config.plan.clone(),
        }
    }

    fn write_and_bind_prefreeze_oracle(
        root: &Path,
        config: &mut FrozenConfig,
        oracle: &PrefreezeOracle,
    ) {
        let path = root.join(&config.prefreeze_oracle.evidence_file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = ::serde_json::to_vec(oracle).unwrap();
        bytes.push(b'\n');
        fs::write(&path, &bytes).unwrap();
        config.prefreeze_oracle.sha256 = sha256_hex(&bytes);
    }

    fn template_from_config(config: &FrozenConfig) -> FrozenConfigTemplate {
        FrozenConfigTemplate {
            schema_version: config.schema_version.clone(),
            frozen_before_first_warmup: config.frozen_before_first_warmup,
            placement: config.placement.clone(),
            network: config.network.clone(),
            operation: config.operation.clone(),
            round_policy: config.round_policy.clone(),
            resource_isolation: config.resource_isolation.clone(),
            environment: config.environment.clone(),
            opening_gate: config.opening_gate.clone(),
        }
    }

    fn opening_observation(
        template: &FrozenConfigTemplate,
    ) -> OpeningGateObservation {
        OpeningGateObservation {
            client_pod_ip: template.network.client_pod_ip.clone(),
            storage_pod_ip: template.network.storage_pod_ip.clone(),
            counter_ifindex: template.network.counter_ifindex,
            host_route_output_interface: template
                .network
                .host_route_output_interface
                .clone(),
            host_master_interface: template
                .network
                .host_master_interface
                .clone(),
            host_master_link_speed_bps: template
                .network
                .host_master_link_speed_bps,
            service_used: false,
            snat_observed: false,
            dnat_observed: false,
        }
    }

    fn write_frozen_support_evidence(root: &Path, config: &FrozenConfig) {
        let route = root.join(&config.network.route_mapping_evidence);
        fs::create_dir_all(route.parent().unwrap()).unwrap();
        fs::write(
            route,
            format!(
                "{} {} {} {} {} {} {} 100000000000\n",
                config.network.client_pod_ip,
                config.network.storage_pod_ip,
                config.network.s3_endpoint,
                config.network.result_return_endpoint,
                config.network.counter_interface,
                config.network.host_route_output_interface,
                config.network.host_master_interface,
            ),
        )
        .unwrap();

        let isolation = root.join(&config.resource_isolation.evidence_file);
        fs::create_dir_all(isolation.parent().unwrap()).unwrap();
        let isolation_identities =
            ::std::iter::once(config.resource_isolation.namespace.as_str())
                .chain(::std::iter::once(
                    config.resource_isolation.persistent_volume_claim.as_str(),
                ))
                .chain(
                    config
                        .resource_isolation
                        .rejected_prior_resources
                        .iter()
                        .map(String::as_str),
                )
                .chain([
                    config.resource_isolation.storage_class.as_str(),
                    site().storage_node(),
                    config.resource_isolation.namespace_uid.as_str(),
                    config.resource_isolation.pvc_uid.as_str(),
                    config.resource_isolation.pv_name.as_str(),
                    config.resource_isolation.pv_uid.as_str(),
                ])
                .collect::<Vec<_>>()
                .join(" ");
        fs::write(isolation, format!("{isolation_identities}\n")).unwrap();

        let environment = root.join(&config.environment.evidence_file);
        fs::create_dir_all(environment.parent().unwrap()).unwrap();
        fs::write(
            environment,
            config
                .environment
                .identities
                .values()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();

        let opening = root.join(&config.opening_gate.evidence_file);
        fs::create_dir_all(opening.parent().unwrap()).unwrap();
        let value = OpeningGateEvidence {
            schema_version: "lakehouse.opening-gate.v1".to_owned(),
            complete: true,
            admitted: true,
            admission_failures: Vec::new(),
            resolved_before_first_warmup: true,
            observed_monotonic_ns: config.opening_gate.observed_monotonic_ns,
            client_pod_ip: config.network.client_pod_ip.clone(),
            storage_pod_ip: config.network.storage_pod_ip.clone(),
            s3_endpoint: config.network.s3_endpoint.clone(),
            result_return_endpoint: config
                .network
                .result_return_endpoint
                .clone(),
            counter_interface: config.network.counter_interface.clone(),
            counter_ifindex: config.network.counter_ifindex,
            host_route_output_interface: config
                .network
                .host_route_output_interface
                .clone(),
            host_master_interface: config.network.host_master_interface.clone(),
            host_master_link_speed_bps: config
                .network
                .host_master_link_speed_bps,
            service_used: false,
            snat_observed: false,
            dnat_observed: false,
        };
        fs::write(opening, ::serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn invocation_round(id: &str, start: f64) -> InvocationRoundEvidence {
        InvocationRoundEvidence {
            schema_version: "lakehouse.invocation-round.v1".to_owned(),
            complete: true,
            admitted: true,
            admission_failures: Vec::new(),
            round_id: id.to_owned(),
            ledger_path: format!("TIME-LEDGER-{id}.md"),
            ledger_opened_before_actions: true,
            round_start_monotonic_seconds: start,
            stop_new_work_monotonic_seconds: start + 3480.0,
            hard_stop_monotonic_seconds: start + 3600.0,
        }
    }

    fn resource_final_observation(
        config: &FrozenConfig,
        record_id: &str,
        raw_sha256: &str,
    ) -> ResourceFinalObservation {
        ResourceFinalObservation {
            schema_version: "lakehouse.resource-final-observation.v1"
                .to_owned(),
            controller_observation_complete: true,
            observed_after_record_id: record_id.to_owned(),
            observed_after_raw_sha256: raw_sha256.to_owned(),
            client_node: config.placement.client_node.clone(),
            storage_node: config.placement.storage_node.clone(),
            client_pod_uid: config.placement.client_pod_uid.clone(),
            storage_pod_uid: config.placement.storage_pod_uid.clone(),
            namespace: config.resource_isolation.namespace.clone(),
            namespace_uid: config.resource_isolation.namespace_uid.clone(),
            persistent_volume_claim: config
                .resource_isolation
                .persistent_volume_claim
                .clone(),
            rejected_prior_resources: config
                .resource_isolation
                .rejected_prior_resources
                .clone(),
            pvc_uid: config.resource_isolation.pvc_uid.clone(),
            pv_name: config.resource_isolation.pv_name.clone(),
            pv_uid: config.resource_isolation.pv_uid.clone(),
            storage_class: config.resource_isolation.storage_class.clone(),
            access_mode: config.resource_isolation.access_mode.clone(),
            requested_capacity_bytes: config
                .resource_isolation
                .requested_capacity_bytes,
            client_pod_restart_count: 0,
            storage_pod_restart_count: 0,
            pvc_mounted_by_pod_uids: vec![
                config.placement.storage_pod_uid.clone(),
            ],
            storage_unchanged_during_capture: true,
            no_restart: true,
            no_migration: true,
            no_remount: true,
            only_storage_pod_mounted_pvc: true,
            client_had_no_volume_mount: true,
            cleanup_request_recorded: true,
        }
    }

    fn environment_final_observation(
        config: &FrozenConfig,
        record_id: &str,
        raw_sha256: &str,
    ) -> EnvironmentFinalObservation {
        EnvironmentFinalObservation {
            schema_version: "lakehouse.environment-final-observation.v1"
                .to_owned(),
            controller_observation_complete: true,
            observed_after_record_id: record_id.to_owned(),
            observed_after_raw_sha256: raw_sha256.to_owned(),
            identities: config.environment.identities.clone(),
            remained_fixed: true,
        }
    }

    fn closed_ledger(
        start_utc: &str,
        end_utc: &str,
        start: f64,
        end: f64,
    ) -> String {
        format!(
            "- Status: closed\n\
             - Start UTC: `{start_utc}`\n\
             - End UTC: `{end_utc}`\n\
             - Start monotonic time: {start} s\n\
             - End monotonic time: {end} s\n\
             - Coding charge: 10 s\n\
             - Exempt experiment runtime: 0 s\n\
             - Background workload handed off: no\n\
             - Background result access deferred to a later round: no\n"
        )
    }

    fn pod_snapshot(
        name: &str,
        uid: &str,
        node: &str,
        ip: &str,
        storage_claim: Option<&str>,
    ) -> ::serde_json::Value {
        let storage = storage_claim.is_some();
        let containers = if storage {
            ::serde_json::json!([
                {
                    "name": "versitygw-readonly",
                    "image": "docker.io/versity/versitygw:v1.4.1@sha256:abc",
                    "volumeMounts": [{"name": "lake", "readOnly": true}]
                },
                {
                    "name": "wasm-result-return",
                    "image": "lakehouse/storage:r06",
                    "volumeMounts": [{"name": "lake", "readOnly": true}]
                }
            ])
        } else {
            ::serde_json::json!([{"name": "client", "image": "lakehouse/client:r09"}])
        };
        let statuses = if storage {
            ::serde_json::json!([
                {
                    "name": "versitygw-readonly",
                    "ready": true,
                    "restartCount": 0,
                    "imageID": "docker.io/versity/versitygw:v1.4.1@sha256:versity"
                },
                {
                    "name": "wasm-result-return",
                    "ready": true,
                    "restartCount": 0,
                    "imageID": "sha256:runtime"
                }
            ])
        } else {
            ::serde_json::json!([{
                "name": "client",
                "ready": true,
                "restartCount": 0,
                "imageID": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            }])
        };
        let mut pod = ::serde_json::json!({
            "metadata": {"name": name, "uid": uid},
            "spec": {"nodeName": node, "containers": containers},
            "status": {
                "phase": "Running",
                "podIP": ip,
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": statuses
            }
        });
        if let Some(claim) = storage_claim {
            pod.pointer_mut("/spec")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "initContainers".to_owned(),
                    ::serde_json::json!([{
                        "name": "verify",
                        "volumeMounts": [{"name": "lake", "readOnly": true}]
                    }]),
                );
            pod.pointer_mut("/spec")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "volumes".to_owned(),
                    ::serde_json::json!([{
                        "name": "lake",
                        "persistentVolumeClaim": {"claimName": claim}
                    }]),
                );
            pod.pointer_mut("/status")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "initContainerStatuses".to_owned(),
                    ::serde_json::json!([{"name": "verify", "restartCount": 0}]),
                );
        }
        pod
    }

    fn controller_snapshot_values(
        config: &FrozenConfig,
    ) -> (
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
        ::serde_json::Value,
    ) {
        let isolation = &config.resource_isolation;
        let placement = &config.placement;
        (
            ::serde_json::json!({
                "metadata": {
                    "name": isolation.namespace,
                    "uid": isolation.namespace_uid
                }
            }),
            ::serde_json::json!({
                "items": [{
                    "metadata": {
                        "name": isolation.persistent_volume_claim,
                        "uid": isolation.pvc_uid
                    },
                    "spec": {
                        "volumeName": isolation.pv_name,
                        "storageClassName": isolation.storage_class,
                        "accessModes": [isolation.access_mode],
                        "resources": {"requests": {"storage": "256Gi"}}
                    },
                    "status": {"phase": "Bound"}
                }]
            }),
            ::serde_json::json!({
                "metadata": {"name": isolation.pv_name, "uid": isolation.pv_uid},
                "spec": {
                    "storageClassName": isolation.storage_class,
                    "accessModes": [isolation.access_mode],
                    "claimRef": {
                        "namespace": isolation.namespace,
                        "name": isolation.persistent_volume_claim,
                        "uid": isolation.pvc_uid
                    }
                },
                "status": {"phase": "Bound"}
            }),
            ::serde_json::json!({"metadata": {"name": isolation.storage_class}}),
            ::serde_json::json!({
                "items": [
                    pod_snapshot(
                        &placement.client_pod_name,
                        &placement.client_pod_uid,
                        &placement.client_node,
                        &config.network.client_pod_ip,
                        None,
                    ),
                    pod_snapshot(
                        &placement.storage_pod_name,
                        &placement.storage_pod_uid,
                        &placement.storage_node,
                        &config.network.storage_pod_ip,
                        Some(&isolation.persistent_volume_claim),
                    )
                ]
            }),
            ::serde_json::json!({
                "metadata": {"name": placement.client_node},
                "status": {"nodeInfo": {
                    "osImage": "Ubuntu 24.04.1 LTS",
                    "kernelVersion": "6.14.0-35-generic"
                }}
            }),
            ::serde_json::json!({
                "metadata": {"name": placement.storage_node},
                "status": {"nodeInfo": {
                    "osImage": "Ubuntu 24.04.4 LTS",
                    "kernelVersion": "6.17.0-35-generic"
                }}
            }),
            ::serde_json::json!({"serverVersion": {"gitVersion": "v1.34.3"}}),
            ::serde_json::json!({
                "spec": {"template": {"spec": {"containers": [{
                    "name": "rook-ceph-operator",
                    "image": "docker.io/rook/ceph:v1.19.0"
                }]}}}
            }),
            ::serde_json::json!({
                "spec": {"cephVersion": {"image": "quay.io/ceph/ceph:v19.2.1"}}
            }),
        )
    }

    #[test]
    fn exact_schedule_is_accepted() {
        validate_run_sheet(&rows()).unwrap();
    }

    #[test]
    fn exact_r10_network_schedule_is_accepted() {
        let rows = rows_r10();
        validate_run_sheet(&rows).unwrap();
        validate_config_for_run_sheet(&config_r10(), &rows).unwrap();
    }

    #[test]
    fn schedule_mutation_is_rejected() {
        let mut rows = rows();
        rows.swap(0, 1);
        assert!(validate_run_sheet(&rows).is_err());
    }

    #[test]
    fn r10_network_schedule_mutation_is_rejected() {
        let mut rows = rows_r10();
        rows.swap(0, 1);
        assert!(validate_run_sheet(&rows).is_err());

        let mut rows = rows_r10();
        rows[1].max_in_flight_depth = Some(1);
        assert!(validate_run_sheet(&rows).is_err());
    }

    #[test]
    fn placeholder_route_is_rejected() {
        let mut config = config();
        config.network.route_mapping_evidence = "<PENDING>".to_owned();
        assert!(validate_config(&config, &site()).is_err());
    }

    #[test]
    fn frozen_config_accepts_only_registered_r09_resources() {
        let config = config();
        validate_config(&config, &site()).unwrap();

        let mut prior_campaign = config;
        prior_campaign.resource_isolation.namespace =
            "lakehouse-q6-20260724-r08".to_owned();
        prior_campaign.resource_isolation.persistent_volume_claim =
            "iceberg-q6-sf100-r08".to_owned();
        assert!(validate_config(&prior_campaign, &site()).is_err());
    }

    #[test]
    fn frozen_config_accepts_registered_r10_resources_only_as_one_set() {
        let config = config_r10();
        validate_config(&config, &site()).unwrap();
        validate_config_for_run_sheet(&config, &rows_r10()).unwrap();
        assert!(validate_config_for_run_sheet(&config, &rows()).is_err());

        let mut missing_prior = config.clone();
        missing_prior
            .resource_isolation
            .rejected_prior_resources
            .pop();
        assert!(validate_config(&missing_prior, &site()).is_err());

        let mut wrong_pvc = config;
        wrong_pvc.resource_isolation.persistent_volume_claim =
            "iceberg-q6-sf100-r09".to_owned();
        assert!(validate_config(&wrong_pvc, &site()).is_err());
    }

    #[test]
    fn r10_frozen_evidence_uses_dynamic_resource_identities_and_depth() {
        let directory = ::tempfile::tempdir().unwrap();
        let mut config = config_r10();
        let oracle = prefreeze_oracle(&config);
        assert_eq!(oracle.result_return_depth, 8);
        write_frozen_support_evidence(directory.path(), &config);
        write_and_bind_prefreeze_oracle(directory.path(), &mut config, &oracle);
        validate_frozen_evidence_files(&config, directory.path(), &site())
            .unwrap();

        let resource_path = directory
            .path()
            .join(&config.resource_isolation.evidence_file);
        let text = fs::read_to_string(&resource_path).unwrap();
        assert!(text.contains("iceberg-q6-sf100-r09"));
        fs::write(
            &resource_path,
            text.replace("iceberg-q6-sf100-r09", "iceberg-q6-sf100-r07"),
        )
        .unwrap();
        assert!(
            validate_frozen_evidence_files(&config, directory.path(), &site())
                .is_err()
        );
    }

    #[test]
    fn capture_admission_checks_are_exact_for_each_campaign() {
        let legacy = capture_admission_check_names(30).unwrap();
        assert!(legacy.contains("thirty_unique_records"));
        assert!(legacy.contains("bc_operation_identity"));
        assert!(!legacy.contains("twelve_unique_records"));

        let network = capture_admission_check_names(12).unwrap();
        assert!(network.contains("twelve_unique_records"));
        assert!(network.contains("offload_operation_identity"));
        assert!(!network.contains("thirty_unique_records"));
        assert!(capture_admission_check_names(18).is_err());
    }

    #[test]
    fn r10_scalar_equivalence_requires_six_equal_ac_pairs() {
        let rows = rows_r10();
        let expected = vec![123_304_268_884_637_i64; rows.len()];
        validate_scalar_cycle_groups(&rows, &expected).unwrap();

        let mut unequal = expected;
        unequal[1] += 1;
        assert!(validate_scalar_cycle_groups(&rows, &unequal).is_err());

        let mut wrong_path = rows;
        wrong_path[1].path = "C-wasm-batch".to_owned();
        let equal = vec![123_304_268_884_637_i64; wrong_path.len()];
        assert!(validate_scalar_cycle_groups(&wrong_path, &equal).is_err());
    }

    #[test]
    fn missing_prefreeze_oracle_is_rejected() {
        let directory = ::tempfile::tempdir().unwrap();
        let config = config();
        assert!(
            validate_prefreeze_oracle_evidence(&config, directory.path())
                .is_err()
        );
    }

    #[test]
    fn tampered_prefreeze_oracle_is_rejected_by_digest() {
        let directory = ::tempfile::tempdir().unwrap();
        let mut config = config();
        let oracle = prefreeze_oracle(&config);
        write_and_bind_prefreeze_oracle(directory.path(), &mut config, &oracle);
        validate_prefreeze_oracle_evidence(&config, directory.path()).unwrap();
        let path = directory
            .path()
            .join(&config.prefreeze_oracle.evidence_file);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(b" \n");
        fs::write(path, bytes).unwrap();
        assert!(
            validate_prefreeze_oracle_evidence(&config, directory.path())
                .is_err()
        );
    }

    #[test]
    fn mismatched_prefreeze_oracle_plan_or_scalar_is_rejected() {
        let directory = ::tempfile::tempdir().unwrap();
        let mut config = config();
        let mut oracle = prefreeze_oracle(&config);
        oracle.expected_canonical_scaled_integer = "170001".to_owned();
        write_and_bind_prefreeze_oracle(directory.path(), &mut config, &oracle);
        assert!(
            validate_prefreeze_oracle_evidence(&config, directory.path())
                .is_err()
        );

        oracle.expected_canonical_scaled_integer =
            config.expected_canonical_scaled_integer.clone();
        oracle.plan.snapshot_id = "different-snapshot".to_owned();
        write_and_bind_prefreeze_oracle(directory.path(), &mut config, &oracle);
        assert!(
            validate_prefreeze_oracle_evidence(&config, directory.path())
                .is_err()
        );
    }

    #[test]
    fn prefreeze_oracle_requires_strict_v4_flow_guard() {
        let directory = ::tempfile::tempdir().unwrap();
        let mut config = config();
        let mut oracle = prefreeze_oracle(&config);
        oracle.flow_guard = None;
        write_and_bind_prefreeze_oracle(directory.path(), &mut config, &oracle);
        assert!(
            validate_prefreeze_oracle_evidence(&config, directory.path())
                .is_err()
        );
    }

    #[test]
    fn publisher_derives_and_atomically_seals_frozen_config() {
        let directory = ::tempfile::tempdir().unwrap();
        let root = directory.path();
        let mut config = config();
        config.network.counter_ifindex =
            current_interface_index(&config.network.counter_interface).unwrap();
        let oracle = prefreeze_oracle(&config);
        write_frozen_support_evidence(root, &config);
        write_and_bind_prefreeze_oracle(root, &mut config, &oracle);
        let template = template_from_config(&config);
        let fresh_opening = opening_gate_value(
            &template,
            &opening_observation(&template),
            template.opening_gate.observed_monotonic_ns + 1,
            &site(),
        )
        .unwrap();
        fs::write(
            root.join(&template.opening_gate.evidence_file),
            serialized_json_line(&fresh_opening).unwrap(),
        )
        .unwrap();
        let template_path = root.join("FROZEN-CONFIG-TEMPLATE.json");
        fs::write(&template_path, ::serde_json::to_vec(&template).unwrap())
            .unwrap();
        let oracle_path = root.join(&config.prefreeze_oracle.evidence_file);

        publish_frozen_config_with_identity(
            &template_path,
            &oracle_path,
            root,
            Some(site().client_node()),
            Some("client-pod"),
            Some("client-uid"),
            &site(),
        )
        .unwrap();
        let published: FrozenConfig =
            read_json(&root.join("FROZEN-CONFIG.json")).unwrap();
        assert_eq!(published.plan, oracle.plan);
        assert_eq!(
            published.expected_canonical_scaled_integer,
            oracle.expected_canonical_scaled_integer
        );
        assert_eq!(published.engine.datafusion_partitions, 16);
        assert_eq!(
            published.opening_gate.observed_monotonic_ns,
            fresh_opening.observed_monotonic_ns
        );
        assert_eq!(
            published.prefreeze_oracle.sha256,
            config.prefreeze_oracle.sha256
        );
        assert!(
            publish_frozen_config_with_identity(
                &template_path,
                &oracle_path,
                root,
                Some(site().client_node()),
                Some("client-pod"),
                Some("client-uid"),
                &site(),
            )
            .is_err()
        );
    }

    #[test]
    fn publish_frozen_config_subcommand_is_exposed() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "publish-frozen-config",
            "--template",
            "template.json",
            "--prefreeze-oracle",
            "frozen/prefreeze-oracle.json",
            "--evidence-dir",
            "evidence/final",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::PublishFrozenConfig { .. }
        ));
    }

    #[test]
    fn publish_opening_gate_subcommand_requires_fresh_observations() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "publish-opening-gate",
            "--template",
            "staging/FROZEN-CONFIG-TEMPLATE.json",
            "--evidence-dir",
            "final",
            "--observed-client-pod-ip",
            "10.1.0.1",
            "--observed-storage-pod-ip",
            "10.1.0.2",
            "--observed-host-route-output-interface",
            "bond0",
            "--observed-host-master-interface",
            "bond0",
            "--observed-host-master-link-speed-bps",
            "100000000000",
            "--observed-service-used",
            "false",
            "--observed-snat",
            "false",
            "--observed-dnat",
            "false",
        ])
        .unwrap();
        assert!(matches!(parsed.command, Commands::PublishOpeningGate(_)));
        assert!(
            Cli::try_parse_from([
                "evidence",
                "publish-opening-gate",
                "--template",
                "template.json",
                "--evidence-dir",
                "final",
            ])
            .is_err()
        );
    }

    #[test]
    fn opening_gate_is_derived_from_strict_template_and_fresh_clock() {
        let config = config();
        let template = template_from_config(&config);
        let observation = opening_observation(&template);
        let sampled = template.opening_gate.observed_monotonic_ns + 1;
        let value =
            opening_gate_value(&template, &observation, sampled, &site())
                .unwrap();
        assert!(value.complete && value.admitted);
        assert!(value.admission_failures.is_empty());
        assert_eq!(value.observed_monotonic_ns, sampled);
        assert_eq!(value.counter_ifindex, template.network.counter_ifindex);
        validate_opening_gate_against_template(&template, &value, &site())
            .unwrap();
        let mut legacy = value.clone();
        legacy.observed_monotonic_ns =
            template.opening_gate.observed_monotonic_ns;
        assert!(
            validate_opening_gate_against_template(&template, &legacy, &site())
                .is_err()
        );
        assert!(
            opening_gate_value(&template, &observation, 0, &site()).is_err()
        );
        assert!(
            opening_gate_value(
                &template,
                &observation,
                template.opening_gate.observed_monotonic_ns,
                &site(),
            )
            .is_err()
        );
    }

    #[test]
    fn opening_gate_rejects_every_observation_mismatch() {
        let template = template_from_config(&config());
        let accepted = opening_observation(&template);
        validate_opening_gate_observation(&template, &accepted, &site())
            .unwrap();

        let mut candidates = Vec::new();
        let mut value = accepted.clone();
        value.client_pod_ip = "10.1.0.9".to_owned();
        candidates.push(value);
        let mut value = accepted.clone();
        value.storage_pod_ip = "10.1.0.9".to_owned();
        candidates.push(value);
        let mut value = accepted.clone();
        value.counter_ifindex = 0;
        candidates.push(value);
        let mut value = accepted.clone();
        value.counter_ifindex += 1;
        candidates.push(value);
        let mut value = accepted.clone();
        value.host_route_output_interface = "wrong-route".to_owned();
        candidates.push(value);
        let mut value = accepted.clone();
        value.host_master_interface = "wrong-master".to_owned();
        candidates.push(value);
        let mut value = accepted.clone();
        value.host_master_link_speed_bps = 10_000_000_000;
        candidates.push(value);
        let mut value = accepted.clone();
        value.service_used = true;
        candidates.push(value);
        let mut value = accepted.clone();
        value.snat_observed = true;
        candidates.push(value);
        let mut value = accepted;
        value.dnat_observed = true;
        candidates.push(value);

        for candidate in candidates {
            assert!(
                validate_opening_gate_observation(
                    &template,
                    &candidate,
                    &site()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn opening_gate_rejects_non_direct_or_wrong_port_endpoints() {
        let base = template_from_config(&config());
        let mut candidates = Vec::new();
        let mut value = base.clone();
        value.network.s3_endpoint = "http://storage.default:7070".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.s3_endpoint = "http://10.1.0.2:7071".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.s3_endpoint = "https://10.1.0.2:7070".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.s3_endpoint = "http://10.1.0.2:7070/path".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.result_return_endpoint =
            "http://10.1.0.2:9001".to_owned();
        candidates.push(value);
        let mut value = base;
        value.network.result_return_endpoint =
            "http://10.1.0.3:9000".to_owned();
        candidates.push(value);
        for candidate in candidates {
            assert!(
                validate_opening_gate_template(&candidate, &site()).is_err()
            );
        }
    }

    #[test]
    fn opening_gate_template_rejects_intermediaries_and_host_drift() {
        let base = template_from_config(&config());
        let mut candidates = Vec::new();
        let mut value = base.clone();
        value.network.service_used = true;
        candidates.push(value);
        let mut value = base.clone();
        value.network.snat_observed = true;
        candidates.push(value);
        let mut value = base.clone();
        value.network.dnat_observed = true;
        candidates.push(value);
        let mut value = base.clone();
        value.network.host_route_output_interface = "<PENDING>".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.host_master_interface = "<PENDING>".to_owned();
        candidates.push(value);
        let mut value = base.clone();
        value.network.host_master_link_speed_bps = 10_000_000_000;
        candidates.push(value);
        let mut value = base;
        value.opening_gate.evidence_file =
            "staging/opening-gate.json".to_owned();
        candidates.push(value);
        for candidate in candidates {
            assert!(
                validate_opening_gate_template(&candidate, &site()).is_err()
            );
        }
    }

    #[test]
    fn opening_gate_template_rejects_nested_unknown_fields() {
        let template = template_from_config(&config());
        let mut value = ::serde_json::to_value(template).unwrap();
        value
            .get_mut("network")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("counter_ifndex".to_owned(), ::serde_json::json!(2));
        assert!(
            ::serde_json::from_value::<FrozenConfigTemplate>(value).is_err()
        );
    }

    #[test]
    fn opening_gate_output_is_direct_confined_and_no_replace() {
        let directory = ::tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join("frozen")).unwrap();
        let mut template = template_from_config(&config());
        let output = opening_gate_output_path(&template, root).unwrap();
        ensure_opening_output_absent(&output).unwrap();

        template.opening_gate.evidence_file = "../outside.json".to_owned();
        assert!(opening_gate_output_path(&template, root).is_err());

        let template = template_from_config(&config());
        let observation = opening_observation(&template);
        let value =
            opening_gate_value(&template, &observation, 2, &site()).unwrap();
        atomic_publish_new(&output, &value).unwrap();
        let original = fs::read(&output).unwrap();
        assert!(ensure_opening_output_absent(&output).is_err());
        assert!(atomic_publish_new(&output, &value).is_err());
        assert_eq!(fs::read(&output).unwrap(), original);
        assert!(!output.with_file_name("opening-gate.json.partial").exists());
    }

    #[test]
    fn opening_gate_rejects_symlink_parent_and_existing_partial() {
        let directory = ::tempfile::tempdir().unwrap();
        let root = directory.path();
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        ::std::os::unix::fs::symlink(&outside, root.join("frozen")).unwrap();
        let template = template_from_config(&config());
        assert!(opening_gate_output_path(&template, root).is_err());

        fs::remove_file(root.join("frozen")).unwrap();
        fs::create_dir(root.join("frozen")).unwrap();
        let output = opening_gate_output_path(&template, root).unwrap();
        let partial = output.with_file_name("opening-gate.json.partial");
        fs::write(&partial, b"do-not-touch\n").unwrap();
        assert!(ensure_opening_output_absent(&output).is_err());
        assert_eq!(fs::read(&partial).unwrap(), b"do-not-touch\n");

        let real_template = root.join("template.json");
        let template_link = root.join("template-link.json");
        fs::write(&real_template, b"{}\n").unwrap();
        ::std::os::unix::fs::symlink(&real_template, &template_link).unwrap();
        assert!(
            require_direct_regular_file(
                &template_link,
                "opening-gate template"
            )
            .is_err()
        );
    }

    #[test]
    fn opening_gate_requires_exact_client_process_identity() {
        let placement = config().placement;
        validate_analytical_client_placement_identity(
            &placement,
            Some(site().client_node()),
            Some("client-pod"),
            Some("client-uid"),
            &site(),
        )
        .unwrap();
        assert!(
            validate_analytical_client_placement_identity(
                &placement,
                None,
                Some("client-pod"),
                Some("client-uid"),
                &site(),
            )
            .is_err()
        );
        assert!(
            validate_analytical_client_placement_identity(
                &placement,
                Some(site().client_node()),
                None,
                Some("client-uid"),
                &site(),
            )
            .is_err()
        );
        assert!(
            validate_analytical_client_placement_identity(
                &placement,
                Some(site().client_node()),
                Some("client-pod"),
                None,
                &site(),
            )
            .is_err()
        );
        assert!(
            validate_analytical_client_placement_identity(
                &placement,
                Some(site().storage_node()),
                Some("client-pod"),
                Some("client-uid"),
                &site(),
            )
            .is_err()
        );
    }

    #[test]
    fn opening_gate_ifindex_is_read_live_and_fail_closed() {
        assert!(
            current_interface_index("definitely-not-an-interface").is_err()
        );
        let live = current_interface_index("eth0").unwrap();
        assert!(live > 0);
    }

    #[test]
    fn opening_gate_direct_endpoint_probe_is_live_and_exact() {
        let listener = ::std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let accept = thread::spawn(move || listener.accept().unwrap());
        probe_direct_endpoint(endpoint, "127.0.0.1".parse().unwrap()).unwrap();
        accept.join().unwrap();

        let closed = ::std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_endpoint = closed.local_addr().unwrap();
        drop(closed);
        assert!(
            probe_direct_endpoint(
                closed_endpoint,
                "127.0.0.1".parse().unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn publish_invocation_round_subcommand_is_exposed() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "publish-invocation-round",
            "--config",
            "evidence/final/FROZEN-CONFIG.json",
            "--evidence-dir",
            "evidence/final",
            "--ledger-root",
            ".",
            "--round-id",
            "round-23",
            "--ledger-path",
            "TIME-LEDGER-ROUND-23.md",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::PublishInvocationRound(_)
        ));
    }

    #[test]
    fn invocation_round_is_derived_from_direct_monotonic_sample() {
        let config = config();
        let sampled_ns = 21_743_151_330_000_000_u64;
        let value = build_measurement_invocation_round(
            "round-23",
            "TIME-LEDGER-ROUND-23.md",
            sampled_ns,
            &config.round_policy,
        )
        .unwrap();
        assert_eq!(
            value.round_start_monotonic_seconds,
            sampled_ns as f64 / 1_000_000_000.0
        );
        assert_eq!(
            value.stop_new_work_monotonic_seconds
                - value.round_start_monotonic_seconds,
            3480.0
        );
        assert_eq!(
            value.hard_stop_monotonic_seconds
                - value.round_start_monotonic_seconds,
            3600.0
        );
        assert!(value.ledger_opened_before_actions);

        let mut wrong_policy = config.round_policy.clone();
        wrong_policy.stop_new_work_margin_seconds = 60.0;
        assert!(
            build_measurement_invocation_round(
                "round-23",
                "TIME-LEDGER-ROUND-23.md",
                sampled_ns,
                &wrong_policy,
            )
            .is_err()
        );
        assert!(
            build_measurement_invocation_round(
                "../round-23",
                "TIME-LEDGER-ROUND-23.md",
                sampled_ns,
                &config.round_policy,
            )
            .is_err()
        );
    }

    #[test]
    fn invocation_round_requires_exact_active_bound_ledger() {
        let directory = ::tempfile::tempdir().unwrap();
        let config = config();
        let path = directory.path().join("TIME-LEDGER-ROUND-23.md");
        let site = site();
        let (kubeconfig, kube_context) = (&site.kubeconfig, &site.kube_context);
        let ledger = format!(
            "- Status: Round 23 active; invocation not yet published\n\
             - Active Kubernetes configuration: `{kubeconfig}`\n\
             - Active Kubernetes context: `{kube_context}`\n\
             - Client node: `{}`\n\
             - Storage node: `{}`\n",
            config.placement.client_node, config.placement.storage_node,
        );
        fs::write(&path, &ledger).unwrap();
        validate_measurement_round_ledger(
            "round-23",
            "TIME-LEDGER-ROUND-23.md",
            directory.path(),
            &config,
            &site,
        )
        .unwrap();

        fs::write(&path, format!("{ledger}- Status: Round 23 active\n"))
            .unwrap();
        assert!(
            validate_measurement_round_ledger(
                "round-23",
                "TIME-LEDGER-ROUND-23.md",
                directory.path(),
                &config,
                &site,
            )
            .is_err()
        );
        fs::write(&path, ledger.replace("Round 23 active", "Round 23 closed"))
            .unwrap();
        assert!(
            validate_measurement_round_ledger(
                "round-23",
                "TIME-LEDGER-ROUND-23.md",
                directory.path(),
                &config,
                &site,
            )
            .is_err()
        );
        assert!(
            validate_measurement_round_ledger(
                "round-24",
                "TIME-LEDGER-ROUND-23.md",
                directory.path(),
                &config,
                &site,
            )
            .is_err()
        );
    }

    #[test]
    fn invocation_round_publication_is_exact_and_no_replace() {
        let directory = ::tempfile::tempdir().unwrap();
        let evidence_dir = directory.path().join("evidence/final");
        fs::create_dir_all(evidence_dir.join("rounds")).unwrap();
        let config = config();
        let value = build_measurement_invocation_round(
            "round-23",
            "TIME-LEDGER-ROUND-23.md",
            21_743_151_330_000_000,
            &config.round_policy,
        )
        .unwrap();
        let path = publish_invocation_round_value(
            &evidence_dir,
            &value,
            &config.round_policy,
        )
        .unwrap();
        assert_eq!(path, evidence_dir.join("rounds/round-23.json"));
        let published: InvocationRoundEvidence = read_json(&path).unwrap();
        assert_eq!(published, value);
        let original = fs::read(&path).unwrap();
        assert!(
            publish_invocation_round_value(
                &evidence_dir,
                &value,
                &config.round_policy,
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(!evidence_dir.join("rounds/round-23.json.partial").exists());
    }

    #[test]
    fn runner_owned_client_arg_is_rejected() {
        assert!(
            checked_client_args(&["--evidence-config=forged.json".to_owned()])
                .is_err()
        );
        assert!(checked_client_args(&["--partitions=8".to_owned()]).is_err());
    }

    #[test]
    fn duplicate_completion_is_rejected() {
        let submission = vec![
            RangeEntry {
                ordinal: 0,
                file: "a".to_owned(),
                offset_bytes: 0,
                length_bytes: 1,
            },
            RangeEntry {
                ordinal: 1,
                file: "a".to_owned(),
                offset_bytes: 1,
                length_bytes: 1,
            },
        ];
        assert!(!completion_is_permutation(&submission, &[0, 0]));
    }

    #[test]
    fn non_proxy_flow_guard_is_accepted() {
        let row = &rows()[0];
        let config = config();
        let observation = observation(row, &config);
        let value = finalize_flow_guard(
            &flow(row, &config),
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(value.admitted, "{:?}", value.admission_failures);
    }

    #[test]
    fn flow_guard_v2_is_rejected() {
        let row = &rows()[0];
        let config = config();
        let observation = observation(row, &config);
        let mut candidate = flow(row, &config);
        candidate.schema_version = "lakehouse.flow-guard.v2".to_owned();
        let value = finalize_flow_guard(
            &candidate,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!value.admitted);
        assert!(value.admission_failures.contains(&"identity".to_owned()));
        assert!(validate_flow_guard(&value).is_err());

        let mut legacy_json =
            ::serde_json::to_value(flow(row, &config)).unwrap();
        let object = legacy_json.as_object_mut().unwrap();
        object.insert(
            "schema_version".to_owned(),
            ::serde_json::json!("lakehouse.flow-guard.v2"),
        );
        object.remove("packet_classification");
        for observed in object
            .get_mut("observed_flows")
            .unwrap()
            .as_array_mut()
            .unwrap()
        {
            observed.as_object_mut().unwrap().remove("packet_count");
        }
        assert!(::serde_json::from_value::<FlowGuard>(legacy_json).is_err());

        let mut hidden_field =
            ::serde_json::to_value(flow(row, &config)).unwrap();
        hidden_field
            .as_object_mut()
            .unwrap()
            .insert("unclassified_packets".to_owned(), ::serde_json::json!(0));
        assert!(::serde_json::from_value::<FlowGuard>(hidden_field).is_err());
    }

    #[test]
    fn packet_classification_tampering_is_rejected_independently() {
        let row = &rows()[0];
        let config = config();
        let observation = observation(row, &config);

        let mut wrong_flow_sum = flow(row, &config);
        wrong_flow_sum.observed_flows[0].packet_count += 1;
        let rejected = finalize_flow_guard(
            &wrong_flow_sum,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!rejected.admitted);
        assert!(
            rejected
                .admission_failures
                .contains(&"packet_classification".to_owned())
        );
        assert!(
            !rejected
                .admission_failures
                .contains(&"observed_flows".to_owned())
        );

        let mut hidden_control = flow(row, &config);
        hidden_control
            .packet_classification
            .non_application_control_packets = 1;
        hidden_control
            .packet_classification
            .non_application_control_by_type = vec![PacketCountBreakdown {
            kind: "arp".to_owned(),
            count: 1,
        }];
        hidden_control.captured_packets += 1;
        hidden_control.processed_packets += 1;
        let rejected = finalize_flow_guard(
            &hidden_control,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!rejected.admitted);
        assert!(
            rejected
                .admission_failures
                .contains(&"packet_classification".to_owned())
        );

        let mut rejected_packet = flow(row, &config);
        rejected_packet.packet_classification.rejected_packets = 1;
        rejected_packet.packet_classification.rejected_by_reason =
            vec![PacketCountBreakdown {
                kind: "unrelated-ipv4-tcp-endpoint".to_owned(),
                count: 1,
            }];
        rejected_packet.captured_packets += 1;
        rejected_packet.processed_packets += 1;
        let rejected = finalize_flow_guard(
            &rejected_packet,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!rejected.admitted);
        assert!(
            rejected
                .admission_failures
                .contains(&"packet_classification".to_owned())
        );

        let mut published = finalize_flow_guard(
            &flow(row, &config),
            row,
            "timed",
            &observation,
            &config,
        );
        published
            .packet_classification
            .allowed_ipv4_tcp_transport_packets += 1;
        assert!(validate_flow_guard(&published).is_err());
    }

    #[test]
    fn packet_breakdowns_must_be_sorted_unique_and_positive() {
        let valid = vec![
            PacketCountBreakdown {
                kind: "arp".to_owned(),
                count: 1,
            },
            PacketCountBreakdown {
                kind: "icmp".to_owned(),
                count: 2,
            },
        ];
        assert!(sorted_unique_positive_breakdown(&valid));

        let mut reversed = valid.clone();
        reversed.reverse();
        assert!(!sorted_unique_positive_breakdown(&reversed));

        let duplicate = vec![valid[0].clone(), valid[0].clone()];
        assert!(!sorted_unique_positive_breakdown(&duplicate));

        let mut zero = valid;
        zero[0].count = 0;
        assert!(!sorted_unique_positive_breakdown(&zero));
    }

    #[test]
    fn flow_guard_requires_every_path_specific_endpoint() {
        let config = config();
        let rows = rows();
        let b = &rows[0];
        let b_observation = observation(b, &config);
        let mut missing_s3 = flow(b, &config);
        missing_s3
            .observed_flows
            .retain(|flow| flow.peer_port != 7070);
        let rejected = finalize_flow_guard(
            &missing_s3,
            b,
            "timed",
            &b_observation,
            &config,
        );
        assert!(!rejected.admitted);
        assert!(
            rejected
                .admission_failures
                .contains(&"observed_flows".to_owned())
        );

        let a = rows
            .iter()
            .find(|row| row.path == "A-compute-pulls-data")
            .unwrap();
        let accepted = finalize_flow_guard(
            &flow(a, &config),
            a,
            "timed",
            &observation(a, &config),
            &config,
        );
        assert!(accepted.admitted, "{:?}", accepted.admission_failures);
        assert_eq!(accepted.allowed_peers.len(), 1);
        assert_eq!(accepted.allowed_peers[0].role, "s3");
    }

    #[test]
    fn invalid_capture_provenance_or_accounting_is_rejected() {
        let row = &rows()[0];
        let config = config();
        let observation = observation(row, &config);
        let mut candidate = flow(row, &config);
        candidate.capture_source = "ingress-proxy".to_owned();
        let value = finalize_flow_guard(
            &candidate,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!value.admitted);
        assert!(value.admission_failures.contains(&"capture".to_owned()));

        let mut candidate = flow(row, &config);
        candidate.processed_packets = 0;
        let value = finalize_flow_guard(
            &candidate,
            row,
            "timed",
            &observation,
            &config,
        );
        assert!(!value.admitted);
        assert!(value.admission_failures.contains(&"capture".to_owned()));
    }

    #[test]
    fn resumed_flow_is_rebound_to_frozen_endpoint() {
        let rows = rows();
        let row = rows
            .iter()
            .find(|row| row.path == "A-compute-pulls-data")
            .unwrap();
        let config = config();
        let observation = observation(row, &config);
        let mut value = finalize_flow_guard(
            &flow(row, &config),
            row,
            "timed",
            &observation,
            &config,
        );
        validate_bound_flow_guard(
            &value, row, "timed", 100, 200, "eth0", 2, &config,
        )
        .unwrap();

        value.allowed_peers[0].peer_ip = "10.1.0.99".to_owned();
        value.observed_flows[0].peer_ip = "10.1.0.99".to_owned();
        validate_flow_guard(&value).unwrap();
        assert!(
            validate_bound_flow_guard(
                &value, row, "timed", 100, 200, "eth0", 2, &config,
            )
            .is_err()
        );
    }

    #[test]
    fn bc_warmup_preserves_and_revalidates_result_return_boundary() {
        let row = &rows()[0];
        let config = config();
        let observation = observation(row, &config);
        let output = ProcessOutput {
            status: Command::new("true").status().unwrap(),
            process_instance_id: "runner-process".to_owned(),
            spawned_monotonic_ns: 60,
            completed_monotonic_ns: 300,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let mut warmup =
            build_warmup(row, &config, &output, Some(&observation), true);
        assert!(warmup.admitted, "{:?}", warmup.admission_failures);
        assert_eq!(warmup.result_return_scalar_only, Some(true));
        assert_eq!(warmup.trace_collected_after_boundary, Some(true));
        assert_eq!(warmup.trace_collection_started_monotonic_ns, Some(201));
        validate_warmup_object(&warmup, row, &config, &site()).unwrap();

        warmup.trace_collection_started_monotonic_ns = Some(200);
        assert!(
            validate_warmup_object(&warmup, row, &config, &site()).is_err()
        );
    }

    #[test]
    fn warmup_client_failure_preserves_identity_status_and_stderr() {
        let rows = rows();
        let row = rows
            .iter()
            .find(|row| row.path == "A-compute-pulls-data")
            .unwrap();
        let output = ProcessOutput {
            status: Command::new("sh")
                .args(["-c", "exit 17"])
                .status()
                .unwrap(),
            process_instance_id: "runner-process".to_owned(),
            spawned_monotonic_ns: 60,
            completed_monotonic_ns: 300,
            stdout: Vec::new(),
            stderr: b"practical-warmup-stderr-sentinel".to_vec(),
        };
        let status = output.status.to_string();
        let error = parse_warmup_observation(&output, row).unwrap_err();
        let chain = format!("{error:#}");
        assert!(chain.contains(&row.warmup_id));
        assert!(chain.contains(&status));
        assert!(chain.contains("practical-warmup-stderr-sentinel"));
    }

    #[test]
    fn practical_a_warmup_preserves_direct_datafusion_contract() {
        let rows = rows();
        let row = rows
            .iter()
            .find(|row| row.path == "A-compute-pulls-data")
            .unwrap();
        let config = config();
        let mut observation = observation(row, &config);
        observation.submission_sequence.clear();
        observation.completion_order.clear();
        observation.result_return_scalar_only = None;
        observation.trace_collected_after_boundary = None;
        observation.trace_collection_started_monotonic_ns = None;
        let output = ProcessOutput {
            status: Command::new("true").status().unwrap(),
            process_instance_id: "runner-process".to_owned(),
            spawned_monotonic_ns: 60,
            completed_monotonic_ns: 300,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let warmup =
            build_warmup(row, &config, &output, Some(&observation), true);
        assert!(warmup.admitted, "{:?}", warmup.admission_failures);
        assert!(warmup.operation.submission_sequence.is_empty());
        assert_eq!(warmup.result_return_scalar_only, None);
        validate_warmup_object(&warmup, row, &config, &site()).unwrap();
    }

    #[test]
    fn warmup_rejects_preboundary_planning_or_engine_drift() {
        let row = &rows()[0];
        let config = config();
        let output = ProcessOutput {
            status: Command::new("true").status().unwrap(),
            process_instance_id: "runner-process".to_owned(),
            spawned_monotonic_ns: 60,
            completed_monotonic_ns: 300,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let mut preplanned = observation(row, &config);
        preplanned.planning_started_monotonic_ns = Some(100);
        let warmup =
            build_warmup(row, &config, &output, Some(&preplanned), true);
        assert!(!warmup.admitted);
        assert!(
            warmup
                .admission_failures
                .contains(&"end_to_end_boundary_order".to_owned())
        );

        let mut drifted = observation(row, &config);
        drifted.partitions = 8;
        let warmup = build_warmup(row, &config, &output, Some(&drifted), true);
        assert!(!warmup.admitted);
        assert!(
            warmup
                .admission_failures
                .contains(&"engine_controls".to_owned())
        );
    }

    #[test]
    fn frozen_config_and_artifact_directories_share_one_root() {
        let directory = ::tempfile::tempdir().unwrap();
        let root = directory.path();
        let config_path = root.join("FROZEN-CONFIG.json");
        fs::write(&config_path, b"{}\n").unwrap();
        fs::create_dir(root.join("warmup")).unwrap();
        fs::create_dir(root.join("raw")).unwrap();
        fs::create_dir(root.join("flow")).unwrap();
        fs::create_dir(root.join("rounds")).unwrap();
        validate_frozen_config_path(&config_path, root).unwrap();

        let nested = root.join("final");
        fs::create_dir(&nested).unwrap();
        let nested_config = nested.join("FROZEN-CONFIG.json");
        fs::write(&nested_config, b"{}\n").unwrap();
        assert!(validate_frozen_config_path(&nested_config, root).is_err());
    }

    #[test]
    fn immutable_capture_policy_accepts_distinct_invocation_rounds() {
        let config = config();
        let first = invocation_round("round-04", 1000.0);
        let second = invocation_round("round-05", 5000.0);
        validate_invocation_round(&first, &config.round_policy).unwrap();
        validate_invocation_round(&second, &config.round_policy).unwrap();
        assert_ne!(first.round_id, second.round_id);
        assert_ne!(
            first.round_start_monotonic_seconds,
            second.round_start_monotonic_seconds
        );

        let mut invalid = second;
        invalid.hard_stop_monotonic_seconds += 0.001;
        assert!(
            validate_invocation_round(&invalid, &config.round_policy).is_err()
        );
    }

    #[test]
    fn pre_stop_runner_allows_post_hard_stop_child_and_completion() {
        let round = invocation_round("measurement-round", 1000.0);
        let invocation_start = seconds_to_ns(4479.0).unwrap();
        let launch = seconds_to_ns(4610.0).unwrap();
        let completion = seconds_to_ns(4700.0).unwrap();
        validate_experiment_invocation_start(&round, invocation_start).unwrap();
        validate_exempt_experiment_timing(
            invocation_start,
            launch,
            completion,
            90.0,
        )
        .unwrap();
        assert!(
            completion
                > seconds_to_ns(round.hard_stop_monotonic_seconds).unwrap()
        );
    }

    #[test]
    fn runner_invocation_at_stop_new_work_is_rejected() {
        let round = invocation_round("measurement-round", 1000.0);
        let invocation_start =
            seconds_to_ns(round.stop_new_work_monotonic_seconds).unwrap();
        assert!(
            validate_experiment_invocation_start(&round, invocation_start,)
                .is_err()
        );
    }

    #[test]
    fn atomic_final_cannot_be_replaced() {
        let directory = ::tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.json");
        let original = ::serde_json::json!({"complete": true});
        atomic_publish(&path, &original).unwrap();
        let original_bytes = fs::read(&path).unwrap();
        assert!(
            atomic_publish(&path, &::serde_json::json!({"complete": false}))
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original_bytes);
        assert!(!path.with_file_name("evidence.json.partial").exists());
    }

    #[test]
    fn support_publication_resumes_only_exact_bytes_without_overwrite() {
        let directory = ::tempfile::tempdir().unwrap();
        let path = directory.path().join("resource-final.json");
        let partial = directory.path().join("resource-final.json.partial");
        let value = ::serde_json::json!({"complete": true, "sequence": 7});
        fs::write(&partial, serialized_json_line(&value).unwrap()).unwrap();

        publish_or_verify_exact(&path, &value).unwrap();
        assert!(path.exists());
        assert!(!partial.exists());
        let original = fs::read(&path).unwrap();
        publish_or_verify_exact(&path, &value).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(
            publish_or_verify_exact(
                &path,
                &::serde_json::json!({"complete": true, "sequence": 8}),
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn runner_lock_rejects_live_owner_and_recovers_dead_owner() {
        let directory = ::tempfile::tempdir().unwrap();
        let first = acquire_runner_lock(directory.path()).unwrap();
        assert!(acquire_runner_lock(directory.path()).is_err());
        drop(first);

        fs::write(
            directory.path().join(".runner.lock"),
            "pid=4294967295 monotonic_ns=1\n",
        )
        .unwrap();
        let recovered = acquire_runner_lock(directory.path()).unwrap();
        assert!(directory.path().join(".runner.lock").exists());
        drop(recovered);
        assert!(directory.path().join(".runner.lock").exists());
        acquire_runner_lock(directory.path()).unwrap();
    }

    #[test]
    fn finalize_capture_subcommand_is_exposed() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "finalize-capture",
            "--run-sheet",
            "RUN-SHEET.csv",
            "--config",
            "evidence/final/FROZEN-CONFIG.json",
            "--evidence-dir",
            "evidence/final",
            "--ledger-root",
            ".",
            "--rounds-template",
            "rounds.json",
            "--resource-template",
            "resource.json",
            "--environment-template",
            "environment.json",
        ])
        .unwrap();
        assert!(matches!(parsed.command, Commands::FinalizeCapture(_)));
    }

    #[test]
    fn observe_controller_subcommand_is_exposed() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "observe-controller",
            "--run-sheet",
            "RUN-SHEET.csv",
            "--config",
            "evidence/final/FROZEN-CONFIG.json",
            "--evidence-dir",
            "evidence/final",
            "--resource-output",
            "resource.json",
            "--environment-output",
            "environment.json",
        ])
        .unwrap();
        assert!(matches!(parsed.command, Commands::ObserveController(_)));
    }

    #[test]
    fn controller_observer_derives_exact_bound_observations() {
        let config = config();
        let (
            namespace,
            pvcs,
            pv,
            storage_class,
            pods,
            client_node,
            storage_node,
            kubernetes_version,
            rook_operator,
            ceph_cluster,
        ) = controller_snapshot_values(&config);
        let snapshots = ControllerSnapshots {
            namespace: &namespace,
            pvcs: &pvcs,
            pv: &pv,
            storage_class: &storage_class,
            pods: &pods,
            client_node: &client_node,
            storage_node: &storage_node,
            kubernetes_version: &kubernetes_version,
            rook_operator: &rook_operator,
            ceph_cluster: &ceph_cluster,
        };
        let raw_sha256 = "a".repeat(64);
        let (resource, environment) = controller_observations_from_snapshots(
            &config,
            "R030-core-c10-p3-C",
            &raw_sha256,
            &snapshots,
        )
        .unwrap();
        assert_eq!(resource.client_pod_restart_count, 0);
        assert_eq!(
            resource.pvc_mounted_by_pod_uids,
            ::std::slice::from_ref(&config.placement.storage_pod_uid)
        );
        assert!(resource.only_storage_pod_mounted_pvc);
        assert!(resource.client_had_no_volume_mount);
        assert_eq!(environment.identities, config.environment.identities);
        assert!(environment.remained_fixed);
    }

    #[test]
    fn controller_observer_rejects_restart_or_rejected_pvc() {
        let config = config();
        let (
            namespace,
            mut pvcs,
            pv,
            storage_class,
            mut pods,
            client_node,
            storage_node,
            kubernetes_version,
            rook_operator,
            ceph_cluster,
        ) = controller_snapshot_values(&config);
        pods.pointer_mut("/items/1/status/containerStatuses/0/restartCount")
            .unwrap()
            .clone_from(&::serde_json::json!(1));
        let snapshots = ControllerSnapshots {
            namespace: &namespace,
            pvcs: &pvcs,
            pv: &pv,
            storage_class: &storage_class,
            pods: &pods,
            client_node: &client_node,
            storage_node: &storage_node,
            kubernetes_version: &kubernetes_version,
            rook_operator: &rook_operator,
            ceph_cluster: &ceph_cluster,
        };
        assert!(
            controller_observations_from_snapshots(
                &config,
                "R030-core-c10-p3-C",
                &"a".repeat(64),
                &snapshots,
            )
            .is_err()
        );

        let (_, _, _, _, clean_pods, _, _, _, _, _) =
            controller_snapshot_values(&config);
        pvcs.pointer_mut("/items")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(::serde_json::json!({
                "metadata": {"name": config.resource_isolation.rejected_prior_resources[0]}
            }));
        let snapshots = ControllerSnapshots {
            namespace: &namespace,
            pvcs: &pvcs,
            pv: &pv,
            storage_class: &storage_class,
            pods: &clean_pods,
            client_node: &client_node,
            storage_node: &storage_node,
            kubernetes_version: &kubernetes_version,
            rook_operator: &rook_operator,
            ceph_cluster: &ceph_cluster,
        };
        assert!(
            controller_observations_from_snapshots(
                &config,
                "R030-core-c10-p3-C",
                &"a".repeat(64),
                &snapshots,
            )
            .is_err()
        );
    }

    #[test]
    fn finalizer_identity_is_exact_client_pod() {
        let config = config();
        validate_analytical_client_execution_identity(
            &config,
            Some(site().client_node()),
            Some(&config.placement.client_pod_name),
            Some(&config.placement.client_pod_uid),
            &site(),
        )
        .unwrap();
        assert!(
            validate_analytical_client_execution_identity(
                &config,
                Some(site().storage_node()),
                Some(&config.placement.client_pod_name),
                Some(&config.placement.client_pod_uid),
                &site(),
            )
            .is_err()
        );
        assert!(
            validate_analytical_client_execution_identity(
                &config,
                Some(site().client_node()),
                None,
                Some(&config.placement.client_pod_uid),
                &site(),
            )
            .is_err()
        );
        assert!(
            validate_analytical_client_execution_identity(
                &config,
                Some(site().client_node()),
                Some(&config.placement.client_pod_name),
                None,
                &site(),
            )
            .is_err()
        );
    }

    #[test]
    fn final_observations_bind_exact_last_raw_bytes() {
        let config = config();
        let registered_rows = rows();
        let record_id = &registered_rows.last().unwrap().record_id;
        let raw_sha256 = sha256_hex(b"exact immutable final raw bytes\n");
        let mut resource =
            resource_final_observation(&config, record_id, &raw_sha256);
        let mut environment =
            environment_final_observation(&config, record_id, &raw_sha256);
        validate_resource_final_observation(
            &resource,
            &config,
            record_id,
            &raw_sha256,
        )
        .unwrap();
        validate_environment_final_observation(
            &environment,
            &config,
            record_id,
            &raw_sha256,
        )
        .unwrap();

        resource.observed_after_raw_sha256 = "0".repeat(64);
        environment.observed_after_record_id = "earlier-record".to_owned();
        assert!(
            validate_resource_final_observation(
                &resource,
                &config,
                record_id,
                &raw_sha256,
            )
            .is_err()
        );
        assert!(
            validate_environment_final_observation(
                &environment,
                &config,
                record_id,
                &raw_sha256,
            )
            .is_err()
        );
    }

    #[test]
    fn capture_round_template_reads_closed_measurement_and_closure_ledgers() {
        let directory = ::tempfile::tempdir().unwrap();
        let measurement_path = directory.path().join("measurement.md");
        let closure_path = directory.path().join("closure.md");
        fs::write(
            &measurement_path,
            closed_ledger(
                "2026-07-24T00:00:00Z",
                "2026-07-24T00:01:00Z",
                100.0,
                160.0,
            ),
        )
        .unwrap();
        fs::write(
            &closure_path,
            closed_ledger(
                "2026-07-24T00:02:00Z",
                "2026-07-24T00:03:00Z",
                200.0,
                260.0,
            ),
        )
        .unwrap();
        let template = CaptureRoundsTemplate {
            schema_version: "lakehouse.capture-rounds-template.v1".to_owned(),
            capture_rounds: vec![
                CaptureRoundRegistration {
                    round_id: "measurement-round".to_owned(),
                    phase: "measurement".to_owned(),
                    ledger_path: "measurement.md".to_owned(),
                },
                CaptureRoundRegistration {
                    round_id: "closure-round".to_owned(),
                    phase: "final-capture-closure".to_owned(),
                    ledger_path: "closure.md".to_owned(),
                },
            ],
        };
        let expected = BTreeMap::from([(
            "measurement-round".to_owned(),
            "measurement.md".to_owned(),
        )]);
        let rounds = capture_rounds_from_template(
            &template,
            directory.path(),
            &expected,
        )
        .unwrap();
        assert_eq!(rounds.len(), 2);
        assert_eq!(rounds[0].start_monotonic_seconds, 100.0);
        assert_eq!(rounds[1].phase, "final-capture-closure");

        let wrong = BTreeMap::from([(
            "other-round".to_owned(),
            "measurement.md".to_owned(),
        )]);
        assert!(
            capture_rounds_from_template(&template, directory.path(), &wrong,)
                .is_err()
        );
    }

    #[test]
    fn ledger_parser_rejects_duplicate_labels_nonclosure_and_multiple_charge() {
        let directory = ::tempfile::tempdir().unwrap();
        let path = directory.path().join("round.md");
        let registration = CaptureRoundRegistration {
            round_id: "round-23".to_owned(),
            phase: "measurement".to_owned(),
            ledger_path: "round.md".to_owned(),
        };
        let valid = closed_ledger(
            "2026-07-24T00:00:00Z",
            "2026-07-24T00:01:00Z",
            100.0,
            160.0,
        );
        fs::write(&path, &valid).unwrap();
        capture_round_from_ledger(&registration, directory.path()).unwrap();

        fs::write(&path, format!("{valid}- Status: closed\n")).unwrap();
        assert!(
            capture_round_from_ledger(&registration, directory.path()).is_err()
        );

        fs::write(
            &path,
            valid.replace("- Status: closed", "- Status: not closed"),
        )
        .unwrap();
        assert!(
            capture_round_from_ledger(&registration, directory.path()).is_err()
        );

        fs::write(&path, format!("{valid}- Total coding charged: 10 s\n"))
            .unwrap();
        assert!(
            capture_round_from_ledger(&registration, directory.path()).is_err()
        );

        fs::write(
            &path,
            valid.replace(
                "- Coding charge: 10 s",
                "- Coding charge: 10 s extra",
            ),
        )
        .unwrap();
        assert!(
            capture_round_from_ledger(&registration, directory.path()).is_err()
        );
    }

    #[test]
    fn ledger_parser_enforces_utc_interval_and_cross_round_order() {
        let directory = ::tempfile::tempdir().unwrap();
        let path = directory.path().join("round.md");
        let registration = CaptureRoundRegistration {
            round_id: "round-23".to_owned(),
            phase: "measurement".to_owned(),
            ledger_path: "round.md".to_owned(),
        };
        fs::write(
            &path,
            closed_ledger(
                "2026-07-24T00:01:00Z",
                "2026-07-24T00:00:00Z",
                100.0,
                160.0,
            ),
        )
        .unwrap();
        assert!(
            capture_round_from_ledger(&registration, directory.path()).is_err()
        );

        fs::write(
            directory.path().join("measurement.md"),
            closed_ledger(
                "2026-07-24T00:02:00Z",
                "2026-07-24T00:03:00Z",
                100.0,
                160.0,
            ),
        )
        .unwrap();
        fs::write(
            directory.path().join("closure.md"),
            closed_ledger(
                "2026-07-24T00:01:00Z",
                "2026-07-24T00:01:30Z",
                200.0,
                260.0,
            ),
        )
        .unwrap();
        let template = CaptureRoundsTemplate {
            schema_version: "lakehouse.capture-rounds-template.v1".to_owned(),
            capture_rounds: vec![
                CaptureRoundRegistration {
                    round_id: "measurement-round".to_owned(),
                    phase: "measurement".to_owned(),
                    ledger_path: "measurement.md".to_owned(),
                },
                CaptureRoundRegistration {
                    round_id: "closure-round".to_owned(),
                    phase: "final-capture-closure".to_owned(),
                    ledger_path: "closure.md".to_owned(),
                },
            ],
        };
        let expected = BTreeMap::from([(
            "measurement-round".to_owned(),
            "measurement.md".to_owned(),
        )]);
        assert!(
            capture_rounds_from_template(
                &template,
                directory.path(),
                &expected
            )
            .is_err()
        );
    }

    #[test]
    fn finalizer_layout_matches_analyzer_campaign_root() {
        let directory = ::tempfile::tempdir().unwrap();
        let ledger_root = directory.path();
        let evidence_dir = ledger_root.join("evidence/final");
        fs::create_dir_all(&evidence_dir).unwrap();
        let run_sheet = ledger_root.join("RUN-SHEET.csv");
        fs::write(&run_sheet, b"header\n").unwrap();
        let args = FinalizeCaptureArgs {
            run_sheet,
            config: evidence_dir.join("FROZEN-CONFIG.json"),
            evidence_dir: evidence_dir.clone(),
            ledger_root: ledger_root.to_path_buf(),
            rounds_template: ledger_root.join("rounds.json"),
            resource_template: ledger_root.join("resource.json"),
            environment_template: ledger_root.join("environment.json"),
        };
        validate_finalizer_layout(&args).unwrap();

        let nested = evidence_dir.join("nested");
        fs::create_dir(&nested).unwrap();
        let wrong = FinalizeCaptureArgs {
            evidence_dir: nested,
            ..args
        };
        assert!(validate_finalizer_layout(&wrong).is_err());
    }
}
