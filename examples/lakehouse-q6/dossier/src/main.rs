use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use lakehouse_q6_dossier::{
    FrozenEnvironmentIdentities, PodArgs, SiteArgs,
    consts::{
        self, BATCH_CAMPAIGN, BOUND, CAPTURE_ADMISSION_FILE,
        CAPTURE_ADMISSION_SCHEMA, CAPTURE_CLIENT_IMAGE_ID_KEY,
        CAPTURE_CLIENT_IMAGE_KEY, CAPTURE_ROUND_PHASES,
        CAPTURE_ROUNDS_TEMPLATE_SCHEMA, CAPTURE_SOURCE,
        CLIENT_OBSERVATION_SCHEMA, CODING_CHARGE_LABELS, COUNTER_INTERFACE,
        DEFAULT_KUBE_CONTEXT, DOSSIER_CONFIG_SCHEMA, ENVIRONMENT_FINAL_FILE,
        ENVIRONMENT_FINAL_OBSERVATION_SCHEMA, ENVIRONMENT_FINAL_SCHEMA,
        FLOW_GUARD_SCHEMA, INVOCATION_ROUND_SCHEMA, MASTER_LINK_SPEED_BPS,
        MAX_SAMPLE_GAP_NS, NSEC_PER_SEC, OBSERVATION_SCOPE, OFFLOAD_CAMPAIGN,
        OPENING_GATE_SCHEMA, PREFREEZE_ORACLE_SCHEMA,
        PUBLISHED_ENVIRONMENT_IDENTITY_COUNT, Q6_AGGREGATE, Q6_OPERATION_ID,
        Q6_PROJECTION, Q6_RESULT_TYPE, Q6_SCAN_COLUMNS, RAW_RECORD_SCHEMA,
        RECORD_ADMISSION_CHECKS, REQUESTED_CAPACITY_BYTES, RESOURCE_FINAL_FILE,
        RESOURCE_FINAL_OBSERVATION_SCHEMA, RESOURCE_FINAL_SCHEMA,
        ROUND_SECONDS, SAMPLE_TARGET_PERIOD_NS, STOP_NEW_WORK_MARGIN_SECONDS,
        TCP, WARMUP_SCHEMA,
    },
    shared::{
        AllowedPeer, Campaign, FlowGuard, ObservedFlow, PacketCountBreakdown,
        Phase, Plan, PrefreezeOracle, RangeEntry, RunRow, Sample,
        atomic_publish_new, capture_admission_check_names,
        direct_confined_dossier_file, endpoint_socket, is_lower_hex_sha256,
        is_placeholder, json_filenames, ledger_number, ledger_number_any,
        ledger_status_is_closed, ledger_text, ledger_yes, monotonic_ns,
        paired_run_rows, parse_utc_z, partial_path, q6_query_parameters,
        read_json, read_run_sheet, rename_noreplace,
        require_direct_regular_file, serialized_json_line, sha256_hex,
        sync_parent, sync_run_rows, vet_batch_run_sheet,
        vet_exempt_experiment_timing, vet_experiment_invocation_start,
        vet_offload_run_sheet, vet_schedule,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Debug, Parser)]
#[command(about = "Fail-closed LAKEHOUSE Q6 dossier runner and vetter")]
struct Cli {
    /// The registered cluster: its nodes and frozen software identities.
    #[command(flatten)]
    site: SiteArgs,

    /// Kubeconfig every controller observation is made through.
    ///
    /// It selects the cluster, so the multi-node schedule is rerunnable on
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

    /// The pod this command runs in.
    #[command(flatten)]
    pod: PodArgs,

    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    /// Answers the registered cluster and the pod this command runs in.
    fn site(&self) -> Site {
        let home = self.home.clone().unwrap_or_default();
        Site {
            client_node: self.site.client_node.clone(),
            storage_node: self.site.storage_node.clone(),
            identities: self.site.identities(),
            kubeconfig: self
                .kubeconfig
                .clone()
                .filter(|kubeconfig| !kubeconfig.is_empty())
                .unwrap_or_else(|| format!("{home}/.kube/config")),
            kube_context: Some(self.kube_context.clone())
                .filter(|context| !context.is_empty())
                .unwrap_or_else(|| String::from(DEFAULT_KUBE_CONTEXT)),
            pod: self.pod.clone(),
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
    pod: PodArgs,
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
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Vet the immutable thirty-row schedule.
    VetRunSheet {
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
        dossier_dir: PathBuf,
    },
    /// Probe the direct client-to-storage path and atomically publish the
    /// immutable opening gate on the analytical client's monotonic clock.
    PublishOpeningGate(PublishOpeningGateArgs),
    /// Sample the analytical client's monotonic clock and atomically publish
    /// one immutable measurement invocation-round object.
    PublishInvocationRound(PublishInvocationRoundArgs),
    /// Run a contiguous schedule prefix using distinct warm-up/timed processes.
    Run(RunArgs),
    /// Vet controller observations and closed capture ledgers, stamp them
    /// on the analytical client's monotonic clock, and publish capture closure.
    FinalizeCapture(FinalizeCaptureArgs),
    /// Observe the frozen Kubernetes resources from the controller and publish
    /// the two typed final-observation inputs at new paths.
    ObserveController(ObserveControllerArgs),
    /// Vet every immutable artifact the dossier directory holds.
    VetDossier {
        #[arg(long)]
        run_sheet: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        dossier_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
struct PublishOpeningGateArgs {
    /// Strict frozen-config template containing the registered placement and
    /// network controls. The opening timestamp is derived by this command.
    #[arg(long)]
    template: PathBuf,

    #[arg(long)]
    dossier_dir: PathBuf,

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

    /// Immutable dossier for the current one-hour invocation round.
    #[arg(long)]
    round_dossier: PathBuf,

    #[arg(long)]
    dossier_dir: PathBuf,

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
    dossier_dir: PathBuf,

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
    dossier_dir: PathBuf,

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
    dossier_dir: PathBuf,

    /// Output outside the immutable dossier root.
    #[arg(long)]
    resource_output: PathBuf,

    /// Output outside the immutable dossier root.
    #[arg(long)]
    environment_output: PathBuf,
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
    route_mapping_dossier: String,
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
struct InvocationRoundDossier {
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
    dossier_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenEnvironment {
    frozen_before_first_warmup: bool,
    dossier_file: String,
    identities: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenOpeningGate {
    resolved_before_first_warmup: bool,
    observed_monotonic_ns: u64,
    dossier_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenPrefreezeOracle {
    dossier_file: String,
    sha256: String,
    record_id: String,
    started_monotonic_ns: u64,
    completed_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpeningGateDossier {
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
    plan: Plan,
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
struct ResourceFinalDossier {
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
struct EnvironmentFinalDossier {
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
struct CaptureRoundDossier {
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
    final_dossier_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureEnvironment {
    remained_fixed: bool,
    final_dossier_file: String,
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
    final_dossier_file: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureAdmissionDossier {
    schema_version: String,
    complete: bool,
    admitted: bool,
    admission_failures: Vec<String>,
    created_at_utc: String,
    frozen_config: CaptureFrozenConfig,
    run_sheet_row_count: usize,
    record_ids: Vec<String>,
    records: Vec<CaptureRecord>,
    capture_rounds: Vec<CaptureRoundDossier>,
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
            bail!("client scalar scale is four");
        }
        Ok(self.signed_scale_4_i64.to_string())
    }
}

#[derive(Clone, Debug, Deserialize)]
struct PrimitivePlan {
    confirmed: bool,
    #[serde(flatten)]
    scan: Plan,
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
    plan_confirmation_completed_monotonic_ns: Option<u64>,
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
struct DossierPlan {
    confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmation_completed_monotonic_ns: Option<u64>,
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
struct WarmupDossier {
    schema_version: String,
    warmup_id: String,
    record_id: String,
    path: String,
    process_instance_id: String,
    started_monotonic_ns: u64,
    plan: DossierPlan,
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
    plan_confirmation_completed_monotonic_ns: u64,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Measurement {
    clock: String,
    sample_target_period_ns: u64,
    max_sample_gap_ns: u64,
    start_before_planning: bool,
    plan_confirmed_before_action: bool,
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
    dossier_file: String,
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
    route_mapping_dossier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordWarmup {
    warmup_id: String,
    dossier_file: String,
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
    plan_confirmation_completed_monotonic_ns: u64,
    action_started_monotonic_ns: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    completion_order: Vec<u64>,
    client_socket_peer_observation_scope: String,
    server_observed_peer_observation_scope: String,
    no_unrelated_flow: bool,
    unrelated_flow_dossier: String,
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
    canonical_scalar: CanonicalScalarDossier,
    scalar_arrival_monotonic_ns: u64,
    matches_expected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CanonicalScalarDossier {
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
    plan: DossierPlan,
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
    /// The observation JSON the client published, empty when it failed.
    observation: Vec<u8>,
    stderr: Vec<u8>,
}

struct RunnerLock {
    file: File,
}

impl Drop for RunnerLock {
    fn drop(&mut self) {
        if unsafe { ::libc::flock(self.file.as_raw_fd(), consts::LOCK_UN) } != 0
        {
            ::wasm_direct_core::tracing::warn!("failed to unlock the runner");
        }
    }
}

fn acquire_runner_lock(dossier_dir: &Path) -> Result<RunnerLock> {
    let path = dossier_dir.join(".runner.lock");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(consts::O_NOFOLLOW | consts::O_CLOEXEC)
        .open(&path)
        .with_context(|| {
            format!("open dossier runner lock {}", path.display())
        })?;
    let result = unsafe {
        ::libc::flock(file.as_raw_fd(), consts::LOCK_EX | consts::LOCK_NB)
    };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .context("another dossier runner owns the active lock");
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
    sync_parent(&path)?;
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

fn load_run_sheet(path: &Path) -> Result<Vec<RunRow>> {
    let rows = read_run_sheet(path)?;
    vet_run_sheet(&rows)?;
    Ok(rows)
}

fn vet_run_sheet(rows: &[RunRow]) -> Result<()> {
    match rows.len() {
        30 => vet_batch_run_sheet(rows),
        12 => {
            if rows.first().and_then(|row| row.record_id.split('-').nth(1))
                == Some("r11")
            {
                vet_sweep_run_sheet(rows)
            } else {
                vet_offload_run_sheet(rows)
            }
        }
        15 => vet_sweep_run_sheet(rows),
        3 => vet_schedule(rows, sync_run_rows(1, "r11-native"), "native sync"),
        count => bail!(
            "run sheet has {count} rows, expected exactly 3, 12, 15, or 30"
        ),
    }
}

/// Holds one shaped-tier sheet of the bandwidth sweep to its registered
/// schedule: the six alternating paired cycles (twelve rows), then three
/// D-sync-query records in cycles seven through nine. The tier token is
/// fixed across the sheet and embedded in every immutable identifier; the
/// loaded-fabric contention cell is paired-only, since the idle fabric
/// answers the synchronization arm's crossover question.
fn vet_sweep_run_sheet(rows: &[RunRow]) -> Result<()> {
    let tier = rows
        .first()
        .and_then(|row| row.record_id.split('-').nth(2))
        .context("sweep run sheet is missing a tier token")?;
    if !matches!(tier, "1g" | "250m" | "100m" | "fabric" | "loaded") {
        bail!("sweep run sheet has unknown tier token {tier}");
    }
    let label = format!("r11-{tier}");
    let sync = (tier != "loaded")
        .then(|| sync_run_rows(13, &label))
        .into_iter()
        .flatten();
    vet_schedule(rows, paired_run_rows(&label).chain(sync), "sweep")
}

/// Answers the registered campaign the frozen resource isolation names.
fn resource_campaign(isolation: &FrozenResourceIsolation) -> Result<Campaign> {
    Campaign::registered(
        &isolation.namespace,
        &isolation.persistent_volume_claim,
        &isolation.rejected_prior_resources,
    )
    .context(
        "resource namespace, PVC, or rejected-prior set differs from a registered campaign",
    )
}

fn vet_config_for_run_sheet(
    config: &FrozenConfig,
    rows: &[RunRow],
) -> Result<()> {
    let sheet_campaign = match rows.len() {
        30 => BATCH_CAMPAIGN,
        3 | 12 | 15 => OFFLOAD_CAMPAIGN,
        count => bail!("run sheet of {count} rows names a registered campaign"),
    };
    if resource_campaign(&config.resource_isolation)? != sheet_campaign {
        bail!("frozen resource campaign and run sheet match");
    }
    Ok(())
}

fn vet_config(config: &FrozenConfig, site: &Site) -> Result<()> {
    if config.schema_version != DOSSIER_CONFIG_SCHEMA {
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
        bail!("config/environment freeze precedes the first warm-up");
    }
    config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("expected scalar takes a signed scale-4 i64")?;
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
            "route dossier path",
            config.network.route_mapping_dossier.as_str(),
        ),
    ] {
        reject_placeholder(name, value)?;
    }
    let client_ip: IpAddr = config
        .network
        .client_pod_ip
        .parse()
        .context("client PodIP takes a literal IP")?;
    let storage_ip: IpAddr = config
        .network
        .storage_pod_ip
        .parse()
        .context("storage PodIP takes a literal IP")?;
    if client_ip == storage_ip {
        bail!("client and storage PodIPs are equal");
    }
    vet_direct_endpoint(&config.network.s3_endpoint, storage_ip)?;
    vet_direct_endpoint(&config.network.result_return_endpoint, storage_ip)?;
    if config.network.counter_interface != COUNTER_INTERFACE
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
        bail!("frozen host master link runs at exactly 100 Gbit/s");
    }
    if config.engine.datafusion_partitions != 16
        || config.engine.iceberg_scan_task_granularity != "whole-data-file"
    {
        bail!("frozen engine controls match the registration");
    }
    if config.round_policy.max_total_seconds != ROUND_SECONDS
        || config.round_policy.stop_new_work_margin_seconds
            != STOP_NEW_WORK_MARGIN_SECONDS
    {
        bail!("frozen round policy is the registered one-hour policy");
    }
    let isolation = &config.resource_isolation;
    if isolation.storage_class != "ceph-filesystem"
        || isolation.access_mode != "ReadWriteMany"
        || isolation.requested_capacity_bytes != REQUESTED_CAPACITY_BYTES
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
    reject_placeholder("resource-isolation dossier", &isolation.dossier_file)?;
    reject_placeholder(
        "frozen-environment dossier",
        &config.environment.dossier_file,
    )?;
    if !config.opening_gate.resolved_before_first_warmup
        || config.opening_gate.observed_monotonic_ns == 0
        || config.opening_gate.observed_monotonic_ns
            > config.published_monotonic_ns
    {
        bail!("opening gate resolution precedes frozen publication");
    }
    reject_placeholder(
        "opening-gate dossier",
        &config.opening_gate.dossier_file,
    )?;
    reject_placeholder(
        "prefreeze-oracle dossier",
        &config.prefreeze_oracle.dossier_file,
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
        bail!("frozen environment identity map matches the registration");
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
    let fingerprint = client_image_id
        .rsplit_once("sha256:")
        .map(|(_, fingerprint)| fingerprint)
        .context("exact client image ID has no sha256 identity")?;
    if fingerprint.len() != 64
        || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("exact client image ID has an invalid sha256 identity");
    }
    vet_frozen_plan(&config.plan)?;
    vet_frozen_operation(&config.operation)?;
    Ok(())
}

fn reject_placeholder(name: &str, value: &str) -> Result<()> {
    if is_placeholder(value) {
        bail!("{name} is empty or a placeholder");
    }
    Ok(())
}

fn vet_frozen_dossier_files(
    config: &FrozenConfig,
    dossier_dir: &Path,
    site: &Site,
) -> Result<()> {
    let link_speed = MASTER_LINK_SPEED_BPS.to_string();
    for (name, relative) in [
        ("route", config.network.route_mapping_dossier.as_str()),
        (
            "resource-isolation",
            config.resource_isolation.dossier_file.as_str(),
        ),
        ("environment", config.environment.dossier_file.as_str()),
    ] {
        let canonical_file = direct_confined_dossier_file(
            dossier_dir,
            relative,
            &format!("{name} dossier"),
        )?;
        let text = fs::read_to_string(&canonical_file)
            .with_context(|| format!("{name} dossier takes UTF-8 text"))?;
        let required: Vec<&str> = if name == "route" {
            vec![
                config.network.client_pod_ip.as_str(),
                config.network.storage_pod_ip.as_str(),
                config.network.s3_endpoint.as_str(),
                config.network.result_return_endpoint.as_str(),
                config.network.counter_interface.as_str(),
                config.network.host_route_output_interface.as_str(),
                config.network.host_master_interface.as_str(),
                link_speed.as_str(),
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
            bail!("{name} dossier omits a frozen identity");
        }
    }
    vet_opening_gate_dossier(config, dossier_dir)?;
    vet_prefreeze_oracle_dossier(config, dossier_dir)?;
    Ok(())
}

fn vet_prefreeze_oracle_dossier(
    config: &FrozenConfig,
    dossier_dir: &Path,
) -> Result<()> {
    let path = direct_confined_dossier_file(
        dossier_dir,
        &config.prefreeze_oracle.dossier_file,
        "prefreeze-oracle dossier",
    )?;
    let bytes = fs::read(&path).context("read prefreeze-oracle dossier")?;
    if sha256_hex(&bytes) != config.prefreeze_oracle.sha256 {
        bail!("prefreeze-oracle fingerprint differs from frozen identity");
    }
    let oracle: PrefreezeOracle = ::serde_json::from_slice(&bytes)
        .context("parse prefreeze-oracle dossier")?;
    vet_bound_prefreeze_oracle(&oracle, config)
}

fn vet_bound_prefreeze_oracle(
    oracle: &PrefreezeOracle,
    config: &FrozenConfig,
) -> Result<()> {
    if oracle.schema_version != PREFREEZE_ORACLE_SCHEMA
        || !oracle.complete
        || !oracle.admitted
        || !oracle.admission_failures.is_empty()
        || oracle.record_id != config.prefreeze_oracle.record_id
        || oracle.phase != Phase::Oracle.name()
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
        || !oracle.direct_client_peer_confirmed
        || !oracle.direct_server_peer_confirmed
    {
        bail!("prefreeze oracle differs from the frozen direct peer route");
    }
    if oracle.datafusion_partitions
        != usize::try_from(config.engine.datafusion_partitions)?
        || oracle.iceberg_scan_task_granularity
            != config.engine.iceberg_scan_task_granularity
        || oracle.result_return_depth
            != resource_campaign(&config.resource_isolation)?
                .oracle_result_return_depth
        || !oracle.result_return_scalar_only
        || !oracle.trace_collected_out_of_bound
        || !oracle.af_packet_capture_ready
        || !oracle.whole_data_file_plan_confirmed
        || !oracle.scalar_equality_confirmed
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
        vet_flow_guard(flow)?;
        let s3 = endpoint_socket(&config.network.s3_endpoint)
            .context("frozen S3 endpoint takes a socket address")?;
        let result_return = endpoint_socket(
            &config.network.result_return_endpoint,
        )
        .context("frozen Result Return endpoint takes a socket address")?;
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
            || flow.phase != Phase::Oracle.name()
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

fn vet_opening_gate_dossier(
    config: &FrozenConfig,
    dossier_dir: &Path,
) -> Result<()> {
    let path = direct_confined_dossier_file(
        dossier_dir,
        &config.opening_gate.dossier_file,
        "opening-gate dossier",
    )?;
    let value: OpeningGateDossier = read_json(&path)?;
    if value.schema_version != OPENING_GATE_SCHEMA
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
        bail!("opening-gate dossier differs from frozen network controls");
    }
    Ok(())
}

fn vet_frozen_config_path(
    config_path: &Path,
    dossier_dir: &Path,
) -> Result<()> {
    let actual = fs::canonicalize(config_path)
        .context("canonicalize frozen config path")?;
    let expected = fs::canonicalize(dossier_dir.join("FROZEN-CONFIG.json"))
        .context("canonicalize dossier-root/FROZEN-CONFIG.json")?;
    if actual != expected {
        bail!("frozen config is exactly dossier-root/FROZEN-CONFIG.json");
    }
    Ok(())
}

fn round_dossier_relative(round_id: &str) -> String {
    format!("rounds/{round_id}.json")
}

fn vet_invocation_round_registration(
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
        bail!("invocation round ID and ledger path take a safe registration");
    }
    Ok(())
}

fn vet_invocation_round(
    value: &InvocationRoundDossier,
    policy: &FrozenRoundPolicy,
) -> Result<()> {
    if value.schema_version != INVOCATION_ROUND_SCHEMA
        || !value.complete
        || !value.admitted
        || !value.admission_failures.is_empty()
        || !value.ledger_opened_before_actions
    {
        bail!("invocation round is incomplete or inadmissible");
    }
    vet_invocation_round_registration(&value.round_id, &value.ledger_path)?;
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
) -> Result<InvocationRoundDossier> {
    vet_invocation_round_registration(round_id, ledger_path)?;
    if sampled_monotonic_ns == 0
        || policy.max_total_seconds != ROUND_SECONDS
        || policy.stop_new_work_margin_seconds != STOP_NEW_WORK_MARGIN_SECONDS
    {
        bail!(
            "measurement invocation policy and clock sample match the registration"
        );
    }
    let start = sampled_monotonic_ns as f64 / NSEC_PER_SEC as f64;
    let value = InvocationRoundDossier {
        schema_version: INVOCATION_ROUND_SCHEMA.to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        round_id: round_id.to_owned(),
        ledger_path: ledger_path.to_owned(),
        ledger_opened_before_actions: true,
        round_start_monotonic_seconds: start,
        stop_new_work_monotonic_seconds: start + ROUND_SECONDS
            - STOP_NEW_WORK_MARGIN_SECONDS,
        hard_stop_monotonic_seconds: start + ROUND_SECONDS,
    };
    vet_invocation_round(&value, policy)?;
    Ok(value)
}

fn vet_invocation_round_path(
    path: &Path,
    dossier_dir: &Path,
    value: &InvocationRoundDossier,
) -> Result<()> {
    let actual = fs::canonicalize(path)
        .context("canonicalize invocation-round dossier")?;
    let expected = fs::canonicalize(
        dossier_dir.join(round_dossier_relative(&value.round_id)),
    )
    .context("canonicalize fixed invocation-round dossier")?;
    let metadata = fs::symlink_metadata(path)?;
    if actual != expected
        || !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
    {
        bail!("invocation round is its exact direct dossier-root file");
    }
    Ok(())
}

fn vet_measurement_round_ledger(
    round_id: &str,
    ledger_path: &str,
    ledger_root: &Path,
    config: &FrozenConfig,
    site: &Site,
) -> Result<()> {
    vet_invocation_round_registration(round_id, ledger_path)?;
    let number = round_id
        .strip_prefix("round-")
        .filter(|number| {
            !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
        .context("measurement invocation round ID takes round-<integer>")?;
    let expected_ledger = format!("TIME-LEDGER-ROUND-{number}.md");
    if ledger_path != expected_ledger {
        bail!("measurement invocation ledger matches its round ID");
    }
    let ledger = direct_confined_dossier_file(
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
        bail!("measurement invocation ledger names the active exact round");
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

fn vet_round_publisher_layout(args: &PublishInvocationRoundArgs) -> Result<()> {
    let ledger_root = fs::canonicalize(&args.ledger_root)
        .context("canonicalize invocation ledger root")?;
    let dossier_metadata = fs::symlink_metadata(&args.dossier_dir)
        .context("inspect invocation dossier root")?;
    let dossier_dir = fs::canonicalize(&args.dossier_dir)
        .context("canonicalize invocation dossier root")?;
    let expected = ledger_root
        .join("dossier/final")
        .canonicalize()
        .context("canonicalize campaign dossier/final")?;
    if !dossier_metadata.file_type().is_dir()
        || dossier_metadata.file_type().is_symlink()
        || dossier_dir != expected
    {
        bail!("invocation publisher dossier root is campaign dossier/final");
    }
    let rounds = args.dossier_dir.join("rounds");
    let metadata = fs::symlink_metadata(&rounds)
        .context("inspect immutable invocation-round directory")?;
    let canonical_rounds = fs::canonicalize(&rounds)?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || canonical_rounds != dossier_dir.join("rounds")
    {
        bail!("invocation-round directory is the direct immutable directory");
    }
    Ok(())
}

fn publish_invocation_round_value(
    dossier_dir: &Path,
    value: &InvocationRoundDossier,
    policy: &FrozenRoundPolicy,
) -> Result<PathBuf> {
    vet_invocation_round(value, policy)?;
    let path = dossier_dir.join(round_dossier_relative(&value.round_id));
    atomic_publish_new(&path, value)?;
    vet_invocation_round_path(&path, dossier_dir, value)?;
    Ok(path)
}

fn publish_invocation_round(
    args: &PublishInvocationRoundArgs,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(&args.config, "frozen config")?;
    vet_frozen_config_path(&args.config, &args.dossier_dir)?;
    vet_round_publisher_layout(args)?;
    let config: FrozenConfig = read_json(&args.config)?;
    vet_config(&config, site)?;
    vet_analytical_client_execution_identity(
        &config,
        site.pod.node_name.as_deref(),
        site.pod.hostname.as_deref(),
        site.pod.pod_uid.as_deref(),
        site,
    )?;
    vet_live_counter_interface(&config.network)?;
    vet_measurement_round_ledger(
        &args.round_id,
        &args.ledger_path,
        &args.ledger_root,
        &config,
        site,
    )?;
    let _runner_lock = acquire_runner_lock(&args.dossier_dir)?;
    let sampled_monotonic_ns = monotonic_ns()?;
    let value = build_measurement_invocation_round(
        &args.round_id,
        &args.ledger_path,
        sampled_monotonic_ns,
        &config.round_policy,
    )?;
    let path = publish_invocation_round_value(
        &args.dossier_dir,
        &value,
        &config.round_policy,
    )?;
    ::wasm_direct_core::tracing::info!(
        published_invocation_round = %path.display(),
        "invocation round published"
    );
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
        format!("endpoint {endpoint:?} takes a literal IP:port")
    })?;
    if socket.ip() != expected_ip || socket.port() == 0 {
        bail!("endpoint {endpoint:?} addresses the storage PodIP directly");
    }
    Ok(socket)
}

fn vet_direct_endpoint(endpoint: &str, expected_ip: IpAddr) -> Result<()> {
    direct_endpoint_socket(endpoint, expected_ip).map(|_| ())
}

fn vet_frozen_plan(plan: &Plan) -> Result<()> {
    reject_placeholder("snapshot id", &plan.snapshot_id)?;
    if plan.planned_files.is_empty()
        || plan.projected_columns.is_empty()
        || plan.expected_storage_input_sequence.is_empty()
    {
        bail!("frozen plan contains an empty required sequence");
    }
    if plan.projected_columns != Q6_SCAN_COLUMNS
        || plan.query_parameters != q6_query_parameters()
    {
        bail!("frozen plan is the registered projection/parameter set");
    }
    if !plan.planned_files.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("frozen planned files run in strict unique order");
    }
    let file_set: BTreeSet<_> = plan.planned_files.iter().collect();
    for (index, range) in
        plan.expected_storage_input_sequence.iter().enumerate()
    {
        if range.ordinal != u64::try_from(index)? {
            bail!("frozen range ordinals run contiguous");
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

fn vet_frozen_operation(operation: &FrozenOperation) -> Result<()> {
    let parameters = q6_query_parameters();
    if operation.logical_operation_id != Q6_OPERATION_ID
        || operation.query_parameters != parameters
        || operation.predicate != parameters
        || operation.projection != Q6_PROJECTION
        || operation.aggregate != Q6_AGGREGATE
        || operation.result_type != Q6_RESULT_TYPE
    {
        bail!("frozen operation is the exact registered Q6-derived operation");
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
        "--dossier-config",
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

fn run_client(
    args: &RunArgs,
    row: &RunRow,
    phase: &str,
) -> Result<ProcessOutput> {
    let observation_path = args
        .dossier_dir
        .join(format!(".client-{}-{phase}.json", row.record_id));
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
        .arg("--dossier-config")
        .arg(&args.config)
        .arg("--output")
        .arg(&observation_path)
        .arg("--phase")
        .arg(phase)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().with_context(|| {
        format!("spawn client for {} {phase}", row.record_id)
    })?;
    let spawned_monotonic_ns = monotonic_ns()?;
    let pid = child.id();
    let stdout = child.stdout.take().context("client stdout takes a pipe")?;
    let stderr = child.stderr.take().context("client stderr takes a pipe")?;
    let stdout_reader = thread::spawn(move || read_all(stdout));
    let stderr_reader = thread::spawn(move || read_all(stderr));
    let status = child.wait()?;
    let completed_monotonic_ns = monotonic_ns()?;
    stdout_reader
        .join()
        .map_err(|_| anyhow!("client stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow!("client stderr reader panicked"))??;
    let observation = if status.success() {
        let bytes = fs::read(&observation_path).with_context(|| {
            format!("read client observation {}", observation_path.display())
        })?;
        fs::remove_file(&observation_path).with_context(|| {
            format!("remove client observation {}", observation_path.display())
        })?;
        bytes
    } else {
        Vec::new()
    };
    Ok(ProcessOutput {
        status,
        process_instance_id: format!(
            "pid-{pid}-spawn-monotonic-{spawned_monotonic_ns}"
        ),
        spawned_monotonic_ns,
        completed_monotonic_ns,
        observation,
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
        ::serde_json::Deserializer::from_slice(&output.observation);
    let observation = ClientObservation::deserialize(&mut deserializer)
        .context("client observation holds one JSON object")?;
    deserializer
        .end()
        .context("client observation ends after its JSON object")?;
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
    plan.confirmed
        && plan.scan == config.plan
        && (observation.planned_files.is_empty()
            || observation.planned_files == config.plan.planned_files)
}

fn observation_identity_matches(
    observation: &ClientObservation,
    row: &RunRow,
) -> bool {
    observation.schema_version.as_deref() == Some(CLIENT_OBSERVATION_SCHEMA)
        && observation.record_id == row.record_id
        && observation.experiment == row.experiment
        && observation.cycle == row.cycle
        && observation.position == row.position
        && observation.path == row.path
        && observation.max_in_flight_depth == row.max_in_flight_depth
}

fn dossier_plan(
    observation: Option<&ClientObservation>,
    config: &FrozenConfig,
    include_ranges: bool,
) -> DossierPlan {
    DossierPlan {
        confirmed: observation
            .is_some_and(|value| primitive_plan_matches(value, config)),
        confirmation_completed_monotonic_ns: observation
            .and_then(|value| value.plan_confirmation_completed_monotonic_ns),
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
) -> WarmupDossier {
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
        failures.push("plan_confirmed".to_owned());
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
                value.plan_confirmation_completed_monotonic_ns,
                value.action_started_monotonic_ns,
            ),
            (Some(planning), Some(confirmed), Some(action))
                if value.boundary.start.monotonic_ns < planning
                    && planning <= confirmed
                    && confirmed < action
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
        .is_some_and(|value| result_return_trace_pact_matches(row, value))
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
    WarmupDossier {
        schema_version: WARMUP_SCHEMA.to_owned(),
        warmup_id: row.warmup_id.clone(),
        record_id: row.record_id.clone(),
        path: row.path.clone(),
        process_instance_id,
        started_monotonic_ns: output.spawned_monotonic_ns,
        plan: dossier_plan(observation, config, true),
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
        plan_confirmation_completed_monotonic_ns: observation
            .and_then(|value| value.plan_confirmation_completed_monotonic_ns)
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

fn vet_samples(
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
            plan_confirmed_before_action: matches!(
                (
                    observation.plan_confirmation_completed_monotonic_ns,
                    observation.action_started_monotonic_ns,
                ),
                (Some(confirmed), Some(action)) if confirmed < action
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
/// Result Return flow: the compute-pulls-data reference and the bandwidth
/// sweep's synchronize-then-query arm. Every other path is a storage-side
/// offload.
fn client_side_path(path: &str) -> bool {
    matches!(path, "A-compute-pulls-data" | "D-sync-query")
}

fn result_return_trace_pact_matches(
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
    endpoint_socket(endpoint).map(|socket| socket.ip())
}

fn expected_allowed_peers(
    row: &RunRow,
    config: &FrozenConfig,
) -> Option<Vec<AllowedPeer>> {
    let s3 = endpoint_socket(&config.network.s3_endpoint)?;
    let result_return =
        endpoint_socket(&config.network.result_return_endpoint)?;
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
        // The batch campaign's packet capture found no non-application control
        // class to permit, so its allowlist is deliberately empty.
        && classification.non_application_control_packets == 0
        && classification.non_application_control_by_type.is_empty()
        && classification.rejected_packets == 0
        && classification.rejected_by_reason.is_empty()
        && value.observed_flows.iter().all(|flow| flow.packet_count > 0)
        && observed_flow_breakdown_is_sorted_unique(&value.observed_flows)
        && total == Some(value.in_window_packets)
}

fn flow_clock_alignment_is_valid(value: &FlowGuard) -> bool {
    let start = &value.start_clock_bracket;
    let end = &value.end_clock_bracket;
    value.timestamp_clock == "CLOCK_REALTIME"
        && value.clock_alignment_valid
        && start.is_tight()
        && end.is_tight()
        && start.boundary_monotonic_ns == value.start_monotonic_ns
        && end.boundary_monotonic_ns == value.end_monotonic_ns
        && start.realtime_after_ns < end.realtime_before_ns
        && start.offset_overlaps(end)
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
            flow.transport == TCP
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
            candidate.schema_version == FLOW_GUARD_SCHEMA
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
            candidate.interface == COUNTER_INTERFACE
                && observation.interface == COUNTER_INTERFACE
                && candidate.ifindex > 0
                && Some(candidate.ifindex) == observation.counter_ifindex
                && candidate.interface == config.network.counter_interface
                && candidate.ifindex == config.network.counter_ifindex,
        ),
        (
            "capture".to_owned(),
            capture_accounting_is_valid(candidate)
                && candidate.capture_source == CAPTURE_SOURCE,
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

fn vet_flow_guard(value: &FlowGuard) -> Result<()> {
    if value.schema_version != FLOW_GUARD_SCHEMA {
        bail!("unsupported flow-guard schema");
    }
    if !value.complete {
        bail!("final flow guard stays incomplete");
    }
    if value.admitted != value.admission_failures.is_empty() {
        bail!("flow-guard admitted/failure invariant is invalid");
    }
    if value.admitted
        && (value.interface != COUNTER_INTERFACE
            || value.ifindex == 0
            || value.start_monotonic_ns >= value.end_monotonic_ns
            || value.capture_source != CAPTURE_SOURCE
            || !capture_accounting_is_valid(value)
            || !value.no_unrelated_flow
            || !allowed_peer_shape_is_valid(&value.allowed_peers)
            || !observed_flows_are_exact(value, &value.allowed_peers)
            || !packet_classification_is_valid(value))
    {
        bail!("admitted flow guard reruns its capture gates");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn vet_bound_flow_guard(
    value: &FlowGuard,
    row: &RunRow,
    phase: &str,
    start_monotonic_ns: u64,
    end_monotonic_ns: u64,
    interface: &str,
    ifindex: u32,
    config: &FrozenConfig,
) -> Result<()> {
    vet_flow_guard(value)?;
    let expected = expected_allowed_peers(row, config)
        .context("frozen allowed endpoints take socket addresses")?;
    let storage_ip = config
        .network
        .storage_pod_ip
        .parse::<::std::net::Ipv4Addr>()
        .context("frozen storage PodIP takes IPv4")?;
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
        bail!("flow artifact binds to the frozen active endpoint");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_raw(
    row: &RunRow,
    config: &FrozenConfig,
    round: &InvocationRoundDossier,
    experiment_invocation_started_monotonic_ns: u64,
    warmup: &WarmupDossier,
    output: &ProcessOutput,
    observation: &ClientObservation,
    flow_guard: &FlowGuard,
    flow_dossier_file: &str,
    site: &Site,
) -> RawRecord {
    let (measurement, sequence_valid, gap_valid, counters_valid) =
        vet_samples(observation);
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
    let plan_confirmed = primitive_plan_matches(observation, config);
    let plan_time = observation.plan_confirmation_completed_monotonic_ns;
    let bc = !client_side_path(&row.path);
    let bc_pact = if bc {
        observation.submission_sequence
            == config.plan.expected_storage_input_sequence
            && completion_is_permutation(
                &observation.submission_sequence,
                &observation.completion_order,
            )
            && observation.max_in_flight_depth == row.max_in_flight_depth
            && result_return_trace_pact_matches(row, observation)
    } else {
        observation.submission_sequence.is_empty()
            && observation.completion_order.is_empty()
            && observation.max_in_flight_depth.is_none()
            && result_return_trace_pact_matches(row, observation)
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
            == Some(OBSERVATION_SCOPE)
            && observation
                .server_observed_peer_observation_scope
                .as_deref()
                == Some(OBSERVATION_SCOPE);
    let unrelated_flow_dossier = flow_guard.admitted
        && reject_placeholder("unrelated-flow dossier", flow_dossier_file)
            .is_ok();
    let ifindex = observation.counter_ifindex.unwrap_or(0);
    let scalar_equal = scalar == config.expected_canonical_scaled_integer;
    let experiment_runtime_seconds = output
        .completed_monotonic_ns
        .saturating_sub(output.spawned_monotonic_ns)
        as f64
        / NSEC_PER_SEC as f64;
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
            observation.interface == COUNTER_INTERFACE && ifindex > 0,
        ),
        (
            "route_to_100g_master".to_owned(),
            config.network.host_master_link_speed_bps == MASTER_LINK_SPEED_BPS
                && !config.network.route_mapping_dossier.trim().is_empty(),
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
            plan_confirmed
                && matches!(
                    (
                        observation.planning_started_monotonic_ns,
                        plan_time,
                        observation.action_started_monotonic_ns,
                    ),
                    (Some(planning), Some(confirmed), Some(action))
                        if measurement.start.monotonic_ns < planning
                            && planning <= confirmed
                            && confirmed < action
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
            flow_guard.no_unrelated_flow && unrelated_flow_dossier,
        ),
        (
            "packet_classification".to_owned(),
            packet_classification_is_valid(flow_guard),
        ),
        ("scalar_equal".to_owned(), scalar_equal),
        ("bc_operation_pact_valid".to_owned(), bc_pact),
        ("process_success".to_owned(), output.status.success()),
        (
            "round_ledger_opened".to_owned(),
            round.ledger_opened_before_actions
                && vet_experiment_invocation_start(
                    round.round_start_monotonic_seconds,
                    round.stop_new_work_monotonic_seconds,
                    experiment_invocation_started_monotonic_ns,
                )
                .is_ok()
                && vet_exempt_experiment_timing(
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
    // The set stays closed: every gate change goes through this list.
    debug_assert_eq!(checks.len(), 22);
    let failures: Vec<_> = checks
        .iter()
        .filter_map(|(name, value)| (!*value).then_some(name.clone()))
        .collect();
    let admitted = failures.is_empty();
    RawRecord {
        schema_version: RAW_RECORD_SCHEMA.to_owned(),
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
            dossier_file: round_dossier_relative(&round.round_id),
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
            route_mapping_dossier: config.network.route_mapping_dossier.clone(),
        },
        engine: FrozenEngine {
            datafusion_partitions: observation.partitions,
            iceberg_scan_task_granularity: observation
                .iceberg_scan_task_granularity
                .clone(),
        },
        warmup: RecordWarmup {
            warmup_id: warmup.warmup_id.clone(),
            dossier_file: format!("warmup/{}.json", warmup.warmup_id),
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
        plan: dossier_plan(Some(observation), config, true),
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
            plan_confirmation_completed_monotonic_ns: observation
                .plan_confirmation_completed_monotonic_ns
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
            unrelated_flow_dossier: flow_dossier_file.to_owned(),
            result_return_scalar_only: observation.result_return_scalar_only,
            trace_collected_after_boundary: observation
                .trace_collected_after_boundary,
            trace_collection_started_monotonic_ns: observation
                .trace_collection_started_monotonic_ns,
        },
        measurement: measurement.clone(),
        result: RecordResult {
            canonical_scaled_integer: scalar.clone(),
            canonical_scalar: CanonicalScalarDossier {
                signed_scale_4_i64: scalar.parse::<i64>().unwrap_or_default(),
                scale: 4,
            },
            scalar_arrival_monotonic_ns: measurement.end.monotonic_ns,
            matches_expected: scalar_equal,
        },
        admission_checks: checks,
    }
}

fn vet_warmup_object(
    value: &WarmupDossier,
    row: &RunRow,
    config: &FrozenConfig,
    site: &Site,
) -> Result<()> {
    if value.schema_version != WARMUP_SCHEMA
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
            > value.plan_confirmation_completed_monotonic_ns
        || value.plan_confirmation_completed_monotonic_ns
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
        && (!value.plan.confirmed
            || value.plan.confirmation_completed_monotonic_ns
                != Some(value.plan_confirmation_completed_monotonic_ns)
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

/// Holds an admitted raw record to its frozen control, past the identity,
/// state and admission-check set [`vet_raw_invariants`] holds at every call.
fn vet_raw_object(
    value: &RawRecord,
    row: &RunRow,
    config: &FrozenConfig,
    round: &InvocationRoundDossier,
    warmup: &WarmupDossier,
    site: &Site,
) -> Result<()> {
    vet_utc_z(&value.completed_at_utc, "raw completion time")?;
    if value.result.canonical_scalar.scale != 4
        || value.result.canonical_scalar.signed_scale_4_i64.to_string()
            != value.result.canonical_scaled_integer
    {
        bail!("raw canonical scalar type, scale, or value is invalid");
    }
    vet_warmup_object(warmup, row, config, site)?;
    if value.warmup.warmup_id != warmup.warmup_id
        || value.warmup.process_instance_id != warmup.process_instance_id
        || value.warmup.started_monotonic_ns != warmup.started_monotonic_ns
        || value.warmup.completed_monotonic_ns != warmup.completed_monotonic_ns
        || value.observation.process_instance_id == warmup.process_instance_id
    {
        bail!("raw record warm-up/process identity is invalid");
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
        || value.network.route_mapping_dossier
            != config.network.route_mapping_dossier
    {
        bail!("raw network dossier differs from the frozen direct route");
    }
    vet_direct_endpoint(&value.network.active_endpoint, storage_ip)?;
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
    if !value.plan.confirmed
        || value.plan.snapshot_id != config.plan.snapshot_id
        || value.plan.schema_id != config.plan.schema_id
        || value.plan.partition_spec_id != config.plan.partition_spec_id
        || value.plan.planned_files != config.plan.planned_files
        || value.plan.projected_columns != config.plan.projected_columns
        || value.plan.query_parameters != config.plan.query_parameters
        || value.plan.expected_storage_input_sequence.as_ref()
            != Some(&config.plan.expected_storage_input_sequence)
    {
        bail!("raw plan differs from frozen confirmed plan");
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
        || value.round.dossier_file != round_dossier_relative(&round.round_id)
        || value.round.ledger_opened_before_actions
            != round.ledger_opened_before_actions
        || value.round.round_start_monotonic_seconds
            != round.round_start_monotonic_seconds
        || value.round.stop_new_work_monotonic_seconds
            != round.stop_new_work_monotonic_seconds
        || value.round.hard_stop_monotonic_seconds
            != round.hard_stop_monotonic_seconds
        || vet_experiment_invocation_start(
            round.round_start_monotonic_seconds,
            round.stop_new_work_monotonic_seconds,
            invocation_start_ns,
        )
        .is_err()
        || vet_exempt_experiment_timing(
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
        bail!("raw record differs from its invocation-round dossier");
    }
    if value.measurement.clock != "CLOCK_MONOTONIC"
        || value.measurement.sample_target_period_ns != SAMPLE_TARGET_PERIOD_NS
        || value.measurement.max_sample_gap_ns != MAX_SAMPLE_GAP_NS
        || !value.measurement.start_before_planning
        || !value.measurement.plan_confirmed_before_action
        || !value.measurement.end_at_scalar_arrival
        || value.plan.confirmation_completed_monotonic_ns
            != Some(value.observation.plan_confirmation_completed_monotonic_ns)
        || value.measurement.start.monotonic_ns
            >= value.observation.planning_started_monotonic_ns
        || value.observation.planning_started_monotonic_ns
            > value.observation.plan_confirmation_completed_monotonic_ns
        || value.observation.plan_confirmation_completed_monotonic_ns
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
            .context("raw sample timestamps increase")?;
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
        bail!("raw derived measurement reconstructs exactly");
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
        != OBSERVATION_SCOPE
        || value.observation.server_observed_peer_observation_scope
            != OBSERVATION_SCOPE
        || !value.observation.no_unrelated_flow
        || reject_placeholder(
            "raw unrelated-flow dossier",
            &value.observation.unrelated_flow_dossier,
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
                    "raw unrelated-flow dossier",
                    &value.observation.unrelated_flow_dossier,
                )
                .is_ok(),
        ),
        ("packet_classification", true),
        (
            "scalar_equal",
            value.result.canonical_scaled_integer
                == config.expected_canonical_scaled_integer,
        ),
        ("bc_operation_pact_valid", true),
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
            bail!("raw admission check {name} is inconsistent with dossier");
        }
    }
    Ok(())
}

fn vet_raw_invariants(value: &RawRecord, row: &RunRow) -> Result<()> {
    if value.schema_version != RAW_RECORD_SCHEMA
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
        != BTreeSet::from(RECORD_ADMISSION_CHECKS)
    {
        bail!(
            "raw record admission-check key set differs from the registered set"
        );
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

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("inspect path entry {}", path.display())),
    }
}

/// The partial path beside the immutable support object `final_path` and
/// whether its final and its partial name stand; both names standing at once
/// stops the run.
fn support_object_names(final_path: &Path) -> Result<(PathBuf, bool, bool)> {
    let partial_path = partial_path(final_path)?;
    let final_exists = path_entry_exists(final_path)?;
    let partial_exists = path_entry_exists(&partial_path)?;
    if final_exists && partial_exists {
        bail!(
            "immutable support object has both final and partial names: {}",
            final_path.display()
        );
    }
    Ok((partial_path, final_exists, partial_exists))
}

fn publish_or_confirm_exact<T: Serialize>(
    final_path: &Path,
    value: &T,
) -> Result<()> {
    let (partial_path, final_exists, partial_exists) =
        support_object_names(final_path)?;
    let expected = serialized_json_line(value)?;
    if final_exists {
        require_direct_regular_file(final_path, "immutable support object")?;
        if fs::read(final_path)? != expected {
            bail!(
                "existing immutable support object differs: {}",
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
                "existing immutable support partial differs: {}",
                partial_path.display()
            );
        }
        File::open(&partial_path)?.sync_all()?;
        rename_noreplace(&partial_path, final_path)?;
        sync_parent(final_path)?;
        return Ok(());
    }
    atomic_publish_new(final_path, value)
}

fn vet_analytical_client_execution_identity(
    config: &FrozenConfig,
    node_name: Option<&str>,
    pod_name: Option<&str>,
    pod_uid: Option<&str>,
    site: &Site,
) -> Result<()> {
    vet_analytical_client_placement_identity(
        &config.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )
}

fn vet_analytical_client_placement_identity(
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
        bail!("command runs in the frozen analytical-client pod");
    }
    Ok(())
}

fn vet_finalizer_layout(args: &FinalizeCaptureArgs) -> Result<()> {
    let ledger_root = fs::canonicalize(&args.ledger_root)
        .context("canonicalize capture ledger root")?;
    let dossier_dir = fs::canonicalize(&args.dossier_dir)
        .context("canonicalize capture dossier root")?;
    let expected_dossier = ledger_root
        .join("dossier/final")
        .canonicalize()
        .context("canonicalize campaign dossier/final")?;
    let run_sheet = fs::canonicalize(&args.run_sheet)
        .context("canonicalize capture run sheet")?;
    let expected_run_sheet = ledger_root
        .join("RUN-SHEET.csv")
        .canonicalize()
        .context("canonicalize campaign RUN-SHEET.csv")?;
    if dossier_dir != expected_dossier || run_sheet != expected_run_sheet {
        bail!("capture finalizer inputs share the analyzer's campaign root");
    }
    Ok(())
}

fn vet_finalizer_template_locations(args: &FinalizeCaptureArgs) -> Result<()> {
    let dossier_dir = fs::canonicalize(&args.dossier_dir)?;
    for (name, template) in [
        ("capture-round", &args.rounds_template),
        ("final-resource", &args.resource_template),
        ("final-environment", &args.environment_template),
    ] {
        if fs::canonicalize(template)?.starts_with(&dossier_dir) {
            bail!(
                "{name} controller template is inside immutable dossier root"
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
        bail!("Pod container status set and readiness match the registration");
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
            .with_context(|| format!("Pod status {pointer} takes an array"))?;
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

fn vet_ready_pod(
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
        bail!("Pod {name} holds one true Ready condition");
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
    for volume in volumes.as_array().context("Pod volumes takes an array")? {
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
    for container in pod_containers(pod)? {
        let Some(volume_mounts) = container.pointer("/volumeMounts") else {
            continue;
        };
        for mount in volume_mounts
            .as_array()
            .context("Pod volumeMounts takes an array")?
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
    if !volume_names.is_empty() && mounts.is_empty() {
        bail!("Pod declares the PVC without mounting it");
    }
    Ok(mounts)
}

fn pod_has_any_volume_mount(pod: &::serde_json::Value) -> Result<bool> {
    Ok(pod_containers(pod)?.into_iter().any(|container| {
        container
            .pointer("/volumeMounts")
            .and_then(::serde_json::Value::as_array)
            .is_some_and(|mounts| !mounts.is_empty())
    }))
}

/// Every init, regular and ephemeral container `pod` declares.
fn pod_containers(
    pod: &::serde_json::Value,
) -> Result<Vec<&::serde_json::Value>> {
    let mut containers = Vec::new();
    for pointer in [
        "/spec/initContainers",
        "/spec/containers",
        "/spec/ephemeralContainers",
    ] {
        let Some(list) = pod.pointer(pointer) else {
            continue;
        };
        containers.extend(
            list.as_array()
                .with_context(|| format!("Pod {pointer} takes an array"))?,
        );
    }
    Ok(containers)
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
        bail!("Pod holds one exact {container_name} image identity");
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
                    .context("PVC access mode takes a string")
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
        || json_string(pvc, "/status/phase", "PVC phase")? != BOUND
    {
        bail!("PVC differs from frozen resource isolation");
    }

    ensure_not_deleting(snapshots.pv, "PV")?;
    let pv_access_modes =
        json_array(snapshots.pv, "/spec/accessModes", "PV access modes")?
            .iter()
            .map(|mode| {
                mode.as_str()
                    .context("PV access mode takes a string")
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
        || json_string(snapshots.pv, "/status/phase", "PV phase")? != BOUND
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
    let client_restarts = vet_ready_pod(
        client,
        &placement.client_pod_name,
        &placement.client_pod_uid,
        &placement.client_node,
        &config.network.client_pod_ip,
    )?;
    let storage_restarts = vet_ready_pod(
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
        bail!("frozen client/storage mount placement matches the registration");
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
        bail!("storage Pod holds exactly one VersityGW container");
    }
    if versity_status.len() != 1 {
        bail!("storage Pod holds exactly one VersityGW runtime status");
    }
    if !image_has_version(
        json_string(versity_status[0], "/imageID", "VersityGW runtime image")?,
        &config.environment.identities["versitygw"],
    ) {
        bail!("VersityGW differs from frozen identity");
    }

    let resource = ResourceFinalObservation {
        schema_version: RESOURCE_FINAL_OBSERVATION_SCHEMA.to_owned(),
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
        // request for the exact bound namespace and PVC; the deletion stays
        // with the cluster operator.
        cleanup_request_recorded: true,
    };
    let environment = EnvironmentFinalObservation {
        schema_version: ENVIRONMENT_FINAL_OBSERVATION_SCHEMA.to_owned(),
        controller_observation_complete: true,
        observed_after_record_id: final_record_id.to_owned(),
        observed_after_raw_sha256: final_raw_sha256.to_owned(),
        identities: config.environment.identities.clone(),
        remained_fixed: true,
    };
    vet_resource_final_observation(
        &resource,
        config,
        final_record_id,
        final_raw_sha256,
    )?;
    vet_environment_final_observation(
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

fn vet_controller_output_locations(args: &ObserveControllerArgs) -> Result<()> {
    let dossier_root = fs::canonicalize(&args.dossier_dir)?;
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
        if resolved.starts_with(&dossier_root) {
            bail!("controller observation output is inside immutable dossier");
        }
        resolved_outputs.push(resolved);
    }
    if resolved_outputs[0] == resolved_outputs[1] {
        bail!("controller observation outputs take distinct paths");
    }
    Ok(())
}

fn observe_controller(args: &ObserveControllerArgs, site: &Site) -> Result<()> {
    require_direct_regular_file(&args.run_sheet, "run sheet")?;
    require_direct_regular_file(&args.config, "frozen config")?;
    vet_frozen_config_path(&args.config, &args.dossier_dir)?;
    vet_controller_output_locations(args)?;
    let rows = load_run_sheet(&args.run_sheet)?;
    let config: FrozenConfig = read_json(&args.config)?;
    vet_config(&config, site)?;
    vet_config_for_run_sheet(&config, &rows)?;
    vet_frozen_dossier_files(&config, &args.dossier_dir, site)?;
    vet_complete_record_set(&rows, &config, &args.dossier_dir, site)?;
    let final_row = rows.last().context("run sheet has no final record")?;
    let final_raw_bytes = fs::read(
        args.dossier_dir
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
        bail!("Rook namespace holds exactly one Ceph cluster");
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
    publish_or_confirm_exact(&args.resource_output, &resource)?;
    publish_or_confirm_exact(&args.environment_output, &environment)?;
    ::wasm_direct_core::tracing::info!(
        resource = %args.resource_output.display(),
        environment = %args.environment_output.display(),
        "controller observations published"
    );
    Ok(())
}

fn vet_preregistration(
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

fn vet_resource_final_observation(
    value: &ResourceFinalObservation,
    config: &FrozenConfig,
    final_record_id: &str,
    final_raw_sha256: &str,
) -> Result<()> {
    let isolation = &config.resource_isolation;
    let placement = &config.placement;
    if value.schema_version != RESOURCE_FINAL_OBSERVATION_SCHEMA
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

fn vet_environment_final_observation(
    value: &EnvironmentFinalObservation,
    config: &FrozenConfig,
    final_record_id: &str,
    final_raw_sha256: &str,
) -> Result<()> {
    if value.schema_version != ENVIRONMENT_FINAL_OBSERVATION_SCHEMA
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

fn resource_final_dossier(
    value: &ResourceFinalObservation,
    observed_monotonic_ns: u64,
) -> ResourceFinalDossier {
    ResourceFinalDossier {
        schema_version: RESOURCE_FINAL_SCHEMA.to_owned(),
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

fn environment_final_dossier(
    value: &EnvironmentFinalObservation,
    observed_monotonic_ns: u64,
) -> EnvironmentFinalDossier {
    EnvironmentFinalDossier {
        schema_version: ENVIRONMENT_FINAL_SCHEMA.to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        observed_monotonic_ns,
        identities: value.identities.clone(),
        remained_fixed: value.remained_fixed,
    }
}

fn vet_utc_z(value: &str, name: &str) -> Result<()> {
    parse_utc_z(value, name).map(|_| ())
}

fn capture_round_from_ledger(
    registration: &CaptureRoundRegistration,
    ledger_root: &Path,
) -> Result<(CaptureRoundDossier, PathBuf)> {
    if registration.round_id.trim().is_empty()
        || !CAPTURE_ROUND_PHASES.contains(&registration.phase.as_str())
    {
        bail!("capture-round registration has an invalid identity or phase");
    }
    reject_placeholder("capture-round ID", &registration.round_id)?;
    reject_placeholder("capture-round ledger path", &registration.ledger_path)?;
    let path = direct_confined_dossier_file(
        ledger_root,
        &registration.ledger_path,
        "capture-round ledger",
    )?;
    let text =
        fs::read_to_string(&path).context("read capture-round ledger")?;
    if !ledger_status_is_closed(ledger_text(&text, "- Status:")?) {
        bail!("capture-round ledger stays open");
    }
    let start_utc = ledger_text(&text, "- Start UTC:")?.to_owned();
    let end_utc = ledger_text(&text, "- End UTC:")?.to_owned();
    let parsed_start_utc = parse_utc_z(&start_utc, "capture-round start")?;
    let parsed_end_utc = parse_utc_z(&end_utc, "capture-round end")?;
    let start_monotonic_seconds =
        ledger_number(&text, "- Start monotonic time:")?;
    let end_monotonic_seconds = ledger_number(&text, "- End monotonic time:")?;
    let coding_charge_seconds =
        ledger_number_any(&text, &CODING_CHARGE_LABELS)?;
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
        || coding_charge_seconds > ROUND_SECONDS
        || exempt_experiment_runtime_seconds < 0.0
        || (background_handoff && !result_access_deferred)
    {
        bail!("capture-round ledger has an inadmissible time or handoff state");
    }
    Ok((
        CaptureRoundDossier {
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

fn vet_complete_record_set(
    rows: &[RunRow],
    config: &FrozenConfig,
    dossier_dir: &Path,
    site: &Site,
) -> Result<(u64, BTreeMap<String, String>)> {
    let prefix = existing_prefix(rows, config, dossier_dir, site)?;
    if prefix != rows.len() {
        bail!(
            "capture finalization requires all {} admitted records",
            rows.len()
        );
    }
    vet_bc_identity(rows, dossier_dir)?;
    vet_scalar_equivalence(rows, dossier_dir, config)?;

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
    if json_filenames(&dossier_dir.join("raw"))? != expected_raw
        || json_filenames(&dossier_dir.join("warmup"))? != expected_warmup
        || json_filenames(&dossier_dir.join("flow"))? != expected_flow
    {
        bail!("raw, warm-up and flow final JSON sets equal the run sheet");
    }

    let mut measurement_rounds = BTreeMap::new();
    let mut previous_end = None;
    let mut last_end = 0;
    for row in rows {
        let raw: RawRecord = read_json(
            &dossier_dir
                .join("raw")
                .join(format!("{}.json", row.record_id)),
        )?;
        if let Some(end) = previous_end
            && raw.warmup.completed_monotonic_ns <= end
        {
            bail!("each warm-up completes after the prior measurement");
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
    if json_filenames(&dossier_dir.join("rounds"))? != expected_round_files {
        bail!("invocation-round JSON set equals the measurement set");
    }
    Ok((last_end, measurement_rounds))
}

fn capture_rounds_from_template(
    template: &CaptureRoundsTemplate,
    ledger_root: &Path,
    measurement_rounds: &BTreeMap<String, String>,
) -> Result<Vec<CaptureRoundDossier>> {
    if template.schema_version != CAPTURE_ROUNDS_TEMPLATE_SCHEMA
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
            bail!("capture-round ledgers run in chronological order");
        }
        let round_start_utc =
            parse_utc_z(&round.start_utc, "capture-round chronological start")?;
        let round_end_utc =
            parse_utc_z(&round.end_utc, "capture-round chronological end")?;
        if previous_end_utc.is_some_and(|end| round_start_utc < end) {
            bail!(
                "capture-round ledger UTC intervals run in chronological order"
            );
        }
        previous_end = Some(round.end_monotonic_seconds);
        previous_end_utc = Some(round_end_utc);
        if round.phase == Phase::FinalCaptureClosure.name() {
            closure_started = true;
        } else if closure_started {
            bail!("a non-closure round follows final capture closure");
        }
        if round.phase == Phase::Measurement.name() {
            observed_measurement_rounds
                .insert(round.round_id.clone(), round.ledger_path.clone());
        }
        result.push(round);
    }
    if !closure_started
        || result.last().is_none_or(|round| {
            round.phase != Phase::FinalCaptureClosure.name()
        })
        || &observed_measurement_rounds != measurement_rounds
    {
        bail!(
            "capture rounds end in closure and cover measurement rounds exactly"
        );
    }
    Ok(result)
}

fn vet_record_runtimes_against_capture_rounds(
    rows: &[RunRow],
    dossier_dir: &Path,
    rounds: &[CaptureRoundDossier],
) -> Result<()> {
    let measurement_rounds = rounds
        .iter()
        .filter(|round| round.phase == Phase::Measurement.name())
        .map(|round| (round.round_id.as_str(), round))
        .collect::<BTreeMap<_, _>>();
    let mut runtime_sums = BTreeMap::<&str, f64>::new();
    for row in rows {
        let raw: RawRecord = read_json(
            &dossier_dir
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

fn vet_capture_admission_dossier(
    value: &CaptureAdmissionDossier,
    rows: &[RunRow],
    config: &FrozenConfig,
    last_measurement_end_ns: u64,
    resource: &ResourceFinalDossier,
    environment: &EnvironmentFinalDossier,
) -> Result<()> {
    vet_utc_z(&value.created_at_utc, "capture-admission creation time")?;
    if value.schema_version != CAPTURE_ADMISSION_SCHEMA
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
        || value.resource_isolation.final_dossier_file != RESOURCE_FINAL_FILE
        || value.environment.final_dossier_file != ENVIRONMENT_FINAL_FILE
        || value.opening_gate.final_dossier_file
            != config.opening_gate.dossier_file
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
    let (partial_path, final_exists, partial_exists) =
        support_object_names(final_path)?;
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

fn vet_final_target_state(dossier_dir: &Path) -> Result<()> {
    for file in [RESOURCE_FINAL_FILE, ENVIRONMENT_FINAL_FILE] {
        let final_path = dossier_dir.join(file);
        let partial_path = dossier_dir.join(format!("{file}.partial"));
        if path_entry_exists(&final_path)? && path_entry_exists(&partial_path)?
        {
            bail!(
                "capture support target has both final and partial names: {file}"
            );
        }
    }
    for path in [
        dossier_dir.join(CAPTURE_ADMISSION_FILE),
        dossier_dir.join(format!("{CAPTURE_ADMISSION_FILE}.partial")),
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
    vet_finalizer_layout(args)?;
    vet_frozen_config_path(&args.config, &args.dossier_dir)?;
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
    vet_finalizer_template_locations(args)?;
    let rows = load_run_sheet(&args.run_sheet)?;
    let config_bytes = fs::read(&args.config)?;
    let config: FrozenConfig = ::serde_json::from_slice(&config_bytes)
        .context("parse frozen config")?;
    vet_config(&config, site)?;
    vet_config_for_run_sheet(&config, &rows)?;
    vet_frozen_dossier_files(&config, &args.dossier_dir, site)?;
    vet_preregistration(&args.ledger_root, &config)?;
    vet_analytical_client_execution_identity(
        &config,
        site.pod.node_name.as_deref(),
        site.pod.hostname.as_deref(),
        site.pod.pod_uid.as_deref(),
        site,
    )?;
    vet_live_counter_interface(&config.network)?;
    let _runner_lock = acquire_runner_lock(&args.dossier_dir)?;
    vet_final_target_state(&args.dossier_dir)?;

    let (last_measurement_end_ns, measurement_rounds) =
        vet_complete_record_set(&rows, &config, &args.dossier_dir, site)?;
    let rounds_template: CaptureRoundsTemplate =
        read_json(&args.rounds_template)?;
    let capture_rounds = capture_rounds_from_template(
        &rounds_template,
        &args.ledger_root,
        &measurement_rounds,
    )?;
    vet_record_runtimes_against_capture_rounds(
        &rows,
        &args.dossier_dir,
        &capture_rounds,
    )?;
    let resource_observation: ResourceFinalObservation =
        read_json(&args.resource_template)?;
    let environment_observation: EnvironmentFinalObservation =
        read_json(&args.environment_template)?;
    let final_row = rows.last().context("run sheet has no final record")?;
    let final_raw_bytes = fs::read(
        args.dossier_dir
            .join("raw")
            .join(format!("{}.json", final_row.record_id)),
    )?;
    let final_raw_sha256 = sha256_hex(&final_raw_bytes);
    vet_resource_final_observation(
        &resource_observation,
        &config,
        &final_row.record_id,
        &final_raw_sha256,
    )?;
    vet_environment_final_observation(
        &environment_observation,
        &config,
        &final_row.record_id,
        &final_raw_sha256,
    )?;
    vet_live_counter_interface(&config.network)?;

    // A retry reuses the stamped time in an already published support object,
    // reconstructs its exact canonical bytes, and stops on any difference.
    // A missing support object receives a new client CLOCK_MONOTONIC stamp.
    let resource_path = args.dossier_dir.join(RESOURCE_FINAL_FILE);
    let environment_path = args.dossier_dir.join(ENVIRONMENT_FINAL_FILE);
    let existing_resource: Option<ResourceFinalDossier> =
        existing_support_object(&resource_path)?;
    let existing_environment: Option<EnvironmentFinalDossier> =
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
        bail!("final observations postdate the final client measurement");
    }
    let resource = resource_final_dossier(
        &resource_observation,
        resource_observed_monotonic_ns,
    );
    let environment = environment_final_dossier(
        &environment_observation,
        environment_observed_monotonic_ns,
    );
    let admission_checks = capture_admission_check_names(rows.len())?
        .into_iter()
        .map(|name| (name.to_owned(), true))
        .collect();
    let capture = CaptureAdmissionDossier {
        schema_version: CAPTURE_ADMISSION_SCHEMA.to_owned(),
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
            final_dossier_file: RESOURCE_FINAL_FILE.to_owned(),
        },
        environment: CaptureEnvironment {
            remained_fixed: environment.remained_fixed,
            final_dossier_file: ENVIRONMENT_FINAL_FILE.to_owned(),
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
            final_dossier_file: config.opening_gate.dossier_file.clone(),
        },
        admission_checks,
    };
    vet_capture_admission_dossier(
        &capture,
        &rows,
        &config,
        last_measurement_end_ns,
        &resource,
        &environment,
    )?;

    publish_or_confirm_exact(&resource_path, &resource)?;
    publish_or_confirm_exact(&environment_path, &environment)?;
    atomic_publish_new(
        &args.dossier_dir.join(CAPTURE_ADMISSION_FILE),
        &capture,
    )?;
    ::wasm_direct_core::tracing::info!(
        published_capture_admission =
            %args.dossier_dir.join(CAPTURE_ADMISSION_FILE).display(),
        "capture admission published"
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

fn vet_opening_gate_template(
    template: &FrozenConfigTemplate,
    site: &Site,
) -> Result<()> {
    if template.schema_version != DOSSIER_CONFIG_SCHEMA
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
            "opening-gate dossier",
            template.opening_gate.dossier_file.as_str(),
        ),
    ] {
        reject_placeholder(name, value)?;
    }
    if template.opening_gate.dossier_file != "frozen/opening-gate.json" {
        bail!("opening gate registers at frozen/opening-gate.json");
    }
    let client_ip: IpAddr = template
        .network
        .client_pod_ip
        .parse()
        .context("opening-gate client PodIP takes a literal IP")?;
    let storage_ip: IpAddr = template
        .network
        .storage_pod_ip
        .parse()
        .context("opening-gate storage PodIP takes a literal IP")?;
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
        bail!(
            "opening-gate direct endpoint URLs and ports match the registration"
        );
    }
    if template.network.counter_interface != COUNTER_INTERFACE
        || template.network.counter_ifindex == 0
        || template.network.host_master_link_speed_bps != MASTER_LINK_SPEED_BPS
        || template.network.service_used
        || template.network.snat_observed
        || template.network.dnat_observed
    {
        bail!("opening-gate template network controls match the registration");
    }
    Ok(())
}

fn vet_opening_gate_observation(
    template: &FrozenConfigTemplate,
    observation: &OpeningGateObservation,
    site: &Site,
) -> Result<()> {
    vet_opening_gate_template(template, site)?;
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
) -> Result<OpeningGateDossier> {
    vet_opening_gate_observation(template, observation, site)?;
    if observed_monotonic_ns == 0
        || observed_monotonic_ns <= template.opening_gate.observed_monotonic_ns
    {
        bail!("opening-gate monotonic observation is stale or zero");
    }
    Ok(OpeningGateDossier {
        schema_version: OPENING_GATE_SCHEMA.to_owned(),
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

fn vet_opening_gate_against_template(
    template: &FrozenConfigTemplate,
    value: &OpeningGateDossier,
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
    vet_opening_gate_observation(template, &observation, site)?;
    if value.schema_version != OPENING_GATE_SCHEMA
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
        bail!("opening-gate dossier differs from its strict template");
    }
    Ok(())
}

fn opening_gate_output_path(
    template: &FrozenConfigTemplate,
    dossier_dir: &Path,
) -> Result<PathBuf> {
    let root_metadata = fs::symlink_metadata(dossier_dir)
        .context("inspect opening-gate dossier root")?;
    if !root_metadata.file_type().is_dir()
        || root_metadata.file_type().is_symlink()
    {
        bail!("opening-gate dossier root is a direct directory");
    }
    let relative = Path::new(&template.opening_gate.dossier_file);
    if relative.is_absolute()
        || relative.components().any(|component| {
            !matches!(component, ::std::path::Component::Normal(_))
        })
    {
        bail!("opening-gate output path is dossier-root-relative");
    }
    let mut current = dossier_dir.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let ::std::path::Component::Normal(name) = component else {
                bail!("opening-gate output parent takes a normal path");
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
                bail!("opening-gate output parent is a direct directory");
            }
        }
    }
    let canonical_root = fs::canonicalize(dossier_dir)?;
    let canonical_parent = fs::canonicalize(&current)?;
    if !canonical_parent.starts_with(&canonical_root) {
        bail!("opening-gate output parent escapes dossier root");
    }
    Ok(dossier_dir.join(relative))
}

fn ensure_opening_output_absent(output: &Path) -> Result<()> {
    if path_entry_exists(output)? || path_entry_exists(&partial_path(output)?)?
    {
        bail!("immutable opening-gate final or partial already exists");
    }
    Ok(())
}

fn current_interface_index(interface: &str) -> Result<u32> {
    reject_placeholder("counter interface", interface)?;
    if interface.contains('/') {
        bail!("counter interface takes a single sysfs name");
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

fn vet_live_counter_interface(network: &FrozenNetwork) -> Result<()> {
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
        bail!("direct endpoint route selects the registered client PodIP");
    }
    let stream = TcpStream::connect_timeout(&endpoint, Duration::from_secs(3))
        .with_context(|| format!("connect fresh direct endpoint {endpoint}"))?;
    if stream.peer_addr()? != endpoint
        || stream.local_addr()?.ip() != expected_client_ip
    {
        bail!("connected endpoint is the registered direct PodIP path");
    }
    Ok(())
}

fn publish_opening_gate(
    args: &PublishOpeningGateArgs,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(&args.template, "opening-gate template")?;
    let template: FrozenConfigTemplate = read_json(&args.template)?;
    vet_opening_gate_template(&template, site)?;
    let output = opening_gate_output_path(&template, &args.dossier_dir)?;
    ensure_opening_output_absent(&output)?;
    let pod_name = site.pod.pod_name();
    vet_analytical_client_placement_identity(
        &template.placement,
        site.pod.node_name.as_deref(),
        pod_name,
        site.pod.pod_uid.as_deref(),
        site,
    )?;
    let observation = OpeningGateObservation {
        client_pod_ip: args.observed_client_pod_ip.clone(),
        storage_pod_ip: args.observed_storage_pod_ip.clone(),
        counter_ifindex: current_interface_index(COUNTER_INTERFACE)?,
        host_route_output_interface: args
            .observed_host_route_output_interface
            .clone(),
        host_master_interface: args.observed_host_master_interface.clone(),
        host_master_link_speed_bps: args.observed_host_master_link_speed_bps,
        service_used: args.observed_service_used,
        snat_observed: args.observed_snat,
        dnat_observed: args.observed_dnat,
    };
    vet_opening_gate_observation(&template, &observation, site)?;
    let client_ip: IpAddr = observation.client_pod_ip.parse()?;
    let storage_ip: IpAddr = observation.storage_pod_ip.parse()?;
    let s3 = direct_endpoint_socket(&template.network.s3_endpoint, storage_ip)?;
    let result_return = direct_endpoint_socket(
        &template.network.result_return_endpoint,
        storage_ip,
    )?;
    probe_direct_endpoint(s3, client_ip)?;
    probe_direct_endpoint(result_return, client_ip)?;
    vet_analytical_client_placement_identity(
        &template.placement,
        site.pod.node_name.as_deref(),
        pod_name,
        site.pod.pod_uid.as_deref(),
        site,
    )?;
    if current_interface_index(COUNTER_INTERFACE)?
        != observation.counter_ifindex
    {
        bail!("counter interface identity changed during opening probes");
    }
    vet_opening_gate_observation(&template, &observation, site)?;
    let value =
        opening_gate_value(&template, &observation, monotonic_ns()?, site)?;
    vet_opening_gate_against_template(&template, &value, site)?;
    atomic_publish_new(&output, &value)?;
    ::wasm_direct_core::tracing::info!(
        published_opening_gate = %output.display(),
        observed_monotonic_ns = value.observed_monotonic_ns,
        "opening gate published"
    );
    Ok(())
}

fn publish_frozen_config(
    template_path: &Path,
    prefreeze_oracle_path: &Path,
    dossier_dir: &Path,
    site: &Site,
) -> Result<()> {
    let pod_name = site.pod.pod_name();
    publish_frozen_config_with_identity(
        template_path,
        prefreeze_oracle_path,
        dossier_dir,
        site.pod.node_name.as_deref(),
        pod_name,
        site.pod.pod_uid.as_deref(),
        site,
    )
}

fn publish_frozen_config_with_identity(
    template_path: &Path,
    prefreeze_oracle_path: &Path,
    dossier_dir: &Path,
    node_name: Option<&str>,
    pod_name: Option<&str>,
    pod_uid: Option<&str>,
    site: &Site,
) -> Result<()> {
    require_direct_regular_file(template_path, "frozen-config template")?;
    let template: FrozenConfigTemplate = read_json(template_path)?;
    if template.schema_version != DOSSIER_CONFIG_SCHEMA
        || !template.frozen_before_first_warmup
    {
        bail!("frozen-config template schema or freeze gate is invalid");
    }
    vet_analytical_client_placement_identity(
        &template.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )?;
    vet_live_counter_interface(&template.network)?;
    let canonical_root = fs::canonicalize(dossier_dir)
        .context("canonicalize frozen-config dossier root")?;
    let oracle_metadata = fs::symlink_metadata(prefreeze_oracle_path)
        .context("inspect prefreeze-oracle input")?;
    if !oracle_metadata.file_type().is_file()
        || oracle_metadata.file_type().is_symlink()
        || oracle_metadata.len() == 0
    {
        bail!("prefreeze-oracle input takes a nonempty regular file");
    }
    let canonical_oracle = fs::canonicalize(prefreeze_oracle_path)
        .context("canonicalize prefreeze-oracle input")?;
    let relative_oracle = canonical_oracle
        .strip_prefix(&canonical_root)
        .context("prefreeze-oracle input is outside dossier root")?;
    if relative_oracle.components().any(|component| {
        !matches!(component, ::std::path::Component::Normal(_))
    }) {
        bail!("prefreeze-oracle input has a non-normal relative path");
    }
    let relative_oracle = relative_oracle
        .to_str()
        .context("prefreeze-oracle relative path takes UTF-8")?
        .to_owned();
    let oracle_bytes =
        fs::read(&canonical_oracle).context("read prefreeze-oracle input")?;
    let oracle: PrefreezeOracle = ::serde_json::from_slice(&oracle_bytes)
        .context("parse prefreeze-oracle input")?;
    let opening_gate_path = opening_gate_output_path(&template, dossier_dir)?;
    require_direct_regular_file(
        &opening_gate_path,
        "published opening-gate dossier",
    )?;
    let opening_gate_dossier: OpeningGateDossier =
        read_json(&opening_gate_path)?;
    vet_opening_gate_against_template(&template, &opening_gate_dossier, site)?;
    vet_analytical_client_placement_identity(
        &template.placement,
        node_name,
        pod_name,
        pod_uid,
        site,
    )?;
    vet_live_counter_interface(&template.network)?;
    let published_monotonic_ns = monotonic_ns()?;
    if opening_gate_dossier.observed_monotonic_ns > published_monotonic_ns {
        bail!("opening gate observation precedes frozen publication");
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
            observed_monotonic_ns: opening_gate_dossier.observed_monotonic_ns,
            dossier_file: template.opening_gate.dossier_file,
        },
        prefreeze_oracle: FrozenPrefreezeOracle {
            dossier_file: relative_oracle,
            sha256: sha256_hex(&oracle_bytes),
            record_id: oracle.record_id.clone(),
            started_monotonic_ns: oracle.started_monotonic_ns,
            completed_monotonic_ns: oracle.completed_monotonic_ns,
        },
    };
    vet_config(&config, site)?;
    vet_frozen_dossier_files(&config, dossier_dir, site)?;
    let final_path = dossier_dir.join("FROZEN-CONFIG.json");
    if fs::symlink_metadata(&final_path).is_ok() {
        bail!("immutable frozen config already exists");
    }
    atomic_publish_new(&final_path, &config)?;
    ::wasm_direct_core::tracing::info!(
        published_frozen_config = %final_path.display(),
        "frozen config published"
    );
    Ok(())
}

fn vet_linked_flows(
    dossier_dir: &Path,
    row: &RunRow,
    raw: &RawRecord,
    warmup_dossier: &WarmupDossier,
    config: &FrozenConfig,
) -> Result<()> {
    let expected_timed = format!("flow/timed-{}.json", row.record_id);
    if raw.observation.unrelated_flow_dossier != expected_timed {
        bail!("raw record names its exact immutable flow artifact");
    }
    let warmup_path = dossier_dir
        .join("flow")
        .join(format!("warmup-{}.json", row.warmup_id));
    let timed_path = dossier_dir.join(&expected_timed);
    let warmup: FlowGuard = read_json(&warmup_path)?;
    let timed: FlowGuard = read_json(&timed_path)?;
    vet_bound_flow_guard(
        &warmup,
        row,
        "warmup",
        warmup_dossier.measurement_start_monotonic_ns,
        warmup_dossier.measurement_end_monotonic_ns,
        &warmup_dossier.counter_interface,
        warmup_dossier.counter_ifindex,
        config,
    )?;
    vet_bound_flow_guard(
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
    dossier_dir: &Path,
    raw: &RawRecord,
    config: &FrozenConfig,
) -> Result<InvocationRoundDossier> {
    let expected_relative = round_dossier_relative(&raw.round.round_id);
    if raw.round.dossier_file != expected_relative {
        bail!("raw record names a noncanonical invocation-round artifact");
    }
    let path = dossier_dir.join(&expected_relative);
    let round: InvocationRoundDossier = read_json(&path)?;
    vet_invocation_round(&round, &config.round_policy)?;
    vet_invocation_round_path(&path, dossier_dir, &round)?;
    if round.round_id != raw.round.round_id {
        bail!("raw record and invocation-round identity differ");
    }
    Ok(round)
}

fn existing_prefix(
    rows: &[RunRow],
    config: &FrozenConfig,
    dossier_dir: &Path,
    site: &Site,
) -> Result<usize> {
    let mut prefix = 0;
    let mut found_gap = false;
    for row in rows {
        let warmup_path = dossier_dir
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        let raw_path = dossier_dir
            .join("raw")
            .join(format!("{}.json", row.record_id));
        match (warmup_path.exists(), raw_path.exists()) {
            (false, false) => found_gap = true,
            (true, true) if !found_gap => {
                let warmup: WarmupDossier = read_json(&warmup_path)?;
                let raw: RawRecord = read_json(&raw_path)?;
                vet_raw_invariants(&raw, row)?;
                if !warmup.admitted || !raw.admitted {
                    bail!(
                        "completed inadmissible row {} rejects capture",
                        row.record_id
                    );
                }
                let round = load_record_round(dossier_dir, &raw, config)?;
                vet_linked_flows(dossier_dir, row, &raw, &warmup, config)?;
                vet_raw_object(&raw, row, config, &round, &warmup, site)?;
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

fn vet_bc_identity(rows: &[RunRow], dossier_dir: &Path) -> Result<()> {
    let mut baseline: Option<(String, ::serde_json::Value)> = None;
    for row in rows {
        let path = dossier_dir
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
                .context("offload operation takes an object")?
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

fn vet_scalar_equivalence(
    rows: &[RunRow],
    dossier_dir: &Path,
    config: &FrozenConfig,
) -> Result<()> {
    let expected = config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("frozen scalar takes a signed scale-4 i64")?;
    let mut scalars = Vec::with_capacity(rows.len());
    for row in rows {
        let record: RawRecord = read_json(
            &dossier_dir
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
    vet_scalar_cycle_groups(rows, &scalars)
}

fn vet_scalar_cycle_groups(rows: &[RunRow], scalars: &[i64]) -> Result<()> {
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
    vet_frozen_config_path(&args.config, &args.dossier_dir)?;
    let config: FrozenConfig = read_json(&args.config)?;
    vet_config(&config, site)?;
    vet_config_for_run_sheet(&config, &rows)?;
    vet_frozen_dossier_files(&config, &args.dossier_dir, site)?;
    vet_analytical_client_execution_identity(
        &config,
        site.pod.node_name.as_deref(),
        site.pod.hostname.as_deref(),
        site.pod.pod_uid.as_deref(),
        site,
    )?;
    vet_live_counter_interface(&config.network)?;
    let round: InvocationRoundDossier = read_json(&args.round_dossier)?;
    vet_invocation_round(&round, &config.round_policy)?;
    vet_invocation_round_path(&args.round_dossier, &args.dossier_dir, &round)?;
    vet_experiment_invocation_start(
        round.round_start_monotonic_seconds,
        round.stop_new_work_monotonic_seconds,
        experiment_invocation_started_monotonic_ns,
    )?;
    fs::create_dir_all(args.dossier_dir.join("warmup"))?;
    fs::create_dir_all(args.dossier_dir.join("raw"))?;
    fs::create_dir_all(args.dossier_dir.join("flow"))?;
    let _runner_lock = acquire_runner_lock(&args.dossier_dir)?;
    let prefix = existing_prefix(&rows, &config, &args.dossier_dir, site)?;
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
            vet_flow_guard(flow)?;
            let path = args
                .dossier_dir
                .join("flow")
                .join(format!("warmup-{}.json", row.warmup_id));
            atomic_publish_new(&path, flow)?;
        }
        let warmup = build_warmup(
            row,
            &config,
            &warmup_output,
            warmup_observation.as_ref(),
            warmup_flow.as_ref().is_some_and(|flow| flow.admitted),
        );
        vet_warmup_object(&warmup, row, &config, site)?;
        let warmup_path = args
            .dossier_dir
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        atomic_publish_new(&warmup_path, &warmup)?;
        if !warmup.admitted {
            bail!(
                "warm-up {} is inadmissible: {:?}; the timed process stays unstarted",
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
        vet_flow_guard(&flow)?;
        let flow_relative = format!("flow/timed-{}.json", row.record_id);
        atomic_publish_new(&args.dossier_dir.join(&flow_relative), &flow)?;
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
        vet_raw_invariants(&raw, row)?;
        if raw.admitted {
            vet_raw_object(&raw, row, &config, &round, &warmup, site)?;
        }
        let raw_path = args
            .dossier_dir
            .join("raw")
            .join(format!("{}.json", row.record_id));
        atomic_publish_new(&raw_path, &raw)?;
        if !raw.admitted {
            bail!(
                "timed record {} is inadmissible: {:?}; capture rejected",
                row.record_id,
                raw.admission_failures
            );
        }
    }
    vet_bc_identity(&rows, &args.dossier_dir)?;
    if upper == rows.len() {
        vet_scalar_equivalence(&rows, &args.dossier_dir, &config)?;
    }
    Ok(())
}

fn vet_dossier(
    run_sheet: &Path,
    config_path: &Path,
    dossier_dir: &Path,
    site: &Site,
) -> Result<()> {
    let rows = load_run_sheet(run_sheet)?;
    vet_frozen_config_path(config_path, dossier_dir)?;
    let config: FrozenConfig = read_json(config_path)?;
    vet_config(&config, site)?;
    vet_config_for_run_sheet(&config, &rows)?;
    vet_frozen_dossier_files(&config, dossier_dir, site)?;
    let prefix = existing_prefix(&rows, &config, dossier_dir, site)?;
    vet_bc_identity(&rows, dossier_dir)?;
    if prefix == rows.len() {
        vet_scalar_equivalence(&rows, dossier_dir, &config)?;
    }
    ::wasm_direct_core::tracing::info!(
        vetted_contiguous_admitted_records = prefix,
        "dossier vetted"
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    ::wasm_direct_core::edma::EDMABuilder::observe(
        cli.runtime.edma.openark.clone(),
    );
    let site = cli.site();
    match cli.command {
        Commands::VetRunSheet { run_sheet } => {
            let rows = load_run_sheet(&run_sheet)?;
            ::wasm_direct_core::tracing::info!(
                vetted_run_sheet_rows = rows.len(),
                "run sheet vetted"
            );
            Ok(())
        }
        Commands::PublishFrozenConfig {
            template,
            prefreeze_oracle,
            dossier_dir,
        } => publish_frozen_config(
            &template,
            &prefreeze_oracle,
            &dossier_dir,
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
        Commands::VetDossier {
            run_sheet,
            config,
            dossier_dir,
        } => vet_dossier(&run_sheet, &config, &dossier_dir, &site),
    }
}
