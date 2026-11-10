//! What the collector and the analysis read alike: the run sheet and its
//! registered schedules, the records and counter samples of a capture, the
//! fields of a capture round's time ledger, RFC 3339 UTC stamps, SHA-256 hex
//! sums, dossier paths, endpoints, the publication of immutable outputs and
//! the monotonic timing of one experiment process.

use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::consts::{
    self, BATCH_CORE_PATHS, BATCH_PRACTICAL_PATHS, CAMPAIGNS, CLOSED,
    MAX_BRACKET_WIDTH_NS, NSEC_PER_SEC, PAIRED_PATHS,
};

/// One row of a capture's run sheet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRow {
    /// The row's place in the capture, counting from one.
    pub global_order: u32,
    /// The identity of the timed record.
    pub record_id: String,
    /// The experiment the row belongs to.
    pub experiment: String,
    /// The cycle within the experiment, counting from one.
    pub cycle: u32,
    /// The position within the cycle, counting from one.
    pub position: u32,
    /// The registered path the row runs.
    pub path: String,
    /// The ranged reads the path keeps in flight; empty for the client path.
    pub max_in_flight_depth: Option<u32>,
    /// The identity of the warm-up ahead of the timed record.
    pub warmup_id: String,
}

/// One ranged storage read of a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeEntry {
    /// The read's place in its sequence, counting from zero.
    pub ordinal: u64,
    /// The data file the read covers.
    pub file: String,
    /// The first byte of the read.
    pub offset_bytes: u64,
    /// The bytes the read covers.
    pub length_bytes: u64,
}

/// The fixed scan plan of the Q6 operation: the snapshot, schema and
/// partition spec it reads, its files and columns, its query parameters and
/// its ranged storage reads in order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// The table snapshot the plan reads.
    pub snapshot_id: String,
    /// The table schema the plan reads.
    pub schema_id: i32,
    /// The partition spec the plan reads.
    pub partition_spec_id: i32,
    /// The data files of the plan, in order.
    pub planned_files: Vec<String>,
    /// The columns the plan projects.
    pub projected_columns: Vec<String>,
    /// The Q6 query parameters.
    pub query_parameters: ::serde_json::Value,
    /// The ranged storage reads of the plan, in submission order.
    pub expected_storage_input_sequence: Vec<RangeEntry>,
}

/// One reading of the client interface counters.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The reading's place in its record, counting from zero.
    pub sequence: u64,
    /// The monotonic clock at the reading, in nanoseconds.
    pub monotonic_ns: u64,
    /// Bytes received so far.
    pub rx_bytes: u64,
    /// Bytes sent so far.
    pub tx_bytes: u64,
}

/// The MONOTONIC, REALTIME, MONOTONIC, REALTIME, MONOTONIC readings around
/// one capture boundary.
#[derive(Copy, Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockBracket {
    /// The monotonic clock ahead of the first realtime reading, in
    /// nanoseconds.
    pub monotonic_before_ns: u64,
    /// The realtime clock ahead of the boundary, in nanoseconds.
    pub realtime_before_ns: u64,
    /// The monotonic clock at the boundary, in nanoseconds.
    pub boundary_monotonic_ns: u64,
    /// The realtime clock past the boundary, in nanoseconds.
    pub realtime_after_ns: u64,
    /// The monotonic clock past the second realtime reading, in nanoseconds.
    pub monotonic_after_ns: u64,
}

impl ClockBracket {
    /// Whether the readings run in order and span at most
    /// [`MAX_BRACKET_WIDTH_NS`] on each clock.
    pub fn is_tight(&self) -> bool {
        self.monotonic_before_ns > 0
            && self.realtime_before_ns > 0
            && self.monotonic_before_ns <= self.boundary_monotonic_ns
            && self.boundary_monotonic_ns <= self.monotonic_after_ns
            && self.realtime_before_ns <= self.realtime_after_ns
            && self
                .monotonic_after_ns
                .checked_sub(self.monotonic_before_ns)
                .is_some_and(|width| width <= MAX_BRACKET_WIDTH_NS)
            && self
                .realtime_after_ns
                .checked_sub(self.realtime_before_ns)
                .is_some_and(|width| width <= MAX_BRACKET_WIDTH_NS)
    }

    /// Whether the realtime-minus-monotonic offset intervals of `self` and
    /// `end` overlap.
    ///
    /// Each MONOTONIC, REALTIME, ..., REALTIME, MONOTONIC sequence bounds the
    /// common realtime-minus-monotonic offset; a CLOCK_REALTIME step between
    /// the two brackets leaves the intervals disjoint.
    pub fn offset_overlaps(&self, end: &Self) -> bool {
        let lower = (i128::from(self.realtime_after_ns)
            - i128::from(self.monotonic_after_ns))
        .max(
            i128::from(end.realtime_after_ns)
                - i128::from(end.monotonic_after_ns),
        );
        let upper = (i128::from(self.realtime_before_ns)
            - i128::from(self.monotonic_before_ns))
        .min(
            i128::from(end.realtime_before_ns)
                - i128::from(end.monotonic_before_ns),
        );
        lower <= upper
    }
}

/// One transport flow a flow guard saw inside its capture window.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedFlow {
    /// The transport, `tcp` or `udp`.
    pub transport: String,
    /// The peer address.
    pub peer_ip: String,
    /// The peer port.
    pub peer_port: u16,
    /// The packets of the flow.
    pub packet_count: u64,
    /// The realtime stamp of the first packet, in nanoseconds.
    pub first_realtime_ns: u64,
    /// The realtime stamp of the last packet, in nanoseconds.
    pub last_realtime_ns: u64,
}

/// The packets of one kind a flow guard counted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketCountBreakdown {
    /// The packet kind or the reason the guard set the packets apart.
    pub kind: String,
    /// The packets of that kind.
    pub count: u64,
}

/// The classes a flow guard sorts its in-window packets into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketClassification {
    /// IPv4 TCP packets of an admitted peer.
    pub allowed_ipv4_tcp_transport_packets: u64,
    /// Link and network control packets apart from the application.
    pub non_application_control_packets: u64,
    /// Packets outside every admitted class.
    pub rejected_packets: u64,
    /// The control packets by kind, sorted by kind.
    pub non_application_control_by_type: Vec<PacketCountBreakdown>,
    /// The packets outside every admitted class by reason, sorted by reason.
    pub rejected_by_reason: Vec<PacketCountBreakdown>,
}

/// One peer a flow guard admits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedPeer {
    /// The peer's role: `s3`, `s3-planning` or `result-return`.
    pub role: String,
    /// The peer address.
    pub peer_ip: String,
    /// The peer port.
    pub peer_port: u16,
}

/// The packet capture of one record phase on the client interface, and its
/// accounting.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowGuard {
    /// The schema of this record.
    pub schema_version: String,
    /// The record the capture belongs to.
    pub record_id: String,
    /// The record phase the capture covers.
    pub phase: String,
    /// The captured interface.
    pub interface: String,
    /// The index of the captured interface.
    pub ifindex: u32,
    /// The monotonic clock at the window start, in nanoseconds.
    pub start_monotonic_ns: u64,
    /// The monotonic clock at the window end, in nanoseconds.
    pub end_monotonic_ns: u64,
    /// The clock the packet stamps read.
    pub timestamp_clock: String,
    /// The clock readings around the window start.
    pub start_clock_bracket: ClockBracket,
    /// The clock readings around the window end.
    pub end_clock_bracket: ClockBracket,
    /// The peers the capture admits.
    pub allowed_peers: Vec<AllowedPeer>,
    /// The flows inside the window.
    pub observed_flows: Vec<ObservedFlow>,
    /// The classes of the in-window packets.
    pub packet_classification: PacketClassification,
    /// The capture socket.
    pub capture_source: String,
    /// Whether the capture accounts for every packet of the window.
    pub capture_complete: bool,
    /// Drops the kernel reports for the capture socket, plus failed
    /// flow-table scans.
    pub capture_drops: u64,
    /// Packets the capture socket received.
    pub captured_packets: u64,
    /// Packets the guard processed.
    pub processed_packets: u64,
    /// Socket statistics readings across the capture.
    pub packet_statistics_snapshots: u64,
    /// Packets inside the window.
    pub in_window_packets: u64,
    /// Packets ahead of the window.
    pub pre_window_packets: u64,
    /// Packets past the window.
    pub post_window_packets: u64,
    /// Packets stamped inside a boundary bracket, and every stamped packet of
    /// a capture whose clock window fails alignment.
    pub ambiguous_window_packets: u64,
    /// Packets whose stamp fails: missing, duplicate, malformed or truncated.
    pub timestamp_error_packets: u64,
    /// Packets missing a stamp.
    pub timestamp_missing_packets: u64,
    /// Packets carrying two stamps.
    pub timestamp_duplicate_packets: u64,
    /// Packets with a malformed stamp.
    pub timestamp_malformed_packets: u64,
    /// Packets whose control message the kernel truncated.
    pub control_truncated_packets: u64,
    /// Whether both brackets are tight and their offsets overlap.
    pub clock_alignment_valid: bool,
    /// Whether every in-window packet belongs to an admitted peer.
    pub no_unrelated_flow: bool,
    /// Whether the record finished its accounting.
    pub complete: bool,
    /// Whether the record gained admission.
    pub admitted: bool,
    /// The admission checks the record failed.
    pub admission_failures: Vec<String>,
}

/// The prefreeze oracle: one Result Return run of the registered operation
/// the analytical client publishes ahead of the frozen config, and the
/// collector binds the config to.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefreezeOracle {
    /// The schema of this record.
    pub schema_version: String,
    /// Whether the oracle finished its accounting.
    pub complete: bool,
    /// Whether the oracle gained admission.
    pub admitted: bool,
    /// The admission checks the oracle failed.
    pub admission_failures: Vec<String>,
    /// The record the oracle ran as.
    pub record_id: String,
    /// The record phase, `oracle`.
    pub phase: String,
    /// The monotonic clock at the oracle start, in nanoseconds.
    pub started_monotonic_ns: u64,
    /// The monotonic clock at the oracle completion, in nanoseconds.
    pub completed_monotonic_ns: u64,
    /// The node of the analytical client.
    pub client_node: String,
    /// The pod of the analytical client.
    pub client_pod_name: String,
    /// The pod UID of the analytical client.
    pub client_pod_uid: String,
    /// The pod address of the analytical client.
    pub client_pod_ip: String,
    /// The pod address of the storage server.
    pub storage_pod_ip: String,
    /// The S3 endpoint the client reads.
    pub s3_endpoint: String,
    /// The Result Return endpoint the client calls.
    pub result_return_endpoint: String,
    /// The counted client interface.
    pub counter_interface: String,
    /// The index of the counted client interface.
    pub counter_ifindex: u32,
    /// The DataFusion target partitions.
    pub datafusion_partitions: usize,
    /// The Iceberg scan task granularity.
    pub iceberg_scan_task_granularity: String,
    /// The ranged reads in flight of the Result Return call.
    pub result_return_depth: u32,
    /// Whether the Result Return answer carries the scalar alone.
    pub result_return_scalar_only: bool,
    /// Whether the Result Return trace arrived out of band.
    pub trace_collected_out_of_bound: bool,
    /// Whether the packet capture socket stood ready.
    pub af_packet_capture_ready: bool,
    /// The packet capture of the oracle run.
    #[serde(default)]
    pub flow_guard: Option<FlowGuard>,
    /// Whether every scan task covers one whole data file.
    pub whole_data_file_plan_confirmed: bool,
    /// Whether the client reached the storage pod directly.
    pub direct_client_peer_confirmed: bool,
    /// Whether the server saw the client pod directly.
    pub direct_server_peer_confirmed: bool,
    /// Whether the DataFusion and Result Return scalars agree.
    pub scalar_equality_confirmed: bool,
    /// The canonical scaled integer both scalars answer.
    pub expected_canonical_scaled_integer: String,
    /// The fixed scan plan the oracle ran.
    pub plan: Plan,
}

/// The phase of a capture round or a capture record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Oracle,
    Measurement,
    FinalCaptureClosure,
}

impl Phase {
    /// The text of the phase.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Oracle => "oracle",
            Self::Measurement => "measurement",
            Self::FinalCaptureClosure => "final-capture-closure",
        }
    }
}

/// One registered capture campaign, the single table the collector and the
/// analysis both read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Campaign {
    /// The namespace the campaign's pods run in.
    pub namespace: &'static str,
    /// The volume claim the campaign reads.
    pub persistent_volume_claim: &'static str,
    /// The earlier volume claims the campaign sets aside, in order.
    pub rejected_prior_resources: &'static [&'static str],
    /// The ranged reads in flight of the prefreeze oracle's Result Return
    /// call.
    pub oracle_result_return_depth: u32,
}

impl Campaign {
    /// Answers the registered campaign that runs in `namespace` on
    /// `persistent_volume_claim` and sets aside exactly
    /// `rejected_prior_resources`.
    pub fn registered(
        namespace: &str,
        persistent_volume_claim: &str,
        rejected_prior_resources: &[String],
    ) -> Option<Self> {
        CAMPAIGNS.into_iter().find(|campaign| {
            campaign.namespace == namespace
                && campaign.persistent_volume_claim == persistent_volume_claim
                && campaign.rejected_prior_resources == rejected_prior_resources
        })
    }
}

/// The rows of the run sheet at `path`.
pub fn read_run_sheet(path: &Path) -> Result<Vec<RunRow>> {
    ::csv::ReaderBuilder::new()
        .has_headers(true)
        .from_path(path)
        .with_context(|| format!("open run sheet {}", path.display()))?
        .deserialize()
        .collect::<::std::result::Result<Vec<RunRow>, _>>()
        .with_context(|| format!("parse run sheet {}", path.display()))
}

/// The run sheet row at global order `order`: the `experiment` cycle
/// `cycle` at `position` on `path`, whose identifiers carry `label`.
fn run_row(
    order: u32,
    experiment: &str,
    cycle: u32,
    position: u32,
    path: &str,
    label: &str,
) -> RunRow {
    let (path_code, max_in_flight_depth) = match path {
        "A-compute-pulls-data" => ("A", None),
        "B-wasm-serial" => ("B", Some(1)),
        "D-sync-query" => ("D", None),
        _ => ("C", Some(8)),
    };
    let suffix = format!("{label}-c{cycle:02}-p{position}-{path_code}");
    RunRow {
        global_order: order,
        record_id: format!("R{order:03}-{suffix}"),
        experiment: experiment.to_owned(),
        cycle,
        position,
        path: path.to_owned(),
        max_in_flight_depth,
        warmup_id: format!("W{order:03}-{suffix}"),
    }
}

/// The paired rows of a run sheet from global order one: six practical
/// cycles alternating compute-pulls-data and Wasm+eDMA, whose identifiers
/// carry `label`.
pub fn paired_run_rows(label: &str) -> impl Iterator<Item = RunRow> {
    PAIRED_PATHS.into_iter().zip(1..).map(move |(path, order)| {
        run_row(
            order,
            "practical",
            order.div_ceil(2),
            2 - order % 2,
            path,
            label,
        )
    })
}

/// The synchronization rows of a run sheet from global order `first`: one
/// D-sync-query record in each of practical cycles seven through nine, whose
/// identifiers carry `label`.
pub fn sync_run_rows(first: u32, label: &str) -> impl Iterator<Item = RunRow> {
    (7..=9).zip(first..).map(move |(cycle, order)| {
        run_row(order, "practical", cycle, 1, "D-sync-query", label)
    })
}

/// Holds the `label` run sheet `rows` to its registered `schedule`, row by
/// row.
pub fn vet_schedule(
    rows: &[RunRow],
    schedule: impl Iterator<Item = RunRow>,
    label: &str,
) -> Result<()> {
    let schedule = schedule.collect::<Vec<_>>();
    if rows.len() != schedule.len() {
        bail!(
            "{label} run sheet has {} rows, expected exactly {}",
            rows.len(),
            schedule.len()
        );
    }
    if let Some((row, _)) = rows
        .iter()
        .zip(&schedule)
        .find(|(row, expected)| row != expected)
    {
        bail!(
            "{label} run sheet differs from its registered schedule at global_order {}",
            row.global_order
        );
    }
    Ok(())
}

/// Holds a twelve-row offload run sheet to its registered schedule: six
/// practical cycles alternating compute-pulls-data and Wasm+eDMA.
pub fn vet_offload_run_sheet(rows: &[RunRow]) -> Result<()> {
    vet_schedule(rows, paired_run_rows("network"), "offload")
}

/// Holds a thirty-row batch run sheet to its registered schedule: six core
/// cycles of serial and batch eDMA, then six practical cycles of all three
/// paths.
pub fn vet_batch_run_sheet(rows: &[RunRow]) -> Result<()> {
    let core = BATCH_CORE_PATHS.into_iter().zip(1..).map(|(path, order)| {
        run_row(
            order,
            "core",
            order.div_ceil(2),
            2 - order % 2,
            path,
            "core",
        )
    });
    let practical =
        BATCH_PRACTICAL_PATHS
            .into_iter()
            .zip(0..)
            .map(|(path, index)| {
                run_row(
                    index + 13,
                    "practical",
                    index / 3 + 1,
                    index % 3 + 1,
                    path,
                    "practical",
                )
            });
    vet_schedule(rows, core.chain(practical), "batch")
}

/// The admission checks a capture of `row_count` records registers.
pub fn capture_admission_check_names(
    row_count: usize,
) -> Result<BTreeSet<&'static str>> {
    let (record_count_check, operation_identity_check) = match row_count {
        30 => ("thirty_unique_records", "bc_operation_identity"),
        12 => ("twelve_unique_records", "offload_operation_identity"),
        count => bail!("unsupported capture row count {count}"),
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
        "sample_pact_all_records",
        "opening_gate_resolved",
        "resource_isolation",
        "environment_freeze",
        "no_restart_migration_remount",
        "frozen_oracle",
    ]
    .into_iter()
    .collect())
}

/// The value the JSON file at `path` holds.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file =
        File::open(path).with_context(|| format!("open {}", path.display()))?;
    ::serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("parse {}", path.display()))
}

/// The `.json` file names of the dossier directory `dir`, whose other
/// entries are `.partial` files alone.
pub fn json_filenames(dir: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for item in
        fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?
    {
        let item = item?;
        if !item.file_type()?.is_file() {
            bail!("non-file entry in dossier directory {}", dir.display());
        }
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("non-UTF-8 dossier filename"))?;
        if name.ends_with(".json") {
            names.insert(name);
        } else if !name.ends_with(".partial") {
            bail!("unexpected dossier file {name}");
        }
    }
    Ok(names)
}

/// The `<name>.partial` path beside `path` an output takes until its
/// publication.
pub fn partial_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| {
            format!("{} takes a UTF-8 file name", path.display())
        })?;
    Ok(path.with_file_name(format!("{name}.partial")))
}

/// Writes `bytes` to a fresh partial file beside `path`, synced to disk, and
/// answers its path; a failed write removes the partial file again.
pub fn write_partial(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let partial = partial_path(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .with_context(|| format!("create {}", partial.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        if let Err(error) = fs::remove_file(&partial) {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a partial file: {error}"
            );
        }
        return Err(error)
            .with_context(|| format!("write {}", partial.display()));
    }
    Ok(partial)
}

/// Moves `source` to `destination` in one step, and stops on an existing
/// `destination`.
pub fn rename_noreplace(source: &Path, destination: &Path) -> Result<()> {
    let source_name = CString::new(source.as_os_str().as_bytes())
        .context("partial path contains NUL")?;
    let destination_name = CString::new(destination.as_os_str().as_bytes())
        .context("final path contains NUL")?;
    // SAFETY: both path pointers reference live NUL-terminated byte strings,
    // and RENAME_NOREPLACE turns an existing destination into an error.
    let result = unsafe {
        ::libc::renameat2(
            consts::AT_FDCWD,
            source_name.as_ptr(),
            consts::AT_FDCWD,
            destination_name.as_ptr(),
            consts::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "publish {} as {} without replacement",
                source.display(),
                destination.display()
            )
        });
    }
    Ok(())
}

/// Syncs the directory holding `path` to disk.
pub fn sync_parent(path: &Path) -> Result<()> {
    let parent = path.parent().with_context(|| {
        format!("{} takes a parent directory", path.display())
    })?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("sync {}", parent.display()))
}

/// The compact JSON text of `value` and one newline.
pub fn serialized_json_line<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = ::serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Publishes `bytes` at the new path `path`: a synced partial file beside it
/// moves into place in one step and the parent directory syncs after it; a
/// failed move removes the partial file again.
pub fn publish_new_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let partial = write_partial(path, bytes)?;
    let publish =
        rename_noreplace(&partial, path).and_then(|()| sync_parent(path));
    if publish.is_err() {
        if let Err(error) = fs::remove_file(&partial) {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a partial file: {error}"
            );
        }
    }
    publish
}

/// Publishes the JSON line of `value` at the new path `path` through
/// [`publish_new_bytes`].
pub fn atomic_publish_new<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    publish_new_bytes(path, &serialized_json_line(value)?)
}

/// Whether `value` stays empty or carries a template placeholder.
pub fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    value.trim().is_empty()
        || value.contains(['<', '>'])
        || lower.contains("pending")
        || lower.contains("placeholder")
}

/// Whether `value` spells a SHA-256 sum in lowercase hex.
pub fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Admits `path` as a nonempty regular file in its own right, a symlink
/// apart; `name` labels the file in every error.
pub fn require_direct_regular_file(path: &Path, name: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {name} {}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.len() == 0 {
        bail!("{name} takes a nonempty regular file");
    }
    Ok(())
}

/// The canonical path of the nonempty regular file `relative` names under
/// `root`.
///
/// `relative` carries plain components alone and zero placeholder, the file
/// itself stays a regular file apart from any symlink, and its canonical
/// path resolves inside the canonical `root`. `name` labels the file in
/// every error.
pub fn direct_confined_dossier_file(
    root: &Path,
    relative: &str,
    name: &str,
) -> Result<PathBuf> {
    let relative_path = Path::new(relative);
    if is_placeholder(relative)
        || relative_path.is_absolute()
        || relative_path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("{name} path takes a safe dossier-root-relative path");
    }
    let canonical_root = fs::canonicalize(root)
        .with_context(|| format!("canonicalize {name} dossier root"))?;
    let joined = root.join(relative_path);
    require_direct_regular_file(&joined, name)?;
    let canonical = fs::canonicalize(&joined)
        .with_context(|| format!("canonicalize {name}"))?;
    if !canonical.starts_with(&canonical_root) {
        bail!("{name} resolves outside dossier root");
    }
    Ok(canonical)
}

/// The literal socket address of `endpoint`, read past its scheme and ahead
/// of its first path segment.
pub fn endpoint_socket(endpoint: &str) -> Option<SocketAddr> {
    endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest)
        .split('/')
        .next()?
        .parse()
        .ok()
}

/// The socket address of one `/proc/net/{tcp,udp}{,6}` address field: the
/// hex words of the address in host byte order, a colon and the hex port. An
/// IPv4-mapped IPv6 address answers as its IPv4 address.
pub fn proc_address(value: &str) -> Option<SocketAddr> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |chunk: &[u8; 8]| {
        ::std::str::from_utf8(chunk)
            .ok()
            .and_then(|text| u32::from_str_radix(text, 16).ok())
            .map(u32::to_ne_bytes)
    };
    let ip = match address.as_bytes().as_chunks::<8>() {
        ([address], []) => IpAddr::V4(Ipv4Addr::from(word(address)?)),
        (words @ [_, _, _, _], []) => {
            let mut bytes = [0_u8; 16];
            for (slot, chunk) in
                bytes.as_chunks_mut::<4>().0.iter_mut().zip(words)
            {
                *slot = word(chunk)?;
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The nanoseconds `value` spells: its fields stay nonnegative, its
/// nanoseconds below one second and its total inside `u64`.
pub fn timespec_ns(value: ::libc::timespec) -> Option<u64> {
    let seconds = u64::try_from(value.tv_sec).ok()?;
    let nanoseconds = u64::try_from(value.tv_nsec)
        .ok()
        .filter(|&nanoseconds| nanoseconds < NSEC_PER_SEC)?;
    seconds.checked_mul(NSEC_PER_SEC)?.checked_add(nanoseconds)
}

/// The nanoseconds `clock` reads.
pub fn clock_ns(clock: ::libc::clockid_t) -> io::Result<u64> {
    let mut value = ::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is a live `timespec` the call fills.
    let status = unsafe { ::libc::clock_gettime(clock, &mut value) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    timespec_ns(value).ok_or_else(|| {
        io::Error::other("clock reading outside u64 nanoseconds")
    })
}

/// The nanoseconds the monotonic clock reads.
pub fn monotonic_ns() -> io::Result<u64> {
    clock_ns(consts::CLOCK_MONOTONIC)
}

/// The nanoseconds of the positive monotonic reading `value`, in seconds.
pub fn seconds_to_ns(value: f64) -> Result<u64> {
    if !value.is_finite() || value <= 0.0 {
        bail!("invalid monotonic seconds");
    }
    let nanos = value * NSEC_PER_SEC as f64;
    if nanos > u64::MAX as f64 {
        bail!("monotonic seconds overflow");
    }
    Ok(nanos.floor() as u64)
}

/// Holds one experiment invocation inside its round: the invocation starts
/// at or after the round start and ahead of the round's stop-new-work mark.
pub fn vet_experiment_invocation_start(
    round_start_monotonic_seconds: f64,
    stop_new_work_monotonic_seconds: f64,
    invocation_started_monotonic_ns: u64,
) -> Result<()> {
    let round_start_ns = seconds_to_ns(round_start_monotonic_seconds)?;
    let stop_new_work_ns = seconds_to_ns(stop_new_work_monotonic_seconds)?;
    if invocation_started_monotonic_ns < round_start_ns
        || invocation_started_monotonic_ns >= stop_new_work_ns
    {
        bail!("experiment invocation start precedes stop-new-work");
    }
    Ok(())
}

/// The one value the ledger line `label` carries, its backquotes removed.
pub fn ledger_text<'a>(text: &'a str, label: &str) -> Result<&'a str> {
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

/// The seconds of the ledger value `value` at `label`, spelled
/// `<number> s`.
fn ledger_number_value(value: &str, label: &str) -> Result<f64> {
    let tokens = value.split_ascii_whitespace().collect::<Vec<_>>();
    if tokens.len() != 2 || tokens[1] != "s" {
        bail!("ledger number at {label} must be exactly '<number> s'");
    }
    tokens[0]
        .parse()
        .with_context(|| format!("invalid ledger number at {label}"))
}

/// The seconds of the ledger line `label`.
pub fn ledger_number(text: &str, label: &str) -> Result<f64> {
    ledger_number_value(ledger_text(text, label)?, label)
}

/// The seconds of the one ledger line among `labels` the ledger carries.
pub fn ledger_number_any(text: &str, labels: &[&str]) -> Result<f64> {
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

/// The `yes` or `no` of the ledger line `label`.
pub fn ledger_yes(text: &str, label: &str) -> Result<bool> {
    let value = ledger_text(text, label)?;
    if value == "yes" {
        Ok(true)
    } else if value == "no" {
        Ok(false)
    } else {
        bail!("ledger has malformed yes/no value at {label}")
    }
}

/// Whether a ledger status names a closed round: `closed`, or
/// `Round <number> closed` with an optional `;` remark.
pub fn ledger_status_is_closed(value: &str) -> bool {
    if value == CLOSED {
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
    closure == CLOSED || closure.starts_with("closed;")
}

/// The instant of the RFC 3339 UTC stamp `value`, which ends in `Z`.
pub fn parse_utc_z(value: &str, name: &str) -> Result<DateTime<Utc>> {
    if !value.ends_with('Z') {
        bail!("{name} takes an RFC3339 UTC Z timestamp");
    }
    Ok(DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("{name} takes an RFC3339 UTC Z timestamp"))?
        .with_timezone(&Utc))
}

/// The registered Q6 query parameters: the plan, the operation and its
/// predicate carry exactly this set.
pub fn q6_query_parameters() -> ::serde_json::Value {
    ::serde_json::json!({
        "shipdate_lower_inclusive": "1994-01-01",
        "shipdate_upper_exclusive": "1995-01-01",
        "discount_lower_inclusive": "0.05",
        "discount_upper_inclusive": "0.07",
        "quantity_upper_exclusive": "24"
    })
}

/// The SHA-256 sum of `bytes` in lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Holds one experiment process to its monotonic boundaries: the launch
/// follows the invocation, the completion follows the launch, and the
/// runtime equals the launch-to-completion span within a microsecond.
pub fn vet_exempt_experiment_timing(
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
        bail!("internal experiment process timing is invalid");
    }
    let recomputed = completed_monotonic_ns
        .checked_sub(process_launched_monotonic_ns)
        .context("experiment completion predates launch")?
        as f64
        / NSEC_PER_SEC as f64;
    if (runtime_seconds - recomputed).abs() > 1e-6 {
        bail!("experiment runtime differs from monotonic boundaries");
    }
    Ok(())
}
