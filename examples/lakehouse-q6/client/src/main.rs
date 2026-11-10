mod consts;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, read_to_string},
    io::{self, BufRead, BufReader, Write},
    mem::{self, size_of},
    net::{IpAddr, SocketAddr, TcpStream},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, ValueEnum};
use datafusion::{
    arrow::{
        array::{Array, Decimal128Array},
        datatypes::{DataType, SchemaRef as ArrowSchemaRef},
    },
    catalog::streaming::StreamingTable,
    error::DataFusionError,
    execution::{
        TaskContext,
        context::{SessionConfig, SessionContext},
    },
    physical_plan::{
        ExecutionPlan, collect, stream::RecordBatchStreamAdapter,
        streaming::PartitionStream,
    },
};
use futures::{StreamExt, TryStreamExt, stream};
use iceberg::{
    Runtime, TableIdent,
    arrow::{ArrowReaderBuilder, schema_to_arrow_schema},
    expr::Reference,
    io::{
        FileIO, FileIOBuilder, S3_ACCESS_KEY_ID, S3_ENDPOINT,
        S3_PATH_STYLE_ACCESS, S3_REGION, S3_SECRET_ACCESS_KEY,
    },
    scan::FileScanTask,
    spec::{DataFileFormat, Datum, Schema},
    table::{StaticTable, Table},
};
use iceberg_storage_opendal::OpenDalStorageFactory;
use lakehouse_q6_dossier::{
    PodArgs,
    consts::{
        CAPTURE_SOURCE, CLIENT_OBSERVATION_SCHEMA, COUNTER_INTERFACE,
        DOSSIER_CONFIG_SCHEMA, FLOW_GUARD_SCHEMA, OBSERVATION_SCOPE,
        PREFREEZE_ORACLE_SCHEMA, Q6_SCAN_COLUMNS, TCP, TRACE_ROOT,
    },
    shared::{
        AllowedPeer, ClockBracket, FlowGuard, ObservedFlow,
        PacketClassification, PacketCountBreakdown, Phase, Plan,
        PrefreezeOracle, RangeEntry, atomic_publish_new, clock_ns,
        monotonic_ns, proc_address, q6_query_parameters, timespec_ns,
    },
};
use serde::{Deserialize, Serialize};

use self::consts::{CANONICAL_SCALE, ORACLE_RESULT_RETURN_DEPTH, Q6};

#[derive(Copy, Clone, Debug, Serialize, ValueEnum)]
enum ExecutionPath {
    #[value(name = "A-compute-pulls-data")]
    #[serde(rename = "A-compute-pulls-data")]
    ComputePullsData,
    #[value(name = "B-wasm-serial")]
    #[serde(rename = "B-wasm-serial")]
    WasmSerial,
    #[value(name = "C-wasm-batch")]
    #[serde(rename = "C-wasm-batch")]
    WasmBatch,
    #[value(name = "C-wasm-edma")]
    #[serde(rename = "C-wasm-edma")]
    WasmEdma,
    #[value(name = "D-sync-query")]
    #[serde(rename = "D-sync-query")]
    SyncQuery,
}

impl ExecutionPath {
    const fn depth(self) -> Option<u32> {
        match self {
            Self::ComputePullsData | Self::SyncQuery => None,
            Self::WasmSerial => Some(1),
            Self::WasmBatch | Self::WasmEdma => Some(8),
        }
    }

    const fn is_offload(self) -> bool {
        matches!(self, Self::WasmSerial | Self::WasmBatch | Self::WasmEdma)
    }
}

#[derive(Debug, Parser)]
struct Args {
    /// Produce the immutable pre-freeze plan/scalar oracle ahead of any
    /// frozen config or expected-plan file.
    #[arg(long)]
    oracle: bool,

    /// Literal client PodIP used to confirm the server-observed oracle peer.
    #[arg(long, required_if_eq("oracle", "true"))]
    oracle_client_ip: Option<IpAddr>,

    #[arg(long)]
    record_id: String,

    #[arg(long)]
    experiment: String,

    #[arg(long)]
    cycle: u32,

    #[arg(long)]
    position: u32,

    #[arg(long, value_enum)]
    path: ExecutionPath,

    #[arg(long)]
    metadata: String,

    #[arg(long, required_unless_present = "oracle")]
    expected_plan: Option<PathBuf>,

    #[arg(long, required_unless_present = "oracle")]
    dossier_config: Option<PathBuf>,

    #[arg(long)]
    endpoint: String,

    #[arg(long)]
    offload_endpoint: String,

    #[arg(long)]
    peer_probe_endpoint: SocketAddr,

    /// Directory in which the Result Return guest writes its out-of-band
    /// trace artifact. The value travels with the request, the guest takes it
    /// from there, and the server admits it when it repeats the root
    /// registered there; both programs read the same `LAKEHOUSE_TRACE_ROOT`
    /// name for that reason.
    #[arg(
        long,
        env = "LAKEHOUSE_TRACE_ROOT",
        default_value = TRACE_ROOT,
        value_name = "DIR"
    )]
    trace_root: String,

    /// S3 prefix of the planned files; the path of each file below it is
    /// its table name.
    #[arg(long)]
    storage_uri_prefix: String,

    /// wasm-direct-fs table root of the Result Return server that holds the
    /// planned files under their table names.
    #[arg(long)]
    storage_path_prefix: PathBuf,

    #[arg(long, env = "AWS_ACCESS_KEY_ID")]
    access_key: String,

    #[arg(long, env = "AWS_SECRET_ACCESS_KEY", hide_env_values = true)]
    secret_key: String,

    #[arg(long, default_value = "us-east-1")]
    region: String,

    #[arg(long)]
    interface: String,

    #[arg(long)]
    output: PathBuf,

    #[arg(long, default_value_t = 16)]
    partitions: usize,

    /// Local directory receiving the full-table synchronization of the
    /// D-sync-query path. Required for that path and unused otherwise.
    #[arg(long)]
    sync_dir: Option<PathBuf>,

    /// Measurement phase this process runs: `warmup` or `timed`. The dossier
    /// runner passes it on every invocation outside oracle mode.
    #[arg(long, env = "LAKEHOUSE_PHASE")]
    phase: Option<String>,

    /// The pod this client runs in.
    #[command(flatten)]
    pod: PodArgs,
}

#[derive(Copy, Clone, Debug, Serialize, Deserialize)]
struct CounterTuple {
    sequence: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    monotonic_ns: u64,
}

#[derive(Copy, Clone, Debug)]
struct CaptureWindow {
    start: ClockBracket,
    end: ClockBracket,
}

#[derive(Debug, Serialize)]
struct Boundary {
    start: CounterTuple,
    end: CounterTuple,
    elapsed_ns: u64,
    rx_delta_bytes: u64,
    tx_delta_bytes: u64,
    traffic_bytes: u64,
}

#[derive(Debug, Serialize)]
struct CanonicalScalar {
    signed_scale_4_i64: i64,
    scale: i8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FrozenPlan {
    #[serde(default)]
    confirmed: bool,
    #[serde(flatten)]
    scan: Plan,
}

#[derive(Debug, Deserialize)]
struct FrozenNetwork {
    client_pod_ip: String,
    storage_pod_ip: String,
    s3_endpoint: String,
    result_return_endpoint: String,
}

#[derive(Debug, Deserialize)]
struct FrozenEngine {
    datafusion_partitions: usize,
    iceberg_scan_task_granularity: String,
}

#[derive(Debug, Deserialize)]
struct DossierConfig {
    schema_version: String,
    expected_canonical_scaled_integer: String,
    network: FrozenNetwork,
    engine: FrozenEngine,
    plan: FrozenPlan,
}

/// The request the guest's `/q6` route reads: the record, the wasm-direct-fs
/// table root and the table name of each planned file.
#[derive(Debug, Serialize)]
struct ResultReturnRequest<'a> {
    record_id: &'a str,
    root: &'a str,
    files: Vec<&'a str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultReturnResponse {
    schema_version: String,
    record_id: String,
    canonical_scaled_integer: String,
}

#[derive(Debug, Deserialize)]
struct TraceArtifact {
    schema_version: String,
    record_id: String,
    phase: String,
    submission_sequence: Vec<RangeEntry>,
    completion_order: Vec<u64>,
}

struct ServerObservation {
    peer_ip: String,
    trace: Option<TraceArtifact>,
}

struct ServerObservationSession<'a> {
    args: &'a Args,
    active_endpoint: SocketAddr,
    expected_client_ip: IpAddr,
    phase: &'a str,
    active: bool,
}

#[derive(Debug, Serialize)]
struct Record {
    schema_version: &'static str,
    record_id: String,
    experiment: String,
    cycle: u32,
    position: u32,
    path: ExecutionPath,
    max_in_flight_depth: Option<u32>,
    process_instance_id: String,
    planning_started_monotonic_ns: u64,
    plan_confirmation_completed_monotonic_ns: u64,
    action_started_monotonic_ns: u64,
    plan: FrozenPlan,
    metadata: String,
    planned_files: Vec<String>,
    endpoint: String,
    interface: String,
    counter_ifindex: u32,
    partitions: usize,
    iceberg_scan_task_granularity: &'static str,
    boundary: Boundary,
    samples: Vec<CounterTuple>,
    canonical_scalar: CanonicalScalar,
    client_socket_peer_ip: String,
    server_observed_peer_ip: String,
    submission_sequence: Vec<RangeEntry>,
    completion_order: Vec<u64>,
    no_unrelated_flow: bool,
    client_socket_peer_observation_scope: &'static str,
    server_observed_peer_observation_scope: &'static str,
    flow_guard: FlowGuard,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_return_scalar_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collected_after_boundary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_collection_started_monotonic_ns: Option<u64>,
    /// D-sync-query only: monotonic instant at which the full-table
    /// synchronization into client-local storage completed, splitting the
    /// record into its one-time transfer segment and its local-query segment.
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_completed_monotonic_ns: Option<u64>,
    /// D-sync-query only: total bytes written by the synchronization.
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_bytes_written: Option<u64>,
}

struct VettedPlan {
    files: Vec<String>,
    request_body: Vec<u8>,
    tasks: Vec<FileScanTask>,
    frozen: FrozenPlan,
}

enum PreparedAction {
    DataFusion {
        plan: Arc<dyn ExecutionPlan>,
        task_context: Arc<TaskContext>,
    },
    Offload {
        client: ::reqwest::Client,
        url: String,
    },
}

enum RawActionResult {
    DataFusion(Vec<::datafusion::arrow::record_batch::RecordBatch>),
    Offload {
        status: ::reqwest::StatusCode,
        content_type: Option<String>,
        record_id_header: Option<String>,
        peer_ip: String,
        body: Vec<u8>,
    },
}

struct CompletedAction {
    result: RawActionResult,
    // Retain every execution resource through the measurement boundary and
    // packet-capture seal: the final object-store and Result Return clients
    // live until then, so TCP teardown lands outside the end clock bracket.
    _resources: PreparedAction,
}

struct ActionObservation {
    scalar: i64,
    client_socket_peer_ip: String,
    server_observed_peer_ip: String,
    submission_sequence: Vec<RangeEntry>,
    completion_order: Vec<u64>,
}

#[derive(Clone, Debug)]
struct AllowedEndpoint {
    role: &'static str,
    socket: SocketAddr,
}

#[derive(Default)]
struct FlowGuardState {
    observed: BTreeMap<(&'static str, IpAddr, u16), (u64, u64, u64)>,
    allowed_ipv4_tcp_transport_packets: u64,
    rejected_by_reason: BTreeMap<&'static str, u64>,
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
}

struct FlowGuardMonitor {
    join: Option<thread::JoinHandle<()>>,
    control_fd: ::libc::c_int,
    ifindex: u32,
    stop: Arc<AtomicBool>,
    window: Arc<Mutex<Option<CaptureWindow>>>,
}

impl FlowGuardMonitor {
    fn set_window(&self, start: ClockBracket, end: ClockBracket) -> Result<()> {
        let mut window = self
            .window
            .lock()
            .map_err(|_| anyhow!("flow capture window lock poisoned"))?;
        if window.is_some() {
            bail!("flow capture window already set");
        }
        *window = Some(CaptureWindow { start, end });
        Ok(())
    }

    fn seal(&mut self) -> Result<()> {
        if self.control_fd < 0 {
            bail!("AF_PACKET flow capture is already sealed");
        }
        let mut reject_all = ::libc::sock_filter {
            code: u16::try_from(consts::BPF_RET | consts::BPF_K)
                .unwrap_or(0x06),
            jt: 0,
            jf: 0,
            k: 0,
        };
        let reject_program = ::libc::sock_fprog {
            len: 1,
            filter: &raw mut reject_all,
        };
        let status = unsafe {
            ::libc::setsockopt(
                self.control_fd,
                consts::SOL_SOCKET,
                consts::SO_ATTACH_FILTER,
                (&raw const reject_program).cast(),
                ::libc::socklen_t::try_from(size_of::<::libc::sock_fprog>())?,
            )
        };
        if status != 0 {
            return Err(::std::io::Error::last_os_error())
                .context("attach reject-all AF_PACKET flow filter");
        }

        // Rebinding away from ETH_P_ALL unregisters the packet tap and passes
        // through synchronize_net in AF_PACKET.  That is the userspace-visible
        // barrier that completes every packet_rcv invocation reading the old
        // filter ahead of the reject-all replacement.
        let sealed_address = ::libc::sockaddr_ll {
            sll_family: consts::AF_PACKET as u16,
            sll_protocol: (consts::ETH_P_IP as u16).to_be(),
            sll_ifindex: i32::try_from(self.ifindex)?,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let bind_status = unsafe {
            ::libc::bind(
                self.control_fd,
                (&raw const sealed_address).cast::<::libc::sockaddr>(),
                ::libc::socklen_t::try_from(size_of::<::libc::sockaddr_ll>())?,
            )
        };
        if bind_status != 0 {
            return Err(::std::io::Error::last_os_error())
                .context("rebind sealed AF_PACKET flow capture");
        }
        unsafe { ::libc::close(self.control_fd) };
        self.control_fd = -1;
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        let seal = self.seal();
        self.stop.store(true, Ordering::Release);
        let join = self
            .join
            .take()
            .context("flow monitor join handle is absent")?
            .join()
            .map_err(|_| anyhow!("flow-guard thread panicked"));
        match (seal, join) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(seal), Ok(())) => Err(seal),
            (Ok(()), Err(join)) => Err(join),
            (Err(seal), Err(join)) => bail!(
                "flow capture seal and join both failed; seal={seal:#}; join={join:#}"
            ),
        }
    }
}

impl Drop for FlowGuardMonitor {
    fn drop(&mut self) {
        if self.control_fd >= 0 {
            if let Err(error) = self.seal() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to seal the flow capture: {error:#}"
                );
            }
        }
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            if let Err(error) = join.join() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to join the flow capture: {error:?}"
                );
            }
        }
        if self.control_fd >= 0 {
            unsafe { ::libc::close(self.control_fd) };
            self.control_fd = -1;
        }
    }
}

#[derive(Debug)]
struct FrozenIcebergPartition {
    schema: ArrowSchemaRef,
    file_io: FileIO,
    tasks: Vec<FileScanTask>,
    concurrency: usize,
}

impl PartitionStream for FrozenIcebergPartition {
    fn schema(&self) -> &ArrowSchemaRef {
        &self.schema
    }

    fn execute(
        &self,
        _context: Arc<TaskContext>,
    ) -> ::datafusion::execution::SendableRecordBatchStream {
        let task_stream = stream::iter(self.tasks.clone().into_iter().map(Ok));
        let task_stream = task_stream.boxed();
        let result =
            ArrowReaderBuilder::new(self.file_io.clone(), Runtime::current())
                .with_data_file_concurrency_limit(self.concurrency)
                .build()
                .read(task_stream);
        let stream = match result {
            Ok(result) => result
                .stream()
                .map_err(|error| DataFusionError::External(Box::new(error)))
                .boxed(),
            Err(error) => stream::once(async move {
                Err(DataFusionError::External(Box::new(error)))
            })
            .boxed(),
        };
        Box::pin(RecordBatchStreamAdapter::new(
            Arc::clone(&self.schema),
            stream,
        ))
    }
}

fn realtime_ns() -> io::Result<u64> {
    clock_ns(consts::CLOCK_REALTIME)
}

/// Runs `read` inside one realtime/monotonic clock bracket, its boundary
/// taken right after `read`.
fn bracketed<T>(
    read: impl FnOnce() -> io::Result<T>,
) -> io::Result<(T, ClockBracket)> {
    let monotonic_before_ns = monotonic_ns()?;
    let realtime_before_ns = realtime_ns()?;
    let value = read()?;
    let boundary_monotonic_ns = monotonic_ns()?;
    let realtime_after_ns = realtime_ns()?;
    let monotonic_after_ns = monotonic_ns()?;
    Ok((
        value,
        ClockBracket {
            monotonic_before_ns,
            realtime_before_ns,
            boundary_monotonic_ns,
            realtime_after_ns,
            monotonic_after_ns,
        },
    ))
}

fn clock_bracket() -> io::Result<ClockBracket> {
    bracketed(|| Ok(())).map(|((), bracket)| bracket)
}

fn read_counter(interface: &str, name: &str) -> io::Result<u64> {
    let path = format!("/sys/class/net/{interface}/statistics/{name}");
    read_to_string(path)?
        .trim()
        .parse()
        .map_err(io::Error::other)
}

fn counter_tuple(interface: &str, sequence: u64) -> io::Result<CounterTuple> {
    let rx_bytes = read_counter(interface, "rx_bytes")?;
    let tx_bytes = read_counter(interface, "tx_bytes")?;
    let monotonic_ns = monotonic_ns()?;
    Ok(CounterTuple {
        sequence,
        rx_bytes,
        tx_bytes,
        monotonic_ns,
    })
}

fn counter_tuple_with_clock(
    interface: &str,
    sequence: u64,
) -> io::Result<(CounterTuple, ClockBracket)> {
    let ((rx_bytes, tx_bytes), bracket) = bracketed(|| {
        Ok((
            read_counter(interface, "rx_bytes")?,
            read_counter(interface, "tx_bytes")?,
        ))
    })?;
    Ok((
        CounterTuple {
            sequence,
            rx_bytes,
            tx_bytes,
            monotonic_ns: bracket.boundary_monotonic_ns,
        },
        bracket,
    ))
}

fn clock_alignment_valid(window: CaptureWindow) -> bool {
    let CaptureWindow { start, end } = window;
    start.is_tight()
        && end.is_tight()
        && start.boundary_monotonic_ns < end.boundary_monotonic_ns
        && start.realtime_after_ns < end.realtime_before_ns
        && start.offset_overlaps(&end)
}

fn counter_deltas(
    start: CounterTuple,
    end: CounterTuple,
) -> Result<(u64, u64, u64)> {
    let rx = end
        .rx_bytes
        .checked_sub(start.rx_bytes)
        .context("rx counter moved backwards")?;
    let tx = end
        .tx_bytes
        .checked_sub(start.tx_bytes)
        .context("tx counter moved backwards")?;
    let total = rx.checked_add(tx).context("traffic counter overflow")?;
    Ok((rx, tx, total))
}

fn read_ifindex(interface: &str) -> Result<u32> {
    let path = format!("/sys/class/net/{interface}/ifindex");
    let ifindex = read_to_string(&path)
        .with_context(|| format!("read interface index {path}"))?
        .trim()
        .parse::<u32>()
        .context("interface index takes an unsigned integer")?;
    if ifindex == 0 {
        bail!("interface index must be positive");
    }
    Ok(ifindex)
}

fn start_sampler(
    interface: String,
    stop: Arc<AtomicBool>,
    samples: Arc<Mutex<Vec<CounterTuple>>>,
) -> thread::JoinHandle<io::Result<()>> {
    thread::spawn(move || {
        let origin = Instant::now();
        let mut tick = 1_u32;
        while !stop.load(Ordering::Acquire) {
            let deadline =
                origin + Duration::from_millis(100 * u64::from(tick));
            thread::sleep(deadline.saturating_duration_since(Instant::now()));
            if stop.load(Ordering::Acquire) {
                break;
            }
            samples
                .lock()
                .map_err(|_| io::Error::other("sample lock poisoned"))?
                .push(counter_tuple(&interface, u64::from(tick))?);
            tick = tick
                .checked_add(1)
                .ok_or_else(|| io::Error::other("sample tick overflow"))?;
        }
        Ok(())
    })
}

/// Opens the `tpch.lineitem` table at `args.metadata` through the S3
/// endpoint and credentials of `args`.
async fn lineitem_table(args: &Args) -> Result<Table> {
    let file_io = FileIOBuilder::new(Arc::new(OpenDalStorageFactory::S3 {
        customized_credential_load: None,
    }))
    .with_props([
        (S3_ENDPOINT, args.endpoint.as_str()),
        (S3_ACCESS_KEY_ID, args.access_key.as_str()),
        (S3_SECRET_ACCESS_KEY, args.secret_key.as_str()),
        (S3_REGION, args.region.as_str()),
        (S3_PATH_STYLE_ACCESS, "true"),
    ])
    .build();
    let identifier = TableIdent::from_strs(["tpch", "lineitem"])?;
    Ok(
        StaticTable::from_metadata_file(&args.metadata, identifier, file_io)
            .await?
            .into_table(),
    )
}

fn q6_predicate() -> Result<::iceberg::expr::Predicate> {
    Ok(Reference::new("l_shipdate")
        .greater_than_or_equal_to(Datum::date(8_766))
        .and(Reference::new("l_shipdate").less_than(Datum::date(9_131)))
        .and(
            Reference::new("l_discount")
                .greater_than_or_equal_to(Datum::decimal_from_str("0.05")?),
        )
        .and(
            Reference::new("l_discount")
                .less_than_or_equal_to(Datum::decimal_from_str("0.07")?),
        )
        .and(
            Reference::new("l_quantity")
                .less_than(Datum::decimal_from_str("24.00")?),
        ))
}

/// Plans the Q6 scan of `table`: its tasks, each one a whole Parquet data
/// file free of deletes, in data-file order, and their data files.
async fn q6_tasks(table: &Table) -> Result<(Vec<FileScanTask>, Vec<String>)> {
    let scan = table
        .scan()
        .select(Q6_SCAN_COLUMNS)
        .with_filter(q6_predicate()?)
        .build()?;
    let mut tasks: Vec<_> = scan.plan_files().await?.try_collect().await?;
    if tasks.is_empty() {
        bail!("Iceberg Q6 plan contains no data files");
    }
    for task in &tasks {
        if task.data_file_format != DataFileFormat::Parquet
            || task.start != 0
            || task.length != task.file_size_in_bytes
            || !task.deletes.is_empty()
        {
            bail!("Iceberg Q6 plan takes whole-file Parquet free of deletes");
        }
    }
    tasks.sort_by(|left, right| left.data_file_path.cmp(&right.data_file_path));
    let files: Vec<_> = tasks
        .iter()
        .map(|task| task.data_file_path.clone())
        .collect();
    if !files.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("Iceberg Q6 plan contains duplicate or unordered files");
    }
    Ok((tasks, files))
}

fn expected_files(path: &Path) -> Result<Vec<String>> {
    let text = read_to_string(path)
        .with_context(|| format!("read expected plan {}", path.display()))?;
    let files: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    if files.is_empty() {
        bail!("expected plan is empty");
    }
    if !files.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("expected plan runs in strict order");
    }
    Ok(files)
}

fn endpoint_socket(endpoint: &str) -> Result<SocketAddr> {
    ::lakehouse_q6_dossier::shared::endpoint_socket(endpoint).with_context(
        || format!("endpoint {endpoint:?} takes a literal IP:port"),
    )
}

fn load_dossier_config(args: &Args) -> Result<DossierConfig> {
    let path = args
        .dossier_config
        .as_ref()
        .context("--dossier-config is required outside oracle mode")?;
    let file = File::open(path)
        .with_context(|| format!("open dossier config {}", path.display()))?;
    let config: DossierConfig =
        ::serde_json::from_reader(file).context("parse dossier config")?;
    if config.schema_version != DOSSIER_CONFIG_SCHEMA {
        bail!("unsupported dossier config schema");
    }
    config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("expected scalar takes a signed scale-4 integer")?;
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
    if client_ip == storage_ip
        || endpoint_socket(&config.network.s3_endpoint)?.ip() != storage_ip
        || endpoint_socket(&config.network.result_return_endpoint)?.ip()
            != storage_ip
        || args.endpoint.trim_end_matches('/')
            != config.network.s3_endpoint.trim_end_matches('/')
        || args.offload_endpoint.trim_end_matches('/')
            != config.network.result_return_endpoint.trim_end_matches('/')
        || args.peer_probe_endpoint.ip() != storage_ip
    {
        bail!("dossier config and direct endpoints disagree");
    }
    if config.plan.scan.projected_columns != Q6_SCAN_COLUMNS
        || config.plan.scan.query_parameters != q6_query_parameters()
        || config.plan.scan.planned_files.is_empty()
        || config.plan.scan.expected_storage_input_sequence.is_empty()
    {
        bail!("dossier config describes the fixed operation");
    }
    if config.engine.datafusion_partitions != 16
        || args.partitions != config.engine.datafusion_partitions
        || config.engine.iceberg_scan_task_granularity != "whole-data-file"
    {
        bail!("DataFusion concurrency or Iceberg read granularity changed");
    }
    for (index, range) in config
        .plan
        .scan
        .expected_storage_input_sequence
        .iter()
        .enumerate()
    {
        if range.ordinal != u64::try_from(index)?
            || range.length_bytes == 0
            || !config.plan.scan.planned_files.contains(&range.file)
            || range.offset_bytes.checked_add(range.length_bytes).is_none()
        {
            bail!("dossier config contains an invalid storage-input range");
        }
    }
    Ok(config)
}

fn observer_command(args: &Args, command: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &args.peer_probe_endpoint,
        Duration::from_secs(5),
    )
    .context("connect peer-observation endpoint")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .context("set peer-observation read timeout")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .context("set peer-observation write timeout")?;
    writeln!(stream, "{command}").context("write peer-observation request")?;
    stream.flush().context("flush peer-observation request")?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .context("read peer-observation response")?;
    let line = line.trim_end();
    if line.is_empty() {
        bail!("empty peer-observation response");
    }
    Ok(line.to_owned())
}

fn begin_server_observation(
    args: &Args,
    active_endpoint: SocketAddr,
    phase: &str,
) -> Result<()> {
    let response = observer_command(
        args,
        &format!(
            "BEGIN\t{}\t{}\t{}",
            args.record_id,
            active_endpoint.port(),
            phase
        ),
    )?;
    if response != format!("OK\t{}", args.record_id) {
        bail!("server rejected active-flow observation start");
    }
    Ok(())
}

fn end_server_observation(
    args: &Args,
    active_endpoint: SocketAddr,
    expected_client_ip: IpAddr,
    phase: &str,
) -> Result<ServerObservation> {
    let response = observer_command(args, &format!("END\t{}", args.record_id))?;
    let fields: Vec<_> = response.split('\t').collect();
    if fields.len() != 6
        || fields[0] != args.record_id
        || fields[2].parse::<u16>().ok() != Some(active_endpoint.port())
        || fields[3] != OBSERVATION_SCOPE
        || fields[4] != "0"
    {
        bail!("invalid server active-flow observation");
    }
    let peer: IpAddr = fields[1]
        .parse()
        .context("server active-flow peer takes a literal IP")?;
    if peer != expected_client_ip {
        bail!("server active-flow peer differs from client PodIP");
    }
    let trace = if fields[5] == "-" {
        None
    } else {
        let trace: TraceArtifact = ::serde_json::from_str(fields[5])
            .context("parse out-of-bound Result Return trace")?;
        if trace.schema_version != "lakehouse.result-return-trace.v1"
            || trace.record_id != args.record_id
            || trace.phase != phase
        {
            bail!("out-of-bound Result Return trace identity mismatch");
        }
        Some(trace)
    };
    Ok(ServerObservation {
        peer_ip: peer.to_string(),
        trace,
    })
}

impl<'a> ServerObservationSession<'a> {
    fn begin(
        args: &'a Args,
        active_endpoint: SocketAddr,
        expected_client_ip: IpAddr,
        phase: &'a str,
    ) -> Result<Self> {
        begin_server_observation(args, active_endpoint, phase)?;
        Ok(Self {
            args,
            active_endpoint,
            expected_client_ip,
            phase,
            active: true,
        })
    }

    fn finish(mut self) -> Result<ServerObservation> {
        self.active = false;
        end_server_observation(
            self.args,
            self.active_endpoint,
            self.expected_client_ip,
            self.phase,
        )
    }
}

impl Drop for ServerObservationSession<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Err(error) = end_server_observation(
                self.args,
                self.active_endpoint,
                self.expected_client_ip,
                self.phase,
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to end the server observation: {error:#}"
                );
            }
        }
    }
}

fn scan_proc_flows(
    path: &str,
    transport: &'static str,
    now: u64,
    state: &mut FlowGuardState,
) -> Result<()> {
    let table = read_to_string(path).with_context(|| format!("read {path}"))?;
    for line in table.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace().skip(2);
        let (Some(remote), Some(tcp_state)) = (fields.next(), fields.next())
        else {
            bail!("malformed proc network row");
        };
        if transport == TCP && matches!(tcp_state, "06" | "07" | "0A") {
            continue;
        }
        let remote =
            proc_address(remote).context("malformed proc socket address")?;
        if remote.port() == 0
            || remote.ip().is_unspecified()
            || remote.ip().is_loopback()
        {
            continue;
        }
        state
            .observed
            .entry((transport, remote.ip(), remote.port()))
            .and_modify(|(_, last, _)| *last = now)
            .or_insert((now, now, 0));
    }
    Ok(())
}

fn scan_network_flows(state: &mut FlowGuardState) {
    let now = match monotonic_ns() {
        Ok(value) => value,
        Err(_) => {
            state.capture_drops = state.capture_drops.saturating_add(1);
            return;
        }
    };
    for (path, transport) in [
        ("/proc/net/tcp", TCP),
        ("/proc/net/tcp6", TCP),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        if scan_proc_flows(path, transport, now, state).is_err() {
            state.capture_drops = state.capture_drops.saturating_add(1);
        }
    }
}

fn wait_for_network_quiescence(allowed: &[AllowedEndpoint]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut state = FlowGuardState::default();
        scan_network_flows(&mut state);
        let only_allowed = state.capture_drops == 0
            && state.observed.keys().all(|(transport, ip, port)| {
                *transport == TCP
                    && allowed.iter().any(|endpoint| {
                        *ip == endpoint.socket.ip()
                            && *port == endpoint.socket.port()
                    })
            });
        if only_allowed {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("client network namespace stays busy");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug)]
enum PacketDisposition {
    Allowed { peer_ip: IpAddr, peer_port: u16 },
    Rejected(&'static str),
}

#[derive(Debug)]
enum TimestampFailure {
    Missing,
    Duplicate,
    Malformed,
    ControlTruncated,
}

#[derive(Debug)]
struct CapturedPacket {
    timestamp: ::std::result::Result<u64, TimestampFailure>,
    disposition: PacketDisposition,
}

fn classify_packet(
    packet: &[u8],
    client_ip: IpAddr,
    allowed: &[AllowedEndpoint],
) -> PacketDisposition {
    let mut network_offset = 14_usize;
    if packet.len() < network_offset {
        return PacketDisposition::Rejected("malformed-ethernet-frame");
    }
    let mut ether_type = u16::from_be_bytes([packet[12], packet[13]]);
    if matches!(ether_type, 0x8100 | 0x88a8) {
        if packet.len() < 18 {
            return PacketDisposition::Rejected("malformed-vlan-frame");
        }
        ether_type = u16::from_be_bytes([packet[16], packet[17]]);
        network_offset = 18;
    }
    if ether_type != 0x0800 {
        let reason = match ether_type {
            0x0806 => "arp-frame",
            0x86dd => "ipv6-frame",
            _ => "non-ipv4-ethernet-frame",
        };
        return PacketDisposition::Rejected(reason);
    }
    if packet.len() < network_offset + 20 {
        return PacketDisposition::Rejected("malformed-ipv4-packet");
    }
    let version_ihl = packet[network_offset];
    let header_len = usize::from(version_ihl & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([
        packet[network_offset + 2],
        packet[network_offset + 3],
    ]));
    if version_ihl >> 4 != 4
        || header_len < 20
        || total_len < header_len
        || packet.len() < network_offset.saturating_add(total_len)
    {
        return PacketDisposition::Rejected("malformed-ipv4-packet");
    }
    let fragmentation = u16::from_be_bytes([
        packet[network_offset + 6],
        packet[network_offset + 7],
    ]);
    if fragmentation & 0x3fff != 0 {
        return PacketDisposition::Rejected("fragmented-ipv4-packet");
    }
    let protocol = packet[network_offset + 9];
    let transport_len = total_len - header_len;
    let transport_offset = network_offset + header_len;
    match protocol {
        6 if transport_len >= 20 => {
            let tcp_header_len =
                usize::from(packet[transport_offset + 12] >> 4) * 4;
            if tcp_header_len < 20 || tcp_header_len > transport_len {
                return PacketDisposition::Rejected("malformed-tcp-segment");
            }
        }
        6 => {
            return PacketDisposition::Rejected("malformed-tcp-segment");
        }
        17 if transport_len >= 8 => {
            let udp_len = usize::from(u16::from_be_bytes([
                packet[transport_offset + 4],
                packet[transport_offset + 5],
            ]));
            if udp_len < 8 || udp_len != transport_len {
                return PacketDisposition::Rejected("malformed-udp-datagram");
            }
            return PacketDisposition::Rejected("ipv4-udp-transport");
        }
        17 => {
            return PacketDisposition::Rejected("malformed-udp-datagram");
        }
        _ => {
            return PacketDisposition::Rejected(
                "unsupported-ipv4-transport-protocol",
            );
        }
    }
    let source_ip = IpAddr::from([
        packet[network_offset + 12],
        packet[network_offset + 13],
        packet[network_offset + 14],
        packet[network_offset + 15],
    ]);
    let destination_ip = IpAddr::from([
        packet[network_offset + 16],
        packet[network_offset + 17],
        packet[network_offset + 18],
        packet[network_offset + 19],
    ]);
    let source_port = u16::from_be_bytes([
        packet[transport_offset],
        packet[transport_offset + 1],
    ]);
    let destination_port = u16::from_be_bytes([
        packet[transport_offset + 2],
        packet[transport_offset + 3],
    ]);
    let peer = if source_ip == client_ip {
        (destination_ip, destination_port)
    } else if destination_ip == client_ip {
        (source_ip, source_port)
    } else {
        return PacketDisposition::Rejected("client-ip-mismatch");
    };
    if !allowed.iter().any(|endpoint| {
        endpoint.socket.ip() == peer.0 && endpoint.socket.port() == peer.1
    }) {
        return PacketDisposition::Rejected("unregistered-tcp-endpoint");
    }
    PacketDisposition::Allowed {
        peer_ip: peer.0,
        peer_port: peer.1,
    }
}

fn record_in_window_packet(
    disposition: PacketDisposition,
    realtime_ns: u64,
    state: &mut FlowGuardState,
) {
    state.in_window_packets = state.in_window_packets.saturating_add(1);
    let (peer_ip, peer_port) = match disposition {
        PacketDisposition::Allowed { peer_ip, peer_port } => {
            (peer_ip, peer_port)
        }
        PacketDisposition::Rejected(reason) => {
            state
                .rejected_by_reason
                .entry(reason)
                .and_modify(|count| *count = count.saturating_add(1))
                .or_insert(1);
            return;
        }
    };
    state.allowed_ipv4_tcp_transport_packets =
        state.allowed_ipv4_tcp_transport_packets.saturating_add(1);
    state
        .observed
        .entry((TCP, peer_ip, peer_port))
        .and_modify(|(_, last, count)| {
            *last = realtime_ns;
            *count = count.saturating_add(1);
        })
        .or_insert((realtime_ns, realtime_ns, 1));
}

fn classify_captured_window(
    packets: Vec<CapturedPacket>,
    window: Option<CaptureWindow>,
    state: &mut FlowGuardState,
) {
    let valid_window = window.filter(|window| clock_alignment_valid(*window));
    for packet in packets {
        state.processed_packets = state.processed_packets.saturating_add(1);
        let timestamp = match packet.timestamp {
            Ok(timestamp) => timestamp,
            Err(failure) => {
                state.timestamp_error_packets =
                    state.timestamp_error_packets.saturating_add(1);
                let counter = match failure {
                    TimestampFailure::Missing => {
                        &mut state.timestamp_missing_packets
                    }
                    TimestampFailure::Duplicate => {
                        &mut state.timestamp_duplicate_packets
                    }
                    TimestampFailure::Malformed => {
                        &mut state.timestamp_malformed_packets
                    }
                    TimestampFailure::ControlTruncated => {
                        &mut state.control_truncated_packets
                    }
                };
                *counter = counter.saturating_add(1);
                continue;
            }
        };
        let Some(window) = valid_window else {
            state.ambiguous_window_packets =
                state.ambiguous_window_packets.saturating_add(1);
            continue;
        };
        if timestamp < window.start.realtime_before_ns {
            state.pre_window_packets =
                state.pre_window_packets.saturating_add(1);
        } else if timestamp <= window.start.realtime_after_ns {
            state.ambiguous_window_packets =
                state.ambiguous_window_packets.saturating_add(1);
        } else if timestamp < window.end.realtime_before_ns {
            record_in_window_packet(packet.disposition, timestamp, state);
        } else if timestamp <= window.end.realtime_after_ns {
            state.ambiguous_window_packets =
                state.ambiguous_window_packets.saturating_add(1);
        } else {
            state.post_window_packets =
                state.post_window_packets.saturating_add(1);
        }
    }
}

fn parse_timestamp(
    message: &::libc::msghdr,
) -> ::std::result::Result<u64, TimestampFailure> {
    if message.msg_flags & consts::MSG_CTRUNC != 0 {
        return Err(TimestampFailure::ControlTruncated);
    }
    let control_start = message.msg_control as usize;
    let control_end = control_start
        .checked_add(message.msg_controllen)
        .ok_or(TimestampFailure::Malformed)?;
    let mut cursor = unsafe { ::libc::CMSG_FIRSTHDR(message) };
    let mut timestamp = None;
    while !cursor.is_null() {
        let header_start = cursor as usize;
        if header_start < control_start
            || header_start
                .checked_add(size_of::<::libc::cmsghdr>())
                .is_none_or(|end| end > control_end)
        {
            return Err(TimestampFailure::Malformed);
        }
        let header = unsafe { &*cursor };
        let header_len = header.cmsg_len;
        let minimum_len = unsafe { ::libc::CMSG_LEN(0) } as usize;
        if header_len < minimum_len
            || header_start
                .checked_add(header_len)
                .is_none_or(|end| end > control_end)
        {
            return Err(TimestampFailure::Malformed);
        }
        if header.cmsg_level == consts::SOL_SOCKET
            && header.cmsg_type == consts::SO_TIMESTAMPNS_NEW
        {
            let expected_len = unsafe {
                ::libc::CMSG_LEN(
                    u32::try_from(size_of::<::libc::timespec>()).unwrap_or(0),
                )
            } as usize;
            if header_len != expected_len {
                return Err(TimestampFailure::Malformed);
            }
            if timestamp.is_some() {
                return Err(TimestampFailure::Duplicate);
            }
            let value = unsafe {
                ::std::ptr::read_unaligned(
                    ::libc::CMSG_DATA(cursor).cast::<::libc::timespec>(),
                )
            };
            timestamp =
                Some(timespec_ns(value).ok_or(TimestampFailure::Malformed)?);
        }
        let aligned = header_len
            .checked_add(size_of::<usize>() - 1)
            .map(|value| value & !(size_of::<usize>() - 1))
            .ok_or(TimestampFailure::Malformed)?;
        let next = header_start
            .checked_add(aligned)
            .ok_or(TimestampFailure::Malformed)?;
        if next
            .checked_add(size_of::<::libc::cmsghdr>())
            .is_none_or(|end| end > control_end)
        {
            break;
        }
        cursor = next as *mut ::libc::cmsghdr;
    }
    timestamp.ok_or(TimestampFailure::Missing)
}

fn receive_captured_packet(
    fd: ::libc::c_int,
    packet: &mut [u8],
    client_ip: IpAddr,
    allowed: &[AllowedEndpoint],
    flags: ::libc::c_int,
) -> io::Result<Option<CapturedPacket>> {
    let mut iovec = ::libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: packet.len(),
    };
    let mut control: [::libc::cmsghdr; 4] = unsafe { mem::zeroed() };
    let mut message: ::libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &raw mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[::libc::cmsghdr; 4]>();
    let received = unsafe { ::libc::recvmsg(fd, &raw mut message, flags) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0 {
        return Ok(None);
    }
    if message.msg_flags & consts::MSG_TRUNC != 0 {
        return Err(io::Error::other("truncated AF_PACKET frame"));
    }
    let received = usize::try_from(received)
        .map_err(|_| io::Error::other("negative AF_PACKET receive length"))?;
    Ok(Some(CapturedPacket {
        timestamp: parse_timestamp(&message),
        disposition: classify_packet(&packet[..received], client_ip, allowed),
    }))
}

fn start_flow_guard(
    ifindex: u32,
    client_ip: IpAddr,
    allowed: &[AllowedEndpoint],
    state: Arc<Mutex<FlowGuardState>>,
) -> Result<FlowGuardMonitor> {
    let allowed = allowed.to_vec();
    // A zero protocol leaves the socket inactive until all options are set and
    // the explicit ETH_P_ALL bind establishes the capture start.
    let fd = unsafe {
        ::libc::socket(
            consts::AF_PACKET,
            consts::SOCK_RAW | consts::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(::std::io::Error::last_os_error())
            .context("open AF_PACKET flow capture");
    }
    let timeout = ::libc::timeval {
        tv_sec: 0,
        tv_usec: 10_000,
    };
    let timeout_status = unsafe {
        ::libc::setsockopt(
            fd,
            consts::SOL_SOCKET,
            consts::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            ::libc::socklen_t::try_from(size_of::<::libc::timeval>())?,
        )
    };
    let receive_buffer: ::libc::c_int = 1024 * 1024 * 1024;
    let buffer_status = unsafe {
        ::libc::setsockopt(
            fd,
            consts::SOL_SOCKET,
            consts::SO_RCVBUF,
            (&raw const receive_buffer).cast(),
            ::libc::socklen_t::try_from(size_of::<::libc::c_int>())?,
        )
    };
    let timestamp_enabled: ::libc::c_int = 1;
    let timestamp_status = unsafe {
        ::libc::setsockopt(
            fd,
            consts::SOL_SOCKET,
            consts::SO_TIMESTAMPNS_NEW,
            (&raw const timestamp_enabled).cast(),
            ::libc::socklen_t::try_from(size_of::<::libc::c_int>())?,
        )
    };
    let address = ::libc::sockaddr_ll {
        sll_family: consts::AF_PACKET as u16,
        sll_protocol: (consts::ETH_P_ALL as u16).to_be(),
        sll_ifindex: i32::try_from(ifindex)?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let bind_status = unsafe {
        ::libc::bind(
            fd,
            (&raw const address).cast::<::libc::sockaddr>(),
            ::libc::socklen_t::try_from(size_of::<::libc::sockaddr_ll>())?,
        )
    };
    if timeout_status != 0
        || buffer_status != 0
        || timestamp_status != 0
        || bind_status != 0
    {
        let error = ::std::io::Error::last_os_error();
        unsafe { ::libc::close(fd) };
        return Err(error).context("configure AF_PACKET flow capture");
    }
    let control_fd = unsafe { ::libc::fcntl(fd, consts::F_DUPFD_CLOEXEC, 0) };
    if control_fd < 0 {
        let error = ::std::io::Error::last_os_error();
        unsafe { ::libc::close(fd) };
        return Err(error).context("duplicate AF_PACKET flow control handle");
    }
    let stop = Arc::new(AtomicBool::new(false));
    let window = Arc::new(Mutex::new(None));
    let thread_stop = Arc::clone(&stop);
    let thread_window = Arc::clone(&window);
    let join = thread::spawn(move || {
        // The capture thread is the sole writer until join.  Retain compact
        // timestamp/classification events until both clock brackets are fixed,
        // then publish one final state through one lock at the end.
        // Real-time capture priority guards the accounting invariant against
        // scheduler starvation while the measured workload saturates every
        // processor; capture correctness takes priority over the workload.
        // Best-effort: the sched call takes effect under cap_sys_nice alone.
        let realtime = ::libc::sched_param { sched_priority: 1 };
        unsafe {
            ::libc::pthread_setschedparam(
                ::libc::pthread_self(),
                consts::SCHED_FIFO,
                &raw const realtime,
            );
        }
        let mut local_state = FlowGuardState::default();
        let mut captured = Vec::with_capacity(2_000_000);
        let mut packet = vec![0_u8; 65_536];
        while !thread_stop.load(Ordering::Acquire) {
            match receive_captured_packet(
                fd,
                &mut packet,
                client_ip,
                &allowed,
                0,
            ) {
                Ok(Some(observation)) => captured.push(observation),
                Ok(None) => {}
                Err(error) => {
                    let retryable = error.raw_os_error().is_some_and(|code| {
                        code == consts::EAGAIN
                            || code == consts::EWOULDBLOCK
                            || code == consts::EINTR
                    });
                    if !retryable {
                        local_state.capture_drops =
                            local_state.capture_drops.saturating_add(1);
                        break;
                    }
                }
            }
        }
        // PACKET_STATISTICS resets on every read.  Accumulate snapshots and
        // reconcile every kernel-counted frame with one recvmsg observation.
        // The rebind barrier completed before stop became visible, so the two
        // final zero snapshots follow every old ETH_P_ALL packet callback.
        let drain_deadline = Instant::now() + Duration::from_secs(15);
        let mut consecutive_zero_snapshots = 0_u8;
        while consecutive_zero_snapshots < 2 {
            let mut statistics: ::libc::tpacket_stats =
                unsafe { mem::zeroed() };
            let mut statistics_length =
                ::libc::socklen_t::try_from(size_of::<::libc::tpacket_stats>())
                    .unwrap_or(0);
            let statistics_status = unsafe {
                ::libc::getsockopt(
                    fd,
                    consts::SOL_PACKET,
                    consts::PACKET_STATISTICS,
                    (&raw mut statistics).cast(),
                    &raw mut statistics_length,
                )
            };
            local_state.packet_statistics_snapshots =
                local_state.packet_statistics_snapshots.saturating_add(1);
            if statistics_status != 0
                || usize::try_from(statistics_length).ok()
                    != Some(size_of::<::libc::tpacket_stats>())
            {
                local_state.capture_drops =
                    local_state.capture_drops.saturating_add(1);
                break;
            }
            local_state.captured_packets = local_state
                .captured_packets
                .saturating_add(u64::from(statistics.tp_packets));
            local_state.capture_drops = local_state
                .capture_drops
                .saturating_add(u64::from(statistics.tp_drops));

            while u64::try_from(captured.len()).unwrap_or(u64::MAX)
                < local_state.captured_packets
            {
                match receive_captured_packet(
                    fd,
                    &mut packet,
                    client_ip,
                    &allowed,
                    consts::MSG_DONTWAIT,
                ) {
                    Ok(Some(observation)) => captured.push(observation),
                    Ok(None) => {
                        local_state.capture_drops =
                            local_state.capture_drops.saturating_add(1);
                        break;
                    }
                    Err(error)
                        if error.raw_os_error().is_some_and(|code| {
                            code == consts::EAGAIN
                                || code == consts::EWOULDBLOCK
                                || code == consts::EINTR
                        }) && Instant::now() < drain_deadline =>
                    {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(_) => {
                        local_state.capture_drops =
                            local_state.capture_drops.saturating_add(1);
                        break;
                    }
                }
            }
            if u64::try_from(captured.len()).unwrap_or(u64::MAX)
                != local_state.captured_packets
            {
                local_state.capture_drops =
                    local_state.capture_drops.saturating_add(1);
                break;
            }
            if statistics.tp_packets == 0 && statistics.tp_drops == 0 {
                consecutive_zero_snapshots =
                    consecutive_zero_snapshots.saturating_add(1);
            } else {
                consecutive_zero_snapshots = 0;
            }
            if Instant::now() >= drain_deadline {
                local_state.capture_drops =
                    local_state.capture_drops.saturating_add(1);
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        let capture_window = thread_window.lock().ok().and_then(|value| *value);
        classify_captured_window(captured, capture_window, &mut local_state);
        unsafe { ::libc::close(fd) };
        if let Ok(mut published) = state.lock() {
            *published = local_state;
        }
    });
    Ok(FlowGuardMonitor {
        join: Some(join),
        control_fd,
        ifindex,
        stop,
        window,
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_flow_guard(
    record_id: String,
    phase: String,
    interface: String,
    ifindex: u32,
    allowed: &[AllowedEndpoint],
    start_clock_bracket: ClockBracket,
    end_clock_bracket: ClockBracket,
    state: Arc<Mutex<FlowGuardState>>,
) -> Result<FlowGuard> {
    let window = CaptureWindow {
        start: start_clock_bracket,
        end: end_clock_bracket,
    };
    let valid_clock_alignment = clock_alignment_valid(window);
    let state = Arc::try_unwrap(state)
        .map_err(|_| anyhow!("flow-guard state still shared"))?
        .into_inner()
        .map_err(|_| anyhow!("flow-guard lock poisoned"))?;
    let observed_flows: Vec<_> = state
        .observed
        .into_iter()
        .map(
            |(
                (transport, peer_ip, peer_port),
                (first_ns, last_ns, packet_count),
            )| {
                ObservedFlow {
                    transport: transport.to_owned(),
                    peer_ip: peer_ip.to_string(),
                    peer_port,
                    packet_count,
                    first_realtime_ns: first_ns,
                    last_realtime_ns: last_ns,
                }
            },
        )
        .collect();
    let observed_endpoint_set: BTreeSet<_> = observed_flows
        .iter()
        .filter_map(|flow| {
            flow.peer_ip
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, flow.peer_port))
        })
        .collect();
    let rejected_packets = state
        .rejected_by_reason
        .values()
        .copied()
        .try_fold(0_u64, u64::checked_add)
        .context("rejected packet count overflow")?;
    let classified_packets = state
        .allowed_ipv4_tcp_transport_packets
        .checked_add(rejected_packets)
        .context("classified packet count overflow")?;
    let observed_allowed_packets = observed_flows
        .iter()
        .map(|flow| flow.packet_count)
        .try_fold(0_u64, u64::checked_add)
        .context("observed flow packet count overflow")?;
    let window_accounted_packets = state
        .in_window_packets
        .checked_add(state.pre_window_packets)
        .and_then(|total| total.checked_add(state.post_window_packets))
        .and_then(|total| total.checked_add(state.ambiguous_window_packets))
        .and_then(|total| total.checked_add(state.timestamp_error_packets))
        .context("capture-window packet count overflow")?;
    let timestamp_error_breakdown = state
        .timestamp_missing_packets
        .checked_add(state.timestamp_duplicate_packets)
        .and_then(|total| total.checked_add(state.timestamp_malformed_packets))
        .and_then(|total| total.checked_add(state.control_truncated_packets))
        .context("timestamp error packet count overflow")?;
    let exact_packet_accounting = classified_packets == state.in_window_packets
        && state.processed_packets == state.captured_packets
        && window_accounted_packets == state.processed_packets
        && timestamp_error_breakdown == state.timestamp_error_packets;
    let exact_allowed_flows = observed_allowed_packets
        == state.allowed_ipv4_tcp_transport_packets
        && !observed_flows.is_empty()
        && observed_flows.iter().all(|flow| {
            flow.transport == TCP
                && allowed.iter().any(|endpoint| {
                    flow.peer_ip == endpoint.socket.ip().to_string()
                        && flow.peer_port == endpoint.socket.port()
                })
                && flow.first_realtime_ns <= flow.last_realtime_ns
                && flow.first_realtime_ns
                    > start_clock_bracket.realtime_after_ns
                && flow.last_realtime_ns < end_clock_bracket.realtime_before_ns
        })
        && allowed
            .iter()
            .all(|endpoint| observed_endpoint_set.contains(&endpoint.socket));
    let no_unrelated_flow = state.capture_drops == 0
        && exact_packet_accounting
        && state.packet_statistics_snapshots >= 3
        && valid_clock_alignment
        && state.ambiguous_window_packets == 0
        && state.timestamp_error_packets == 0
        && rejected_packets == 0
        && exact_allowed_flows;
    let packet_classification = PacketClassification {
        allowed_ipv4_tcp_transport_packets: state
            .allowed_ipv4_tcp_transport_packets,
        non_application_control_packets: 0,
        rejected_packets,
        non_application_control_by_type: Vec::new(),
        rejected_by_reason: state
            .rejected_by_reason
            .into_iter()
            .map(|(kind, count)| PacketCountBreakdown {
                kind: kind.to_owned(),
                count,
            })
            .collect(),
    };
    Ok(FlowGuard {
        schema_version: FLOW_GUARD_SCHEMA.to_owned(),
        record_id,
        phase,
        interface,
        ifindex,
        start_monotonic_ns: start_clock_bracket.boundary_monotonic_ns,
        end_monotonic_ns: end_clock_bracket.boundary_monotonic_ns,
        timestamp_clock: "CLOCK_REALTIME".to_owned(),
        start_clock_bracket,
        end_clock_bracket,
        allowed_peers: allowed
            .iter()
            .map(|endpoint| AllowedPeer {
                role: endpoint.role.to_owned(),
                peer_ip: endpoint.socket.ip().to_string(),
                peer_port: endpoint.socket.port(),
            })
            .collect(),
        observed_flows,
        capture_source: CAPTURE_SOURCE.to_owned(),
        capture_complete: state.capture_drops == 0
            && exact_packet_accounting
            && state.packet_statistics_snapshots >= 3
            && valid_clock_alignment
            && state.ambiguous_window_packets == 0
            && state.timestamp_error_packets == 0,
        capture_drops: state.capture_drops,
        captured_packets: state.captured_packets,
        processed_packets: state.processed_packets,
        packet_statistics_snapshots: state.packet_statistics_snapshots,
        in_window_packets: state.in_window_packets,
        pre_window_packets: state.pre_window_packets,
        post_window_packets: state.post_window_packets,
        ambiguous_window_packets: state.ambiguous_window_packets,
        timestamp_error_packets: state.timestamp_error_packets,
        timestamp_missing_packets: state.timestamp_missing_packets,
        timestamp_duplicate_packets: state.timestamp_duplicate_packets,
        timestamp_malformed_packets: state.timestamp_malformed_packets,
        control_truncated_packets: state.control_truncated_packets,
        clock_alignment_valid: valid_clock_alignment,
        packet_classification,
        no_unrelated_flow,
        complete: false,
        admitted: false,
        admission_failures: Vec::new(),
    })
}

fn admit_oracle_flow_guard(
    mut flow_guard: FlowGuard,
    allowed: &[AllowedEndpoint],
) -> Result<FlowGuard> {
    let expected_allowed: BTreeSet<_> = allowed
        .iter()
        .map(|endpoint| {
            (
                endpoint.role,
                endpoint.socket.ip().to_string(),
                endpoint.socket.port(),
            )
        })
        .collect();
    let published_allowed: BTreeSet<_> = flow_guard
        .allowed_peers
        .iter()
        .map(|peer| (peer.role.as_str(), peer.peer_ip.clone(), peer.peer_port))
        .collect();
    let observed_endpoints: BTreeSet<_> = flow_guard
        .observed_flows
        .iter()
        .map(|flow| (flow.peer_ip.clone(), flow.peer_port))
        .collect();
    let expected_endpoints: BTreeSet<_> = allowed
        .iter()
        .map(|endpoint| {
            (endpoint.socket.ip().to_string(), endpoint.socket.port())
        })
        .collect();
    let observed_packets = flow_guard
        .observed_flows
        .iter()
        .map(|flow| flow.packet_count)
        .try_fold(0_u64, u64::checked_add)
        .context("oracle observed-flow packet count overflow")?;
    let classified_packets = flow_guard
        .packet_classification
        .allowed_ipv4_tcp_transport_packets
        .checked_add(
            flow_guard
                .packet_classification
                .non_application_control_packets,
        )
        .and_then(|total| {
            total.checked_add(flow_guard.packet_classification.rejected_packets)
        })
        .context("oracle classified packet count overflow")?;

    let exact_allowed_flows = !flow_guard.observed_flows.is_empty()
        && observed_endpoints == expected_endpoints
        && observed_packets
            == flow_guard
                .packet_classification
                .allowed_ipv4_tcp_transport_packets
        && flow_guard.observed_flows.iter().all(|flow| {
            flow.transport == TCP
                && flow.packet_count > 0
                && flow.first_realtime_ns
                    > flow_guard.start_clock_bracket.realtime_after_ns
                && flow.first_realtime_ns <= flow.last_realtime_ns
                && flow.last_realtime_ns
                    < flow_guard.end_clock_bracket.realtime_before_ns
        });
    let total_window_accounting = flow_guard
        .in_window_packets
        .checked_add(flow_guard.pre_window_packets)
        .and_then(|total| total.checked_add(flow_guard.post_window_packets))
        .and_then(|total| {
            total.checked_add(flow_guard.ambiguous_window_packets)
        })
        .and_then(|total| total.checked_add(flow_guard.timestamp_error_packets))
        .context("oracle capture-window packet count overflow")?;
    let timestamp_error_breakdown = flow_guard
        .timestamp_missing_packets
        .checked_add(flow_guard.timestamp_duplicate_packets)
        .and_then(|total| {
            total.checked_add(flow_guard.timestamp_malformed_packets)
        })
        .and_then(|total| {
            total.checked_add(flow_guard.control_truncated_packets)
        })
        .context("oracle timestamp error packet count overflow")?;
    let exact_packet_accounting = classified_packets
        == flow_guard.in_window_packets
        && flow_guard.processed_packets == flow_guard.captured_packets;
    let exact_packet_accounting = exact_packet_accounting
        && total_window_accounting == flow_guard.processed_packets
        && timestamp_error_breakdown == flow_guard.timestamp_error_packets;
    let empty_control_allowlist = flow_guard
        .packet_classification
        .non_application_control_packets
        == 0
        && flow_guard
            .packet_classification
            .non_application_control_by_type
            .is_empty();
    let no_rejections = flow_guard.packet_classification.rejected_packets == 0
        && flow_guard
            .packet_classification
            .rejected_by_reason
            .is_empty();
    let valid_identity = flow_guard.schema_version == FLOW_GUARD_SCHEMA
        && flow_guard.phase == Phase::Oracle.name()
        && !flow_guard.record_id.trim().is_empty()
        && flow_guard.interface == COUNTER_INTERFACE
        && flow_guard.ifindex > 0
        && flow_guard.capture_source == CAPTURE_SOURCE
        && flow_guard.timestamp_clock == "CLOCK_REALTIME"
        && flow_guard.start_monotonic_ns < flow_guard.end_monotonic_ns
        && flow_guard.start_monotonic_ns
            == flow_guard.start_clock_bracket.boundary_monotonic_ns
        && flow_guard.end_monotonic_ns
            == flow_guard.end_clock_bracket.boundary_monotonic_ns
        && flow_guard.clock_alignment_valid
        && published_allowed == expected_allowed
        && flow_guard.allowed_peers.len() == expected_allowed.len();

    let mut failures = Vec::new();
    if !valid_identity {
        failures.push("identity-or-policy");
    }
    if flow_guard.capture_drops != 0
        || !flow_guard.capture_complete
        || !exact_packet_accounting
        || flow_guard.packet_statistics_snapshots < 3
        || flow_guard.ambiguous_window_packets != 0
        || flow_guard.timestamp_error_packets != 0
    {
        failures.push("capture-or-accounting");
    }
    if !empty_control_allowlist {
        failures.push("non-application-control");
    }
    if !no_rejections {
        failures.push("rejected-packet");
    }
    if !exact_allowed_flows || !flow_guard.no_unrelated_flow {
        failures.push("required-flow-set");
    }
    if flow_guard.complete
        || flow_guard.admitted
        || !flow_guard.admission_failures.is_empty()
    {
        failures.push("premature-admission");
    }
    if !failures.is_empty() {
        bail!(
            "prefreeze oracle flow guard rejected: {}; drops={}; captured={}; processed={}; classified={}; pre={}; post={}; ambiguous={}; timestamp_errors={}; rejected_by_reason={:?}; observed_endpoints={:?}",
            failures.join(","),
            flow_guard.capture_drops,
            flow_guard.captured_packets,
            flow_guard.processed_packets,
            classified_packets,
            flow_guard.pre_window_packets,
            flow_guard.post_window_packets,
            flow_guard.ambiguous_window_packets,
            flow_guard.timestamp_error_packets,
            flow_guard.packet_classification.rejected_by_reason,
            observed_endpoints,
        );
    }

    flow_guard.complete = true;
    flow_guard.admitted = true;
    Ok(flow_guard)
}

/// Answers the table name of the planned file `file`: its path below the
/// storage URI prefix, plain components alone.
fn table_name<'a>(args: &Args, file: &'a str) -> Result<&'a str> {
    let relative =
        file.strip_prefix(&args.storage_uri_prefix)
            .with_context(|| {
                format!(
                    "planned file {file:?} begins with the storage URI prefix"
                )
            })?;
    let relative = relative.strip_prefix('/').unwrap_or(relative);
    if relative.is_empty()
        || Path::new(relative)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("planned file maps to a plain table name");
    }
    Ok(relative)
}

/// Answers the Result Return request body of `files`: the table root
/// `--storage-path-prefix` names and the table name of each file.
fn result_return_body(args: &Args, files: &[String]) -> Result<Vec<u8>> {
    let root = args
        .storage_path_prefix
        .to_str()
        .context("storage path prefix takes valid UTF-8")?;
    let files = files
        .iter()
        .map(|file| table_name(args, file))
        .collect::<Result<Vec<_>>>()?;
    ::serde_json::to_vec(&ResultReturnRequest {
        record_id: &args.record_id,
        root,
        files,
    })
    .context("serialize Result Return request")
}

async fn vet_plan(
    table: &Table,
    args: &Args,
    config: &DossierConfig,
) -> Result<VettedPlan> {
    let metadata = table.metadata();
    let snapshot_id = metadata
        .current_snapshot_id()
        .context("Iceberg table has no current snapshot")?
        .to_string();
    if snapshot_id != config.plan.scan.snapshot_id
        || metadata.current_schema_id() != config.plan.scan.schema_id
        || metadata.default_partition_spec_id()
            != config.plan.scan.partition_spec_id
    {
        bail!("Iceberg snapshot, schema, or partition specification changed");
    }
    let (tasks, files) = q6_tasks(table).await?;
    let expected = expected_files(
        args.expected_plan
            .as_deref()
            .context("--expected-plan is required outside oracle mode")?,
    )?;
    if files != expected || files != config.plan.scan.planned_files {
        bail!("Iceberg Q6 planned-file order matches the expected plan");
    }

    let request_body = result_return_body(args, &files)?;

    let mut frozen = config.plan.clone();
    frozen.confirmed = true;
    Ok(VettedPlan {
        files,
        request_body,
        tasks,
        frozen,
    })
}

fn projected_arrow_schema(tasks: &[FileScanTask]) -> Result<ArrowSchemaRef> {
    let first = tasks.first().context("Iceberg plan has no tasks")?;
    if tasks
        .iter()
        .any(|task| task.project_field_ids != first.project_field_ids)
    {
        bail!("Iceberg tasks disagree on projected fields");
    }
    let fields =
        first
            .project_field_ids
            .iter()
            .map(|field_id| {
                first.schema().field_by_id(*field_id).cloned().with_context(
                    || format!("projected Iceberg field {field_id} is absent"),
                )
            })
            .collect::<Result<Vec<_>>>()?;
    let schema = Schema::builder().with_fields(fields).build()?;
    Ok(Arc::new(schema_to_arrow_schema(&schema)?))
}

async fn prepare_action(
    table: &Table,
    args: &Args,
    vetted: &VettedPlan,
) -> Result<(PreparedAction, Option<u64>, Option<u64>)> {
    match args.path {
        ExecutionPath::ComputePullsData => {
            let schema = projected_arrow_schema(&vetted.tasks)?;
            let partition = FrozenIcebergPartition {
                schema: Arc::clone(&schema),
                file_io: table.file_io().clone(),
                tasks: vetted.tasks.clone(),
                concurrency: args.partitions,
            };
            let provider =
                StreamingTable::try_new(schema, vec![Arc::new(partition)])?;
            let config =
                SessionConfig::new().with_target_partitions(args.partitions);
            let context = SessionContext::new_with_config(config);
            context.register_table("lineitem", Arc::new(provider))?;
            let dataframe = context.sql(Q6).await?;
            let task_context = context.task_ctx();
            let plan = dataframe.create_physical_plan().await?;
            Ok((
                PreparedAction::DataFusion { plan, task_context },
                None,
                None,
            ))
        }
        ExecutionPath::SyncQuery => {
            let sync_dir = args
                .sync_dir
                .as_ref()
                .context("--sync-dir is required for D-sync-query")?;
            ::std::fs::create_dir_all(sync_dir)?;
            let file_io = table.file_io().clone();
            let written: Vec<u64> =
                stream::iter(vetted.files.iter().cloned().map(|uri| {
                    let file_io = file_io.clone();
                    let sync_dir = sync_dir.clone();
                    async move {
                        let name = uri
                            .rsplit('/')
                            .next()
                            .context("planned file has no basename")?
                            .to_owned();
                        let bytes = file_io.new_input(&uri)?.read().await?;
                        let len = bytes.len() as u64;
                        ::std::fs::write(sync_dir.join(name), &bytes)?;
                        Ok::<u64, ::anyhow::Error>(len)
                    }
                }))
                .buffer_unordered(args.partitions.max(1))
                .try_collect()
                .await?;
            let sync_bytes: u64 = written.iter().sum();
            let sync_completed = monotonic_ns()?;
            let config =
                SessionConfig::new().with_target_partitions(args.partitions);
            let context = SessionContext::new_with_config(config);
            context
                .register_parquet(
                    "lineitem",
                    sync_dir
                        .to_str()
                        .context("sync directory path takes valid text")?,
                    ::datafusion::execution::options::ParquetReadOptions::default(
                    ),
                )
                .await?;
            let dataframe = context.sql(Q6).await?;
            let task_context = context.task_ctx();
            let plan = dataframe.create_physical_plan().await?;
            Ok((
                PreparedAction::DataFusion { plan, task_context },
                Some(sync_completed),
                Some(sync_bytes),
            ))
        }
        path => {
            let depth =
                path.depth().context("offload path has no read depth")?;
            let url = format!(
                "{}/q6?depth={depth}",
                args.offload_endpoint.trim_end_matches('/')
            );
            let client = ::reqwest::Client::builder().build()?;
            Ok((PreparedAction::Offload { client, url }, None, None))
        }
    }
}

async fn vet_plan_and_prepare(
    table: &Table,
    args: &Args,
    config: &DossierConfig,
) -> Result<(VettedPlan, PreparedAction, Option<u64>, Option<u64>)> {
    let vetted = vet_plan(table, args, config).await?;
    // Binding the vetted tasks into path A's DataFusion physical plan is
    // the last part of vetting. Execution runs on the bound plan alone, apart
    // from Iceberg planning.
    let (action, sync_completed_monotonic_ns, sync_bytes_written) =
        prepare_action(table, args, &vetted).await?;
    Ok((
        vetted,
        action,
        sync_completed_monotonic_ns,
        sync_bytes_written,
    ))
}

fn datafusion_scalar(
    batches: &[::datafusion::arrow::record_batch::RecordBatch],
) -> Result<i64> {
    if batches.len() != 1 {
        bail!("Q6 returns exactly one record batch");
    }
    let batch = &batches[0];
    if batch.num_rows() != 1 || batch.num_columns() != 1 {
        bail!("Q6 returns one scalar");
    }
    let column = batch.column(0);
    match column.data_type() {
        DataType::Decimal128(_, scale) if *scale == CANONICAL_SCALE => {}
        _ => bail!("Q6 result takes DECIMAL with scale 4"),
    }
    let decimal = column
        .as_any()
        .downcast_ref::<Decimal128Array>()
        .context("Q6 result takes Decimal128")?;
    if decimal.is_null(0) {
        bail!("Q6 result is null");
    }
    i64::try_from(decimal.value(0)).context("Q6 result exceeds signed i64")
}

/// The scalar of one Result Return answer to `record_id`: a successful JSON
/// answer whose record header and response body name that record.
fn result_return_scalar(
    status: ::reqwest::StatusCode,
    content_type: Option<&str>,
    record_id_header: Option<&str>,
    body: &[u8],
    record_id: &str,
) -> Result<i64> {
    if !status.is_success()
        || !content_type
            .is_some_and(|value| value.starts_with("application/json"))
        || record_id_header != Some(record_id)
    {
        bail!("Result Return status or identity headers are invalid");
    }
    let response: ResultReturnResponse = ::serde_json::from_slice(body)
        .context("parse Result Return response")?;
    if response.schema_version != "lakehouse.result-return.v1"
        || response.record_id != record_id
    {
        bail!("Result Return response changed the registered operation");
    }
    response
        .canonical_scaled_integer
        .parse::<i64>()
        .context("Result Return scalar takes a signed scale-4 integer")
}

fn scalar_at_arrival(
    result: &RawActionResult,
    args: &Args,
    config: &DossierConfig,
) -> Result<i64> {
    let scalar = match result {
        RawActionResult::DataFusion(batches) => datafusion_scalar(batches)?,
        RawActionResult::Offload {
            status,
            content_type,
            record_id_header,
            body,
            ..
        } => result_return_scalar(
            *status,
            content_type.as_deref(),
            record_id_header.as_deref(),
            body,
            &args.record_id,
        )?,
    };
    if scalar.to_string() != config.expected_canonical_scaled_integer {
        bail!("scalar at measured arrival differs from frozen oracle");
    }
    Ok(scalar)
}

async fn run_action(
    action: PreparedAction,
    request_body: Vec<u8>,
    record_id: &str,
    phase: &str,
    trace_root: &str,
) -> Result<CompletedAction> {
    let result = match &action {
        PreparedAction::DataFusion { plan, task_context } => {
            RawActionResult::DataFusion(
                collect(Arc::clone(plan), Arc::clone(task_context)).await?,
            )
        }
        PreparedAction::Offload { client, url } => {
            let response = client
                .post(url)
                .header("content-type", "application/json")
                .header("x-lakehouse-record-id", record_id)
                .header("x-lakehouse-phase", phase)
                .header("x-lakehouse-trace-root", trace_root)
                .body(request_body)
                .send()
                .await
                .context("Result Return request failed")?;
            let status = response.status();
            let content_type = response
                .headers()
                .get(::reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let record_id_header = response
                .headers()
                .get("x-lakehouse-record-id")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let peer_ip = response
                .remote_addr()
                .context("Result Return response has no remote address")?
                .ip()
                .to_string();
            let body = response
                .bytes()
                .await
                .context("read complete Result Return body")?
                .to_vec();
            RawActionResult::Offload {
                status,
                content_type,
                record_id_header,
                peer_ip,
                body,
            }
        }
    };
    Ok(CompletedAction {
        result,
        _resources: action,
    })
}

fn interpret_action(
    result: RawActionResult,
    args: &Args,
    config: &DossierConfig,
    server_observed_peer_ip: String,
    trace: Option<TraceArtifact>,
) -> Result<ActionObservation> {
    let expected_scalar = config
        .expected_canonical_scaled_integer
        .parse::<i64>()
        .context("expected scalar takes a signed scale-4 integer")?;
    let storage_ip: IpAddr = config
        .network
        .storage_pod_ip
        .parse()
        .context("storage PodIP takes a literal IP")?;
    let observation = match result {
        RawActionResult::DataFusion(batches) => {
            if trace.is_some() {
                bail!("path A returned an unexpected Result Return trace");
            }
            ActionObservation {
                scalar: datafusion_scalar(&batches)?,
                client_socket_peer_ip: storage_ip.to_string(),
                server_observed_peer_ip,
                submission_sequence: Vec::new(),
                completion_order: Vec::new(),
            }
        }
        RawActionResult::Offload {
            status,
            content_type,
            record_id_header,
            peer_ip,
            body,
            ..
        } => {
            let scalar = result_return_scalar(
                status,
                content_type.as_deref(),
                record_id_header.as_deref(),
                &body,
                &args.record_id,
            )?;
            let trace =
                trace.context("missing out-of-bound Result Return trace")?;
            if trace.submission_sequence
                != config.plan.scan.expected_storage_input_sequence
            {
                bail!("Result Return trace changed the registered operation");
            }
            let submitted: ::std::collections::BTreeSet<_> = trace
                .submission_sequence
                .iter()
                .map(|entry| entry.ordinal)
                .collect();
            let completed: ::std::collections::BTreeSet<_> =
                trace.completion_order.iter().copied().collect();
            if submitted.len() != trace.submission_sequence.len()
                || completed.len() != trace.completion_order.len()
                || submitted != completed
            {
                bail!("Result Return completion order is a permutation");
            }
            ActionObservation {
                scalar,
                client_socket_peer_ip: peer_ip,
                server_observed_peer_ip,
                submission_sequence: trace.submission_sequence,
                completion_order: trace.completion_order,
            }
        }
    };
    if observation.scalar != expected_scalar
        || observation.client_socket_peer_ip.parse::<IpAddr>().ok()
            != Some(storage_ip)
        || observation.server_observed_peer_ip != config.network.client_pod_ip
    {
        bail!("scalar or direct peer observation changed");
    }
    Ok(observation)
}

fn vet_identity(args: &Args) -> Result<()> {
    if args.record_id.trim().is_empty() {
        bail!("record-id takes a nonempty value");
    }
    if !matches!(args.experiment.as_str(), "core" | "practical") {
        bail!("experiment must be core or practical");
    }
    if args.cycle == 0 || args.position == 0 {
        bail!("cycle and position must be positive");
    }
    if args.partitions == 0 {
        bail!("partitions must be positive");
    }
    if !args.storage_path_prefix.is_absolute() {
        bail!("storage-path-prefix must be absolute");
    }
    Ok(())
}

fn vet_oracle_trace(
    trace: &TraceArtifact,
    planned_files: &[String],
) -> Result<()> {
    if trace.submission_sequence.is_empty() {
        bail!("oracle Result Return trace contains no storage-input range");
    }
    let planned: BTreeSet<_> = planned_files.iter().collect();
    for (index, range) in trace.submission_sequence.iter().enumerate() {
        if range.ordinal != u64::try_from(index)?
            || range.length_bytes == 0
            || !planned.contains(&range.file)
            || range.offset_bytes.checked_add(range.length_bytes).is_none()
        {
            bail!("oracle Result Return trace contains an invalid range");
        }
    }
    let submitted: BTreeSet<_> = trace
        .submission_sequence
        .iter()
        .map(|range| range.ordinal)
        .collect();
    let completed: BTreeSet<_> =
        trace.completion_order.iter().copied().collect();
    if submitted.len() != trace.submission_sequence.len()
        || completed.len() != trace.completion_order.len()
        || completed != submitted
    {
        bail!("oracle Result Return completion order is a permutation");
    }
    Ok(())
}

async fn build_oracle_plan(
    table: &Table,
    args: &Args,
) -> Result<(Plan, Vec<FileScanTask>, Vec<u8>)> {
    let metadata = table.metadata();
    let snapshot_id = metadata
        .current_snapshot_id()
        .context("Iceberg table has no current snapshot")?
        .to_string();
    let schema_id = metadata.current_schema_id();
    let partition_spec_id = metadata.default_partition_spec_id();
    if schema_id < 0 || partition_spec_id < 0 {
        bail!("Iceberg schema or partition specification ID is negative");
    }

    let (tasks, files) = q6_tasks(table).await?;
    let request_body = result_return_body(args, &files)?;
    let plan = Plan {
        snapshot_id,
        schema_id,
        partition_spec_id,
        planned_files: files,
        projected_columns: Q6_SCAN_COLUMNS.map(str::to_owned).into(),
        query_parameters: q6_query_parameters(),
        expected_storage_input_sequence: Vec::new(),
    };
    Ok((plan, tasks, request_body))
}

async fn oracle_datafusion_scalar(
    table: &Table,
    args: &Args,
    tasks: &[FileScanTask],
) -> Result<i64> {
    let schema = projected_arrow_schema(tasks)?;
    let partition = FrozenIcebergPartition {
        schema: Arc::clone(&schema),
        file_io: table.file_io().clone(),
        tasks: tasks.to_vec(),
        concurrency: args.partitions,
    };
    let provider = StreamingTable::try_new(schema, vec![Arc::new(partition)])?;
    let config = SessionConfig::new().with_target_partitions(args.partitions);
    let context = SessionContext::new_with_config(config);
    context.register_table("lineitem", Arc::new(provider))?;
    let dataframe = context.sql(Q6).await?;
    let task_context = context.task_ctx();
    let physical_plan = dataframe.create_physical_plan().await?;
    let batches = collect(physical_plan, task_context).await?;
    datafusion_scalar(&batches)
}

async fn run_oracle_result_return(
    args: &Args,
    request_body: Vec<u8>,
) -> Result<CompletedAction> {
    let url = format!(
        "{}/q6?depth={ORACLE_RESULT_RETURN_DEPTH}",
        args.offload_endpoint.trim_end_matches('/')
    );
    let action = PreparedAction::Offload {
        client: ::reqwest::Client::builder().build()?,
        url,
    };
    run_action(
        action,
        request_body,
        &args.record_id,
        Phase::Oracle.name(),
        &args.trace_root,
    )
    .await
}

fn vet_oracle_result_return(
    args: &Args,
    client_ip: IpAddr,
    storage_ip: IpAddr,
    planned_files: &[String],
    response: RawActionResult,
    server: ServerObservation,
) -> Result<(i64, Vec<RangeEntry>)> {
    let trace = server
        .trace
        .context("oracle Result Return produced no out-of-bound trace")?;
    let RawActionResult::Offload {
        status,
        content_type,
        record_id_header,
        peer_ip,
        body,
        ..
    } = response
    else {
        bail!("oracle Result Return produced a non-offload response");
    };
    if peer_ip.parse::<IpAddr>().ok() != Some(storage_ip)
        || server.peer_ip.parse::<IpAddr>().ok() != Some(client_ip)
    {
        bail!("oracle Result Return direct peer is invalid");
    }
    let scalar = result_return_scalar(
        status,
        content_type.as_deref(),
        record_id_header.as_deref(),
        &body,
        &args.record_id,
    )?;
    vet_oracle_trace(&trace, planned_files)?;
    Ok((scalar, trace.submission_sequence))
}

async fn execute_oracle(args: &Args) -> Result<PrefreezeOracle> {
    let started_monotonic_ns = monotonic_ns()?;
    if args.record_id.trim().is_empty()
        || args.partitions != 16
        || args.interface != COUNTER_INTERFACE
        || !args.storage_path_prefix.is_absolute()
    {
        bail!(
            "oracle identity, execution controls, or storage mapping is invalid"
        );
    }
    let client_node = args
        .pod
        .node_name
        .clone()
        .context("NODE_NAME is required in oracle mode")?;
    let client_pod_name = args
        .pod
        .hostname
        .clone()
        .context("HOSTNAME is required in oracle mode")?;
    let client_pod_uid = args
        .pod
        .pod_uid
        .clone()
        .context("POD_UID is required in oracle mode")?;
    if client_node.trim().is_empty()
        || client_pod_name.trim().is_empty()
        || client_pod_uid.trim().is_empty()
    {
        bail!("oracle client placement identity is empty");
    }
    let client_ip = args
        .oracle_client_ip
        .context("--oracle-client-ip is required in oracle mode")?;
    let s3_socket = endpoint_socket(&args.endpoint)?;
    let result_return_socket = endpoint_socket(&args.offload_endpoint)?;
    let storage_ip = s3_socket.ip();
    if client_ip == storage_ip
        || result_return_socket.ip() != storage_ip
        || args.peer_probe_endpoint.ip() != storage_ip
        || result_return_socket.port() == s3_socket.port()
    {
        bail!("oracle endpoints describe one direct storage PodIP");
    }
    let counter_ifindex = read_ifindex(&args.interface)?;
    let allowed_endpoints = [
        AllowedEndpoint {
            role: "s3",
            socket: s3_socket,
        },
        AllowedEndpoint {
            role: "result-return",
            socket: result_return_socket,
        },
    ];
    wait_for_network_quiescence(&allowed_endpoints)?;
    let server_observation = ServerObservationSession::begin(
        args,
        result_return_socket,
        client_ip,
        Phase::Oracle.name(),
    )?;
    wait_for_network_quiescence(&allowed_endpoints)?;

    let flow_state = Arc::new(Mutex::new(FlowGuardState::default()));
    let flow_monitor = start_flow_guard(
        counter_ifindex,
        client_ip,
        &allowed_endpoints,
        Arc::clone(&flow_state),
    )?;
    let flow_started_clock = clock_bracket()?;

    let workload = async {
        let table = lineitem_table(args).await?;
        let (plan, tasks, request_body) =
            build_oracle_plan(&table, args).await?;
        let datafusion_scalar =
            oracle_datafusion_scalar(&table, args, &tasks).await?;
        drop(table);
        let result_return =
            run_oracle_result_return(args, request_body).await?;
        Ok::<_, ::anyhow::Error>((plan, datafusion_scalar, result_return))
    }
    .await;

    let flow_ended_clock = clock_bracket()?;
    flow_monitor.set_window(flow_started_clock, flow_ended_clock)?;
    flow_monitor.finish()?;
    let server_observation = server_observation.finish();
    let flow_guard = finish_flow_guard(
        args.record_id.clone(),
        Phase::Oracle.name().to_owned(),
        args.interface.clone(),
        counter_ifindex,
        &allowed_endpoints,
        flow_started_clock,
        flow_ended_clock,
        flow_state,
    )?;
    let flow_admission =
        admit_oracle_flow_guard(flow_guard, &allowed_endpoints);
    let (flow_guard, (mut plan, datafusion_scalar, result_return)) = match (
        flow_admission,
        workload,
    ) {
        (Ok(flow_guard), Ok(workload)) => (flow_guard, workload),
        (Err(flow_error), Err(workload_error)) => {
            bail!(
                "prefreeze oracle workload and flow guard both rejected; flow_guard={flow_error:#}; workload={workload_error:#}"
            );
        }
        (Err(flow_error), Ok(_)) => return Err(flow_error),
        (Ok(_), Err(workload_error)) => return Err(workload_error),
    };
    let (result_return_scalar, submission_sequence) = vet_oracle_result_return(
        args,
        client_ip,
        storage_ip,
        &plan.planned_files,
        result_return.result,
        server_observation?,
    )?;
    if datafusion_scalar != result_return_scalar {
        bail!("DataFusion and Result Return oracle scalars differ");
    }
    plan.expected_storage_input_sequence = submission_sequence;
    let completed_monotonic_ns = monotonic_ns()?;
    if completed_monotonic_ns <= started_monotonic_ns {
        bail!("oracle completion time follows its start");
    }
    Ok(PrefreezeOracle {
        schema_version: PREFREEZE_ORACLE_SCHEMA.to_owned(),
        complete: true,
        admitted: true,
        admission_failures: Vec::new(),
        record_id: args.record_id.clone(),
        phase: Phase::Oracle.name().to_owned(),
        started_monotonic_ns,
        completed_monotonic_ns,
        client_node,
        client_pod_name,
        client_pod_uid,
        client_pod_ip: client_ip.to_string(),
        storage_pod_ip: storage_ip.to_string(),
        s3_endpoint: args.endpoint.clone(),
        result_return_endpoint: args.offload_endpoint.clone(),
        counter_interface: args.interface.clone(),
        counter_ifindex,
        datafusion_partitions: args.partitions,
        iceberg_scan_task_granularity: "whole-data-file".to_owned(),
        result_return_depth: ORACLE_RESULT_RETURN_DEPTH,
        result_return_scalar_only: true,
        trace_collected_out_of_bound: true,
        af_packet_capture_ready: true,
        flow_guard: Some(flow_guard),
        whole_data_file_plan_confirmed: true,
        direct_client_peer_confirmed: true,
        direct_server_peer_confirmed: true,
        scalar_equality_confirmed: true,
        expected_canonical_scaled_integer: datafusion_scalar.to_string(),
        plan,
    })
}

async fn execute(args: Args) -> Result<Record> {
    let process_started_monotonic_ns = monotonic_ns()?;
    vet_identity(&args)?;
    let config = load_dossier_config(&args)?;
    let client_ip: IpAddr = config
        .network
        .client_pod_ip
        .parse()
        .context("client PodIP takes a literal IP")?;
    let s3_socket = endpoint_socket(&args.endpoint)?;
    let result_return_socket = endpoint_socket(&args.offload_endpoint)?;
    let (allowed_endpoints, observed_socket) = if !args.path.is_offload() {
        (
            vec![AllowedEndpoint {
                role: "s3",
                socket: s3_socket,
            }],
            s3_socket,
        )
    } else {
        (
            vec![
                AllowedEndpoint {
                    role: "s3-planning",
                    socket: s3_socket,
                },
                AllowedEndpoint {
                    role: "result-return",
                    socket: result_return_socket,
                },
            ],
            result_return_socket,
        )
    };
    let counter_ifindex = read_ifindex(&args.interface)?;
    let phase = args.phase.clone().context("LAKEHOUSE_PHASE is unset")?;
    if !matches!(phase.as_str(), "warmup" | "timed") {
        bail!("LAKEHOUSE_PHASE must be warmup or timed");
    }

    wait_for_network_quiescence(&allowed_endpoints)?;
    let server_observation = ServerObservationSession::begin(
        &args,
        observed_socket,
        client_ip,
        &phase,
    )?;
    wait_for_network_quiescence(&allowed_endpoints)?;

    let flow_state = Arc::new(Mutex::new(FlowGuardState::default()));
    let flow_monitor = start_flow_guard(
        counter_ifindex,
        client_ip,
        &allowed_endpoints,
        Arc::clone(&flow_state),
    )?;
    let samples = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = start_sampler(
        args.interface.clone(),
        Arc::clone(&stop),
        Arc::clone(&samples),
    );

    // The end-to-end boundary begins immediately before creation of the S3
    // FileIO and therefore includes Iceberg metadata access, logical planning,
    // DataFusion physical-plan preparation, and execution.
    let (start, start_clock_bracket) =
        counter_tuple_with_clock(&args.interface, 0)?;
    let planning_started_monotonic_ns = monotonic_ns()?;
    let table = lineitem_table(&args).await?;
    let (plan, action, sync_completed_monotonic_ns, sync_bytes_written) =
        vet_plan_and_prepare(&table, &args, &config).await?;
    drop(table);
    let plan_confirmation_completed_monotonic_ns = monotonic_ns()?;
    let endpoint = match &action {
        PreparedAction::DataFusion { .. } => args.endpoint.clone(),
        PreparedAction::Offload { url, .. } => url.clone(),
    };
    let action_started_monotonic_ns = monotonic_ns()?;
    if !(start.monotonic_ns < planning_started_monotonic_ns
        && planning_started_monotonic_ns
            <= plan_confirmation_completed_monotonic_ns
        && plan_confirmation_completed_monotonic_ns
            < action_started_monotonic_ns)
    {
        bail!("planning and action timestamps run in strict order");
    }

    let completed_action = run_action(
        action,
        plan.request_body,
        &args.record_id,
        &phase,
        &args.trace_root,
    )
    .await;
    let scalar_at_measured_arrival = completed_action
        .as_ref()
        .map_err(|error| anyhow!("{error:#}"))
        .and_then(|completed| {
            scalar_at_arrival(&completed.result, &args, &config)
        });
    let (mut end, end_clock_bracket) =
        counter_tuple_with_clock(&args.interface, 0)?;
    flow_monitor.set_window(start_clock_bracket, end_clock_bracket)?;
    stop.store(true, Ordering::Release);
    let flow_finish = flow_monitor.finish();
    let sampler_finish = sampler
        .join()
        .map_err(|_| anyhow!("sampler thread panicked"))
        .and_then(|result| result.map_err(Into::into));
    flow_finish?;
    sampler_finish?;
    let trace_collection_started_monotonic_ns =
        args.path.is_offload().then(monotonic_ns).transpose()?;
    let server_observation = server_observation.finish()?;
    if action_started_monotonic_ns >= end.monotonic_ns {
        bail!("action start precedes the measured end strictly");
    }
    let scalar_at_measured_arrival = scalar_at_measured_arrival?;
    let raw_result = completed_action?.result;

    let mut samples = Arc::try_unwrap(samples)
        .map_err(|_| anyhow!("sample buffer still shared"))?
        .into_inner()
        .map_err(|_| anyhow!("sample lock poisoned"))?;
    samples.retain(|sample| {
        sample.monotonic_ns > start.monotonic_ns
            && sample.monotonic_ns < end.monotonic_ns
    });
    samples.push(start);
    samples.sort_by_key(|sample| sample.monotonic_ns);
    end.sequence = u64::try_from(samples.len())?;
    samples.push(end);
    for (sequence, sample) in samples.iter_mut().enumerate() {
        sample.sequence = u64::try_from(sequence)?;
    }

    let flow_guard = finish_flow_guard(
        args.record_id.clone(),
        phase,
        args.interface.clone(),
        counter_ifindex,
        &allowed_endpoints,
        start_clock_bracket,
        end_clock_bracket,
        flow_state,
    )?;
    let observation = interpret_action(
        raw_result,
        &args,
        &config,
        server_observation.peer_ip,
        server_observation.trace,
    )?;
    if observation.scalar != scalar_at_measured_arrival {
        bail!("post-boundary trace binding changed the arrived scalar");
    }
    let (rx_delta_bytes, tx_delta_bytes, traffic_bytes) =
        counter_deltas(start, end)?;
    let boundary = Boundary {
        start,
        end,
        elapsed_ns: end
            .monotonic_ns
            .checked_sub(start.monotonic_ns)
            .context("monotonic time moved backwards")?,
        rx_delta_bytes,
        tx_delta_bytes,
        traffic_bytes,
    };

    Ok(Record {
        schema_version: CLIENT_OBSERVATION_SCHEMA,
        record_id: args.record_id,
        experiment: args.experiment,
        cycle: args.cycle,
        position: args.position,
        path: args.path,
        max_in_flight_depth: args.path.depth(),
        process_instance_id: format!(
            "pid-{}-client-start-monotonic-{process_started_monotonic_ns}",
            ::std::process::id()
        ),
        planning_started_monotonic_ns,
        plan_confirmation_completed_monotonic_ns,
        action_started_monotonic_ns,
        plan: plan.frozen,
        metadata: args.metadata,
        planned_files: plan.files,
        endpoint,
        interface: args.interface,
        counter_ifindex,
        partitions: args.partitions,
        iceberg_scan_task_granularity: "whole-data-file",
        boundary,
        samples,
        canonical_scalar: CanonicalScalar {
            signed_scale_4_i64: observation.scalar,
            scale: CANONICAL_SCALE,
        },
        client_socket_peer_ip: observation.client_socket_peer_ip,
        server_observed_peer_ip: observation.server_observed_peer_ip,
        submission_sequence: observation.submission_sequence,
        completion_order: observation.completion_order,
        no_unrelated_flow: flow_guard.no_unrelated_flow,
        client_socket_peer_observation_scope: if flow_guard.no_unrelated_flow {
            OBSERVATION_SCOPE
        } else {
            "capture-rejected"
        },
        server_observed_peer_observation_scope: OBSERVATION_SCOPE,
        flow_guard,
        result_return_scalar_only: args.path.is_offload().then_some(true),
        trace_collected_after_boundary: args.path.is_offload().then_some(true),
        trace_collection_started_monotonic_ns,
        sync_completed_monotonic_ns,
        sync_bytes_written,
    })
}

#[::tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let output = args.output.clone();
    if args.oracle {
        let oracle = execute_oracle(&args).await?;
        atomic_publish_new(&output, &oracle)
    } else {
        let record = execute(args).await?;
        atomic_publish_new(&output, &record)
    }
}
