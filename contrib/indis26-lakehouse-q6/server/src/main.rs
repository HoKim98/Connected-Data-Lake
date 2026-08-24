use std::{
    collections::BTreeSet,
    fmt,
    fs::{create_dir_all, read_to_string},
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    str::FromStr,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

#[cfg(feature = "polyasm")]
use std::{
    collections::BTreeMap,
    mem::{self, size_of},
    path::Path,
};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polyasm_host::{CoreAbi, CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(all(feature = "polyasm", test))]
use polyasm_runtime::WorkloadGeometry;
#[cfg(feature = "polyasm")]
use polyasm_runtime::{
    MeasuredDemandSnapshot, ModuleDigest, PolyasmWork, PolyasmWorkModule,
    PortableGuestMemory, WorkOutputIdentity, WorkOutputReceipt, Workload,
    polyasm::{polyasm_format::syscall::Id, polyasm_format::work::compiler_id},
    polyasm_compiler::ExecutionLane,
};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::{WasmWork, WasmtimeEngineBuilder};
use wasm_direct_core::{
    RuntimeBuilder,
    default::TryDefault,
    dylib::handle::{GuestWorkHandle, GuestWorkHandleExt, TypedGuestWork},
    error::{Error, bail},
    fd::AsRawFd,
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    LazyHttpHandle, StaticHttpRouter,
};

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one Q6 server execution engine: `polyasm` or `wasmtime`"
);

type Arch = u32;
type Router = StaticHttpRouter<()>;
#[cfg(feature = "polyasm")]
struct ExecutionProfile {
    snapshot: MeasuredDemandSnapshot,
    source_geometry: Vec<Q6SourceGeometry>,
}
#[cfg(feature = "polyasm")]
type CompletedExecution = MeasuredDemandSnapshot;
#[cfg(feature = "wasmtime")]
struct CompletedExecution;

#[cfg(feature = "polyasm")]
const MAX_RECORDED_RESPONSE_BYTES: usize = 1 << 20;
#[cfg(feature = "polyasm")]
const Q6_MODULE_NAME: &str = "indis26_lakehouse_q6_guest.poly";

#[cfg(feature = "polyasm")]
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ResultReturnReceipt {
    schema_version: String,
    record_id: String,
    canonical_scaled_integer: String,
}

#[cfg(feature = "polyasm")]
#[derive(Debug)]
struct RecordingCoreAbi {
    expected_result: i64,
    inner: LinkedWorkCoreAbi,
    loaded_digest: ModuleDigest,
    module_name: String,
    record_id: Option<String>,
    sent: Vec<u8>,
    work_id: u32,
}

#[cfg(feature = "polyasm")]
impl RecordingCoreAbi {
    /// Creates a request-local response recorder around the ordinary linked
    /// provider. The safety contract is exactly `LinkedWorkCoreAbi`'s.
    unsafe fn new_for_work(
        expected_result: i64,
        loaded_digest: ModuleDigest,
        module_name: String,
        work_id: u32,
    ) -> Self {
        Self {
            expected_result,
            // SAFETY: inherited by this constructor.
            inner: unsafe { LinkedWorkCoreAbi::new_for_work() },
            loaded_digest,
            module_name,
            record_id: None,
            sent: Vec::new(),
            work_id,
        }
    }

    fn bind_record_id(&mut self, record_id: &str) -> Result<()> {
        if !valid_record_id(record_id) || self.record_id.is_some() {
            bail!(InvalidData, "invalid or repeated Q6 result identity")
        }
        self.record_id = Some(record_id.to_owned());
        Ok(())
    }

    fn take_result(&mut self) -> Result<i64> {
        let record_id = self.record_id.take().ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 result identity was not bound"))
        })?;
        let response = mem::take(&mut self.sent);
        q6_result_from_response(&response, &record_id)
    }

    fn recorded_send(
        &self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<Option<Vec<u8>>> {
        if id != Id::SocketSendRaw {
            return Ok(None);
        }
        let [_ret_offset, src_offset, _dst, count, _nonblock] = args else {
            return Err(polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        };
        let count = usize::try_from(*count).map_err(|_| {
            polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::NumericOverflow,
                function,
                pc,
            )
        })?;
        if self
            .sent
            .len()
            .checked_add(count)
            .is_none_or(|length| length > MAX_RECORDED_RESPONSE_BYTES)
        {
            return Err(polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }
        Ok(Some(
            memory.read(*src_offset, count, function, pc)?.to_vec(),
        ))
    }
}

#[cfg(feature = "polyasm")]
impl Clone for RecordingCoreAbi {
    fn clone(&self) -> Self {
        Self {
            expected_result: self.expected_result,
            inner: self.inner.clone(),
            loaded_digest: self.loaded_digest,
            module_name: self.module_name.clone(),
            record_id: None,
            sent: Vec::new(),
            work_id: self.work_id,
        }
    }
}

#[cfg(feature = "polyasm")]
impl CoreAbi for RecordingCoreAbi {
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        let sent = self.recorded_send(id, args, memory, function, pc)?;
        let work =
            CoreAbi::call(&mut self.inner, id, args, memory, function, pc)?;
        if let Some(sent) = sent {
            self.sent.extend_from_slice(&sent);
        }
        Ok(work)
    }

    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> polyasm_runtime::Result<()> {
        CoreAbi::finalize_work(&mut self.inner, cancelled)
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        CoreAbi::supports(&self.inner, id)
    }
}

#[cfg(feature = "polyasm")]
fn q6_result_from_response(
    response: &[u8],
    expected_record: &str,
) -> Result<i64> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| {
            Error::InvalidData(format_args!(
                "Q6 response has no header boundary"
            ))
        })?;
    let header =
        std::str::from_utf8(&response[..header_end]).map_err(|_| {
            Error::InvalidData(format_args!("Q6 response header is not UTF-8"))
        })?;
    let mut lines = header.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200") {
        bail!(InvalidData, "Q6 response has the wrong status line")
    }
    let mut names = BTreeSet::new();
    let mut content_length = None;
    let mut content_type = None;
    let mut record_id = None;
    for line in lines {
        let (name, value) = line.split_once(": ").ok_or_else(|| {
            Error::InvalidData(format_args!(
                "Q6 response has a malformed header"
            ))
        })?;
        let canonical_name = name.to_ascii_lowercase();
        if !names.insert(canonical_name.clone()) {
            bail!(InvalidData, "Q6 response repeats a header")
        }
        match canonical_name.as_str() {
            "content-length" => {
                content_length = Some(parse_content_length(value)?)
            }
            "content-type" => content_type = Some(value),
            "x-indis26-record-id" => record_id = Some(value),
            _ => {}
        }
    }
    let body = response.get(header_end + 4..).ok_or_else(|| {
        Error::InvalidData(format_args!("Q6 response body boundary overflow"))
    })?;
    if content_length != Some(body.len() as u64)
        || content_type != Some("application/json")
        || record_id != Some(expected_record)
    {
        bail!(
            InvalidData,
            "Q6 response headers do not bind its exact body"
        )
    }
    let receipt: ResultReturnReceipt =
        serde_json::from_slice(body).map_err(|_| {
            Error::InvalidData(format_args!(
                "Q6 response body is not exact JSON"
            ))
        })?;
    if receipt.schema_version != "indis26.result-return.v1"
        || receipt.record_id != expected_record
        || serde_json::to_vec(&receipt).ok().as_deref() != Some(body)
    {
        bail!(InvalidData, "Q6 response body identity is not canonical")
    }
    let result =
        receipt
            .canonical_scaled_integer
            .parse::<i64>()
            .map_err(|_| {
                Error::InvalidData(format_args!(
                    "Q6 response scalar is not i64"
                ))
            })?;
    if result.to_string() != receipt.canonical_scaled_integer {
        bail!(InvalidData, "Q6 response scalar is not canonical")
    }
    Ok(result)
}

#[cfg(feature = "polyasm")]
const fn evidence_lane(lane: ExecutionLane) -> Option<usize> {
    match lane {
        ExecutionLane::EbpfKernel => Some(0),
        ExecutionLane::EbpfUser => Some(1),
        ExecutionLane::VerilogEmulator => Some(2),
        ExecutionLane::Wasm => Some(3),
        ExecutionLane::VerilogDevice | ExecutionLane::OtherDevice => None,
    }
}

#[cfg(feature = "polyasm")]
fn require_expected_result(actual: i64, expected: i64) -> Result<()> {
    if actual != expected {
        bail!(
            InvalidData,
            "Q6 result differs: expected {expected}, got {actual}"
        )
    }
    Ok(())
}

#[cfg(feature = "polyasm")]
fn require_loaded_digest(
    receipt: ModuleDigest,
    loaded: ModuleDigest,
    work: ModuleDigest,
) -> Result<()> {
    if receipt == ModuleDigest::ZERO || receipt != loaded || receipt != work {
        bail!(InvalidData, "Q6 loaded-module receipt is invalid")
    }
    Ok(())
}

#[cfg(feature = "polyasm")]
fn require_actual_lanes(counts: [usize; 4]) -> Result<()> {
    if counts.contains(&0) {
        bail!(InvalidData, "Q6 execution lacks an actual tier-one lane")
    }
    Ok(())
}

#[cfg(feature = "polyasm")]
fn selected_plan_evidence(
    module: &str,
    work_id: u32,
    receipt: &WorkOutputReceipt,
) -> Result<String> {
    if module != Q6_MODULE_NAME {
        bail!(InvalidData, "invalid Q6 module inventory name")
    }
    let receipts = receipt
        .lanes()
        .iter()
        .map(|receipt| {
            let lane = evidence_lane(receipt.lane()).ok_or_else(|| {
                Error::InvalidData(format_args!("invalid Q6 lane receipt"))
            })?;
            let identity = receipt.identity();
            Ok(format!(
                "{lane}:{}:{}:{}",
                identity.invocation_id,
                identity.plan_epoch,
                identity.region_sequence,
            ))
        })
        .collect::<Result<Vec<_>>>()?
        .join(",");
    if receipts.is_empty() {
        bail!(InvalidData, "Q6 execution has no actual lane receipt")
    }
    let summary = receipt.summary();
    require_actual_lanes([
        summary.ebpf_kernel,
        summary.ebpf_user,
        summary.verilog,
        summary.wasm,
    ])?;
    Ok(format!(
        "module={module} artifact={} work_id={work_id} receipts={receipts} \
         schema=selected-plan-v4 integrity=verified plan_optimal=true \
         selected_ebpf_kernel_completed={} \
         selected_ebpf_user_completed={} \
         selected_verilog_emulator_completed={} selected_wasm_completed={} \
         output_identity={} oracle_identity={}",
        receipt.module_digest(),
        summary.ebpf_kernel,
        summary.ebpf_user,
        summary.verilog,
        summary.wasm,
        receipt.output(),
        receipt.oracle(),
    ))
}

#[derive(Copy, Clone, Debug)]
enum Kind {
    #[cfg(feature = "polyasm")]
    Polyasm,
    #[cfg(feature = "wasmtime")]
    Wasmtime,
}

impl Default for Kind {
    fn default() -> Self {
        #[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]
        return Self::Wasmtime;

        #[cfg(all(not(feature = "wasmtime"), feature = "polyasm"))]
        return Self::Polyasm;
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(feature = "polyasm")]
            Self::Polyasm => "polyasm",
            #[cfg(feature = "wasmtime")]
            Self::Wasmtime => "wasmtime",
        })
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(value: &str) -> ::core::result::Result<Self, Self::Err> {
        match value {
            #[cfg(feature = "polyasm")]
            "polyasm" => Ok(Self::Polyasm),
            #[cfg(feature = "wasmtime")]
            "wasm" | "wasmtime" => Ok(Self::Wasmtime),
            _ => bail!(
                InvalidInput,
                "invalid kind for this single-engine Q6 server binary"
            ),
        }
    }
}

#[derive(Debug, clap::Args)]
struct EngineOptions {
    #[cfg(feature = "wasmtime")]
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
}

trait GuestHttpWork: GuestWorkHandle {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)>;

    fn bind_result_identity(&mut self, record_id: Option<&str>) -> Result<()>;

    fn complete_execution(&mut self) -> Result<Option<CompletedExecution>>;
}

#[cfg(feature = "polyasm")]
impl GuestHttpWork for PolyasmWork<CorePortableHost<RecordingCoreAbi>> {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
        map_result(self.alloc_uninit())
    }

    fn bind_result_identity(&mut self, record_id: Option<&str>) -> Result<()> {
        let record_id = record_id.ok_or_else(|| {
            Error::InvalidData(format_args!(
                "Q6 request has no result identity"
            ))
        })?;
        self.host_mut().abi_mut().bind_record_id(record_id)
    }

    fn complete_execution(&mut self) -> Result<Option<CompletedExecution>> {
        if self.is_measured_bootstrap() {
            let (update, snapshot) =
                map_result(self.complete_measured_bootstrap())?;
            let (actual, expected) = {
                let authority = self.host_mut().abi_mut();
                (authority.take_result()?, authority.expected_result)
            };
            require_expected_result(actual, expected)?;
            let evidence = self.placement_evidence().ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "Q6 bootstrap completion lacks placement evidence"
                ))
            })?;
            if !evidence.optimal {
                bail!(InvalidData, "Q6 bootstrap did not commit an optimum")
            }
            eprintln!(
                "POLYASM_WORK_BOOTSTRAP_COMPLETE workload=q6-production \
                 epoch={} invalidated_regions={} roots={} counters={} \
                 fingerprint={} optimal=1",
                self.plan_epoch(),
                update.invalidated_regions(),
                snapshot.roots().len(),
                snapshot.counters().len(),
                evidence.plan_fingerprint,
            );
            return Ok(Some(snapshot));
        }
        map_result(self.complete_measured_execution())?;
        let (actual, expected, loaded_digest, module_name, work_id) = {
            let authority = self.host_mut().abi_mut();
            (
                authority.take_result()?,
                authority.expected_result,
                authority.loaded_digest,
                authority.module_name.clone(),
                authority.work_id,
            )
        };
        let evidence = self.execution_evidence();
        require_expected_result(actual, expected)?;
        let receipt = map_result(evidence.verify_output_oracle(
            WorkOutputIdentity::i64(actual),
            WorkOutputIdentity::i64(expected),
        ))?;
        require_loaded_digest(
            receipt.module_digest(),
            loaded_digest,
            self.module_digest(),
        )?;
        let selected = selected_plan_evidence(&module_name, work_id, &receipt)?;
        eprintln!("POLYASM_WORK_EXECUTION workload=q6-production {selected}");
        Ok(None)
    }
}

#[cfg(feature = "wasmtime")]
impl GuestHttpWork for WasmWork<Arch> {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
        self.alloc_uninit()
    }

    #[inline]
    fn bind_result_identity(&mut self, _record_id: Option<&str>) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn complete_execution(&mut self) -> Result<Option<CompletedExecution>> {
        Ok(None)
    }
}

#[derive(Debug, Parser)]
struct Args {
    /// Runtime used for the unchanged lakehouse Q6 guest source.
    #[arg(long, default_value_t)]
    kind: Kind,

    #[arg(long)]
    module: String,

    /// Independently derived signed scale-4 Q6 result required by PolyASM.
    #[arg(long)]
    expected_result: Option<i64>,

    #[arg(long, default_value = "0.0.0.0:7071")]
    peer_probe_addr: SocketAddr,

    #[arg(long)]
    observer_only: bool,

    #[arg(long, default_value_t = 9000)]
    observed_result_return_port: u16,

    /// Registered background-load sources for a contention cell. The
    /// endpoint-exclusivity attestation then admits exactly the measurement
    /// client plus these declared peers, and still refuses any other source.
    #[arg(long)]
    declared_load_peer: Vec<IpAddr>,

    #[command(flatten)]
    engine: EngineOptions,

    #[command(flatten)]
    server: HttpServerPoolBuilder,
}

struct ActiveObservation {
    record_id: String,
    phase: String,
    endpoint_port: u16,
    client_ip: IpAddr,
    peers: BTreeSet<IpAddr>,
    capture_drops: u64,
}

#[derive(Default)]
struct ObserverState {
    active: Option<ActiveObservation>,
}

#[derive(Default)]
struct EndpointObserver {
    state: Mutex<ObserverState>,
    declared_load_peers: BTreeSet<IpAddr>,
}

impl EndpointObserver {
    fn begin(
        &self,
        record_id: String,
        phase: String,
        endpoint_port: u16,
        client_ip: IpAddr,
        result_return_port: u16,
    ) -> std::io::Result<()> {
        if endpoint_port != 7070 && endpoint_port != result_return_port {
            return Err(invalid_data("unregistered endpoint port"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid_data("observer lock poisoned"))?;
        if state.active.is_some() {
            return Err(invalid_data("an observation is already active"));
        }
        let trace_path = format!("/tmp/indis26-trace/{phase}-{record_id}.json");
        if std::path::Path::new(&trace_path).exists() {
            return Err(invalid_data("trace artifact already exists"));
        }
        state.active = Some(ActiveObservation {
            record_id,
            phase,
            endpoint_port,
            client_ip,
            peers: BTreeSet::new(),
            capture_drops: 0,
        });
        Ok(())
    }

    fn observe(
        &self,
        endpoint_port: u16,
        record_id: Option<&str>,
        phase: Option<&str>,
        peer: IpAddr,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(active) = state.active.as_mut() else {
            return;
        };
        if active.endpoint_port == endpoint_port
            && record_id.is_none_or(|value| value == active.record_id)
            && phase.is_none_or(|value| value == active.phase)
        {
            active.peers.insert(peer);
        }
    }

    fn capture_drop(&self, endpoint_port: u16) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(active) = state.active.as_mut()
            && active.endpoint_port == endpoint_port
        {
            active.capture_drops = active.capture_drops.saturating_add(1);
        }
    }

    fn active_port(&self) -> Option<u16> {
        self.state
            .lock()
            .ok()?
            .active
            .as_ref()
            .map(|active| active.endpoint_port)
    }

    fn finish(
        &self,
        record_id: &str,
        client_ip: IpAddr,
    ) -> std::io::Result<ActiveObservation> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid_data("observer lock poisoned"))?;
        let active = state
            .active
            .take()
            .ok_or_else(|| invalid_data("no active observation"))?;
        if active.record_id != record_id
            || active.client_ip != client_ip
            || active.capture_drops != 0
            || !active.peers.contains(&client_ip)
            || !active.peers.iter().all(|peer| {
                *peer == client_ip || self.declared_load_peers.contains(peer)
            })
        {
            return Err(invalid_data("active endpoint observation failed"));
        }
        Ok(active)
    }
}

fn invalid_data(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn request_input_bytes(handle: &HttpHandle) -> Result<u64> {
    let mut values = handle
        .headers()
        .into_iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"));
    let value = values.next().ok_or_else(|| {
        Error::InvalidData(format_args!(
            "Q6 workload requires exactly one Content-Length header"
        ))
    })?;
    if values.next().is_some() {
        bail!(
            InvalidData,
            "Q6 workload has multiple Content-Length headers"
        )
    }
    let value = std::str::from_utf8(value.value).map_err(|_| {
        Error::InvalidData(format_args!("Content-Length is not UTF-8"))
    })?;
    parse_content_length(value)
}

#[cfg(feature = "polyasm")]
#[derive(Debug, serde::Deserialize)]
struct Q6InputFile {
    file: String,
    path: String,
}

#[cfg(feature = "polyasm")]
#[derive(Debug, serde::Deserialize)]
struct Q6Request {
    schema_version: String,
    record_id: String,
    files: Vec<Q6InputFile>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Q6SourceGeometry {
    bytes: u64,
    digest: [u64; 4],
    path: String,
}

#[cfg(feature = "polyasm")]
#[derive(Debug)]
struct Q6RequestGeometry {
    dimensions: Vec<u8>,
    sources: Vec<Q6SourceGeometry>,
    workload_input_bytes: u64,
}

#[cfg(feature = "polyasm")]
impl Q6RequestGeometry {
    fn verify_sources(&self) -> Result<()> {
        for expected in &self.sources {
            if source_geometry(&expected.path)? != *expected {
                bail!(
                    InvalidData,
                    "Q6 Parquet input changed during one invocation"
                )
            }
        }
        Ok(())
    }
}

#[cfg(feature = "polyasm")]
fn update_geometry_digest(
    lanes: &mut [u64; 4],
    length: &mut u64,
    bytes: &[u8],
) -> Result<()> {
    for (offset, &byte) in bytes.iter().enumerate() {
        let offset = u64::try_from(offset).map_err(|_| {
            Error::InvalidData(format_args!("Q6 geometry exceeds u64"))
        })?;
        let index = length.checked_add(offset).ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 geometry exceeds u64"))
        })?;
        for (lane, hash) in lanes.iter_mut().enumerate() {
            *hash ^= u64::from(byte) | (index.wrapping_add(lane as u64) << 8);
            *hash = hash.wrapping_mul(
                0x0000_0100_0000_01b3_u64.wrapping_add((lane as u64) << 1),
            );
            *hash ^= hash.rotate_right(17 + lane as u32);
        }
    }
    *length = length
        .checked_add(u64::try_from(bytes.len()).map_err(|_| {
            Error::InvalidData(format_args!("Q6 geometry exceeds u64"))
        })?)
        .ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 geometry exceeds u64"))
        })?;
    Ok(())
}

#[cfg(feature = "polyasm")]
fn source_geometry(path: &str) -> Result<Q6SourceGeometry> {
    use std::os::unix::fs::MetadataExt;

    let path_metadata = std::fs::symlink_metadata(path)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        bail!(
            InvalidData,
            "Q6 input path is not a regular non-symlink file"
        )
    }
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    let identity = |metadata: &std::fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    };
    if !metadata.is_file() || identity(&metadata) != identity(&path_metadata) {
        bail!(InvalidData, "Q6 input identity changed before it was read")
    }

    let mut digest = [
        0xcbf2_9ce4_8422_2325,
        0x8422_2325_cbf2_9ce4,
        0x9e37_79b9_7f4a_7c15,
        0x517c_c1b7_2722_0a95,
    ];
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 65_536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        update_geometry_digest(&mut digest, &mut bytes, &buffer[..count])?;
    }
    let final_metadata = file.metadata()?;
    if bytes != metadata.len()
        || identity(&final_metadata) != identity(&metadata)
    {
        bail!(InvalidData, "Q6 input changed while its geometry was read")
    }
    for (lane, hash) in digest.iter_mut().enumerate() {
        *hash ^= bytes.rotate_left(11_u32.wrapping_add(lane as u32));
    }
    Ok(Q6SourceGeometry {
        bytes,
        digest,
        path: path.to_owned(),
    })
}

#[cfg(feature = "polyasm")]
fn append_dimension(dimensions: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let length = u64::try_from(bytes.len()).map_err(|_| {
        Error::InvalidData(format_args!("Q6 dimension exceeds u64"))
    })?;
    dimensions.extend_from_slice(&length.to_le_bytes());
    dimensions.extend_from_slice(bytes);
    Ok(())
}

#[cfg(feature = "polyasm")]
fn request_geometry(
    path: &str,
    query: &str,
    input_bytes: u64,
    body: &[u8],
) -> Result<Q6RequestGeometry> {
    let body_bytes = u64::try_from(body.len()).map_err(|_| {
        Error::InvalidData(format_args!("Q6 HTTP body length exceeds u64"))
    })?;
    if body_bytes != input_bytes {
        bail!(
            InvalidData,
            "Q6 Content-Length differs from the buffered body"
        )
    }
    let request: Q6Request = serde_json::from_slice(body).map_err(|_| {
        Error::InvalidData(format_args!("invalid Q6 Result Return request"))
    })?;
    if request.schema_version != "indis26.result-return-request.v1"
        || request.record_id.is_empty()
        || request.files.is_empty()
    {
        bail!(InvalidData, "invalid Q6 Result Return request identity")
    }

    let mut dimensions = b"polyasm-q6-http-geometry-v3\0".to_vec();
    append_dimension(&mut dimensions, path.as_bytes())?;
    append_dimension(&mut dimensions, query.as_bytes())?;
    append_dimension(&mut dimensions, body)?;
    dimensions.extend_from_slice(
        &u64::try_from(request.files.len())
            .map_err(|_| {
                Error::InvalidData(format_args!("Q6 input count exceeds u64"))
            })?
            .to_le_bytes(),
    );

    let mut sources = Vec::with_capacity(request.files.len());
    let mut workload_input_bytes = body_bytes;
    for input in request.files {
        if input.file.is_empty() || input.path.is_empty() {
            bail!(InvalidData, "Q6 input has an empty identity or path")
        }
        let source = source_geometry(&input.path)?;
        workload_input_bytes = workload_input_bytes
            .checked_add(source.bytes)
            .ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 workload bytes overflow"))
        })?;
        append_dimension(&mut dimensions, input.file.as_bytes())?;
        append_dimension(&mut dimensions, input.path.as_bytes())?;
        dimensions.extend_from_slice(&source.bytes.to_le_bytes());
        for word in source.digest {
            dimensions.extend_from_slice(&word.to_le_bytes());
        }
        sources.push(source);
    }
    Ok(Q6RequestGeometry {
        dimensions,
        sources,
        workload_input_bytes,
    })
}

#[cfg(feature = "wasmtime")]
fn request_geometry(
    _handle: &HttpHandle,
    _input_bytes: u64,
) -> Result<Vec<u8>> {
    Ok(b"wasmtime-q6-request-v1".to_vec())
}

fn parse_content_length(value: &str) -> Result<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!(InvalidData, "Content-Length is not an unsigned decimal")
    }
    value.parse::<u64>().map_err(|_| {
        Error::InvalidData(format_args!("Content-Length exceeds u64"))
    })
}

fn valid_record_id(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn valid_phase(value: &str) -> bool {
    matches!(value, "warmup" | "timed" | "oracle")
}

fn peer_ip(fd: i32) -> std::io::Result<IpAddr> {
    use std::{mem::ManuallyDrop, os::fd::FromRawFd};

    // SAFETY: `fd` belongs to the live HTTP handle for this call. Wrapping it
    // in `ManuallyDrop` borrows the socket without closing or transferring it.
    let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
    socket.peer_addr().map(|address| address.ip())
}

fn proc_ip(value: &str) -> std::io::Result<IpAddr> {
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let pair =
            std::str::from_utf8(pair).map_err(|_| invalid_data("proc IP"))?;
        bytes.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| invalid_data("proc IP"))?,
        );
    }
    match bytes.len() {
        4 => {
            bytes.reverse();
            Ok(Ipv4Addr::from(
                <[u8; 4]>::try_from(bytes.as_slice())
                    .map_err(|_| invalid_data("proc IPv4"))?,
            )
            .into())
        }
        16 => {
            for word in bytes.as_chunks_mut::<4>().0 {
                word.reverse();
            }
            let address = Ipv6Addr::from(
                <[u8; 16]>::try_from(bytes.as_slice())
                    .map_err(|_| invalid_data("proc IPv6"))?,
            );
            Ok(address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address)))
        }
        _ => Err(invalid_data("unsupported proc IP width")),
    }
}

fn scan_table(
    path: &str,
    local_port: u16,
) -> std::io::Result<BTreeSet<IpAddr>> {
    let table = read_to_string(path)?;
    let mut peers = BTreeSet::new();
    for line in table.lines().skip(1) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() < 4 || matches!(fields[3], "06" | "07" | "0A") {
            continue;
        }
        // Skip lines we cannot parse rather than failing the whole scan: under
        // heavy connection churn (large TIME_WAIT table) a single /proc read
        // can momentarily yield a torn line. A real peer connection
        // spans thousands of 1 ms scans, so skipping one malformed line
        // cannot hide a peer, and this avoids spurious capture drops
        // that would void an otherwise-clean observation.
        let Some((local_ip, port)) = fields[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        if port != local_port {
            continue;
        }
        let Some((remote_ip, remote_port)) = fields[2].split_once(':') else {
            continue;
        };
        let Ok(remote_port) = u16::from_str_radix(remote_port, 16) else {
            continue;
        };
        let Ok(remote_ip) = proc_ip(remote_ip) else {
            continue;
        };
        if proc_ip(local_ip).is_err() {
            continue;
        }
        if remote_port != 0 && !remote_ip.is_unspecified() {
            peers.insert(remote_ip);
        }
    }
    Ok(peers)
}

fn start_socket_monitor(observer: Arc<EndpointObserver>) {
    thread::spawn(move || {
        loop {
            if let Some(port) = observer.active_port() {
                let mut captured = BTreeSet::new();
                let mut failed = false;
                for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
                    match scan_table(path, port) {
                        Ok(peers) => captured.extend(peers),
                        Err(_) => failed = true,
                    }
                }
                if failed {
                    observer.capture_drop(port);
                } else {
                    for peer in captured {
                        observer.observe(port, None, None, peer);
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    });
}

fn handle_observer_control(
    mut stream: TcpStream,
    observer: &EndpointObserver,
    result_return_port: u16,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let client_ip = stream.peer_addr()?.ip();
    let mut command = String::new();
    BufReader::new(stream.try_clone()?)
        .take(1024)
        .read_line(&mut command)?;
    let fields: Vec<_> = command.trim_end().split('\t').collect();
    match fields.as_slice() {
        ["BEGIN", record_id, port, phase]
            if valid_record_id(record_id) && valid_phase(phase) =>
        {
            let port = port
                .parse()
                .map_err(|_| invalid_data("invalid endpoint port"))?;
            observer.begin(
                (*record_id).to_owned(),
                (*phase).to_owned(),
                port,
                client_ip,
                result_return_port,
            )?;
            writeln!(stream, "OK\t{record_id}")?;
        }
        ["END", record_id] if valid_record_id(record_id) => {
            let observation = observer.finish(record_id, client_ip)?;
            let trace = if observation.endpoint_port == result_return_port {
                let path = format!(
                    "/tmp/indis26-trace/{}-{}.json",
                    observation.phase, observation.record_id
                );
                let trace = read_to_string(path)?;
                if trace.is_empty() || trace.contains(['\n', '\r', '\t']) {
                    return Err(invalid_data("invalid trace artifact"));
                }
                trace
            } else {
                "-".to_owned()
            };
            writeln!(
                stream,
                "{}\t{}\t{}\ttimed-active-flow\t{}\t{}",
                observation.record_id,
                observation.client_ip,
                observation.endpoint_port,
                observation.capture_drops,
                trace
            )?;
        }
        _ => return Err(invalid_data("invalid observer command")),
    }
    stream.flush()
}

fn start_endpoint_observer(
    address: SocketAddr,
    result_return_port: u16,
    declared_load_peers: BTreeSet<IpAddr>,
) -> std::io::Result<Arc<EndpointObserver>> {
    create_dir_all("/tmp/indis26-trace")?;
    let listener = TcpListener::bind(address)?;
    let observer = Arc::new(EndpointObserver {
        state: Mutex::default(),
        declared_load_peers,
    });
    start_socket_monitor(Arc::clone(&observer));
    let control_observer = Arc::clone(&observer);
    thread::Builder::new()
        .name("indis26-peer-observer".to_owned())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let _ = handle_observer_control(
                            stream,
                            &control_observer,
                            result_return_port,
                        );
                    }
                    Err(_) => break,
                }
            }
        })?;
    Ok(observer)
}

async fn serve_template<W, F, G>(
    instantiate: F,
    remember: G,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()>
where
    W: GuestHttpWork + 'static,
    F: Clone + Fn(u64, &[u8]) -> Result<W> + Send + Sync + 'static,
    G: Clone
        + Fn(&[u8], &[Q6SourceGeometry], CompletedExecution) -> Result<()>
        + Send
        + Sync
        + 'static,
{
    let mut probe = instantiate(1, b"polyasm-q6-http-route-probe-v1")?;
    let route: HttpRoutePatternOwned = probe.manifest()?;
    drop(probe);

    let result_return_port = server_builder.addr.port();
    let handler_instantiate = instantiate.clone();
    let handler_remember = remember.clone();
    let handler = move || {
        let instantiate = handler_instantiate.clone();
        let remember = handler_remember.clone();
        let observer = Arc::clone(&observer);
        Some(move |mut handle: HttpHandle| {
            let instantiate = instantiate.clone();
            let remember = remember.clone();
            let input_bytes = request_input_bytes(&handle);
            let record_id = handle
                .get_header_first("x-indis26-record-id")
                .map(str::to_owned);
            let phase = handle
                .get_header_first("x-indis26-phase")
                .map(str::to_owned);
            match peer_ip(handle.as_raw_fd()) {
                Ok(peer) => observer.observe(
                    result_return_port,
                    record_id.as_deref(),
                    phase.as_deref(),
                    peer,
                ),
                Err(_) => observer.capture_drop(result_return_port),
            }
            async move {
                let input_bytes = match input_bytes {
                    Ok(input_bytes) => input_bytes,
                    Err(error) => return Err(error),
                };
                #[cfg(feature = "polyasm")]
                let request = {
                    let path = handle.path().to_owned();
                    let query =
                        handle.query_str().unwrap_or_default().to_owned();
                    let body = handle.buffer_body().await?;
                    request_geometry(&path, &query, input_bytes, body)?
                };
                #[cfg(feature = "wasmtime")]
                let geometry = request_geometry(&handle, input_bytes)?;
                #[cfg(feature = "polyasm")]
                let mut instance = instantiate(
                    request.workload_input_bytes,
                    &request.dimensions,
                )?;
                #[cfg(feature = "wasmtime")]
                let mut instance = instantiate(input_bytes, &geometry)?;
                instance.bind_result_identity(record_id.as_deref())?;
                let (virtual_address, physical_address) =
                    instance.alloc_http()?;
                let mut instance: TypedGuestWork<(Arch,), (), _> =
                    instance.typed()?;
                unsafe {
                    physical_address.as_mut_unchecked().clone_from(&mut handle)
                };
                let result = instance(virtual_address).await;
                result?;
                #[cfg(feature = "polyasm")]
                request.verify_sources()?;
                if let Some(snapshot) = instance.complete_execution()? {
                    #[cfg(feature = "polyasm")]
                    remember(&request.dimensions, &request.sources, snapshot)?;
                    #[cfg(feature = "wasmtime")]
                    remember(&geometry, &[], snapshot)?;
                }
                Ok(())
            }
        })
    };

    let server: HttpServerPool<Router> = server_builder.build().await?;
    server.register((), route, handler).await?;
    let result = server.loop_forever().await;
    let closed = server.close().await;
    result?;
    closed
}

#[cfg(feature = "polyasm")]
async fn serve_polyasm(
    module_path: String,
    expected_result: i64,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let module_path = Path::new(&module_path);
    if module_path.file_name().and_then(|name| name.to_str())
        != Some(Q6_MODULE_NAME)
    {
        bail!(InvalidInput, "Q6 PolyASM module has the wrong leaf name")
    }
    let path_metadata = std::fs::symlink_metadata(module_path)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        bail!(InvalidInput, "Q6 PolyASM module is not a regular file")
    }
    let identity = |metadata: &std::fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    };
    let mut file = std::fs::File::open(module_path)?;
    let opened_metadata = file.metadata()?;
    if identity(&opened_metadata) != identity(&path_metadata) {
        bail!(
            InvalidData,
            "Q6 PolyASM module identity changed before read"
        )
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let final_metadata = file.metadata()?;
    if bytes.is_empty()
        || u64::try_from(bytes.len()).ok() != Some(opened_metadata.len())
        || identity(&final_metadata) != identity(&opened_metadata)
    {
        bail!(InvalidData, "Q6 PolyASM module changed while read")
    }
    let loaded_digest = ModuleDigest::from_bytes(&bytes);
    let id = compiler_id("rpc", "http");
    let module_bytes = Arc::new(bytes);
    let profiles =
        Arc::new(Mutex::new(BTreeMap::<Vec<u8>, ExecutionProfile>::new()));
    let instantiate_bytes = Arc::clone(&module_bytes);
    let instantiate_profiles = Arc::clone(&profiles);
    let remember_profiles = Arc::clone(&profiles);
    serve_template(
        move |input_bytes, geometry| {
            let module = map_result(PolyasmWorkModule::decode(
                instantiate_bytes.as_slice(),
            ))?;
            // SAFETY: every request instance owns this provider and its fixed
            // guest memory through finalization inside one active runtime
            // parent.
            let abi = unsafe {
                RecordingCoreAbi::new_for_work(
                    expected_result,
                    loaded_digest,
                    Q6_MODULE_NAME.to_owned(),
                    id,
                )
            };
            let host = CorePortableHost::with_abi(abi)?;
            let module = map_result(module.with_host(host))?;
            let template = map_result(module.get(id))?;
            let route_probe = geometry == b"polyasm-q6-http-route-probe-v1";
            let workload = Workload {
                queries: 1,
                input_bytes_per_query: input_bytes,
                output_bytes_per_query: size_of::<i64>() as u64,
            };
            let snapshot = instantiate_profiles
                .lock()
                .map_err(|_| {
                    Error::InvalidData(format_args!(
                        "Q6 profile cache lock poisoned"
                    ))
                })?
                .get(geometry)
                .map(|profile| {
                    for expected in &profile.source_geometry {
                        if source_geometry(&expected.path)? != *expected {
                            bail!(
                                InvalidData,
                                "Q6 cached Parquet input content changed"
                            )
                        }
                    }
                    Ok(profile.snapshot.clone())
                })
                .transpose()?;
            let work = match snapshot {
                Some(snapshot) => map_result(
                    template.instantiate_with_measured_snapshot(&snapshot),
                )?,
                None => map_result(
                    template
                        .instantiate_for_measured_bootstrap(workload, geometry),
                )?,
            };
            if work.module_digest() != loaded_digest {
                bail!(InvalidData, "Q6 instantiated-module digest changed")
            }
            let evidence = work.placement_evidence().ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM did not retain Q6 placement evidence"
                ))
            })?;
            if work.is_measured_bootstrap() {
                if evidence.optimal {
                    bail!(InvalidData, "Q6 bootstrap claimed an optimum")
                }
                if !route_probe {
                    eprintln!(
                        "POLYASM_WORK_BOOTSTRAP workload=q6-production \
                         queries=1 input_bytes_per_query={input_bytes} \
                         output_bytes_per_query=8 epoch={} fingerprint={} \
                         optimal=0",
                        work.plan_epoch(),
                        evidence.plan_fingerprint,
                    );
                }
            } else {
                if !evidence.optimal {
                    bail!(InvalidData, "Q6 measured plan is not optimal")
                }
                eprintln!(
                    "POLYASM_WORK_PLACEMENT workload=q6-production queries=1 \
                     input_bytes_per_query={input_bytes} \
                     output_bytes_per_query=8 epoch={} fingerprint={} \
                     optimal=1",
                    work.plan_epoch(),
                    evidence.plan_fingerprint,
                );
            }
            Ok(work)
        },
        move |geometry, source_geometry, snapshot| {
            let mut profiles = remember_profiles.lock().map_err(|_| {
                Error::InvalidData(format_args!(
                    "Q6 profile cache lock poisoned"
                ))
            })?;
            let profile = ExecutionProfile {
                snapshot,
                source_geometry: source_geometry.to_vec(),
            };
            if let Some(current) = profiles.get(geometry)
                && (current.snapshot != profile.snapshot
                    || current.source_geometry != profile.source_geometry)
            {
                bail!(InvalidData, "Q6 geometry produced a different profile")
            }
            profiles.insert(geometry.to_vec(), profile);
            Ok(())
        },
        server_builder,
        observer,
    )
    .await
}

async fn serve(
    kind: Kind,
    module_path: String,
    expected_result: Option<i64>,
    engine: EngineOptions,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()> {
    match kind {
        #[cfg(feature = "polyasm")]
        Kind::Polyasm => {
            let _ = engine;
            let expected_result = expected_result.ok_or_else(|| {
                Error::InvalidInput(format_args!(
                    "the PolyASM Q6 server requires --expected-result"
                ))
            })?;
            serve_polyasm(
                module_path,
                expected_result,
                server_builder,
                observer,
            )
            .await
        }
        #[cfg(feature = "wasmtime")]
        Kind::Wasmtime => {
            if expected_result.is_some() {
                bail!(
                    InvalidInput,
                    "--expected-result is exclusive to the PolyASM Q6 server"
                )
            }
            let engine = engine.wasmtime.build()?;
            let module = engine.load::<Arch>(&module_path)?;
            let template = module.get("rpc".into(), "http".into())?;
            serve_template(
                move |_, _| template.instantiate(),
                |_, _, _| Ok(()),
                server_builder,
                observer,
            )
            .await
        }
    }
}

fn main() -> Result<()> {
    let Args {
        kind,
        module,
        expected_result,
        peer_probe_addr,
        observer_only,
        observed_result_return_port,
        declared_load_peer,
        engine,
        server,
    } = Args::parse();
    let result_return_port = if observer_only {
        observed_result_return_port
    } else {
        server.addr.port()
    };
    let observer = start_endpoint_observer(
        peer_probe_addr,
        result_return_port,
        declared_load_peer.into_iter().collect(),
    )?;
    if observer_only {
        loop {
            thread::park();
        }
    }
    let runtime = RuntimeBuilder::try_default()?;
    runtime.try_block_on(async move {
        serve(kind, module, expected_result, engine, server, observer).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "polyasm")]
    #[test]
    fn q6_receipt_rejects_forged_digest_oracle_and_lane() {
        let body = serde_json::to_vec(&ResultReturnReceipt {
            schema_version: "indis26.result-return.v1".to_owned(),
            record_id: "record-1".to_owned(),
            canonical_scaled_integer: "42".to_owned(),
        })
        .unwrap();
        let mut response = format!(
            "HTTP/1.1 200\r\nConnection: Keep-Alive\r\nContent-Type: \
             application/json\r\nX-Indis26-Record-Id: record-1\r\n\
             Content-Length: {}\r\n\r\n",
            body.len(),
        )
        .into_bytes();
        response.extend_from_slice(&body);
        assert_eq!(q6_result_from_response(&response, "record-1").unwrap(), 42);
        assert!(q6_result_from_response(&response, "record-2").is_err());
        assert!(require_expected_result(42, 41).is_err());

        let digest = ModuleDigest::from_bytes(b"q6-module");
        assert!(require_loaded_digest(digest, digest, digest).is_ok());
        assert!(
            require_loaded_digest(
                digest,
                ModuleDigest::from_bytes(b"forged-module"),
                digest,
            )
            .is_err()
        );
        assert!(require_actual_lanes([1, 1, 1, 1]).is_ok());
        assert!(require_actual_lanes([1, 1, 1, 0]).is_err());
    }

    #[test]
    fn oracle_is_the_only_additional_observation_phase() {
        assert!(valid_phase("warmup"));
        assert!(valid_phase("timed"));
        assert!(valid_phase("oracle"));
        assert!(!valid_phase("freeze"));
        assert!(!valid_phase("analysis"));
        assert!(!valid_phase(""));
    }

    #[test]
    fn proc_ipv4_mapped_ipv6_is_canonicalized_to_ipv4() {
        let address = proc_ip("0000000000000000FFFF0000331B300A").unwrap();
        assert_eq!(address, "10.48.27.51".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn content_length_is_exact_and_fail_closed() {
        assert_eq!(parse_content_length("0").unwrap(), 0);
        assert_eq!(parse_content_length("1048576").unwrap(), 1_048_576);
        assert!(parse_content_length("").is_err());
        assert!(parse_content_length("+1").is_err());
        assert!(parse_content_length("01").is_err());
        assert!(parse_content_length("1 ").is_err());
        assert!(parse_content_length("18446744073709551616").is_err());
    }

    #[cfg(feature = "polyasm")]
    #[test]
    fn measured_geometry_binds_body_and_parquet_content() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
        let file = std::env::temp_dir().join(format!(
            "polyasm-q6-server-{}-{}.parquet",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::write(&file, b"aaaa").unwrap();
        let symlink = file.with_extension("symlink");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(source_geometry(symlink.to_str().unwrap()).is_err());
        std::fs::remove_file(&symlink).unwrap();
        let path = file.to_str().unwrap();
        let body = |record_id: &str| {
            format!(
                "{{\"schema_version\":\"indis26.result-return-request.v1\",\
                 \"record_id\":\"{record_id}\",\"files\":[{{\"file\":\
                 \"{path}\",\"path\":\"{path}\"}}]}}"
            )
            .into_bytes()
        };
        let left_body = body("same-a");
        let right_body = body("same-b");
        assert_eq!(left_body.len(), right_body.len());

        let left = request_geometry(
            "/query",
            "depth=1",
            left_body.len() as u64,
            &left_body,
        )
        .unwrap();
        let right = request_geometry(
            "/query",
            "depth=1",
            right_body.len() as u64,
            &right_body,
        )
        .unwrap();
        assert_ne!(left.dimensions, right.dimensions);
        assert_eq!(left.workload_input_bytes, left_body.len() as u64 + 4);

        std::fs::write(&file, b"bbbb").unwrap();
        let changed = request_geometry(
            "/query",
            "depth=1",
            left_body.len() as u64,
            &left_body,
        )
        .unwrap();
        assert_ne!(left.dimensions, changed.dimensions);
        assert_eq!(left.workload_input_bytes, changed.workload_input_bytes);
        assert!(left.verify_sources().is_err());

        let workload = Workload {
            queries: 1,
            input_bytes_per_query: changed.workload_input_bytes,
            output_bytes_per_query: 8,
        };
        let body_geometry =
            WorkloadGeometry::new(workload, &right.dimensions).unwrap();
        let changed_geometry =
            WorkloadGeometry::new(workload, &changed.dimensions).unwrap();
        assert_ne!(
            body_geometry.dimension_digest(),
            changed_geometry.dimension_digest()
        );
        assert!(
            request_geometry(
                "/query",
                "depth=1",
                left_body.len() as u64 - 1,
                &left_body,
            )
            .is_err()
        );
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn kind_parser_accepts_only_the_compiled_engine() {
        #[cfg(feature = "polyasm")]
        {
            assert!(matches!("polyasm".parse::<Kind>(), Ok(Kind::Polyasm)));
            assert!("wasmtime".parse::<Kind>().is_err());
            assert!("wasm".parse::<Kind>().is_err());
        }
        #[cfg(feature = "wasmtime")]
        {
            assert!(matches!("wasmtime".parse::<Kind>(), Ok(Kind::Wasmtime)));
            assert!(matches!("wasm".parse::<Kind>(), Ok(Kind::Wasmtime)));
            assert!("polyasm".parse::<Kind>().is_err());
        }
    }
}
