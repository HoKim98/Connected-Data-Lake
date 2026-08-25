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
use std::{collections::BTreeMap, mem::size_of, path::Path};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polytime_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(all(feature = "polyasm", test))]
use polytime_runtime::WorkloadGeometry;
#[cfg(feature = "polyasm")]
use polytime_runtime::{
    MeasuredDemandSnapshot, PolytimeWork, PolytimeWorkModule,
    UnsupportedPortableHost, Workload,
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
const Q6_MODULE_NAME: &str = "indis26_lakehouse_q6_guest.poly";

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

#[derive(Debug, ::clap::Args)]
struct EngineOptions {
    #[cfg(feature = "wasmtime")]
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
}

trait GuestHttpWork: GuestWorkHandle {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)>;

    fn complete_execution(&mut self) -> Result<Option<CompletedExecution>>;
}

#[cfg(feature = "polyasm")]
impl GuestHttpWork for PolytimeWork<CorePortableHost<LinkedWorkCoreAbi>> {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
        map_result(self.alloc_uninit())
    }

    fn complete_execution(&mut self) -> Result<Option<CompletedExecution>> {
        if self.is_measured_bootstrap() {
            let (update, snapshot) =
                map_result(self.complete_measured_bootstrap())?;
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
        Ok(None)
    }
}

#[cfg(feature = "wasmtime")]
impl GuestHttpWork for WasmWork<Arch> {
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
        self.alloc_uninit()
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

    #[arg(long, default_value = "0.0.0.0:7071")]
    peer_probe_addr: SocketAddr,

    #[arg(long)]
    observer_only: bool,

    #[arg(long, default_value_t = 9000)]
    observed_result_return_port: u16,

    /// Registered storage endpoint port that the endpoint observer admits
    /// beside the Result Return port.
    #[arg(long, default_value_t = 7070)]
    observed_storage_port: u16,

    /// Directory holding the out-of-band Result Return trace artifacts. The
    /// guest cannot read the environment, so it receives this same directory
    /// in the `x-indis26-trace-root` request header and is admitted only when
    /// the header repeats the value registered here.
    #[arg(
        long,
        env = "INDIS26_TRACE_ROOT",
        default_value = "/tmp/indis26-trace",
        value_name = "DIR"
    )]
    trace_root: String,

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

struct EndpointObserver {
    state: Mutex<ObserverState>,
    declared_load_peers: BTreeSet<IpAddr>,
    storage_port: u16,
    trace_root: String,
}

impl EndpointObserver {
    /// Admits only a request naming this server's own registered trace root,
    /// so a client can never redirect the guest's trace write elsewhere.
    fn admits_trace_root(&self, value: Option<&str>) -> bool {
        value == Some(self.trace_root.as_str())
    }

    /// The single place that spells the trace artifact layout, shared by the
    /// start-of-observation collision check and the end-of-observation read.
    fn trace_path(&self, phase: &str, record_id: &str) -> String {
        format!("{}/{phase}-{record_id}.json", self.trace_root)
    }

    fn begin(
        &self,
        record_id: String,
        phase: String,
        endpoint_port: u16,
        client_ip: IpAddr,
        result_return_port: u16,
    ) -> ::std::io::Result<()> {
        if endpoint_port != self.storage_port
            && endpoint_port != result_return_port
        {
            return Err(invalid_data("unregistered endpoint port"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid_data("observer lock poisoned"))?;
        if state.active.is_some() {
            return Err(invalid_data("an observation is already active"));
        }
        let trace_path = self.trace_path(&phase, &record_id);
        if ::std::path::Path::new(&trace_path).exists() {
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
    ) -> ::std::io::Result<ActiveObservation> {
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

fn invalid_data(message: &'static str) -> ::std::io::Error {
    ::std::io::Error::new(::std::io::ErrorKind::InvalidData, message)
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
    let value = ::std::str::from_utf8(value.value).map_err(|_| {
        Error::InvalidData(format_args!("Content-Length is not UTF-8"))
    })?;
    parse_content_length(value)
}

#[cfg(feature = "polyasm")]
#[derive(Debug, ::serde::Deserialize)]
struct Q6InputFile {
    file: String,
    path: String,
}

#[cfg(feature = "polyasm")]
#[derive(Debug, ::serde::Deserialize)]
struct Q6Request {
    schema_version: String,
    record_id: String,
    files: Vec<Q6InputFile>,
}

/// The exact filesystem identity of one Q6 Parquet input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Q6SourceIdentity {
    ctime: i64,
    ctime_nsec: i64,
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Q6SourceIdentity {
    const fn modified_ns(self) -> i128 {
        self.mtime as i128 * 1_000_000_000 + self.mtime_nsec as i128
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Q6SourceGeometry {
    bytes: u64,
    identity: Q6SourceIdentity,
    path: String,
}

#[cfg(feature = "polyasm")]
#[derive(Debug)]
struct Q6RequestGeometry {
    dimensions: String,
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
fn source_geometry(path: &str) -> Result<Q6SourceGeometry> {
    let path_metadata = ::std::fs::symlink_metadata(path)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        bail!(
            InvalidData,
            "Q6 input path is not a regular non-symlink file"
        )
    }
    let file = ::std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    let identity = identity_of(&metadata);
    if !metadata.is_file() || identity != identity_of(&path_metadata) {
        bail!(
            InvalidData,
            "Q6 input identity changed before it was opened"
        )
    }
    Ok(Q6SourceGeometry {
        bytes: identity.len,
        identity,
        path: path.to_owned(),
    })
}

#[cfg(feature = "polyasm")]
fn identity_of(metadata: &::std::fs::Metadata) -> Q6SourceIdentity {
    use std::os::unix::fs::MetadataExt;

    Q6SourceIdentity {
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
    }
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
    let request: Q6Request = ::serde_json::from_slice(body).map_err(|_| {
        Error::InvalidData(format_args!("invalid Q6 Result Return request"))
    })?;
    if request.schema_version != "indis26.result-return-request.v1"
        || request.record_id.is_empty()
        || request.files.is_empty()
    {
        bail!(InvalidData, "invalid Q6 Result Return request identity")
    }

    let mut sources = Vec::with_capacity(request.files.len());
    let mut workload_input_bytes = body_bytes;
    let mut modified_ns = i128::MIN;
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
        modified_ns = modified_ns.max(source.identity.modified_ns());
        sources.push(source);
    }
    let dimensions = format!(
        "polyasm-q6-http-geometry-v4.{}.p{}.q{}.b{body_bytes}.f{}.\
         i{workload_input_bytes}.t{modified_ns}",
        request.record_id,
        path.len(),
        query.len(),
        sources.len(),
    );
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

fn peer_ip(fd: i32) -> ::std::io::Result<IpAddr> {
    use std::{mem::ManuallyDrop, os::fd::FromRawFd};

    // SAFETY: `fd` belongs to the live HTTP handle for this call. Wrapping it
    // in `ManuallyDrop` borrows the socket without closing or transferring it.
    let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
    socket.peer_addr().map(|address| address.ip())
}

fn proc_ip(value: &str) -> ::std::io::Result<IpAddr> {
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let pair =
            ::std::str::from_utf8(pair).map_err(|_| invalid_data("proc IP"))?;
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
) -> ::std::io::Result<BTreeSet<IpAddr>> {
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
) -> ::std::io::Result<()> {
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
                let path = observer
                    .trace_path(&observation.phase, &observation.record_id);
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
    storage_port: u16,
    trace_root: String,
) -> ::std::io::Result<Arc<EndpointObserver>> {
    create_dir_all(&trace_root)?;
    let listener = TcpListener::bind(address)?;
    let observer = Arc::new(EndpointObserver {
        state: Mutex::default(),
        declared_load_peers,
        storage_port,
        trace_root,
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
            let admitted_trace_root = observer.admits_trace_root(
                handle.get_header_first("x-indis26-trace-root"),
            );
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
                if !admitted_trace_root {
                    bail!(
                        InvalidInput,
                        "request omits this server's registered trace root"
                    )
                }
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
    let path_metadata = ::std::fs::symlink_metadata(module_path)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        bail!(InvalidInput, "Q6 PolyASM module is not a regular file")
    }
    let identity = |metadata: &::std::fs::Metadata| {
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
    let mut file = ::std::fs::File::open(module_path)?;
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
    let Some(loaded_id) =
        ::polytime_runtime::polytime_compiler::module_artifact_id(&map_result(
            ::polytime_runtime::polyasm::decode(&bytes),
        )?)
    else {
        bail!(InvalidData, "Q6 PolyASM module has no identity")
    };
    // The work table is addressed by numeric identity alone, and this artifact
    // publishes exactly one work, so the identity to serve is the one the
    // artifact carries rather than a symbol resolved here.
    let probe = map_result(
        PolytimeWorkModule::<UnsupportedPortableHost>::decode(&bytes),
    )?;
    let mut ids = probe.ids();
    let Some(id) = ids.next().filter(|_| ids.len() == 0) else {
        bail!(InvalidData, "Q6 PolyASM module publishes no single work")
    };
    let module_bytes = Arc::new(bytes);
    let profiles =
        Arc::new(Mutex::new(BTreeMap::<Vec<u8>, ExecutionProfile>::new()));
    let instantiate_bytes = Arc::clone(&module_bytes);
    let instantiate_profiles = Arc::clone(&profiles);
    let remember_profiles = Arc::clone(&profiles);
    serve_template(
        move |input_bytes, geometry| {
            let module = map_result(PolytimeWorkModule::decode(
                instantiate_bytes.as_slice(),
            ))?;
            // SAFETY: every request instance owns this provider and its fixed
            // guest memory through finalization inside one active runtime
            // parent.
            let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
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
            if work.module_id() != loaded_id {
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
    engine: EngineOptions,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()> {
    match kind {
        #[cfg(feature = "polyasm")]
        Kind::Polyasm => {
            let _ = engine;
            serve_polyasm(module_path, server_builder, observer).await
        }
        #[cfg(feature = "wasmtime")]
        Kind::Wasmtime => {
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
        peer_probe_addr,
        observer_only,
        observed_result_return_port,
        observed_storage_port,
        trace_root,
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
        observed_storage_port,
        trace_root,
    )?;
    if observer_only {
        loop {
            thread::park();
        }
    }
    let runtime = RuntimeBuilder::try_default()?;
    runtime.try_block_on(async move {
        serve(kind, module, engine, server, observer).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let file = ::std::env::temp_dir().join(format!(
            "polyasm-q6-server-{}-{}.parquet",
            ::std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed),
        ));
        ::std::fs::write(&file, b"aaaa").unwrap();
        let symlink = file.with_extension("symlink");
        ::std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(source_geometry(symlink.to_str().unwrap()).is_err());
        ::std::fs::remove_file(&symlink).unwrap();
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

        ::std::fs::write(&file, b"bbbb").unwrap();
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
        assert_ne!(body_geometry.dimensions(), changed_geometry.dimensions());
        assert!(
            request_geometry(
                "/query",
                "depth=1",
                left_body.len() as u64 - 1,
                &left_body,
            )
            .is_err()
        );
        ::std::fs::remove_file(file).unwrap();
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
