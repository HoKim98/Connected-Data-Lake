//! Serves the HTTP route of the lakehouse Q6 guest on the engine this build
//! names, beside the endpoint observer of the capture campaign.

mod consts;

use std::{
    collections::BTreeSet,
    fs::{File, create_dir_all, read_to_string},
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use clap::Parser;
use lakehouse_q6_dossier::{consts::TRACE_ROOT, shared::proc_address};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandle, GuestWorkHandleExt, TypedGuestWork},
    error::{Error, bail},
    fd::AsRawFd,
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    LazyHttpHandle, StaticHttpRouter,
};

use self::consts::{WORK_NAME, WORK_NAMESPACE};

/// The guest pointer width this server addresses one guest through.
type Arch = u32;

/// The settings of the engine: the PolyASM lane the guest container opens
/// on, or Wasmtime.
type EngineOptions = cfg_select! {
    feature = "polyasm" => PolytimeLaneBuilder,
    feature = "wasmtime" => WasmtimeEngineBuilder,
};

/// The route table this server registers its single Q6 route in.
type Router = StaticHttpRouter<()>;

/// One instantiated guest work that serves the Q6 HTTP role.
///
/// The two engines allocate the guest-visible HTTP handle through their own
/// allocators, and the request path names one operation over both.
trait GuestHttpWork: GuestWorkHandle {
    /// Allocates the guest-visible HTTP handle block through the guest heap.
    fn alloc_http(&mut self) -> Result<(Arch, *mut LazyHttpHandle<Arch>)>;
}

cfg_select! {
    feature = "polyasm" => {
        use wasm_direct_core::dylib::Symbol;
        use wasm_direct_dylib_polytime::{PolytimeLaneBuilder, PolytimeWork};

        impl GuestHttpWork for PolytimeWork {
            fn alloc_http(
                &mut self,
            ) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
                let (address, pointer) = self.alloc_uninit()?;
                let address = Arch::try_from(address).map_err(|_| {
                    Error::InvalidData(format_args!(
                        "guest address exceeds u32"
                    ))
                })?;
                Ok((address, pointer))
            }
        }
    }
    feature = "wasmtime" => {
        use wasm_direct_core::dylib::wasmtime::{
            WasmWork, WasmtimeEngineBuilder,
        };

        impl GuestHttpWork for WasmWork<Arch> {
            fn alloc_http(
                &mut self,
            ) -> Result<(Arch, *mut LazyHttpHandle<Arch>)> {
                self.alloc_uninit()
            }
        }
    }
    _ => {
        compile_error!("select a Q6 server engine: `polyasm` or `wasmtime`");
    }
}

/// Serves the Q6 route of the container at `module` on the declared PolyASM
/// lane, or of the module at `module` through Wasmtime.
async fn serve(
    engine: EngineOptions,
    module: &Path,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()> {
    cfg_select! {
        feature = "polyasm" => {
            let lane = engine.build()?;
            let symbol = Symbol {
                namespace: WORK_NAMESPACE.into(),
                name: WORK_NAME.into(),
            };
            let template = Arc::new(lane.open(module)?.get(&symbol)?);
            serve_template(
                move || template.instantiate(),
                server_builder,
                observer,
            )
            .await
        }
        feature = "wasmtime" => {
            let engine = engine.build()?;
            let module = engine.load::<Arch>(module)?;
            let template =
                module.get(WORK_NAMESPACE.into(), WORK_NAME.into())?;
            serve_template(
                move || template.instantiate(),
                server_builder,
                observer,
            )
            .await
        }
    }
}

/// Serves the HTTP route of the lakehouse Q6 guest beside the endpoint
/// observer.
#[derive(Debug, Parser)]
struct Args {
    /// Guest module the engine serves.
    #[arg(long)]
    module: PathBuf,

    /// Address of the endpoint observer's control socket.
    #[arg(long, default_value = "0.0.0.0:7071")]
    peer_probe_addr: SocketAddr,

    /// Runs the endpoint observer alone.
    #[arg(long)]
    observer_only: bool,

    /// Result Return port the observer watches in `--observer-only` runs.
    #[arg(long, default_value_t = 9000)]
    observed_result_return_port: u16,

    /// Registered storage endpoint port that the endpoint observer admits
    /// beside the Result Return port.
    #[arg(long, default_value_t = 7070)]
    observed_storage_port: u16,

    /// Directory holding the out-of-band Result Return trace artifacts. The
    /// guest takes this directory in the `x-lakehouse-trace-root` request
    /// header, and the server admits a request whose header repeats the value
    /// registered here.
    #[arg(
        long,
        env = "LAKEHOUSE_TRACE_ROOT",
        default_value = TRACE_ROOT,
        value_name = "DIR"
    )]
    trace_root: String,

    /// Registered background-load sources for a contention cell. The
    /// endpoint-exclusivity attestation then admits exactly the measurement
    /// client plus these declared peers, and fails the observation on any
    /// other source.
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
    /// Admits a request that names this server's own registered trace root,
    /// so the guest's trace write stays under that root.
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
        let active = state.active.take().ok_or_else(|| {
            invalid_data("an END takes an active observation")
        })?;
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
        Error::InvalidData(format_args!("Content-Length takes UTF-8 text"))
    })?;
    parse_content_length(value)
}

fn parse_content_length(value: &str) -> Result<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!(InvalidData, "Content-Length takes an unsigned decimal")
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
    // in `ManuallyDrop` borrows the socket: the handle keeps owning it.
    let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
    socket.peer_addr().map(|address| address.ip())
}

/// Adds the peers of the `/proc` socket table at `path` that hold a live
/// connection to `local_port` into `peers`, reading the table through the
/// reused `text`.
fn scan_table(
    path: &str,
    local_port: u16,
    text: &mut String,
    peers: &mut BTreeSet<IpAddr>,
) -> ::std::io::Result<()> {
    text.clear();
    File::open(path)?.read_to_string(text)?;
    for line in text.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (Some(local), Some(remote), Some(state)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if matches!(state, "06" | "07" | "0A") {
            continue;
        }
        // A torn line passes and the scan goes on: heavy connection churn (a
        // large TIME_WAIT table) tears a /proc read at times, a real peer
        // connection spans thousands of 1 ms scans, so every peer stays in
        // view and the observation stays free of spurious capture drops.
        let (Some(local), Some(remote)) =
            (proc_address(local), proc_address(remote))
        else {
            continue;
        };
        if local.port() == local_port
            && remote.port() != 0
            && !remote.ip().is_unspecified()
        {
            peers.insert(remote.ip());
        }
    }
    Ok(())
}

fn start_socket_monitor(observer: Arc<EndpointObserver>) {
    thread::spawn(move || {
        let mut text = String::new();
        let mut captured = BTreeSet::new();
        loop {
            if let Some(port) = observer.active_port() {
                captured.clear();
                let mut failed = false;
                for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
                    if scan_table(path, port, &mut text, &mut captured).is_err()
                    {
                        failed = true;
                    }
                }
                if failed {
                    observer.capture_drop(port);
                } else {
                    for &peer in &captured {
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
        .name("lakehouse-peer-observer".to_owned())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        if let Err(error) = handle_observer_control(
                            stream,
                            &control_observer,
                            result_return_port,
                        ) {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer an observer control \
                                 request: {error}"
                            );
                        }
                    }
                    Err(error) => {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to accept an observer control \
                             connection: {error}"
                        );
                        break;
                    }
                }
            }
        })?;
    Ok(observer)
}

/// Serves the single Q6 route out of one freshly instantiated guest per call.
///
/// `instantiate` answers one work of the compiled engine; one call ahead of
/// the pool's open reads the route pattern from the guest's own manifest.
async fn serve_template<W, F>(
    instantiate: F,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()>
where
    W: GuestHttpWork + 'static,
    F: Clone + Fn() -> Result<W> + Send + Sync + 'static,
{
    let mut probe = instantiate()?;
    let route: HttpRoutePatternOwned = probe.manifest()?;
    drop(probe);

    let result_return_port = server_builder.addr.port();
    let handler_instantiate = instantiate.clone();
    let handler = move || {
        let instantiate = handler_instantiate.clone();
        let observer = Arc::clone(&observer);
        Some(move |mut handle: HttpHandle| {
            let instantiate = instantiate.clone();
            let input_bytes = request_input_bytes(&handle);
            let record_id = handle
                .get_header_first("x-lakehouse-record-id")
                .map(str::to_owned);
            let phase = handle
                .get_header_first("x-lakehouse-phase")
                .map(str::to_owned);
            let admitted_trace_root = observer.admits_trace_root(
                handle.get_header_first("x-lakehouse-trace-root"),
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
                input_bytes?;
                let mut instance = instantiate()?;
                let (virtual_address, physical_address) =
                    instance.alloc_http()?;
                let mut instance: TypedGuestWork<(Arch,), (), _> =
                    instance.typed()?;
                // SAFETY: `alloc_http` answered a guest block sized and
                // aligned for exactly this type, and this call owns it; the
                // default handle initializes the block before cloning reads
                // its buffer state.
                unsafe {
                    physical_address.write(LazyHttpHandle::default());
                    physical_address.as_mut_unchecked().clone_from(&mut handle);
                }
                instance(virtual_address).await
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

fn main() -> Result<()> {
    let Args {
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
    let runtime = server.pool.rt.clone();
    runtime.try_block_on(async move {
        serve(engine, &module, server, observer).await
    })
}
