use std::{
    collections::BTreeSet,
    fs::{create_dir_all, read_to_string},
    io::{BufRead, BufReader, Read, Write},
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    default::TryDefault,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork, TypedGuestWorkCall},
        wasmtime::WasmtimeEngineBuilder,
    },
    fd::AsRawFd,
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    LazyHttpHandle, StaticHttpRouter,
};

type Arch = u32;
type Router = StaticHttpRouter<()>;

const unsafe fn erase_lifetime<'a, Params, Results, Handle>(
    call: TypedGuestWorkCall<Params, Results, &mut Handle>,
) -> TypedGuestWorkCall<Params, Results, &'a mut Handle> {
    unsafe {
        mem::transmute::<
            TypedGuestWorkCall<Params, Results, &mut Handle>,
            TypedGuestWorkCall<Params, Results, &'a mut Handle>,
        >(call)
    }
}

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    module: String,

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
    engine: WasmtimeEngineBuilder,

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

fn valid_record_id(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn valid_phase(value: &str) -> bool {
    matches!(value, "warmup" | "timed" | "oracle")
}

fn proc_ip(value: &str) -> std::io::Result<IpAddr> {
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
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
            for word in bytes.chunks_exact_mut(4) {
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
        // heavy connection churn (large TIME_WAIT table) a single /proc read can
        // momentarily yield a torn line. A real peer connection spans thousands
        // of 1 ms scans, so skipping one malformed line cannot hide a peer, and
        // this avoids spurious capture drops that would void an otherwise-clean
        // observation.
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

fn peer_ip(fd: i32) -> std::io::Result<IpAddr> {
    let mut address: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut length =
        libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>())
            .map_err(|_| invalid_data("sockaddr length overflow"))?;
    let status = unsafe {
        libc::getpeername(
            fd,
            (&raw mut address).cast::<libc::sockaddr>(),
            &raw mut length,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    match i32::from(address.ss_family) {
        libc::AF_INET => {
            let address =
                unsafe { &*((&raw const address).cast::<libc::sockaddr_in>()) };
            Ok(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into())
        }
        libc::AF_INET6 => {
            let address = unsafe {
                &*((&raw const address).cast::<libc::sockaddr_in6>())
            };
            Ok(Ipv6Addr::from(address.sin6_addr.s6_addr).into())
        }
        _ => Err(invalid_data("unsupported peer address family")),
    }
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

async fn serve(
    module_path: String,
    engine_builder: WasmtimeEngineBuilder,
    server_builder: HttpServerPoolBuilder,
    observer: Arc<EndpointObserver>,
) -> Result<()> {
    let engine = engine_builder.build()?;
    let module = engine.load::<Arch>(&module_path)?;
    let template = module.get("rpc".into(), "http".into())?;

    let mut probe = template.instantiate()?;
    let route: HttpRoutePatternOwned = probe.manifest()?;
    drop(probe);

    let result_return_port = server_builder.addr.port();
    let handler = move || {
        let mut work: TypedGuestWork<(Arch,), (), _> =
            template.instantiate().ok()?.typed().ok()?;
        let (virtual_address, physical_address) =
            work.alloc_uninit::<LazyHttpHandle<Arch>>().ok()?;
        let observer = Arc::clone(&observer);
        Some(move |mut handle: HttpHandle| {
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
            unsafe {
                physical_address.as_mut_unchecked().clone_from(&mut handle)
            };
            unsafe { erase_lifetime(work(virtual_address)) }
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
        serve(module, engine, server, observer).await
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
}
