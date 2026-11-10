//! Serves CNV1 over WebSocket with one Wasm guest instance per connection.

use std::{
    cell::Cell,
    fs,
    future::poll_fn,
    io::Write,
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    rc::Rc,
    sync::{Arc, mpsc},
    task::Poll,
    time::Duration,
};

use clap::{CommandFactory, FromArgMatches, Parser, parser::ValueSource};
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::bail,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    runtime::{WorkId, spawn_local},
};
use wasm_direct_example_web::workspace::Workspace;

mod backend;
mod consts;

/// Command-line arguments of the CNV1 server.
#[derive(Parser)]
struct Args {
    /// Wasm guest module; the example guest stands in when it is absent.
    #[arg(long, env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    /// New file image the backend creates and serves; the command line wins
    /// over an `EXAMPLE_NVME_DEVICE` environment value.
    #[arg(long, env = "EXAMPLE_CNV1_FILE")]
    file_new: Option<PathBuf>,
    /// Capacity in bytes of a new file image, in whole 4096-byte blocks.
    #[arg(long, env = "EXAMPLE_CNV1_FILE_BYTES", default_value_t = consts::backend::FILE_CAPACITY)]
    file_bytes: u64,
    /// NVMe namespace block device the backend serves read-only; the command
    /// line wins over an `EXAMPLE_CNV1_FILE` environment value.
    #[arg(long, env = "EXAMPLE_NVME_DEVICE")]
    nvme_readonly: Option<PathBuf>,
    /// Eight complete NVMe namespaces, comma-separated, for direct guest eDMA.
    #[arg(long, value_delimiter = ',')]
    nvme_devices: Vec<PathBuf>,
    /// Enables writes through the explicitly selected eight-device namespace.
    #[arg(long, requires = "nvme_devices")]
    nvme_write: bool,
    /// Listening address; a remote address also requires an admitted peer.
    #[arg(
        long,
        alias = "bind",
        env = "EXAMPLE_CNV1_LISTEN",
        default_value = "127.0.0.1:9098"
    )]
    listen: SocketAddr,
    /// Sole admitted client IP for a remote listening address.
    #[arg(long)]
    peer: Option<IpAddr>,
    /// File receiving the listening record once the server listens.
    #[arg(long, env = "EXAMPLE_CNV1_ANNOUNCE")]
    announce: Option<PathBuf>,
    /// Connections the server accepts before it ends.
    #[arg(
        long,
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    connections: u32,
    /// Concurrent connection workers, each with its own single-thread runtime.
    #[arg(
        long,
        env = "EXAMPLE_CNV1_PARALLEL_CONNECTIONS",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    parallel_connections: u32,
    /// Runtime threads that share the admitted connections; zero uses one per
    /// connection.
    #[arg(long, default_value_t = 0)]
    worker_threads: u32,
    /// Linux CPUs assigned cyclically to workers; omission inherits affinity.
    #[arg(
        long,
        env = "EXAMPLE_CNV1_WORKER_CPUS",
        value_delimiter = ',',
        value_parser = clap::value_parser!(u16).range(0..1024)
    )]
    worker_cpus: Vec<u16>,
    /// Assigns a connection to an available worker on its receive CPU first.
    #[arg(long, requires = "worker_cpus")]
    receive_local_workers: bool,
    /// Maximum packets per direct connection, including receive, I/O and send.
    #[arg(
        long,
        env = "EXAMPLE_CNV1_REQUEST_DEPTH",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..=32)
    )]
    request_depth: u32,
    /// Socket send and receive buffer request in bytes; zero uses system
    /// sizing.
    #[arg(long, default_value_t = 0)]
    socket_bytes: u32,
    /// Separate receive buffer request; zero keeps socket-bytes sizing.
    #[arg(long, default_value_t = 0)]
    receive_socket_bytes: u32,
    /// Maximum socket pacing rate in bytes per second; zero keeps TCP sizing.
    #[arg(long, default_value_t = 0)]
    socket_pacing_bytes: u64,
    /// Prepares the guest packet pool in a resident huge-page arena.
    #[arg(long)]
    guest_huge_pages: bool,
    /// Unmasks each completed receive directly in its guest packet region.
    #[arg(long)]
    incremental_mask: bool,
    /// Maximum bytes in one receive before incremental unmasking.
    #[arg(long, default_value_t = 1048608, value_parser = clap::value_parser!(u32).range(4096..=1048608))]
    receive_span_bytes: u32,
    /// Sends completed binary responses by request ID ahead of pending reads.
    #[arg(long)]
    ready_replies: bool,
    /// Reuses each WRITE packet after its completion before receiving again.
    #[arg(long)]
    reuse_write_packet: bool,
    /// Streams READ replies through aligned guest ranges; zero fills each
    /// complete request before sending it.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=1048576))]
    read_stream_bytes: u32,
    /// Number of aligned ranges retained by a streaming READ response.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(2..=16))]
    read_stream_ranges: u32,
    /// Receives WRITE payloads through aligned guest ranges; zero receives
    /// the complete payload before device submission.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=1048576))]
    write_stream_bytes: u32,
    /// Number of guest ranges retained through streaming WRITE completions.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(2..=16))]
    write_stream_ranges: u32,
    /// Bytes per device stripe in the direct namespace.
    #[arg(long, default_value_t = 1048576)]
    stripe_bytes: u64,
    /// Cargo executable that builds the example guest.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path starts at the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Root of the generated example inputs; `examples` inside the target
    /// directory stands in when it is absent.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,

    /// eDMA kind, log level and export of the runtime that drives the guests.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// Parses the command line and serves the connections on the runtime it
/// names.
fn main() -> Result<()> {
    let matches = Args::command().get_matches();
    let mut args =
        Args::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    let from_command_line =
        |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    if !args.nvme_devices.is_empty() {
        if from_command_line("file_new") || from_command_line("nvme_readonly") {
            bail!(InvalidInput, "choose one namespace source");
        }
        args.file_new = None;
        args.nvme_readonly = None;
    }
    match (args.file_new.is_some(), args.nvme_readonly.is_some()) {
        (true, true)
            if from_command_line("file_new")
                && !from_command_line("nvme_readonly") =>
        {
            args.nvme_readonly = None;
        }
        (true, true)
            if from_command_line("nvme_readonly")
                && !from_command_line("file_new") =>
        {
            args.file_new = None;
        }
        (true, true) => {
            bail!(InvalidInput, "choose one of --file-new and --nvme-readonly")
        }
        _ => {}
    }
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );
    serve(args)
}

/// Starts the backend, reports its listening record and serves the
/// connections.
fn serve(args: Args) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    if !args.worker_cpus.is_empty() {
        bail!(InvalidInput, "worker CPU affinity requires Linux");
    }
    if !args.listen.ip().is_loopback() && args.peer.is_none() {
        bail!(InvalidInput, "a remote listening address requires --peer");
    }
    let workspace =
        Workspace::new(args.cargo, &args.target_dir, args.data_root);
    let backend = Arc::new(if !args.nvme_devices.is_empty() {
        backend::Backend::nvme_devices(&args.nvme_devices, args.nvme_write)?
    } else {
        match (args.file_new, args.nvme_readonly) {
            (_, Some(path)) => backend::Backend::nvme_readonly(&path)?,
            (Some(path), None) => {
                backend::Backend::file_new(&path, args.file_bytes)?
            }
            (None, None) => backend::Backend::file_new(
                &workspace.work_dir("cnv1")?.join("namespace.bin"),
                args.file_bytes,
            )?,
        }
    });
    if args.request_depth > 1 && !backend.direct() {
        bail!(
            InvalidInput,
            "request depth above one requires direct devices"
        );
    }
    if !matches!(args.stripe_bytes, 65536 | 1048576) {
        bail!(InvalidInput, "direct stripes use 64 KiB or 1 MiB");
    }
    if args.read_stream_bytes > 0
        && (!backend.direct() || !args.read_stream_bytes.is_multiple_of(4096))
    {
        bail!(
            InvalidInput,
            "READ streaming requires aligned direct-device spans"
        );
    }
    if args.write_stream_bytes > 0
        && (!backend.direct() || !args.write_stream_bytes.is_multiple_of(4096))
    {
        bail!(
            InvalidInput,
            "WRITE streaming requires aligned direct-device spans"
        );
    }
    let module = match args.module {
        Some(path) => path,
        None => workspace.wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )?,
    };
    let bytes = Arc::new(std::fs::read(module)?);
    let listener = TcpListener::bind(args.listen)?;
    // TCP negotiates its receive-window scale during the handshake. Set the
    // inherited receive capacity before publishing the listening endpoint.
    let receive_bytes = if args.receive_socket_bytes > 0 {
        args.receive_socket_bytes
    } else {
        args.socket_bytes
    };
    if receive_bytes > 0 {
        let receive_bytes =
            i32::try_from(receive_bytes).map_err(std::io::Error::other)?;
        if unsafe {
            libc::setsockopt(
                listener.as_raw_fd(),
                consts::connection::SOL_SOCKET,
                consts::connection::SO_RCVBUF,
                (&raw const receive_bytes).cast(),
                libc::socklen_t::from_usize_or_max(std::mem::size_of_val(
                    &receive_bytes,
                )),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let (ready, started) = mpsc::channel();
    let capacity = args.parallel_connections.min(args.connections);
    let worker_count = if args.worker_threads == 0 {
        capacity
    } else {
        args.worker_threads.min(capacity)
    };
    let mut workers = Vec::new();
    let mut senders = Vec::new();
    let mut worker_cpus = Vec::with_capacity(worker_count.to_usize());
    for index in 0..worker_count {
        let cpu = if args.worker_cpus.is_empty() {
            None
        } else {
            Some(args.worker_cpus[index.to_usize() % args.worker_cpus.len()])
        };
        worker_cpus.push(cpu);
        let runtime = args.runtime.clone();
        let bytes = bytes.clone();
        let backend = backend.clone();
        let (sender, incoming) = mpsc::channel();
        let (signal, notified) = UnixStream::pair()?;
        senders.push((sender, signal));
        let slots = capacity / worker_count
            + u32::from(index < capacity % worker_count);
        let ready = ready.clone();
        let request_depth = args.request_depth;
        let socket_bytes = args.socket_bytes;
        let receive_socket_bytes = args.receive_socket_bytes;
        let guest_huge_pages = args.guest_huge_pages;
        let incremental_mask = args.incremental_mask;
        let receive_span_bytes = args.receive_span_bytes;
        let ready_replies = args.ready_replies;
        let reuse_write_packet = args.reuse_write_packet;
        let read_stream_bytes = args.read_stream_bytes;
        let read_stream_ranges = args.read_stream_ranges;
        let write_stream_bytes = args.write_stream_bytes;
        let write_stream_ranges = args.write_stream_ranges;
        let stripe_bytes = args.stripe_bytes;
        workers.push(
            std::thread::Builder::new()
                .name(format!("cnv1-guest-{index}"))
                .spawn(move || {
                    #[cfg(target_os = "linux")]
                    if let Some(cpu) = cpu {
                        wasm_direct_core::cpu::CpuSet::one(usize::from(cpu))
                            .apply()?;
                    }
                    connection_worker(
                        runtime,
                        bytes,
                        backend,
                        Worker {
                            incoming,
                            notified,
                            slots,
                            ready,
                            index,
                        },
                        Sockets {
                            socket_bytes,
                            receive_socket_bytes,
                            guest_huge_pages,
                        },
                        backend::GuestSettings {
                            request_depth,
                            incremental_mask,
                            ready_replies,
                            reuse_write_packet,
                            receive_span_bytes,
                            read_stream_bytes,
                            read_stream_ranges,
                            write_stream_bytes,
                            write_stream_ranges,
                            stripe_bytes,
                        },
                    )
                })?,
        );
    }
    drop(ready);
    let mut available = vec![0u32; worker_count.to_usize()];
    let total_slots = u64::from(capacity);
    for _ in 0..total_slots {
        available[started.recv().map_err(std::io::Error::other)?.to_usize()] +=
            1;
    }
    let worker_limits = available.clone();
    let record = ::wasm_direct_example_web::json::json!({
        "address": listener.local_addr()?.to_string(),
        "backend": backend.kind(),
        "blockSize": backend.block_size,
        "capacity": backend.capacity,
        "edma": args.runtime.edma.edma_kind.to_string(),
        "event": "listening",
        "pid": std::process::id(),
        "nsid": backend.nsid,
        "parallel_connections": capacity,
        "worker_threads": worker_count,
        "receive_local_workers": args.receive_local_workers,
        "connection_placement": "receive CPU within one connection of the least occupied worker, then occupancy",
        "connection_polling": "one local runtime work per connection",
        "maximum_worker_connections": capacity.div_ceil(worker_count),
        "request_depth": args.request_depth,
        "socket_bytes": args.socket_bytes,
        "receive_socket_bytes": args.receive_socket_bytes,
        "listener_receive_bytes": receive_bytes,
        "socket_pacing_bytes": args.socket_pacing_bytes,
        "guest_huge_pages": args.guest_huge_pages,
        "incremental_mask": args.incremental_mask,
        "receive_span_bytes": args.receive_span_bytes,
        "ready_replies": args.ready_replies,
        "reuse_write_packet": args.reuse_write_packet,
        "read_stream_bytes": args.read_stream_bytes,
        "read_stream_ranges": args.read_stream_ranges,
        "write_stream_bytes": args.write_stream_bytes,
        "write_stream_ranges": args.write_stream_ranges,
        "packet_bytes": (1024 * 1024 + 4096) * u64::from(args.request_depth),
        "worker_cpus": worker_cpus,
        "readonly": backend.readonly,
        "peer": args.peer.map(|ip| ip.to_string()),
        "directIo": backend.direct(),
        "devices": args.nvme_devices,
        "deviceCapacities": backend.device_capacities(),
        "stripeBytes": if backend.direct() { args.stripe_bytes } else { 0 },
    });
    if let Some(path) = args.announce {
        // The rename publishes the whole record at once.
        let partial = path.with_extension("partial");
        fs::write(&partial, record.to_string())?;
        fs::rename(&partial, &path)?;
    }
    ::wasm_direct_core::tracing::info!(%record, "the backend listens");
    let mut conn = 1;
    while conn <= args.connections {
        let (stream, address) = listener.accept()?;
        if args.peer.is_some_and(|peer| peer != address.ip()) {
            if let Err(error) = stream.shutdown(Shutdown::Both) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to shut a connection down: {error}"
                );
            }
            continue;
        }
        if args.socket_pacing_bytes > 0 {
            let rate = args.socket_pacing_bytes;
            let result = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    consts::connection::SOL_SOCKET,
                    consts::connection::SO_MAX_PACING_RATE,
                    (&raw const rate).cast(),
                    libc::socklen_t::from_usize_or_max(std::mem::size_of_val(
                        &rate,
                    )),
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        for worker in started.try_iter() {
            available[worker.to_usize()] += 1;
        }
        if available.iter().map(|slots| u64::from(*slots)).sum::<u64>()
            <= total_slots - u64::from(capacity)
        {
            available
                [started.recv().map_err(std::io::Error::other)?.to_usize()] +=
                1;
            for worker in started.try_iter() {
                available[worker.to_usize()] += 1;
            }
        }
        let mut receive_cpu = -1i32;
        if args.receive_local_workers {
            let mut size = libc::socklen_t::from_usize_or_max(
                std::mem::size_of_val(&receive_cpu),
            );
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    consts::connection::SOL_SOCKET,
                    consts::connection::SO_INCOMING_CPU,
                    (&raw mut receive_cpu).cast(),
                    &raw mut size,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        let least_occupied = (0..available.len())
            .filter(|index| available[*index] > 0)
            .map(|index| worker_limits[index] - available[index])
            .min()
            .unwrap();
        let worker = (0..available.len())
            .filter(|index| available[*index] > 0)
            .max_by_key(|index| {
                (
                    worker_cpus[*index].map(i32::from) == Some(receive_cpu)
                        && worker_limits[*index] - available[*index]
                            <= least_occupied + 1,
                    std::cmp::Reverse(
                        worker_limits[*index] - available[*index],
                    ),
                    available[*index],
                    std::cmp::Reverse(*index),
                )
            })
            .unwrap();
        available[worker] -= 1;
        if args.receive_local_workers {
            ::wasm_direct_core::tracing::info!(
                "{}",
                ::wasm_direct_example_web::json::json!({
                    "event": "connection-placement",
                    "connection": conn,
                    "worker": worker,
                    "cpu": worker_cpus[worker],
                    "receive_cpu": receive_cpu,
                })
            );
        }
        let (sender, signal) = &mut senders[worker];
        sender.send((stream, conn)).map_err(std::io::Error::other)?;
        signal.write_all(&[1])?;
        conn += 1;
    }
    drop(senders);
    for worker in workers {
        worker
            .join()
            .map_err(|_| std::io::Error::other("connection worker ended"))??;
    }
    Ok(())
}

/// The channels and slots one connection worker owns.
struct Worker {
    incoming: mpsc::Receiver<(TcpStream, u32)>,
    notified: UnixStream,
    slots: u32,
    ready: mpsc::Sender<u32>,
    index: u32,
}

/// The socket buffer sizes and page advice of one worker's connections.
#[derive(Copy, Clone)]
struct Sockets {
    socket_bytes: u32,
    receive_socket_bytes: u32,
    guest_huge_pages: bool,
}

/// Polls admitted connections on one thread-local runtime and module.
fn connection_worker(
    runtime: RuntimeBuilder,
    bytes: Arc<Vec<u8>>,
    backend: Arc<backend::Backend>,
    worker: Worker,
    sockets: Sockets,
    guest: backend::GuestSettings,
) -> Result<()> {
    let Worker {
        incoming,
        notified,
        slots,
        ready,
        index: worker_index,
    } = worker;
    let Sockets {
        socket_bytes,
        receive_socket_bytes,
        guest_huge_pages,
    } = sockets;
    let request_depth = guest.request_depth;
    runtime.try_block_on(async move {
        let engine = WasmtimeEngineBuilder::default().build()?;
        let module = engine.load_bytes::<u32>(&bytes)?;
        let template = module.get("converged".into(), "serve".into())?;
        let arena_template =
            module.get("converged".into(), "serve-arena".into())?;
        for _ in 0..slots {
            ready.send(worker_index).map_err(std::io::Error::other)?;
        }
        async fn notification(stream: &UnixStream) -> Result<u64> {
            let mut byte = [0u8; 1];
            unsafe {
                wasm_direct_core::builtins::socket::recv_raw(
                    stream.as_raw_fd(), byte.as_mut_ptr().cast(), 1, false,
                ).await
            }
        }
        let active = Rc::new(Cell::new(0usize));
        let parent = WorkId::current();
        let mut wake = Some(Box::pin(notification(&notified)));
        let mut closing = false;
        poll_fn(|cx| {
            if let Some(alert) = wake.as_mut()
                && let Poll::Ready(count) = alert.as_mut().poll(cx)
            {
                wake = None;
                if count? == 0 {
                    closing = true;
                } else {
                    let (stream, conn) = incoming.try_recv().map_err(std::io::Error::other)?;
                    let backend = backend.clone();
                    let template = template.clone();
                    let arena_template = arena_template.clone();
                    active.set(active.get() + 1);
                    let active_connection = active.clone();
                    let ready_connection = ready.clone();
                    spawn_local(async move {
                        let result: Result<()> = async move {
            // A client and the backend idle between requests as long as the
            // client keeps its connection; the guest waits 15 seconds for each
            // completion.
            stream.set_nodelay(true)?;
            #[cfg(target_os = "linux")]
            for (option, requested) in [
                (consts::connection::SO_SNDBUF, socket_bytes),
                (consts::connection::SO_RCVBUF, if receive_socket_bytes > 0 {
                    receive_socket_bytes
                } else {
                    socket_bytes
                }),
            ] {
                if requested > 0 {
                    let bytes = i32::try_from(requested)
                        .map_err(std::io::Error::other)?;
                    if unsafe {
                        libc::setsockopt(
                            stream.as_raw_fd(),
                            consts::connection::SOL_SOCKET,
                            option,
                            core::ptr::from_ref(&bytes).cast(),
                            4,
                        )
                    } != 0
                    {
                        return Err(std::io::Error::last_os_error().into());
                    }
                }
            }
            stream.set_write_timeout(Some(Duration::from_secs(30)))?;
            let (guest_side, mut host_side) = UnixStream::pair()?;
            guest_side.set_read_timeout(Some(Duration::from_secs(15)))?;
            guest_side.set_write_timeout(Some(Duration::from_secs(15)))?;
            host_side.set_write_timeout(Some(Duration::from_secs(15)))?;
            let worker = if backend.direct() {
                backend.send_geometry(&mut host_side, guest)?;
                None
            } else {
                let owned = backend.clone();
                Some(std::thread::spawn(move || owned.bridge(host_side, conn)))
            };
            // Both descriptors stay owned here until the guest future
            // completes. Shutdown releases a backend blocked on
            // receive even after a trap.
            let outcome = async {
                if guest_huge_pages {
                    cfg_select! {
                        target_os = "linux" => {
                            use self::consts::connection::HUGE;
                            let bytes = request_depth * (1024 * 1024 + 4096);
                            let length = bytes.div_ceil(HUGE) * HUGE;
                            let mut guest: TypedGuestWork<
                                (i32, i32, u32, u32, u32),
                                u32,
                                _,
                            > = arena_template.instantiate()?.typed()?;
                            let (base, pointer) =
                                guest.alloc_raw(length + HUGE, 4096)?;
                            let aligned = pointer
                                .expose_provenance()
                                .div_ceil(HUGE.to_usize())
                                * HUGE.to_usize();
                            let displacement =
                                u32::from_usize_or_max(aligned - pointer.addr());
                            // Prepare physical backing before the guest
                            // submits socket or device I/O. Its virtual
                            // address stays fixed throughout the connection.
                            for advice in [
                                consts::connection::MADV_HUGEPAGE,
                                consts::connection::MADV_POPULATE_WRITE,
                                consts::connection::MADV_COLLAPSE,
                            ] {
                                if unsafe {
                                    libc::madvise(
                                        core::ptr::with_exposed_provenance_mut::<
                                            libc::c_void,
                                        >(aligned),
                                        length.to_usize(),
                                        advice,
                                    )
                                } != 0
                                {
                                    return Err(
                                        std::io::Error::last_os_error().into(),
                                    );
                                }
                            }
                            return guest(
                                stream.as_raw_fd(),
                                guest_side.as_raw_fd(),
                                conn,
                                base + displacement,
                                length,
                            )
                            .await;
                        }
                        _ => {
                            bail!(
                                Unsupported,
                                "guest huge-page advice requires Linux"
                            );
                        }
                    }
                }
                let mut guest: TypedGuestWork<(i32, i32, u32), u32, _> =
                    template.instantiate()?.typed()?;
                guest(stream.as_raw_fd(), guest_side.as_raw_fd(), conn).await
            }
            .await;
            if let Err(error) = guest_side.shutdown(Shutdown::Both) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to shut the guest socket down: {error}"
                );
            }
            if let Err(error) = stream.shutdown(Shutdown::Both) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to shut a connection down: {error}"
                );
            }
            drop((guest_side, stream));
            let backend_outcome = worker.map(|worker| worker.join());
            ::wasm_direct_core::tracing::info!(
                connection = conn,
                guest = ?outcome,
                backend = ?backend_outcome,
                "connection closed"
            );
                            Ok(())
                        }.await;
                        if let Err(error) = result {
                            ::wasm_direct_core::tracing::warn!(%error, "connection ended");
                        }
                        active_connection.set(active_connection.get() - 1);
                        if ready_connection.send(worker_index).is_err() {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to report a free worker"
                            );
                        }
                        parent.wake();
                    });
                    wake = Some(Box::pin(notification(&notified)));
                    cx.waker().wake_by_ref();
                }
            }
            if closing && active.get() == 0 { Poll::Ready(Ok(())) } else { Poll::Pending }
        }).await
    })
}
