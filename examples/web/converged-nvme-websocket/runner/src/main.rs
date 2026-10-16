//! Serves CNV1 over WebSocket with one Wasm guest instance per connection.

use std::{
    fs,
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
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
    result::Result,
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
    let module = match args.module {
        Some(path) => path,
        None => workspace.wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )?,
    };
    let bytes = Arc::new(std::fs::read(module)?);
    let listener = TcpListener::bind(args.listen)?;
    let (sender, incoming) = mpsc::channel();
    let incoming = Arc::new(Mutex::new(incoming));
    let (ready, started) = mpsc::channel();
    let worker_count = args.parallel_connections.min(args.connections);
    let mut workers = Vec::new();
    for index in 0..worker_count {
        let runtime = args.runtime.clone();
        let bytes = bytes.clone();
        let backend = backend.clone();
        let incoming = incoming.clone();
        let ready = ready.clone();
        workers.push(
            std::thread::Builder::new()
                .name(format!("cnv1-guest-{index}"))
                .spawn(move || {
                    connection_worker(runtime, bytes, backend, incoming, ready)
                })?,
        );
    }
    drop(ready);
    for _ in 0..worker_count {
        started.recv().map_err(std::io::Error::other)?;
    }
    let record = ::wasm_direct_example_web::json::json!({
        "address": listener.local_addr()?.to_string(),
        "backend": backend.kind(),
        "blockSize": backend.block_size,
        "capacity": backend.capacity,
        "edma": args.runtime.edma.edma_kind.to_string(),
        "event": "listening",
        "pid": std::process::id(),
        "nsid": backend.nsid,
        "parallel_connections": worker_count,
        "readonly": backend.readonly,
        "peer": args.peer.map(|ip| ip.to_string()),
        "directIo": backend.direct(),
        "devices": args.nvme_devices,
        "deviceCapacities": backend.device_capacities(),
        "stripeBytes": if backend.direct() { 1024 * 1024 } else { 0 },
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
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }
        sender.send((stream, conn)).map_err(std::io::Error::other)?;
        conn += 1;
    }
    drop(sender);
    for worker in workers {
        worker
            .join()
            .map_err(|_| std::io::Error::other("connection worker ended"))??;
    }
    Ok(())
}

/// Runs one connection at a time with a thread-local runtime and module.
fn connection_worker(
    runtime: RuntimeBuilder,
    bytes: Arc<Vec<u8>>,
    backend: Arc<backend::Backend>,
    incoming: Arc<Mutex<mpsc::Receiver<(TcpStream, u32)>>>,
    ready: mpsc::Sender<()>,
) -> Result<()> {
    runtime.try_block_on(async move {
        let engine = WasmtimeEngineBuilder::default().build()?;
        let module = engine.load_bytes::<u32>(&bytes)?;
        let template = module.get("converged".into(), "serve".into())?;
        ready.send(()).map_err(std::io::Error::other)?;
        drop(ready);
        loop {
            let connection = {
                let incoming = incoming.lock().map_err(|_| {
                    std::io::Error::other("connection queue ended")
                })?;
                incoming.recv()
            };
            let Ok((stream, conn)) = connection else {
                break;
            };
            // A client and the backend idle between requests as long as the
            // client keeps its connection; the guest waits 15 seconds for each
            // completion.
            stream.set_nodelay(true)?;
            stream.set_write_timeout(Some(Duration::from_secs(30)))?;
            let (guest_side, mut host_side) = UnixStream::pair()?;
            guest_side.set_read_timeout(Some(Duration::from_secs(15)))?;
            guest_side.set_write_timeout(Some(Duration::from_secs(15)))?;
            host_side.set_write_timeout(Some(Duration::from_secs(15)))?;
            let worker = if backend.direct() {
                backend.send_geometry(&mut host_side)?;
                None
            } else {
                let owned = backend.clone();
                Some(std::thread::spawn(move || owned.bridge(host_side, conn)))
            };
            // Both descriptors stay owned here until the guest future
            // completes. Shutdown releases a backend blocked on
            // receive even after a trap.
            let outcome = async {
                let mut guest: TypedGuestWork<(i32, i32, u32), u32, _> =
                    template.instantiate()?.typed()?;
                guest(stream.as_raw_fd(), guest_side.as_raw_fd(), conn).await
            }
            .await;
            let _ = guest_side.shutdown(Shutdown::Both);
            let _ = stream.shutdown(Shutdown::Both);
            drop((guest_side, stream));
            let backend_outcome = worker.map(|worker| worker.join());
            ::wasm_direct_core::tracing::info!(
                connection = conn,
                guest = ?outcome,
                backend = ?backend_outcome,
                "connection closed"
            );
            // A malformed client leaves the next connection to the next guest.
        }
        Ok(())
    })
}
