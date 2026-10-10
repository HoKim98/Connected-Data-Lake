//! Serves CNV1 over WebSocket: one Wasm guest instance per connection, bridged
//! to a file image or a read-only NVMe namespace block device.

use std::{
    fs,
    net::{Shutdown, SocketAddr, TcpListener},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::Arc,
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
    /// NVMe namespace block device the backend serves read-only; the command
    /// line wins over an `EXAMPLE_CNV1_FILE` environment value.
    #[arg(long, env = "EXAMPLE_NVME_DEVICE")]
    nvme_readonly: Option<PathBuf>,
    /// Loopback address the server listens on.
    #[arg(long, env = "EXAMPLE_CNV1_LISTEN", default_value = "127.0.0.1:9098")]
    listen: SocketAddr,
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
    let runtime = args.runtime.clone();
    runtime.try_block_on(serve(args))
}

/// Starts the backend, reports its listening record and serves the
/// connections.
async fn serve(args: Args) -> Result<()> {
    if !args.listen.ip().is_loopback() {
        bail!(InvalidInput, "the example binds a loopback address");
    }
    let workspace =
        Workspace::new(args.cargo, &args.target_dir, args.data_root);
    let backend = Arc::new(match (args.file_new, args.nvme_readonly) {
        (_, Some(path)) => backend::Backend::nvme_readonly(&path)?,
        (Some(path), None) => backend::Backend::file_new(&path)?,
        (None, None) => backend::Backend::file_new(
            &workspace.work_dir("cnv1")?.join("namespace.bin"),
        )?,
    });
    let module = match args.module {
        Some(path) => path,
        None => workspace.wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )?,
    };
    let engine = WasmtimeEngineBuilder::default().build()?;
    let bytes = std::fs::read(module)?;
    let module = engine.load_bytes::<u32>(&bytes)?;
    let template = module.get("converged".into(), "serve".into())?;
    let listener = TcpListener::bind(args.listen)?;
    let record = ::wasm_direct_example_web::json::json!({
        "address": listener.local_addr()?.to_string(),
        "backend": backend.kind(),
        "blockSize": backend.block_size,
        "capacity": backend.capacity,
        "event": "listening",
        "nsid": backend.nsid,
        "readonly": backend.readonly,
    });
    if let Some(path) = args.announce {
        // The rename publishes the whole record at once.
        let partial = path.with_extension("partial");
        fs::write(&partial, record.to_string())?;
        fs::rename(&partial, &path)?;
    }
    ::wasm_direct_core::tracing::info!(%record, "the backend listens");
    for conn in 1..=args.connections {
        let (stream, _) = listener.accept()?;
        // A client and the backend idle between requests as long as the
        // client keeps its connection; the guest waits 15 seconds for each
        // completion.
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let (guest_side, host_side) = UnixStream::pair()?;
        guest_side.set_read_timeout(Some(Duration::from_secs(15)))?;
        guest_side.set_write_timeout(Some(Duration::from_secs(15)))?;
        host_side.set_write_timeout(Some(Duration::from_secs(15)))?;
        let owned = backend.clone();
        let worker = std::thread::spawn(move || owned.bridge(host_side, conn));
        // Both descriptors stay owned here until the guest future completes.
        // Shutdown releases a backend blocked on receive even after a trap.
        let outcome = async {
            let mut guest: TypedGuestWork<(i32, i32, u32), u32, _> =
                template.instantiate()?.typed()?;
            guest(stream.as_raw_fd(), guest_side.as_raw_fd(), conn).await
        }
        .await;
        let _ = guest_side.shutdown(Shutdown::Both);
        let _ = stream.shutdown(Shutdown::Both);
        drop((guest_side, stream));
        let backend_outcome = worker.join();
        ::wasm_direct_core::tracing::info!(
            connection = conn,
            guest = ?outcome,
            backend = ?backend_outcome,
            "connection closed"
        );
        // A malformed client leaves the next connection to the next guest.
    }
    Ok(())
}
