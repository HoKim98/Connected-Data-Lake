//! Serves CNV1 over WebSocket: one Wasm guest instance per connection, bridged
//! to a file image or a read-only NVMe namespace.

use std::{
    io::{self, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use clap::Parser;
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::bail,
    result::Result,
};

mod backend;
mod consts;

/// Command-line arguments of the CNV1 server.
#[derive(Parser)]
struct Args {
    /// Wasm guest module; the example guest stands in when it is absent.
    #[arg(long, env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    /// New file image the backend creates and serves.
    #[arg(long, env = "EXAMPLE_CNV1_FILE", conflicts_with = "nvme_readonly")]
    file_new: Option<PathBuf>,
    /// NVMe namespace the backend serves read-only.
    #[arg(long, env = "EXAMPLE_NVME_DEVICE", conflicts_with = "file_new")]
    nvme_readonly: Option<PathBuf>,
    /// Loopback address the server listens on.
    #[arg(long, env = "EXAMPLE_CNV1_LISTEN", default_value = "127.0.0.1:9098")]
    listen: SocketAddr,
    /// Connections the server accepts before it ends.
    #[arg(
        long,
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    connections: u32,
}

/// Starts the backend, writes its listening record to stdout and serves the
/// connections.
#[wasm_direct_core::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        bail!(
            InvalidInput,
            "this unauthenticated example binds loopback alone"
        );
    }
    let backend = Arc::new(match (args.file_new, args.nvme_readonly) {
        (Some(path), None) => backend::Backend::file_new(&path)?,
        (None, Some(path)) => backend::Backend::nvme_readonly(&path)?,
        (None, None) => backend::Backend::file_new(
            &wasm_direct_example_base::work_dir("cnv1")?.join("namespace.bin"),
        )?,
        (Some(_), Some(_)) => {
            bail!(InvalidInput, "choose one of --file-new and --nvme-readonly")
        }
    });
    let module = match args.module {
        Some(path) => path,
        None => wasm_direct_example_base::wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )?,
    };
    let engine = WasmtimeEngineBuilder::default().build()?;
    let bytes = std::fs::read(module)?;
    if !bytes.starts_with(b"\0asm") {
        bail!(InvalidData, "the module is no Wasm module");
    }
    let module = engine.load_bytes::<u32>(&bytes)?;
    let template = module.get("converged".into(), "serve".into())?;
    let listener = TcpListener::bind(args.listen)?;
    writeln!(
        io::stdout(),
        "{}",
        wasm_direct_example_web::json::json!({
            "address": listener.local_addr()?.to_string(),
            "backend": backend.kind(),
            "blockSize": backend.block_size,
            "capacity": backend.capacity,
            "event": "listening",
            "nsid": backend.nsid,
            "readonly": backend.readonly,
        })
    )?;
    for conn in 1..=args.connections {
        let (stream, _) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let (guest_side, host_side) = UnixStream::pair()?;
        guest_side.set_read_timeout(Some(Duration::from_secs(15)))?;
        guest_side.set_write_timeout(Some(Duration::from_secs(15)))?;
        host_side.set_read_timeout(Some(Duration::from_secs(35)))?;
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
