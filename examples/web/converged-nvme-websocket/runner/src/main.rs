use std::{
    net::{Shutdown, SocketAddr, TcpListener},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    result::Result,
};
mod backend;
#[path = "../../guest/src/protocol.rs"]
mod protocol;

use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(long, env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    #[arg(
        long,
        env = "EXAMPLE_CNV1_FIXTURE",
        conflicts_with = "nvme_readonly"
    )]
    fixture_new: Option<PathBuf>,
    #[arg(long, env = "EXAMPLE_NVME_DEVICE", conflicts_with = "fixture_new")]
    nvme_readonly: Option<PathBuf>,
    #[arg(long, env = "EXAMPLE_CNV1_LISTEN", default_value = "127.0.0.1:9098")]
    listen: SocketAddr,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    connections: u32,
    #[arg(long)]
    verify_readonly: bool,
}

#[wasm_direct_core::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let listen = args.listen;
    let connections = args.connections;
    let verify = args.verify_readonly;
    let nvme = args.nvme_readonly;
    let fixture = match (args.fixture_new, nvme.is_some()) {
        (Some(path), _) => Some(path),
        (None, true) => None,
        (None, false) => {
            Some(example_runner::work_dir("cnv1")?.join("namespace.bin"))
        }
    };
    let module = match args.module {
        Some(path) => path,
        None => example_runner::wasm(
            "web/converged-nvme-websocket",
            "converged_nvme_websocket_guest",
        )?,
    };
    assert!(
        listen.ip().is_loopback(),
        "this unauthenticated example only binds loopback"
    );
    assert!(connections > 0, "connections must be positive");
    let engine = WasmtimeEngineBuilder::default().build()?;
    let bytes = std::fs::read(module)?;
    assert!(bytes.starts_with(b"\0asm"), "expected actual Wasm module");
    let module = engine.load_bytes::<u32>(&bytes)?;
    let template = module.get("converged".into(), "serve".into())?;
    let backend = Arc::new(match (fixture, nvme) {
        (Some(path), None) => backend::Backend::fixture_new(&path)?,
        (None, Some(path)) => backend::Backend::nvme_readonly(&path, verify)?,
        _ => panic!(
            "choose exactly one --fixture-new <new file> or --nvme-readonly /dev/nvmeNnN"
        ),
    });
    let listener = TcpListener::bind(listen)?;
    println!(
        "{{\"event\":\"listening\",\"address\":\"{}\",\"backend\":\"{}\",\"capacity\":{},\"blockSize\":{},\"nsid\":{},\"readonly\":{}}}",
        listener.local_addr()?,
        backend.kind(),
        backend.capacity,
        backend.block_size,
        backend.nsid,
        backend.readonly
    );
    for conn in 1..=connections {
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
        // Both descriptors remain owned here until the guest future completes.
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
        let backend_outcome = worker.join().expect("backend thread panicked");
        eprintln!(
            "connection={conn} guest={outcome:?} backend={backend_outcome:?}"
        );
        // A malformed client must not prevent the next authorized connection.
    }
    Ok(())
}
