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

#[wasm_direct_core::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let (mut module, mut fixture, mut nvme) = (None, None, None);
    let mut listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut connections = 1u32;
    let mut verify = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--module" => module = args.next().map(PathBuf::from),
            "--fixture-new" => fixture = args.next().map(PathBuf::from),
            "--nvme-readonly" => nvme = args.next().map(PathBuf::from),
            "--listen" => {
                listen = args
                    .next()
                    .expect("--listen requires address")
                    .parse()
                    .expect("invalid listen address")
            }
            "--connections" => {
                connections = args
                    .next()
                    .expect("--connections requires count")
                    .parse()
                    .expect("invalid count")
            }
            "--verify-readonly" => verify = true,
            _ => panic!("unknown argument: {arg}"),
        }
    }
    assert!(
        listen.ip().is_loopback(),
        "this unauthenticated example only binds loopback"
    );
    assert!(connections > 0, "connections must be positive");
    let module = module.expect("--module <compiled .wasm> required");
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
