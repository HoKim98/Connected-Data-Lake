//! Serves CDLB block I/O over WebSocket against a dedicated file image.

use std::{
    fs::OpenOptions,
    io::{self, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use clap::Parser;
use wasm_direct_example_web::{Request, asset, receive, respond, send};
use wasm_direct_example_web_block_websocket_guest::{
    BLOCK, MAX_MESSAGE, execute,
};

use crate::consts::IMAGE_BYTES;

mod consts;

/// Command-line arguments of the block server.
#[derive(Parser)]
struct Args {
    /// File image the server serves; a fresh one stands in when it is absent.
    #[arg(env = "EXAMPLE_BLOCK_IMAGE")]
    image: Option<PathBuf>,
    /// Loopback address the server listens on.
    #[arg(default_value = "127.0.0.1:8091", env = "EXAMPLE_BLOCK_LISTEN")]
    listen: SocketAddr,
}

/// Answers one connection: a block WebSocket on `/blocks`, else a static
/// asset.
fn serve(
    mut stream: TcpStream,
    disk: &Mutex<std::fs::File>,
    capacity: u64,
) -> io::Result<()> {
    let request = Request::read(&mut stream)?;
    if !request.local(&stream) {
        return respond(
            &mut stream,
            403,
            "text/plain",
            b"local origin required",
        );
    }
    if request.route.split('?').next() == Some("/blocks") {
        if let Err(error) = request.upgrade(&mut stream, None) {
            respond(&mut stream, 400, "text/plain", b"invalid upgrade")?;
            return Err(error);
        }
        loop {
            let Ok((op, data)) = receive(&mut stream, true, MAX_MESSAGE) else {
                return send(&mut stream, 8, &1002u16.to_be_bytes(), false);
            };
            if op == 8 {
                return send(&mut stream, 8, &data, false);
            }
            if op != 2 {
                return send(&mut stream, 8, &1003u16.to_be_bytes(), false);
            }
            let mut disk = disk
                .lock()
                .map_err(|_| io::Error::other("storage lock poisoned"))?;
            let Ok(reply) = execute(&data, capacity, &mut *disk) else {
                return send(&mut stream, 8, &1002u16.to_be_bytes(), false);
            };
            send(&mut stream, 2, &reply, false)?;
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| io::Error::other("example directory"))?;
    if asset(
        &mut stream,
        &request,
        root,
        &["index.html", "client.mjs", "protocol.mjs"],
    )? {
        return Ok(());
    }
    respond(&mut stream, 404, "text/plain", b"not found")
}

/// Opens the image, writes the server URL to stdout and serves each
/// connection on its own thread.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    let file = match args.image {
        Some(path) => path,
        None => {
            let path = wasm_direct_example_base::work_dir("block-websocket")?
                .join("disk.img");
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?
                .set_len(IMAGE_BYTES)?;
            path
        }
    };
    let disk = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file)?;
    let block = u64::try_from(BLOCK)?;
    let meta = disk.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() % block != 0 {
        return Err(
            "regular image with a positive multiple of 4096 bytes required"
                .into(),
        );
    }
    let capacity = meta.len() / block;
    let disk = Arc::new(Mutex::new(disk));
    let listener = TcpListener::bind(args.listen)?;
    writeln!(io::stdout(), "http://{}", listener.local_addr()?)?;
    for stream in listener.incoming() {
        let stream = stream?;
        let disk = disk.clone();
        std::thread::spawn(move || {
            if let Err(error) = serve(stream, &disk, capacity) {
                ::wasm_direct_core::tracing::warn!(%error, "request failed");
            }
        });
    }
    Ok(())
}
