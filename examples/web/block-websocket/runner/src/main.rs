//! Serves CDLB block I/O over WebSocket against a dedicated file image.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use clap::Parser;
use wasm_direct_core::result::Result;
use wasm_direct_example_web::{
    Request, asset, receive, respond, send, workspace,
};
use wasm_direct_example_web_block_websocket_guest::{
    BLOCK, MAX_MESSAGE, Storage, execute,
};

use self::consts::IMAGE_BYTES;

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
    /// Cargo target directory; a relative path starts at the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Root of the generated example inputs; `examples` inside the target
    /// directory stands in when it is absent.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,

    /// Log level and export of every event the server records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// The file image the guest protocol stores its blocks in.
struct Disk(File);

impl Storage for Disk {
    fn read_blocks(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        self.0.seek(SeekFrom::Start(offset))?;
        Ok(self.0.read_exact(dst)?)
    }

    fn write_blocks(&mut self, offset: u64, src: &[u8]) -> Result<()> {
        self.0.seek(SeekFrom::Start(offset))?;
        Ok(self.0.write_all(src)?)
    }

    fn flush_blocks(&mut self) -> Result<()> {
        Ok(self.0.sync_all()?)
    }
}

/// Answers one connection: a block WebSocket on `/blocks`, else a static
/// asset.
fn serve(
    mut stream: TcpStream,
    disk: &Mutex<Disk>,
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
    respond(&mut stream, 404, "text/plain", b"unknown route")
}

/// Opens the image, reports the server URL and serves each connection on
/// its own thread.
fn main() -> ::core::result::Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    if !args.listen.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    let file = match args.image {
        Some(path) => path,
        None => {
            let root = workspace::data_root(args.data_root, &args.target_dir);
            let path =
                workspace::work_dir(&root, "block-websocket")?.join("disk.img");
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
        .custom_flags(consts::O_NOFOLLOW)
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
    let disk = Arc::new(Mutex::new(Disk(disk)));
    let listener = TcpListener::bind(args.listen)?;
    ::wasm_direct_core::tracing::info!(
        url = %format_args!("http://{}", listener.local_addr()?),
        "the server listens"
    );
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
