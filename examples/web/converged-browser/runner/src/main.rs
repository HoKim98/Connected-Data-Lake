//! Serves the CNV1 block I/O browser demo against a fresh file image backend.

use std::{
    io,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
};

use clap::Parser;

/// Command-line arguments of the browser demo server.
#[derive(Parser)]
struct Args {
    /// Loopback port the page server listens on.
    #[arg(default_value_t = 8090, env = "EXAMPLE_BROWSER_PORT")]
    port: u16,
    /// Cargo executable that builds the backend and its guest.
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

    /// Log level and export of every event the server records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Answers one browser request: the page with its endpoint or a static asset.
fn serve(stream: &mut TcpStream, root: &Path, index: &str) -> io::Result<()> {
    let request = wasm_direct_example_web::Request::read(stream)?;
    if !request.local(stream) {
        return wasm_direct_example_web::respond(
            stream,
            403,
            "text/plain",
            b"local origin required",
        );
    }
    if request.route == "/" || request.route == "/index.html" {
        return wasm_direct_example_web::respond(
            stream,
            200,
            "text/html; charset=utf-8",
            index.as_bytes(),
        );
    }
    if !wasm_direct_example_web::asset(
        stream,
        &request,
        root,
        &["index.html", "client.mjs"],
    )? {
        wasm_direct_example_web::respond(
            stream,
            404,
            "text/plain",
            b"unknown route",
        )?;
    }
    Ok(())
}

/// Starts the backend, reports the page URL and serves the page.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let workspace = wasm_direct_example_web::workspace::Workspace::new(
        args.cargo,
        &args.target_dir,
        args.data_root,
    );
    let backend = wasm_direct_example_web::demo::NvmeDemo::start(&workspace)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("example directory")?;
    let index = std::fs::read_to_string(root.join("index.html"))?
        .replace("@ENDPOINT@", &format!("ws://{}/nvme", backend.address));
    let listener = TcpListener::bind(("127.0.0.1", args.port))?;
    ::wasm_direct_core::tracing::info!(
        url = %format_args!("http://{}", listener.local_addr()?),
        payload =
            ::wasm_direct_example_web_converged_browser_guest::protocol::MAX_DATA,
        "the page serves"
    );
    for stream in listener.incoming() {
        if let Err(error) = serve(&mut stream?, root, &index) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}
