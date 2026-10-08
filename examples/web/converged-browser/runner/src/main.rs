//! Serves the CNV1 block I/O browser demo against a fresh file image backend.

use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

use clap::Parser;

/// Command-line arguments of the browser demo server.
#[derive(Parser)]
struct Args {
    /// Loopback port the page server listens on.
    #[arg(default_value_t = 8090, env = "EXAMPLE_BROWSER_PORT")]
    port: u16,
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
            b"not found",
        )?;
    }
    Ok(())
}

/// Starts the backend, writes the page URL to stdout and serves the page.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = Args::parse().port;
    let backend = wasm_direct_example_web::demo::NvmeDemo::start()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("example directory")?;
    let index = std::fs::read_to_string(root.join("index.html"))?
        .replace("@ENDPOINT@", &format!("ws://{}/nvme", backend.address));
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    writeln!(
        io::stdout(),
        "http://{} (CNV1 maximum payload: {})",
        listener.local_addr()?,
        wasm_direct_example_web_converged_browser_guest::protocol::MAX_DATA
    )?;
    for stream in listener.incoming() {
        if let Err(error) = serve(&mut stream?, root, &index) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}
