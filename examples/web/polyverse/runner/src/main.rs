//! Compiles a Polytime GUI guest and serves it in a browser WebGPU canvas.

use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
};

use clap::Parser;

/// Command-line arguments of the browser GUI server.
#[derive(Parser)]
#[command(
    about = "Compile a Polytime GUI guest and serve it in a WebGPU canvas"
)]
struct Args {
    /// Guest the canvas draws.
    #[arg(
        default_value = "palette",
        value_parser = wasm_direct_example_web_polyverse_guest::NAMES
    )]
    example: String,
    /// Loopback address the server listens on.
    #[arg(
        long,
        env = "EXAMPLE_POLYVERSE_LISTEN",
        default_value = "127.0.0.1:8092"
    )]
    listen: SocketAddr,
    /// Window settings the browser canvas copies.
    #[command(flatten)]
    gui: wasm_direct_example_base::gui::Gui,
}

/// Answers one browser request: the settings, the shader or a static asset.
fn serve(
    stream: &mut std::net::TcpStream,
    settings: &str,
    shader: &str,
) -> io::Result<()> {
    let request = wasm_direct_example_web::Request::read(stream)?;
    if !request.local(stream) {
        return wasm_direct_example_web::respond(
            stream,
            403,
            "text/plain",
            b"local origin required",
        );
    }
    if request.route == "/settings.json" {
        return wasm_direct_example_web::respond(
            stream,
            200,
            "application/json",
            settings.as_bytes(),
        );
    }
    if request.route == "/guest.wgsl" {
        return wasm_direct_example_web::respond(
            stream,
            200,
            "text/plain",
            shader.as_bytes(),
        );
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| io::Error::other("example directory"))?;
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

/// Compiles the shader, writes the server URL to stdout and serves the
/// canvas.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let shader =
        wasm_direct_example_base::gui::shader(&args.example, &args.gui)?;
    let settings = wasm_direct_example_web::json::json!({
        "frames": args.gui.frames.map(|n| n.get()),
        "height": args.gui.height.get(),
        "software": args.gui.software,
        "width": args.gui.width.get(),
    })
    .to_string();
    let server = TcpListener::bind(args.listen)?;
    writeln!(
        io::stdout(),
        "http://{} ({})",
        server.local_addr()?,
        args.example
    )?;
    for stream in server.incoming() {
        if let Err(error) = serve(&mut stream?, &settings, &shader) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}
