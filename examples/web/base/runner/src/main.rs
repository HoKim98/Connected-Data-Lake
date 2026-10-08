//! Serves the shared web example library's ready page on a loopback address.

use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
};

use clap::Parser;

/// Command-line arguments of the shared web example server.
#[derive(Parser)]
#[command(about = "Minimal HTTP server using the shared web example library")]
struct Args {
    /// Loopback address the server listens on.
    #[arg(long, env = "EXAMPLE_BASE_LISTEN", default_value = "127.0.0.1:8099")]
    listen: SocketAddr,
}

/// Writes the server URL to stdout and answers every request.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    let listener = TcpListener::bind(args.listen)?;
    writeln!(io::stdout(), "http://{}", listener.local_addr()?)?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        let request = wasm_direct_example_web::Request::read(&mut stream)?;
        if request.local(&stream) {
            wasm_direct_example_web::respond(
                &mut stream,
                200,
                "text/plain",
                b"web example ready\n",
            )?;
        } else {
            wasm_direct_example_web::respond(
                &mut stream,
                403,
                "text/plain",
                b"local origin required\n",
            )?;
        }
    }
    Ok(())
}
