use clap::Parser;
use std::net::{SocketAddr, TcpListener};

#[derive(Parser)]
#[command(about = "Minimal HTTP server using the shared web example library")]
struct Args {
    #[arg(long, env = "EXAMPLE_BASE_LISTEN", default_value = "127.0.0.1:8099")]
    listen: SocketAddr,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if !args.listen.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    let listener = TcpListener::bind(args.listen)?;
    println!("http://{}", listener.local_addr()?);
    for stream in listener.incoming() {
        let mut stream = stream?;
        let request = example_web::Request::read(&mut stream)?;
        if request.local(&stream) {
            example_web::respond(
                &mut stream,
                200,
                "text/plain",
                b"web example ready\n",
            )?;
        } else {
            example_web::respond(
                &mut stream,
                403,
                "text/plain",
                b"local origin required\n",
            )?;
        }
    }
    Ok(())
}
