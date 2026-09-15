use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(default_value_t = 8090, env = "EXAMPLE_BROWSER_PORT")]
    port: u16,
}
use std::{net::TcpListener, path::Path};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = Args::parse().port;
    let backend = example_web::demo::NvmeDemo::start()?;
    let index = include_str!("../../index.html")
        .replace("@ENDPOINT@", &format!("ws://{}/nvme", backend.address));
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!(
        "http://{} (CNV1 maximum payload: {})",
        listener.local_addr()?,
        converged_browser_guest::protocol::MAX_DATA
    );
    for stream in listener.incoming() {
        let mut stream = stream?;
        let result = (|| {
            let req = example_web::Request::read(&mut stream)?;
            if !req.local(&stream) {
                return example_web::respond(
                    &mut stream,
                    403,
                    "text/plain",
                    b"local origin required",
                );
            }
            if req.route == "/" || req.route == "/index.html" {
                return example_web::respond(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    index.as_bytes(),
                );
            }
            if !example_web::asset(
                &mut stream,
                &req,
                Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(),
                &["index.html", "client.mjs"],
            )? {
                example_web::respond(
                    &mut stream,
                    404,
                    "text/plain",
                    b"not found",
                )?;
            }
            Ok::<_, std::io::Error>(())
        })();
        if let Err(e) = result {
            eprintln!("{e}");
        }
    }
    Ok(())
}
