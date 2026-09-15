use std::{net::TcpListener, path::Path};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "8090".into())
        .parse()?;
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
