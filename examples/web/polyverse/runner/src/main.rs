use clap::Parser;
use std::{
    io,
    net::{SocketAddr, TcpListener},
    path::Path,
};
#[derive(Parser)]
#[command(
    about = "Compile a Polytime GUI guest and serve it in a WebGPU canvas"
)]
struct Args {
    #[arg(default_value = "palette", value_parser = guest::NAMES)]
    example: String,
    #[arg(
        long,
        env = "EXAMPLE_POLYVERSE_LISTEN",
        default_value = "127.0.0.1:8092"
    )]
    listen: SocketAddr,
    #[command(flatten)]
    gui: example_runner::gui::Gui,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let shader = example_runner::gui::shader(&args.example, &args.gui)?;
    let settings = example_web::json::json!({
        "width": args.gui.width.get(), "height": args.gui.height.get(),
        "frames": args.gui.frames.map(|n| n.get()), "software": args.gui.software,
    }).to_string();
    let server = TcpListener::bind(args.listen)?;
    println!("http://{} ({})", server.local_addr()?, args.example);
    for stream in server.incoming() {
        let mut stream = stream?;
        let result = (|| -> io::Result<()> {
            let req = example_web::Request::read(&mut stream)?;
            if !req.local(&stream) {
                return example_web::respond(
                    &mut stream,
                    403,
                    "text/plain",
                    b"local origin required",
                );
            }
            if req.route == "/settings.json" {
                return example_web::respond(
                    &mut stream,
                    200,
                    "application/json",
                    settings.as_bytes(),
                );
            }
            if req.route == "/guest.wgsl" {
                return example_web::respond(
                    &mut stream,
                    200,
                    "text/plain",
                    shader.as_bytes(),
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
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("{error}");
        }
    }
    Ok(())
}
