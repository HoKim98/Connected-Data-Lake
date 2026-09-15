use block_websocket_guest::{BLOCK, MAX_MESSAGE, execute};
use example_web::{Request, asset, receive, respond, send};
use std::{
    fs::OpenOptions,
    io,
    net::{TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex},
};
fn serve(
    mut stream: TcpStream,
    disk: Arc<Mutex<std::fs::File>>,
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
        if let Err(e) = request.upgrade(&mut stream, None) {
            respond(&mut stream, 400, "text/plain", b"invalid upgrade")?;
            return Err(e);
        }
        loop {
            let (op, data) = match receive(&mut stream, true, MAX_MESSAGE) {
                Ok(v) => v,
                Err(_) => {
                    send(&mut stream, 8, &1002u16.to_be_bytes(), false)?;
                    return Ok(());
                }
            };
            if op == 8 {
                send(&mut stream, 8, &data, false)?;
                return Ok(());
            }
            if op != 2 {
                send(&mut stream, 8, &1003u16.to_be_bytes(), false)?;
                return Ok(());
            }
            let reply = match execute(
                &data,
                capacity,
                &mut *disk
                    .lock()
                    .map_err(|_| io::Error::other("storage lock poisoned"))?,
            ) {
                Ok(v) => v,
                Err(_) => {
                    send(&mut stream, 8, &1002u16.to_be_bytes(), false)?;
                    return Ok(());
                }
            };
            send(&mut stream, 2, &reply, false)?;
        }
    }
    if asset(
        &mut stream,
        &request,
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(),
        &["index.html", "client.mjs", "protocol.mjs"],
    )? {
        return Ok(());
    }
    respond(&mut stream, 404, "text/plain", b"not found")
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let file = args.next().ok_or(
        "usage: block-websocket-runner EXISTING_IMAGE [127.0.0.1:PORT]",
    )?;
    let disk = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file)?;
    let meta = disk.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() % BLOCK as u64 != 0 {
        return Err(
            "regular image with a positive multiple of 4096 bytes required"
                .into(),
        );
    }
    let capacity = meta.len() / BLOCK as u64;
    let disk = Arc::new(Mutex::new(disk));
    let address: std::net::SocketAddr = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:8091".into())
        .parse()?;
    if !address.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    let listener = TcpListener::bind(address)?;
    println!("http://{}", listener.local_addr()?);
    for stream in listener.incoming() {
        let stream = stream?;
        let disk = disk.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(stream, disk, capacity) {
                eprintln!("{e}");
            }
        });
    }
    Ok(())
}
