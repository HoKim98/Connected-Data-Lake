//! Runs one CNV1 request and writes its status, size and SHA-256 to stdout.

use std::io::{self, Write};

use wasm_direct_example_web_converged_nvme_websocket::{
    Namespace, protocol::*,
};

/// Parses `ADDRESS read|write|flush [NSID LBA BLOCKS INPUT BLOCK_SIZE]` and
/// runs the request.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = wasm_direct_example_base::arguments().into_iter().collect();
    if a.len() < 3 {
        return Err("usage: client ADDRESS read|write|flush [NSID LBA BLOCKS INPUT BLOCK_SIZE]".into());
    }
    let op = match a[2].as_str() {
        "read" => READ,
        "write" => WRITE,
        "flush" => FLUSH,
        _ => return Err("unknown operation".into()),
    };
    let nsid = a.get(3).map(String::as_str).unwrap_or("1").parse()?;
    let lba = if op == FLUSH {
        0
    } else {
        a.get(4).map(String::as_str).unwrap_or("0").parse()?
    };
    let blocks = if op == FLUSH {
        0
    } else {
        a.get(5).map(String::as_str).unwrap_or("1").parse()?
    };
    let data = if op == WRITE {
        let path = a.get(6).ok_or("write requires input file")?;
        let m = std::fs::symlink_metadata(path)?;
        if !m.is_file() || m.len() > MAX_DATA as u64 {
            return Err("regular file at most 1 MiB required".into());
        }
        std::fs::read(path)?
    } else {
        vec![]
    };
    let result = Namespace::connect(
        &a[1],
        nsid,
        a.get(7).map(String::as_str).unwrap_or("4096").parse()?,
    )?
    .exchange(op, lba, blocks, &data)?;
    writeln!(
        io::stdout(),
        "{}",
        wasm_direct_example_web::json::json!({
            "bytes": result.len(),
            "sha256": wasm_direct_example_web::digest(&result),
            "status": 0,
        })
    )?;
    Ok(())
}
