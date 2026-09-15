use converged_nvme_websocket_runner::{Namespace, protocol::*};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = example_runner::arguments().into_iter().collect();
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
    println!(
        "{}",
        example_web::json::json!({"status":0,"bytes":result.len(),"sha256":example_web::digest(&result)})
    );
    Ok(())
}
