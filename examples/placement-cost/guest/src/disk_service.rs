//! Serialized live disk source: bounded transaction/result frames and streamed
//! snapshots. Each sync response uses one committed view, including fallback.
use crate::{
    disk_store::{self, DiskStore},
    durable::Retention,
    engine::{self, Delta, Joined},
    service,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    time::Instant,
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
fn receive(s: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let b = service::recv_bounded(s, disk_store::MAX_DELTA + 1)?;
    let tag = *b.first().ok_or_else(|| invalid("empty disk response"))?;
    if tag == 1 {
        return Err(invalid(String::from_utf8_lossy(&b[1..])));
    }
    Ok((tag, b[1..].to_vec()))
}
fn send_snapshot(source: &DiskStore, s: &mut TcpStream) -> io::Result<()> {
    let mut f = File::open(source.snapshot())?;
    let len = f.metadata()?.len();
    service::response(s, 4, &len.to_le_bytes())?;
    let mut buf = [0; 65536];
    let mut sent = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        service::response(s, 6, &buf[..n])?;
        sent += n as u64;
    }
    if sent != len {
        return Err(invalid("snapshot changed during stream"));
    }
    service::response(s, 7, &source.meta.sequence.to_le_bytes())
}
fn receive_snapshot(
    s: &mut TcpStream,
    store: &DiskStore,
    header: &[u8],
) -> io::Result<std::path::PathBuf> {
    let len = u64::from_le_bytes(header.try_into().map_err(invalid)?);
    if len < 36 || (len - 36) % 26 != 0 {
        return Err(invalid("snapshot stream size invalid"));
    }
    let path = store.temporary("receive");
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let mut received = 0u64;
    loop {
        let (tag, b) = receive(s)?;
        if tag == 7 {
            if received != len {
                return Err(invalid("incomplete streamed snapshot"));
            }
            f.sync_all()?;
            drop(f);
            let meta = disk_store::validate(&path)?;
            if b != meta.sequence.to_le_bytes() {
                return Err(invalid("stream snapshot cursor mismatch"));
            }
            return Ok(path);
        }
        if tag != 6 || b.is_empty() || b.len() > 65536 {
            return Err(invalid("invalid snapshot chunk"));
        }
        received = received
            .checked_add(b.len() as u64)
            .ok_or_else(|| invalid("snapshot length overflow"))?;
        if received > len {
            return Err(invalid("snapshot exceeds declared bytes"));
        }
        f.write_all(&b)?;
    }
}
fn handle(source: &mut DiskStore, s: &mut TcpStream) -> io::Result<()> {
    source.healthy()?;
    let b = service::recv_bounded(s, disk_store::MAX_DELTA + 1)?;
    match b.first().copied() {
        Some(0) if b.len() == 1 => {
            send_snapshot(source, s)?;
            service::response(s, 3, &source.meta.sequence.to_le_bytes())
        }
        Some(1) => {
            let start = Instant::now();
            let d = engine::decode(&b[1..]).map_err(invalid)?;
            source.commit(&d)?;
            let mut ack = source.meta.sequence.to_le_bytes().to_vec();
            let (segments, bytes) = source.retained();
            for v in [start.elapsed().as_nanos() as u64, segments as u64, bytes]
            {
                ack.extend_from_slice(&v.to_le_bytes());
            }
            service::response(s, 0, &ack)
        }
        Some(2) if b.len() == 9 => {
            let cursor = u64::from_le_bytes(b[1..].try_into().unwrap());
            if cursor > source.meta.sequence {
                return Err(invalid("replica ahead of disk source"));
            }
            if cursor < source.oldest_cursor {
                send_snapshot(source, s)?;
            } else {
                source.visit(cursor, |d| {
                    service::response(s, 0, &engine::encode(&d))
                })?;
            }
            service::response(s, 3, &source.meta.sequence.to_le_bytes())
        }
        Some(3) if b.len() == 17 => {
            let batch = usize::try_from(u64::from_le_bytes(
                b[1..9].try_into().unwrap(),
            ))
            .map_err(invalid)?;
            let budget =
                usize::try_from(u64::from_le_bytes(b[9..].try_into().unwrap()))
                    .map_err(invalid)?;
            let stats = source.query(budget, batch, |rows| {
                service::response(s, 0, &engine::encode_rows(rows))
            })?;
            service::response(s, 3, &stats.result_rows.to_le_bytes())
        }
        _ => Err(invalid("invalid disk request")),
    }
}
pub fn serve(
    listener: TcpListener,
    mut source: DiskStore,
    max: Option<usize>,
) -> io::Result<()> {
    for (i, stream) in listener.incoming().enumerate() {
        let mut s = stream?;
        service::setup(&s)?;
        if let Err(e) = handle(&mut source, &mut s) {
            let _ = service::response(&mut s, 1, e.to_string().as_bytes());
            eprintln!("disk source: {e}");
        }
        if max == Some(i + 1) {
            break;
        }
    }
    Ok(())
}
pub fn push(address: &str, d: &Delta) -> io::Result<[u64; 3]> {
    if d.changes.len() > disk_store::MAX_CHANGES {
        return Err(invalid("push exceeds change cap"));
    }
    let b = engine::encode(d);
    if b.len() > disk_store::MAX_DELTA {
        return Err(invalid("push exceeds byte cap"));
    }
    let mut s = service::connect(address, 1, &b)?;
    let (tag, b) = receive(&mut s)?;
    if tag != 0 || b.len() != 32 || b[..8] != d.sequence.to_le_bytes() {
        return Err(invalid("disk commit acknowledgement mismatch"));
    }
    Ok(std::array::from_fn(|i| {
        u64::from_le_bytes(b[8 + i * 8..16 + i * 8].try_into().unwrap())
    }))
}
pub fn synchronize(
    address: &str,
    replica: &mut DiskStore,
    full: bool,
) -> io::Result<()> {
    let cursor = replica.meta.sequence.to_le_bytes();
    let mut s = service::connect(
        address,
        if full { 0 } else { 2 },
        if full { &[] } else { &cursor },
    )?;
    let mut snapshot_seen = false;
    loop {
        let (tag, b) = receive(&mut s)?;
        match tag {
            3 => {
                if b != replica.meta.sequence.to_le_bytes() {
                    return Err(invalid("disk sync final cursor mismatch"));
                }
                if full && !snapshot_seen {
                    return Err(invalid("missing full snapshot"));
                }
                return Ok(());
            }
            4 if !snapshot_seen => {
                let path = receive_snapshot(&mut s, replica, &b)?;
                replica.install(&path)?;
                snapshot_seen = true;
            }
            0 if !full && !snapshot_seen => {
                replica.commit(&engine::decode(&b).map_err(invalid)?)?;
            }
            _ => return Err(invalid("unexpected disk sync response")),
        }
    }
}
pub fn remote_query(
    address: &str,
    budget: usize,
    batch: usize,
    mut emit: impl FnMut(&[Joined]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut b = (batch as u64).to_le_bytes().to_vec();
    b.extend_from_slice(&(budget as u64).to_le_bytes());
    let mut s = service::connect(address, 3, &b)?;
    let mut count = 0u64;
    loop {
        let (tag, b) = receive(&mut s)?;
        if tag == 3 {
            if b != count.to_le_bytes() {
                return Err(invalid("disk result trailer mismatch"));
            }
            return Ok(count);
        }
        if tag != 0 {
            return Err(invalid("invalid disk result frame"));
        }
        let rows = engine::decode_rows(&b).map_err(invalid)?;
        if rows.len() > batch {
            return Err(invalid("result exceeds requested batch"));
        }
        count = count
            .checked_add(rows.len() as u64)
            .ok_or_else(|| invalid("row count overflow"))?;
        emit(&rows)?;
    }
}
pub fn limits() -> Retention {
    Retention {
        segments: 4,
        bytes: disk_store::MAX_DELTA as u64,
    }
}
pub fn command(args: &[String]) -> io::Result<bool> {
    match args.get(1).map(String::as_str) {
        Some("init-disk") if args.len() == 4 => {
            DiskStore::open(
                Path::new(&args[2]),
                Some(Path::new(&args[3])),
                limits(),
            )?;
        }
        Some("serve-disk") if args.len() == 4 => {
            let s = DiskStore::open(Path::new(&args[2]), None, limits())?;
            serve(TcpListener::bind(&args[3])?, s, None)?;
        }
        Some("sync-disk") if args.len() == 4 => {
            let mut s = DiskStore::open(Path::new(&args[2]), None, limits())?;
            synchronize(&args[3], &mut s, false)?;
        }
        Some("push-disk") if args.len() == 4 => {
            let f = File::open(&args[3])?;
            let mut b = Vec::new();
            f.take(disk_store::MAX_DELTA as u64 + 1)
                .read_to_end(&mut b)?;
            if b.len() > disk_store::MAX_DELTA {
                return Err(invalid("delta too large"));
            }
            push(&args[2], &engine::decode(&b).map_err(invalid)?)?;
        }
        Some("init-disk" | "serve-disk" | "sync-disk" | "push-disk") => {
            return Err(invalid(
                "init-disk DIR SNAPSHOT; serve-disk DIR ADDRESS; sync-disk DIR ADDRESS; push-disk ADDRESS DELTA",
            ));
        }
        _ => return Ok(false),
    }
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Change, Row, Store};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn root() -> PathBuf {
        let p = wasm_direct_example_base::temporary_root().join(format!(
            "disk-tcp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn disk_tcp_full_delta_expired_cursor_and_all_rows() {
        let p = root();
        let mut oracle = Store::new();
        for right in [false, true] {
            for id in 0..4000 {
                let t = if right {
                    &mut oracle.right
                } else {
                    &mut oracle.left
                };
                t.put(Row {
                    id,
                    key: if id % 13 == 0 { None } else { Some(id % 2000) },
                    value: id as i64 - 5,
                });
            }
        }
        let input = p.join("initial");
        fs::write(&input, engine::encode(&oracle.snapshot())).unwrap();
        let empty = p.join("empty");
        fs::write(&empty, engine::encode(&Store::new().snapshot())).unwrap();
        let source =
            DiskStore::open(&p.join("source"), Some(&input), limits()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server =
            thread::spawn(move || serve(listener, source, Some(19)).unwrap());
        let mut replica =
            DiskStore::open(&p.join("replica"), Some(&empty), limits())
                .unwrap();
        synchronize(&addr, &mut replica, true).unwrap(); // request 1, multiple chunks
        let mut stale =
            DiskStore::open(&p.join("stale"), Some(&input), limits()).unwrap();
        for n in 1..=6 {
            let delta = Delta {
                sequence: n,
                pipeline: n,
                minimum: n as i64,
                changes: vec![
                    Change::Delete {
                        right: false,
                        id: n,
                    },
                    Change::Upsert {
                        right: true,
                        row: Row {
                            id: n,
                            key: Some(9),
                            value: 7,
                        },
                    },
                    Change::Upsert {
                        right: false,
                        row: Row {
                            id: 4000 + n,
                            key: Some(9),
                            value: 10,
                        },
                    },
                ],
            };
            push(&addr, &delta).unwrap();
            oracle.apply(&delta).unwrap();
            if n == 6 {
                push(&addr, &delta).unwrap();
            }
            synchronize(&addr, &mut replica, false).unwrap();
            assert_eq!(
                fs::read(replica.snapshot()).unwrap(),
                engine::encode(&oracle.snapshot())
            );
            let mut expected = Vec::new();
            oracle
                .join(19, |r| {
                    expected.extend_from_slice(r);
                    Ok::<_, io::Error>(())
                })
                .unwrap();
            expected.sort();
            let mut actual = Vec::new();
            replica
                .query(1024 * 1024, 19, |r| {
                    actual.extend_from_slice(r);
                    Ok(())
                })
                .unwrap();
            actual.sort();
            assert_eq!(actual, expected);
            if n == 1 || n == 6 {
                let mut remote = Vec::new();
                remote_query(&addr, 1024 * 1024, 19, |r| {
                    remote.extend_from_slice(r);
                    Ok(())
                })
                .unwrap();
                remote.sort();
                assert_eq!(remote, expected);
            }
        }
        synchronize(&addr, &mut stale, false).unwrap(); // expired cursor uses snapshot
        assert_eq!(
            fs::read(stale.snapshot()).unwrap(),
            engine::encode(&oracle.snapshot())
        );
        // Two further requests check no-change synchronization and full
        // refresh.
        synchronize(&addr, &mut replica, false).unwrap();
        synchronize(&addr, &mut replica, true).unwrap();
        server.join().unwrap();
        drop(replica);
        let r = DiskStore::open(&p.join("replica"), None, limits()).unwrap();
        assert_eq!(r.meta.sequence, 6);
        let source =
            DiskStore::open(&p.join("source"), None, limits()).unwrap();
        assert_eq!(
            fs::read(source.snapshot()).unwrap(),
            fs::read(r.snapshot()).unwrap()
        );
    }
    #[test]
    fn interrupted_stream_retains_pending_and_rejects_oversized_frame() {
        let p = root();
        let empty = p.join("empty");
        fs::write(&empty, engine::encode(&Store::new().snapshot())).unwrap();
        let mut replica =
            DiskStore::open(&p.join("replica"), Some(&empty), limits())
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            service::recv_bounded(&mut s, 100).unwrap();
            service::response(&mut s, 4, &62u64.to_le_bytes()).unwrap();
            service::response(&mut s, 6, b"partial").unwrap();
        });
        assert!(synchronize(&addr, &mut replica, true).is_err());
        server.join().unwrap();
        assert_eq!(replica.meta.sequence, 0);
        replica.healthy().unwrap();
        assert!(fs::read_dir(&replica.directory).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("receive-")
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&(disk_store::MAX_DELTA as u64 + 2).to_le_bytes())
                .unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        assert!(receive(&mut s).is_err());
        server.join().unwrap();
    }
}
