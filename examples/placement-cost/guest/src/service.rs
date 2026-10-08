//! Durable source and incremental replica over TCP, with caller-supplied data.
//! Connections are serialized at the source so every response has a committed
//! view.
use crate::{
    durable::DurableReplica,
    engine::{self, Delta, Store},
};
use std::{
    cell::Cell,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant},
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
#[derive(Copy, Clone, Debug, Default)]
pub struct Traffic {
    pub sent: u64,
    pub received: u64,
}
thread_local! { static TRAFFIC: Cell<Traffic> = Cell::new(Traffic::default()); }
pub fn reset_traffic() {
    TRAFFIC.with(|v| v.set(Traffic::default()));
}
pub fn traffic() -> Traffic {
    TRAFFIC.with(Cell::get)
}
const MAX: usize = 512 * 1024 * 1024;
pub(crate) fn send(s: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX {
        return Err(invalid("frame too large"));
    }
    s.write_all(&(bytes.len() as u64).to_le_bytes())?;
    s.write_all(bytes)?;
    TRAFFIC.with(|v| {
        let mut t = v.get();
        t.sent += bytes.len() as u64 + 8;
        v.set(t);
    });
    Ok(())
}
fn recv(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    recv_bounded(s, MAX)
}
pub(crate) fn recv_bounded(
    s: &mut TcpStream,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut len = [0; 8];
    s.read_exact(&mut len)?;
    let n = usize::try_from(u64::from_le_bytes(len)).map_err(invalid)?;
    if n > limit {
        return Err(invalid("frame too large"));
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    TRAFFIC.with(|v| {
        let mut t = v.get();
        t.received += n as u64 + 8;
        v.set(t);
    });
    Ok(b)
}
pub(crate) fn setup(s: &TcpStream) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))
}
pub(crate) fn response(
    s: &mut TcpStream,
    tag: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut b = Vec::with_capacity(payload.len() + 1);
    b.push(tag);
    b.extend_from_slice(payload);
    send(s, &b)
}
fn receive(s: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let b = recv(s)?;
    if b.is_empty() {
        return Err(invalid("empty response"));
    }
    match b[0] {
        0 | 3 | 4 => Ok((b[0], b[1..].to_vec())),
        1 => Err(invalid(String::from_utf8_lossy(&b[1..]))),
        _ => Err(invalid("invalid response tag")),
    }
}
pub(crate) fn connect(
    address: &str,
    op: u8,
    payload: &[u8],
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(address)?;
    setup(&s)?;
    let mut b = vec![op];
    b.extend_from_slice(payload);
    send(&mut s, &b)?;
    Ok(s)
}
fn single(address: &str, op: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = connect(address, op, payload)?;
    let (tag, b) = receive(&mut s)?;
    if tag != 0 {
        return Err(invalid("expected single response"));
    }
    Ok(b)
}
fn handle(source: &mut DurableReplica, s: &mut TcpStream) -> io::Result<()> {
    source.ensure_healthy()?;
    let b = recv(s)?;
    let op = *b.first().ok_or_else(|| invalid("empty request"))?;
    match op {
        0 if b.len() == 1 => {
            response(s, 0, &engine::encode(&source.state.snapshot()))
        }
        1 => {
            let delta = engine::decode(&b[1..]).map_err(invalid)?;
            source.commit(&delta)?;
            response(s, 0, &source.state.sequence.to_le_bytes())
        }
        5 => {
            let start = Instant::now();
            let delta = engine::decode(&b[1..]).map_err(invalid)?;
            source.commit(&delta)?;
            let commit_ns = start.elapsed().as_nanos() as u64;
            let (segments, bytes) = source.retained_journal();
            let mut ack = source.state.sequence.to_le_bytes().to_vec();
            for value in
                [commit_ns, segments as u64, bytes, source.base_sequence]
            {
                ack.extend_from_slice(&value.to_le_bytes());
            }
            response(s, 0, &ack)
        }
        2 if b.len() == 9 => {
            let cursor = u64::from_le_bytes(b[1..].try_into().unwrap());
            if cursor < source.oldest_cursor {
                response(s, 4, &engine::encode(&source.state.snapshot()))?;
            } else {
                source.visit_deltas_after(cursor, |delta| {
                    response(s, 0, &engine::encode(&delta))
                })?;
            }
            response(s, 3, &source.state.sequence.to_le_bytes())
        }
        3 if b.len() == 9 => {
            let batch =
                usize::try_from(u64::from_le_bytes(b[1..].try_into().unwrap()))
                    .map_err(invalid)?;
            if batch == 0 || batch > 65536 {
                return Err(invalid("invalid result batch size"));
            }
            let count = source
                .state
                .join(batch, |rows| response(s, 0, &engine::encode_rows(rows)))
                .map_err(|e| invalid(format!("join: {e:?}")))?;
            response(s, 3, &count.to_le_bytes())
        }
        _ => Err(invalid("invalid request")),
    }
}
pub fn serve(
    listener: TcpListener,
    directory: &Path,
    max_requests: Option<usize>,
) -> io::Result<()> {
    let source = DurableReplica::open(directory, None)?;
    serve_owned(listener, source, max_requests)
}
pub fn serve_owned(
    listener: TcpListener,
    mut source: DurableReplica,
    max_requests: Option<usize>,
) -> io::Result<()> {
    for (i, stream) in listener.incoming().enumerate() {
        let mut socket = stream?;
        setup(&socket)?;
        if let Err(e) = handle(&mut source, &mut socket) {
            let _ = response(&mut socket, 1, e.to_string().as_bytes());
            eprintln!("placement durable source: {e}");
        }
        if max_requests == Some(i + 1) {
            break;
        }
    }
    Ok(())
}
pub fn push(address: &str, delta: &Delta) -> io::Result<()> {
    let reply = single(address, 1, &engine::encode(delta))?;
    if reply != delta.sequence.to_le_bytes() {
        return Err(invalid("commit acknowledgement mismatch"));
    }
    Ok(())
}
pub fn synchronize(
    address: &str,
    directory: &Path,
) -> io::Result<DurableReplica> {
    let mut replica = if directory.join("snapshot.bin").exists() {
        DurableReplica::open(directory, None)?
    } else {
        let bytes = single(address, 0, &[])?;
        let snapshot =
            Store::from_snapshot(&engine::decode(&bytes).map_err(invalid)?)
                .map_err(invalid)?;
        DurableReplica::open(directory, Some(&snapshot))?
    };
    synchronize_open(address, &mut replica)?;
    Ok(replica)
}
pub fn snapshot(address: &str) -> io::Result<Delta> {
    engine::decode(&single(address, 0, &[])?).map_err(invalid)
}
pub fn push_measured(address: &str, delta: &Delta) -> io::Result<[u64; 4]> {
    let reply = single(address, 5, &engine::encode(delta))?;
    if reply.len() != 40 || reply[..8] != delta.sequence.to_le_bytes() {
        return Err(invalid("measured commit acknowledgement mismatch"));
    }
    Ok(std::array::from_fn(|i| {
        u64::from_le_bytes(reply[8 + i * 8..16 + i * 8].try_into().unwrap())
    }))
}
pub fn synchronize_open(
    address: &str,
    replica: &mut DurableReplica,
) -> io::Result<()> {
    let mut socket =
        connect(address, 2, &replica.state.sequence.to_le_bytes())?;
    loop {
        let (tag, bytes) = receive(&mut socket)?;
        if tag == 3 {
            if bytes != replica.state.sequence.to_le_bytes() {
                return Err(invalid("sync final cursor mismatch"));
            }
            break;
        }
        let d = engine::decode(&bytes).map_err(invalid)?;
        if tag == 4 {
            replica.install_snapshot(&d)?;
        } else {
            replica.commit(&d)?;
        }
    }
    Ok(())
}

pub fn remote_query(
    address: &str,
    batch: usize,
    mut emit: impl FnMut(&[engine::Joined]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut s = connect(address, 3, &(batch as u64).to_le_bytes())?;
    let mut count = 0u64;
    loop {
        let (tag, bytes) = receive(&mut s)?;
        if tag == 3 {
            if bytes != count.to_le_bytes() {
                return Err(invalid("result trailer mismatch"));
            }
            return Ok(count);
        }
        let rows = engine::decode_rows(&bytes).map_err(invalid)?;
        count = count
            .checked_add(rows.len() as u64)
            .ok_or_else(|| invalid("result count overflow"))?;
        emit(&rows)?;
    }
}
pub fn command(args: &[String]) -> io::Result<bool> {
    match args.get(1).map(String::as_str) {
        Some("serve-store") => {
            if args.len() != 4 {
                return Err(invalid("serve-store STORE_DIR LISTEN_ADDRESS"));
            }
            let listener = TcpListener::bind(&args[3])?;
            eprintln!("durable source listening on {}", listener.local_addr()?);
            serve(listener, Path::new(&args[2]), None)?;
        }
        Some("push-delta") => {
            if args.len() != 4 {
                return Err(invalid("push-delta SOURCE_ADDRESS DELTA.pcd"));
            }
            push(
                &args[2],
                &engine::decode(&fs::read(&args[3])?).map_err(invalid)?,
            )?;
        }
        Some("sync-store") => {
            if args.len() != 4 {
                return Err(invalid("sync-store SOURCE_ADDRESS REPLICA_DIR"));
            }
            let r = synchronize(&args[2], Path::new(&args[3]))?;
            println!(
                "synchronized sequence {}; pipeline {}",
                r.state.sequence, r.state.pipeline
            );
        }
        Some("query-source") => {
            if args.len() != 5 {
                return Err(invalid(
                    "query-source SOURCE_ADDRESS OUTPUT.tsv BATCH_ROWS",
                ));
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&args[3])?;
            let count = remote_query(
                &args[2],
                args[4].parse().map_err(invalid)?,
                |rows| {
                    for r in rows {
                        writeln!(
                            file,
                            "{}\t{}\t{}\t{}",
                            r.left_id, r.right_id, r.key, r.value
                        )?;
                    }
                    Ok(())
                },
            )?;
            file.sync_all()?;
            println!("received {count} rows");
        }
        _ => return Ok(false),
    }
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Change, Row};
    use std::thread;
    #[test]
    fn source_replica_restart_and_pipeline_over_tcp() {
        let root = wasm_direct_example_base::temporary_root()
            .join(format!("service-test-{}", std::process::id()));
        let source_dir = root.join("source");
        let replica_dir = root.join("replica");
        let mut initial = Store::new();
        initial.left.put(Row {
            id: 1,
            key: Some(7),
            value: 3,
        });
        initial.right.put(Row {
            id: 8,
            key: Some(7),
            value: 2,
        });
        initial.right.put(Row {
            id: 9,
            key: Some(7),
            value: 4,
        });
        drop(DurableReplica::open(&source_dir, Some(&initial)).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let dir = source_dir.clone();
        let worker =
            thread::spawn(move || serve(listener, &dir, Some(6)).unwrap());
        {
            let r = synchronize(&address, &replica_dir).unwrap();
            assert_eq!(r.state.grouped(1).unwrap()[&7], (2, 18));
        }
        let d = Delta {
            sequence: 1,
            pipeline: 1,
            minimum: 4,
            changes: vec![
                Change::Upsert {
                    right: false,
                    row: Row {
                        id: 1,
                        key: Some(7),
                        value: 6,
                    },
                },
                Change::Delete { right: true, id: 8 },
            ],
        };
        push(&address, &d).unwrap();
        push(&address, &d).unwrap();
        {
            let r = synchronize(&address, &replica_dir).unwrap();
            assert_eq!(r.state.pipeline, 1);
            assert_eq!(r.state.grouped(1).unwrap()[&7], (1, 24));
        }
        let mut rows = Vec::new();
        assert_eq!(
            remote_query(&address, 1, |batch| {
                rows.extend_from_slice(batch);
                Ok(())
            })
            .unwrap(),
            1
        );
        assert_eq!(rows[0].value, 24);
        worker.join().unwrap();
        assert_eq!(
            DurableReplica::open(&source_dir, None)
                .unwrap()
                .state
                .sequence,
            1
        );
        assert_eq!(
            DurableReplica::open(&replica_dir, None)
                .unwrap()
                .state
                .sequence,
            1
        );
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use crate::{
        durable::Retention,
        engine::{Change, Row},
    };
    #[test]
    fn expired_replica_bootstraps_and_then_applies_next_delta() {
        let root = wasm_direct_example_base::temporary_root()
            .join(format!("service-expired-{}", std::process::id()));
        let source = root.join("source");
        let replica = root.join("replica");
        drop(DurableReplica::open(&replica, Some(&Store::new())).unwrap());
        let mut r = DurableReplica::open_with_retention(
            &source,
            Some(&Store::new()),
            Retention {
                segments: 1,
                bytes: 1000,
            },
        )
        .unwrap();
        for sequence in 1..=4 {
            r.commit(&Delta {
                sequence,
                pipeline: 0,
                minimum: i64::MIN,
                changes: vec![Change::Upsert {
                    right: false,
                    row: Row {
                        id: sequence,
                        key: Some(1),
                        value: 3,
                    },
                }],
            })
            .unwrap();
        }
        assert!(r.base_sequence > 0);
        drop(r);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let worker = std::thread::spawn(move || {
            serve(listener, &source, Some(3)).unwrap()
        });
        let r = synchronize(&address, &replica).unwrap();
        assert_eq!(r.state.left.rows.len(), 4);
        drop(r);
        push(
            &address,
            &Delta {
                sequence: 5,
                pipeline: 1,
                minimum: 4,
                changes: vec![Change::Delete {
                    right: false,
                    id: 1,
                }],
            },
        )
        .unwrap();
        let r = synchronize(&address, &replica).unwrap();
        assert_eq!(r.state.sequence, 5);
        assert_eq!(r.state.pipeline, 1);
        assert_eq!(r.state.left.rows.len(), 3);
        drop(r);
        worker.join().unwrap();
        let r = DurableReplica::open(&replica, None).unwrap();
        assert_eq!(r.state.sequence, 5);
    }
}
