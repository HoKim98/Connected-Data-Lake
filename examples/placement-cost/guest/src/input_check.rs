//! Supplied Parquet projection plus externally generated exact SQL row oracle.
//! Functional verification only: no performance values are produced.
use crate::{
    durable::{DurableReplica, Retention},
    engine::{self, Change, Delta, Joined, Row, Store},
    service,
};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader},
    net::TcpListener,
    path::Path,
    thread,
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
struct Oracle {
    lines: std::io::Lines<BufReader<File>>,
    count: u64,
}
impl Oracle {
    fn open(path: &Path) -> io::Result<Self> {
        let mut lines = BufReader::new(File::open(path)?).lines();
        if lines.next().transpose()?.as_deref()
            != Some("left_id,right_id,key,value")
        {
            return Err(invalid("bad SQL oracle header"));
        }
        Ok(Self { lines, count: 0 })
    }

    fn consume(&mut self, rows: &[Joined]) -> io::Result<()> {
        for r in rows {
            let actual =
                format!("{},{},{},{}", r.left_id, r.right_id, r.key, r.value);
            if self.lines.next().transpose()?.as_deref() != Some(&actual) {
                return Err(invalid(format!(
                    "SQL exact row mismatch at {}",
                    self.count
                )));
            }
            self.count += 1;
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<u64> {
        if self.lines.next().is_some() {
            return Err(invalid("missing result rows"));
        }
        Ok(self.count)
    }
}
fn local(store: &Store, path: &Path) -> io::Result<u64> {
    let mut oracle = Oracle::open(path)?;
    store
        .join(7, |r| oracle.consume(r))
        .map_err(|e| invalid(format!("{e:?}")))?;
    oracle.finish()
}
pub fn run(root: &Path) -> io::Result<Vec<u64>> {
    let initial = Store::from_snapshot(
        &engine::decode(&fs::read(root.join("selected.pcd"))?)
            .map_err(invalid)?,
    )
    .map_err(invalid)?;
    if initial.left.rows.len() != 60175
        || initial.right.rows.len() != 15000
        || initial.right.rows[&0].key != Some(1)
        || initial.right.rows[&1].key != Some(2)
    {
        return Err(invalid(
            "supplied correctness fixture does not match declared inputs",
        ));
    }
    let limits = Retention {
        segments: 2,
        bytes: 4096,
    };
    let source_dir = root.join("durable-input-source");
    let replica_dir = root.join("durable-input-replica");
    if source_dir.exists() || replica_dir.exists() {
        return Err(invalid("correctness stores already exist"));
    }
    let source = DurableReplica::open_with_retention(
        &source_dir,
        Some(&initial),
        limits,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let worker =
        thread::spawn(move || service::serve_owned(listener, source, Some(12)));
    let upsert = |right, id, key, value| Change::Upsert {
        right,
        row: Row {
            id,
            key: Some(key),
            value,
        },
    };
    let deltas = [
        Delta {
            sequence: 1,
            pipeline: 0,
            minimum: i64::MIN,
            changes: vec![
                upsert(false, 0, initial.left.rows[&0].key.unwrap(), 105),
                upsert(true, 0, 1, 200),
            ],
        },
        Delta {
            sequence: 2,
            pipeline: 1,
            minimum: 1000,
            changes: vec![
                Change::Delete {
                    right: false,
                    id: 1,
                },
                upsert(false, 60175, 1, 3333),
                upsert(true, 0, 1, 12345),
            ],
        },
        Delta {
            sequence: 3,
            pipeline: 2,
            minimum: 0,
            changes: vec![
                upsert(false, 0, 2, 54321),
                Change::Delete { right: true, id: 1 },
            ],
        },
    ];
    let mut counts = Vec::new();
    for cycle in 0..=3 {
        if cycle > 0 {
            let delta = &deltas[cycle - 1];
            fs::write(
                root.join(format!("delta-{cycle}.pcd")),
                engine::encode(delta),
            )?;
            service::push(&address, delta)?;
        }
        let replica = service::synchronize(&address, &replica_dir)?;
        let reference = root.join(format!("expected-{cycle}.csv"));
        let count = local(&replica.state, &reference)?;
        let mut oracle = Oracle::open(&reference)?;
        let remote = service::remote_query(&address, 7, |r| oracle.consume(r))?;
        if remote != count || oracle.finish()? != count {
            return Err(invalid("remote/local row count mismatch"));
        }
        counts.push(count);
    }
    worker
        .join()
        .map_err(|_| invalid("input service panic"))??;
    let source = DurableReplica::open(&source_dir, None)?;
    let replica = DurableReplica::open(&replica_dir, None)?;
    local(&source.state, &root.join("expected-3.csv"))?;
    local(&replica.state, &root.join("expected-3.csv"))?;
    if source.state.pipeline != 2 || replica.state.pipeline != 2 {
        return Err(invalid("pipeline not persisted"));
    }
    Ok(counts)
}
