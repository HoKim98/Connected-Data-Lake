use crate::{
    disk_service,
    disk_store::DiskStore,
    engine::{self, Change, Delta, Row, Store},
    service,
};
#[path = "policy.rs"]
mod policy;
use policy::{Credit, Path};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    net::TcpListener,
    path::PathBuf,
    thread,
    time::Instant,
};
type E = Box<dyn std::error::Error + Send + Sync>;
fn bad(s: impl ToString) -> io::Error {
    io::Error::other(s.to_string())
}
fn option<T: std::str::FromStr>(k: &str, d: T) -> Result<T, E>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    Ok(match wasm_direct_example_base::setting(k) {
        Ok(v) => v.parse()?,
        Err(_) => d,
    })
}
pub fn run() -> Result<(), E> {
    let root =
        PathBuf::from(wasm_direct_example_base::setting("ONLINE_OUTPUT")?);
    fs::create_dir(&root)?;
    let result = execute(&root);
    fs::write(
        root.join("status.txt"),
        match &result {
            Ok(_) => "complete\n".to_owned(),
            Err(e) => format!("failed: {e}\n"),
        },
    )?;
    result
}
fn execute(root: &std::path::Path) -> Result<(), E> {
    let n: usize = option("ONLINE_ROWS", 20000)?;
    let queries: usize = option("ONLINE_QUERIES", 24)?;
    if n < 100 || queries < 2 || n > 200_000 || queries > 1000 {
        return Err(bad("fixture bounds").into());
    }
    let strategy = wasm_direct_example_base::setting("ONLINE_POLICY")?;
    let scenario = wasm_direct_example_base::setting("ONLINE_SCENARIO")?;
    if !["pull", "offload", "sync", "myopic", "credit"]
        .contains(&strategy.as_str())
    {
        return Err(bad("policy").into());
    }
    if !["sparse", "dense", "alternating", "burst", "churn"]
        .contains(&scenario.as_str())
    {
        return Err(bad("scenario").into());
    }
    let right_n = n / 10;
    let batch = 1024usize;
    let budget = 1024 * 1024usize;
    let mut left: Vec<Option<Row>> = (0..n)
        .map(|i| {
            Some(Row {
                id: i as u64,
                key: if i % 31 == 0 {
                    None
                } else {
                    Some((i % right_n) as u64)
                },
                value: (i % 100) as i64 + 1,
            })
        })
        .collect();
    let mut store = Store::new();
    for r in left.iter().flatten() {
        store.left.put(r.clone());
    }
    for i in 0..right_n {
        store.right.put(Row {
            id: i as u64,
            key: Some(i as u64),
            value: i as i64 + 2,
        });
    }
    let input = root.join("initial.pcd");
    fs::write(&input, engine::encode(&store.snapshot()))?;
    drop(store);
    let snapshot_bytes = fs::metadata(&input)?.len();
    let full_cost = 60 + snapshot_bytes + 9 * snapshot_bytes.div_ceil(65536);
    let empty = root.join("empty.pcd");
    fs::write(&empty, engine::encode(&Store::new().snapshot()))?;
    let source = DiskStore::open(
        &root.join("source"),
        Some(&input),
        disk_service::limits(),
    )?;
    let mut replica = DiskStore::open(
        &root.join("replica"),
        Some(&empty),
        disk_service::limits(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let server = thread::spawn(move || {
        disk_service::serve(listener, source, Some(queries * 2))
    });
    let mut log = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(root.join("observations.csv"))?;
    writeln!(
        log,
        "scenario,policy,query,minimum,path,replica_before,source_sequence,predicted_remote_bytes,predicted_refresh_bytes,credit_before,elapsed_ns,mutation_ns,query_ns,request_bytes,response_bytes,rows,sum,correct"
    )?;
    let mut known: BTreeMap<i64, u64> = BTreeMap::new();
    let mut credit = Credit::default();
    let mut cached = false;
    let mut sizes = Vec::new();
    for q in 0..queries {
        let minimum = match scenario.as_str() {
            "dense" => 0,
            "alternating" => {
                if q % 2 == 0 {
                    91
                } else {
                    0
                }
            }
            "burst" => match (q / 6) % 4 {
                0 => 91,
                2 => 101,
                _ => 0,
            },
            _ => 91,
        };
        let mut changes = Vec::new();
        // Churn changes a quarter of the relation; other cases change one row.
        let changed = if scenario == "churn" { n / 4 } else { 1 };
        for j in 0..changed {
            let id = (q * changed + j) % n;
            let r = Row {
                id: id as u64,
                key: if (id + q) % 31 == 0 {
                    None
                } else {
                    Some((id % right_n) as u64)
                },
                value: ((id + q) % 100) as i64 + 1,
            };
            left[id] = Some(r.clone());
            changes.push(Change::Upsert {
                right: false,
                row: r,
            });
        }
        let delta = Delta {
            sequence: q as u64 + 1,
            pipeline: q as u64 + 1,
            minimum,
            changes,
        };
        // This independent oracle uses the fixture's unique right keys. It
        // never calls the join engine.
        let expected: Vec<_> = left
            .iter()
            .map(|r| {
                r.as_ref().and_then(|r| {
                    r.key
                        .filter(|_| r.value >= minimum)
                        .map(|key| (key, r.value * (key as i64 + 2)))
                })
            })
            .collect();
        let expected_rows =
            expected.iter().filter(|x| x.is_some()).count() as u64;
        let expected_sum: i128 =
            expected.iter().flatten().map(|(_, v)| i128::from(*v)).sum();
        let mut seen = vec![false; n];
        let mut rows = 0u64;
        let mut sum = 0i128;
        let mut consume = |rs: &[engine::Joined]| -> io::Result<()> {
            for r in rs {
                let i = usize::try_from(r.left_id).map_err(bad)?;
                if i >= n
                    || seen[i]
                    || expected[i] != Some((r.key, r.value))
                    || r.right_id != r.key
                {
                    return Err(bad("independent exact row mismatch"));
                }
                seen[i] = true;
                rows += 1;
                sum += i128::from(r.value);
            }
            Ok(())
        };
        service::reset_traffic();
        let start = Instant::now();
        let encoded = engine::encode(&delta).len() as u64;
        sizes.push(encoded + 9);
        let before = replica.meta.sequence;
        let incremental = encoded + 9 + 34;
        let refresh = if !cached {
            full_cost
        } else if delta.sequence - before > 4 {
            full_cost + 8
        } else {
            34 + sizes[before as usize..].iter().sum::<u64>()
        };
        let predicted = *known.get(&minimum).unwrap_or(&0);
        let selected = match strategy.as_str() {
            "pull" => Path::Pull,
            "offload" => Path::Offload,
            "sync" => Path::Sync,
            "myopic" => {
                if predicted >= refresh {
                    Path::Sync
                } else {
                    Path::Offload
                }
            }
            _ => credit.select(predicted, refresh, cached),
        };
        disk_service::push(&address, &delta)?;
        let mutation_ns = start.elapsed().as_nanos();
        let query_start = Instant::now();
        if selected == Path::Offload {
            disk_service::remote_query(&address, budget, batch, &mut consume)?;
        } else {
            disk_service::synchronize(
                &address,
                &mut replica,
                selected == Path::Pull || !cached,
            )?;
            replica.query(budget, batch, |r| {
                let encoded = engine::encode_rows(r);
                let decoded = engine::decode_rows(&encoded).map_err(bad)?;
                consume(&decoded)
            })?;
            cached = true;
        }
        let query_ns = query_start.elapsed().as_nanos();
        let elapsed = start.elapsed().as_nanos();
        let traffic = service::traffic();
        let correct = rows == expected_rows && sum == expected_sum;
        writeln!(
            log,
            "{scenario},{strategy},{q},{minimum},{selected:?},{before},{},{predicted},{refresh},{},{elapsed},{mutation_ns},{query_ns},{},{},{rows},{sum},{correct}",
            delta.sequence, credit.saved_rent, traffic.sent, traffic.received
        )?;
        log.sync_all()?;
        if !correct {
            return Err(bad("independent full result mismatch").into());
        }
        let remote = rows * 32 + rows.div_ceil(batch as u64) * 9 + 17 + 25;
        known.insert(minimum, remote);
        credit.observe(selected, remote, incremental);
    }
    server.join().map_err(|_| bad("source thread panic"))??;
    let source =
        DiskStore::open(&root.join("source"), None, disk_service::limits())?;
    if source.meta.sequence != queries as u64 {
        return Err(bad("source restart mismatch").into());
    }
    let previous = replica.meta;
    drop(replica);
    let reopened =
        DiskStore::open(&root.join("replica"), None, disk_service::limits())?;
    if reopened.meta != previous {
        return Err(bad("replica restart mismatch").into());
    }
    Ok(())
}
