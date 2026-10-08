//! Registered performance entry for the actual durable service. The runner's
//! check command uses small exact-oracle inputs and does not publish timings.
use crate::{
    durable::{DurableReplica, Retention},
    engine::{self, Delta, Store},
    service,
    transport::{self, Answer, Config},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};
type E = Box<dyn std::error::Error + Send + Sync>;
static NEXT: AtomicU64 = AtomicU64::new(0);
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
fn retention() -> Result<Retention, E> {
    Ok(Retention {
        segments: wasm_direct_example_base::setting(
            "PLACEMENT_RETAIN_SEGMENTS",
        )
        .unwrap_or_else(|_| "4".into())
        .parse()?,
        bytes: wasm_direct_example_base::setting("PLACEMENT_RETAIN_BYTES")
            .unwrap_or_else(|_| "67108864".into())
            .parse()?,
    })
}
fn order(check: bool) -> Result<Vec<String>, E> {
    let text = if check {
        "pull,offload,sync".into()
    } else {
        wasm_direct_example_base::setting("PLACEMENT_ORDER")
            .unwrap_or_else(|_| "pull,offload,sync".into())
    };
    let v: Vec<_> = text.split(',').map(str::to_string).collect();
    let mut sorted = v.clone();
    sorted.sort();
    if sorted != ["offload", "pull", "sync"] {
        return Err(invalid("invalid strategy order").into());
    }
    Ok(v)
}
fn run(
    c: &Config,
    root: &Path,
    check: bool,
    mut record: impl FnMut(&str) -> io::Result<()>,
) -> Result<usize, E> {
    fs::create_dir(root)?;
    let supplied = if check {
        None
    } else {
        wasm_direct_example_base::setting_os("PLACEMENT_SNAPSHOT")
    };
    let initial = if let Some(path) = supplied.as_ref() {
        Store::from_snapshot(
            &engine::decode(&fs::read(path)?).map_err(invalid)?,
        )
        .map_err(invalid)?
    } else {
        transport::fixture(c)
    };
    let supplied_deltas = if supplied.is_some() {
        let paths = wasm_direct_example_base::setting("PLACEMENT_DELTAS")?;
        let list: Vec<_> = paths
            .split(',')
            .map(|p| engine::decode(&fs::read(p)?).map_err(invalid))
            .collect::<io::Result<_>>()?;
        if list.len() != c.cycles {
            return Err(
                invalid("supplied delta count must equal cycles").into()
            );
        }
        Some(list)
    } else {
        None
    };
    let mut expected = initial.clone();
    let mut deltas: Vec<Delta> = Vec::new();
    let mut answers = Vec::new();
    let mut exact = Vec::new();
    for cycle in 0..=c.cycles {
        if cycle > 0 {
            let d = if let Some(ds) = &supplied_deltas {
                ds[cycle - 1].clone()
            } else {
                transport::mutation(&expected, c, cycle)
            };
            expected.apply(&d).map_err(invalid)?;
            deltas.push(d);
        }
        let rows = if check {
            Some(transport::oracle(&expected)?)
        } else {
            None
        };
        answers.push(transport::local_answer(
            &expected,
            c.batch,
            rows.as_deref(),
        )?);
        exact.push(rows);
    }
    let limits = if check {
        Retention {
            segments: 2,
            bytes: 4096,
        }
    } else {
        retention()?
    };
    let mut observations = 0;
    for strategy in order(check)? {
        let source_dir = root.join(format!("{strategy}-source"));
        let replica_dir = root.join(format!("{strategy}-replica"));
        let source = DurableReplica::open_with_retention(
            &source_dir,
            Some(&initial),
            limits,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?.to_string();
        let requests = 2 * c.cycles + 1;
        let worker = thread::spawn(move || {
            service::serve_owned(listener, source, Some(requests))
        });
        let mut replica: Option<DurableReplica> = None;
        for cycle in 0..=c.cycles {
            service::reset_traffic();
            let start = Instant::now();
            let mut source_commit_ns = 0;
            let mut source_segments = 0;
            let mut source_journal_bytes = 0;
            let mut source_base = initial.sequence;
            if cycle > 0 {
                let ack = service::push_measured(&address, &deltas[cycle - 1])?;
                source_commit_ns = ack[0];
                source_segments = ack[1];
                source_journal_bytes = ack[2];
                source_base = ack[3];
            }
            let mutation_roundtrip_ns = start.elapsed().as_nanos();
            let mutation_traffic = service::traffic();
            let query_start = Instant::now();
            let mut synchronize_ns = 0;
            let mut answer = Answer::default();
            if strategy == "offload" {
                let mut offset = 0;
                service::remote_query(&address, c.batch, |rows| {
                    if let Some(expected) = &exact[cycle] {
                        if expected.get(offset..offset + rows.len())
                            != Some(rows)
                        {
                            return Err(invalid(
                                "remote exact oracle mismatch",
                            ));
                        }
                    }
                    offset += rows.len();
                    answer.consume(rows).map_err(|e| invalid(e.to_string()))
                })?;
            } else {
                let sync_start = Instant::now();
                if cycle == 0 || strategy == "pull" {
                    let snapshot = service::snapshot(&address)?;
                    if let Some(r) = replica.as_mut() {
                        r.install_snapshot(&snapshot)?;
                    } else {
                        let state =
                            Store::from_snapshot(&snapshot).map_err(invalid)?;
                        replica = Some(DurableReplica::open_with_retention(
                            &replica_dir,
                            Some(&state),
                            limits,
                        )?);
                    }
                } else {
                    service::synchronize_open(
                        &address,
                        replica.as_mut().unwrap(),
                    )?;
                }
                synchronize_ns = sync_start.elapsed().as_nanos();
                answer = transport::local_answer(
                    &replica.as_ref().unwrap().state,
                    c.batch,
                    exact[cycle].as_deref(),
                )?;
            }
            let query_path_ns = query_start.elapsed().as_nanos();
            let mutation_through_result_ns = start.elapsed().as_nanos();
            let traffic = service::traffic();
            if answer != answers[cycle] {
                return Err(invalid(format!(
                    "{strategy} cycle {cycle} differs from reference"
                ))
                .into());
            }
            let (replica_segments, replica_bytes) = replica
                .as_ref()
                .map(|r| r.retained_journal())
                .unwrap_or((0, 0));
            if source_segments > limits.segments as u64
                || source_journal_bytes > limits.bytes
                || replica_segments > limits.segments
                || replica_bytes > limits.bytes
            {
                return Err(invalid("retention budget exceeded").into());
            }
            let line = format!(
                "{{\"strategy\":\"{strategy}\",\"cycle\":{cycle},\"left_rows_initial\":{},\"right_rows_initial\":{},\"batch_rows\":{},\"mutation_through_result_ns\":{mutation_through_result_ns},\"mutation_roundtrip_ns\":{mutation_roundtrip_ns},\"source_commit_ns_nested\":{source_commit_ns},\"query_path_ns\":{query_path_ns},\"sync_transfer_decode_persist_ns\":{synchronize_ns},\"query_return_ns\":{},\"request_frame_bytes\":{},\"response_frame_bytes\":{},\"mutation_request_frame_bytes\":{},\"mutation_response_frame_bytes\":{},\"source_retained_segments\":{source_segments},\"source_retained_bytes\":{source_journal_bytes},\"source_snapshot_sequence\":{source_base},\"replica_retained_segments\":{replica_segments},\"replica_retained_bytes\":{replica_bytes},\"result_rows\":{},\"result_groups\":{},\"logical_result_bytes\":{},\"correct\":true}}",
                initial.left.rows.len(),
                initial.right.rows.len(),
                c.batch,
                query_path_ns.saturating_sub(synchronize_ns),
                traffic.sent,
                traffic.received,
                mutation_traffic.sent,
                mutation_traffic.received,
                answer.rows,
                answer.groups.len(),
                answer.rows * 32
            );
            record(&line)?;
            observations += 1;
        }
        worker
            .join()
            .map_err(|_| invalid("durable server panic"))??;
        drop(replica);
        let restored = DurableReplica::open(&source_dir, None)?;
        if transport::local_answer(
            &restored.state,
            c.batch,
            exact.last().unwrap().as_deref(),
        )? != *answers.last().unwrap()
        {
            return Err(invalid("source restart mismatch").into());
        }
        if strategy != "offload" {
            let restored = DurableReplica::open(&replica_dir, None)?;
            if transport::local_answer(
                &restored.state,
                c.batch,
                exact.last().unwrap().as_deref(),
            )? != *answers.last().unwrap()
            {
                return Err(invalid("replica restart mismatch").into());
            }
        }
    }
    Ok(observations)
}
pub fn check(root: &Path) -> Result<usize, E> {
    let c = Config {
        left: 257,
        right: 83,
        keys: 31,
        cycles: 9,
        changed: 31,
        batch: 7,
    };
    run(
        &c,
        &root.join(format!(
            "durable-check-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )),
        true,
        |_| Ok(()),
    )
}
pub fn run_from_environment() -> Result<(), E> {
    let c = Config::get()?;
    let output = PathBuf::from(wasm_direct_example_base::setting(
        "PLACEMENT_OUTPUT_DIR",
    )?);
    fs::create_dir_all(&output)?;
    let root = loop {
        let root = output.join(format!(
            "durable-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&root) {
            Ok(()) => break root,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let mut log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("observations.jsonl"))?;
    let result = run(&c, &root.join("stores"), false, |line| {
        writeln!(log, "{line}")?;
        log.sync_all()
    });
    let mut status = File::create(root.join("status.txt"))?;
    writeln!(
        status,
        "{}",
        match &result {
            Ok(n) => format!("complete: {n} observations"),
            Err(e) => format!("failed: {e}"),
        }
    )?;
    status.sync_all()?;
    result
        .map(|_| ())
        .inspect_err(|e| eprintln!("placement durable bench: {e}"))
}
