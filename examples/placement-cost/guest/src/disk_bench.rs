//! Registered integrated measurement entry, called only by wasm-direct bench.
//! SQL references and mutation batches are prepared independently beforehand.
use crate::{
    disk_service,
    disk_store::{DiskStore, MAX_DELTA},
    engine::{self, Store},
    service,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
type E = Box<dyn std::error::Error + Send + Sync>;
pub fn run_from_environment() -> Result<(), E> {
    let input =
        PathBuf::from(wasm_direct_example_base::setting("PLACEMENT_SNAPSHOT")?);
    let prepared = PathBuf::from(wasm_direct_example_base::setting(
        "PLACEMENT_DISK_INPUT",
    )?);
    let output = PathBuf::from(wasm_direct_example_base::setting(
        "PLACEMENT_OUTPUT_DIR",
    )?);
    let budget: usize =
        wasm_direct_example_base::setting("PLACEMENT_OPERATOR_BYTES")?
            .parse()?;
    let batch: usize =
        wasm_direct_example_base::setting("PLACEMENT_BATCH")?.parse()?;
    let text = wasm_direct_example_base::setting("PLACEMENT_ORDER")?;
    let order: Vec<_> = text.split(',').collect();
    let mut sorted = order.clone();
    sorted.sort();
    if sorted != ["offload", "pull", "sync"] {
        return Err(invalid("invalid order").into());
    }
    let refs = fs::read_to_string(prepared.join("reference.csv"))?;
    let mut expected = Vec::new();
    for (i, line) in refs.lines().skip(1).enumerate() {
        let f: Vec<_> = line.split(',').collect();
        if f.len() != 3 || f[0].parse::<usize>()? != i {
            return Err(invalid("invalid SQL reference cycles").into());
        }
        expected.push((f[1].parse::<u64>()?, f[2].parse::<i128>()?));
    }
    if expected.len() != 7 {
        return Err(
            invalid("requires bootstrap and six mutation states").into()
        );
    }
    let mut deltas = Vec::new();
    for cycle in 1..expected.len() {
        let mut bytes = Vec::new();
        File::open(prepared.join(format!("delta-{cycle}.pcd")))?
            .take(MAX_DELTA as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_DELTA {
            return Err(invalid("delta exceeds cap").into());
        }
        deltas.push(engine::decode(&bytes).map_err(invalid)?);
    }
    fs::create_dir_all(&output)?;
    let root = output.join(format!(
        "disk-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root)?;
    let mut log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("observations.jsonl"))?;
    let mut status = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("status.txt"))?;
    let result = (|| -> Result<(), E> {
        let empty = root.join("empty.pcd");
        fs::write(&empty, engine::encode(&Store::new().snapshot()))?;
        for strategy in order {
            let source = DiskStore::open(
                &root.join(format!("{strategy}-source")),
                Some(&input),
                disk_service::limits(),
            )?;
            let source_rows = source.meta.rows;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?.to_string();
            let server = thread::spawn(move || {
                disk_service::serve(listener, source, Some(13))
            });
            let mut replica = DiskStore::open(
                &root.join(format!("{strategy}-replica")),
                Some(&empty),
                disk_service::limits(),
            )?;
            for cycle in 0..expected.len() {
                service::reset_traffic();
                let start = Instant::now();
                let mut ack = [0; 3];
                if cycle > 0 {
                    ack = disk_service::push(&address, &deltas[cycle - 1])?;
                }
                let mutation_ns = start.elapsed().as_nanos();
                let sync_start = Instant::now();
                if strategy != "offload" {
                    disk_service::synchronize(
                        &address,
                        &mut replica,
                        strategy == "pull" || cycle == 0,
                    )?;
                }
                let sync_ns = sync_start.elapsed().as_nanos();
                let query_start = Instant::now();
                let mut sum = 0i128;
                let mut rows = 0u64;
                let mut groups =
                    std::collections::BTreeMap::<u64, (u64, i128)>::new();
                let mut consume = |batch: &[engine::Joined]| -> io::Result<()> {
                    for r in batch {
                        sum = sum
                            .checked_add(i128::from(r.value))
                            .ok_or_else(|| invalid("sum overflow"))?;
                        rows += 1;
                        let g = groups.entry(r.key).or_default();
                        g.0 += 1;
                        g.1 =
                            g.1.checked_add(i128::from(r.value))
                                .ok_or_else(|| invalid("group sum overflow"))?;
                    }
                    Ok(())
                };
                let mut operator_bound = 0;
                if strategy == "offload" {
                    disk_service::remote_query(
                        &address,
                        budget,
                        batch,
                        &mut consume,
                    )?;
                } else {
                    let stats = replica.query(budget, batch, |r| {
                        let bytes = engine::encode_rows(r);
                        let decoded =
                            engine::decode_rows(&bytes).map_err(invalid)?;
                        consume(&decoded)
                    })?;
                    operator_bound = stats.operator_buffer_bound;
                }
                let query_ns = query_start.elapsed().as_nanos();
                let elapsed = start.elapsed().as_nanos();
                let traffic = service::traffic();
                let (replica_segments, replica_bytes) = replica.retained();
                let correct = (rows, sum) == expected[cycle];
                writeln!(
                    log,
                    "{{\"strategy\":\"{strategy}\",\"cycle\":{cycle},\"source_rows_initial\":{source_rows},\"mutation_through_result_ns\":{elapsed},\"mutation_roundtrip_ns\":{mutation_ns},\"source_commit_ns_nested\":{},\"sync_transfer_apply_ns\":{sync_ns},\"query_return_ns\":{query_ns},\"request_frame_bytes\":{},\"response_frame_bytes\":{},\"source_retained_segments\":{},\"source_retained_bytes\":{},\"replica_retained_segments\":{replica_segments},\"replica_retained_bytes\":{replica_bytes},\"operator_budget\":{budget},\"local_operator_buffer_bound\":{operator_bound},\"batch_rows\":{batch},\"result_rows\":{rows},\"result_groups\":{},\"sum_coefficient\":\"{sum}\",\"expected_rows\":{},\"expected_sum\":\"{}\",\"logical_result_bytes\":{},\"correct\":{correct}}}",
                    ack[0],
                    traffic.sent,
                    traffic.received,
                    ack[1],
                    ack[2],
                    groups.len(),
                    expected[cycle].0,
                    expected[cycle].1,
                    rows * 32
                )?;
                log.sync_all()?;
                if !correct {
                    return Err(invalid(format!(
                        "SQL count/sum mismatch: {strategy} cycle {cycle}"
                    ))
                    .into());
                }
            }
            server
                .join()
                .map_err(|_| invalid("disk source thread panic"))??;
            drop(replica);
            let s = DiskStore::open(
                &root.join(format!("{strategy}-source")),
                None,
                disk_service::limits(),
            )?;
            if s.meta.sequence != 6 {
                return Err(invalid("source restart cursor mismatch").into());
            }
            if strategy != "offload" {
                let r = DiskStore::open(
                    &root.join(format!("{strategy}-replica")),
                    None,
                    disk_service::limits(),
                )?;
                if r.meta != s.meta {
                    return Err(
                        invalid("replica restart metadata mismatch").into()
                    );
                }
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            writeln!(
                status,
                "complete: 21 observations; SQL row count and exact integer sum match in every cycle; source/replica reopen checked"
            )?;
            status.sync_all()?;
            Ok(())
        }
        Err(e) => {
            writeln!(status, "failed: {e}")?;
            status.sync_all()?;
            Err(e)
        }
    }
}
