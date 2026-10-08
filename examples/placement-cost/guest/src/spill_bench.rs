//! File-input operator measurement; only invoked by wasm-direct bench.
use crate::spill;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
pub fn run_from_environment()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let input =
        PathBuf::from(wasm_direct_example_base::setting("PLACEMENT_SNAPSHOT")?);
    let output = PathBuf::from(wasm_direct_example_base::setting(
        "PLACEMENT_OUTPUT_DIR",
    )?);
    fs::create_dir_all(&output)?;
    let budget: usize =
        wasm_direct_example_base::setting("PLACEMENT_OPERATOR_BYTES")?
            .parse()?;
    let batch: usize = wasm_direct_example_base::setting("PLACEMENT_BATCH")
        .unwrap_or_else(|_| "1024".into())
        .parse()?;
    let expected_rows: u64 =
        wasm_direct_example_base::setting("PLACEMENT_EXPECT_ROWS")?.parse()?;
    let expected_sum: i128 =
        wasm_direct_example_base::setting("PLACEMENT_EXPECT_SUM")?.parse()?;
    let root = loop {
        let p = output.join(format!(
            "spill-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&p) {
            Ok(()) => break p,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let mut log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("result.json"))?;
    let mut sum = 0i128;
    let start = Instant::now();
    let result = spill::snapshot_join(
        &input,
        &root.join("partitions"),
        budget,
        batch,
        |rows| {
            for r in rows {
                sum = sum
                    .checked_add(i128::from(r.value))
                    .ok_or_else(|| invalid("consumer sum overflow"))?;
            }
            Ok(())
        },
    );
    let elapsed = start.elapsed().as_nanos();
    match result {
        Ok(s) => {
            let correct = s.result_rows == expected_rows && sum == expected_sum;
            writeln!(
                log,
                "{{\"scope\":\"file-input disk-partitioned join operator; no remote placement claim\",\"elapsed_ns\":{elapsed},\"left_rows\":{},\"right_rows\":{},\"result_rows\":{},\"sum_coefficient\":\"{sum}\",\"expected_rows\":{expected_rows},\"expected_sum\":\"{expected_sum}\",\"right_chunks\":{},\"probe_rows_read\":{},\"max_build_rows\":{},\"operator_buffer_bound\":{},\"operator_budget\":{budget},\"batch_rows\":{batch},\"correct\":{correct}}}",
                s.left_rows,
                s.right_rows,
                s.result_rows,
                s.right_chunks,
                s.probe_rows_read,
                s.max_build_rows,
                s.operator_buffer_bound
            )?;
            log.sync_all()?;
            if !correct {
                return Err(invalid(
                    "spill rows/sum differ from supplied independent reference",
                )
                .into());
            }
        }
        Err(e) => {
            writeln!(
                log,
                "{{\"correct\":false,\"failed\":true,\"elapsed_ns\":{elapsed}}}"
            )?;
            log.sync_all()?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join("error.txt"))?;
            writeln!(f, "{e}")?;
            f.sync_all()?;
            return Err(e.into());
        }
    }
    Ok(())
}
