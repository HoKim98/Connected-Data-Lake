//! The relational dataset measurement: the left-relation records of a PCD1
//! snapshot, every batch, price threshold and reserve mode with the copying
//! policies rotated per repetition, and every completed output compared byte
//! for byte with an independent SQL output, summarized per batch, threshold,
//! reserve mode and policy.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    path::PathBuf,
};

use crate::{
    consts::dataset::{BATCHES, MINIMUMS, MODES, POLICIES},
    record::{E, Target, ensure, millis, summary},
};

/// The snapshot the dataset preparation reads and the file it writes.
#[derive(Debug, ::clap::Args)]
pub struct Prepare {
    /// PCD1 snapshot to read.
    #[arg(value_name = "SNAPSHOT.pcd")]
    snapshot: PathBuf,

    /// New file of the extracted left-relation records.
    #[arg(value_name = "NEW_LEFT_ROWS")]
    rows: PathBuf,
}

impl Prepare {
    /// Extracts every left-relation record of the snapshot into the new file.
    pub fn run(self) -> Result<(), E> {
        let mut r = BufReader::new(File::open(self.snapshot)?);
        let mut h = [0u8; 36];
        r.read_exact(&mut h)?;
        ensure(&h[..4] == b"PCD1", "snapshot magic")?;
        let count = u64::from_le_bytes(h[28..36].try_into()?);
        let mut w = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.rows)?,
        );
        let mut left = 0;
        for _ in 0..count {
            let mut row = [0u8; 26];
            r.read_exact(&mut row)?;
            if row[0] == 0 {
                ensure(row[9] == 1, "null order key")?;
                w.write_all(&row)?;
                left += 1;
            }
        }
        let mut tail = [0u8; 1];
        ensure(r.read(&mut tail)? == 0, "trailing snapshot bytes")?;
        w.flush()?;
        w.get_ref().sync_all()?;
        ::wasm_direct_core::tracing::info!(
            "left_rows={left}; row_bytes=26; source_records={count}; values \
             preserve signed decimal coefficients at scale two"
        );
        Ok(())
    }
}

/// The processes and the input of the dataset measurement.
#[derive(Debug, ::clap::Args)]
pub struct Run {
    /// The executable, the guest and the new output root.
    #[command(flatten)]
    target: Target,

    /// Left-relation records the guest reads.
    input: PathBuf,
}

impl Run {
    /// Records every dataset measurement into the new output root.
    pub fn run(self, repetitions: usize) -> Result<(), E> {
        let Self { target, input } = self;
        target.create()?;
        let input = input.display().to_string();
        for rep in 0..repetitions {
            for batch in BATCHES {
                for minimum in MINIMUMS {
                    for mode in MODES {
                        for k in 0..POLICIES.len() {
                            let policy = POLICIES[(rep + k) % POLICIES.len()];
                            target.record(
                                "dataset",
                                &format!(
                                    "{batch}-{minimum}-{mode}-{policy}-{rep}"
                                ),
                                [
                                    ("input", input.clone()),
                                    ("batch", batch.to_string()),
                                    ("minimum", minimum.to_string()),
                                    ("mode", mode.into()),
                                    ("policy", policy.into()),
                                ],
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Runs and outcomes of one batch, threshold, reserve mode and policy.
#[derive(Default)]
struct Summary {
    /// Runs.
    n: usize,
    /// Completed runs.
    complete: usize,
    /// Milliseconds of every completed run.
    time: Vec<f64>,
    /// Copied bytes of every run.
    copied: Vec<usize>,
    /// Peak copied bytes of every run.
    peak: Vec<usize>,
    /// Selected rows of the last run.
    rows: usize,
}

/// The output root and the SQL outputs the dataset analyzer reads.
#[derive(Debug, ::clap::Args)]
pub struct Analyze {
    /// Output root of the dataset measurements.
    #[arg(value_name = "MEASUREMENTS")]
    root: PathBuf,

    /// Directory of the `<batch>-<minimum>.csv` SQL outputs.
    #[arg(value_name = "SQL_ORACLES")]
    oracle: PathBuf,
}

impl Analyze {
    /// Reads every `result.csv` under the measurement root, compares every
    /// completed `rows.csv` with its SQL output and reports the summary
    /// table.
    pub fn run(self) -> Result<(), E> {
        let Self { root, oracle } = self;
        let mut oracles = BTreeMap::new();
        let mut summaries: BTreeMap<(usize, i64, String, String), Summary> =
            BTreeMap::new();
        let mut total = 0;
        let mut complete_count = 0;
        for entry in fs::read_dir(root)? {
            let folder = entry?.path();
            let path = folder.join("result.csv");
            if !path.is_file() {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            let f: Vec<_> = text
                .lines()
                .nth(1)
                .ok_or("result row")?
                .split(',')
                .collect();
            ensure(f.len() == 18, "result schema")?;
            let u = |i: usize| -> Result<usize, E> { Ok(f[i].parse()?) };
            let batch = u(1)?;
            let minimum: i64 = f[2].parse()?;
            let complete = f[14] == "complete";
            ensure(
                u(4)? == 16
                    && u(5)? == 2_097_152
                    && u(7)? == 2401
                    && u(17)? == 156_031_590
                    && u(12)? <= u(6)?,
                format!("pool or input {}", folder.display()),
            )?;
            if complete {
                ensure(
                    u(8)? == u(7)? && u(9)? == u(7)?,
                    format!("false completion {}", folder.display()),
                )?;
                let expected = match oracles.entry((batch, minimum)) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(fs::read(
                        oracle.join(format!("{batch}-{minimum}.csv")),
                    )?),
                };
                ensure(
                    fs::read(folder.join("rows.csv"))? == *expected,
                    format!("full SQL output mismatch {}", folder.display()),
                )?;
                complete_count += 1;
            }
            ensure(
                f[0] != "group"
                    || complete && u(11)? == u(16)? && u(12)? == u(15)?,
                format!("group reserve {}", folder.display()),
            )?;
            let r = summaries
                .entry((batch, minimum, f[3].into(), f[0].into()))
                .or_default();
            r.n += 1;
            r.complete += usize::from(complete);
            r.copied.push(u(11)?);
            r.peak.push(u(12)?);
            r.rows = u(13)?;
            if complete {
                r.time.push(millis(u(10)?));
            }
            total += 1;
        }
        ::wasm_direct_core::tracing::info!(
            "{total} actual native runs; {complete_count} completed outputs \
             match independent DuckDB CSV files byte for byte; group copy and \
             reserve attain the bound"
        );
        ::wasm_direct_core::tracing::info!(
            "batch minimum mode policy repetitions completed mean_completed_ms \
             sample_sd_ms copied_bytes peak_copy_bytes selected_rows"
        );
        for ((batch, minimum, mode, policy), r) in summaries {
            ensure(
                r.copied.iter().all(|c| *c == r.copied[0])
                    && r.peak.iter().all(|c| *c == r.peak[0]),
                "repetition outcome mismatch",
            )?;
            let (mean, sd) = summary(&r.time);
            ::wasm_direct_core::tracing::info!(
                "{batch} {minimum} {mode} {policy} {} {} {mean} {sd} {} {} {}",
                r.n,
                r.complete,
                r.copied[0],
                r.peak[0],
                r.rows
            );
        }
        Ok(())
    }
}
