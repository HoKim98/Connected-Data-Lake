//! The batch-stream measurement: every batch and second view, the copying
//! policies rotated per repetition, and the summary of its measurement files
//! per batch, second view and policy.

use std::{collections::BTreeMap, fs, path::PathBuf};

use crate::{
    consts::experiment::{BATCHES, POLICIES, VIEWS},
    record::{E, Target, ensure, millis, summary},
};

/// Records every batch-stream measurement into the target's new output root.
pub fn run(
    target: &Target,
    frames: usize,
    repetitions: usize,
) -> Result<(), E> {
    target.create()?;
    for rep in 0..repetitions {
        for batch in BATCHES {
            for width in VIEWS {
                for k in 0..POLICIES.len() {
                    let policy = POLICIES[(k + rep) % POLICIES.len()];
                    target.record(
                        "batch-stream",
                        &format!("{batch}-{width}-{policy}-{rep}"),
                        [
                            ("policy", policy.into()),
                            ("batch", batch.to_string()),
                            ("view", width.to_string()),
                            ("frames", frames.to_string()),
                        ],
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// One measured stream.
struct Run {
    /// Milliseconds from the first input to the end state.
    millis: f64,
    /// Copied bytes.
    copied: usize,
    /// Peak copied bytes.
    peak: usize,
    /// End state.
    outcome: String,
}

/// The output root the batch-stream analyzer reads.
#[derive(Debug, ::clap::Args)]
pub struct Analyze {
    /// Output root of the batch-stream measurements.
    #[arg(value_name = "OUTPUT_ROOT")]
    output: PathBuf,
}

impl Analyze {
    /// Reads every `result.csv` under the output root and reports the summary
    /// table.
    pub fn run(self) -> Result<(), E> {
        let mut groups: BTreeMap<(usize, usize, String), Vec<Run>> =
            BTreeMap::new();
        let mut complete = 0;
        let mut blocked = 0;
        for entry in fs::read_dir(self.output)? {
            let path = entry?.path();
            if !path.is_dir() {
                continue;
            }
            let text = fs::read_to_string(path.join("result.csv"))?;
            let lines: Vec<_> = text.lines().collect();
            ensure(lines.len() == 2, "record count")?;
            let v: Vec<_> = lines[1].split(',').collect();
            ensure(v.len() == 16, "columns")?;
            let n = |i: usize| -> Result<usize, E> { Ok(v[i].parse()?) };
            let batch = n(1)?;
            let width = n(2)?;
            let slots = n(4)?;
            let requested = n(7)?;
            let copied = n(11)?;
            let peak = n(12)?;
            ensure(
                n(3)? == 2 && n(5)? == 2 * 1024 * 1024 && peak <= n(6)?,
                "memory budget",
            )?;
            if v[15] == "complete" {
                ensure(
                    n(8)? == requested && n(9)? == requested,
                    "false completion",
                )?;
                complete += 1;
            } else {
                ensure(
                    v[0] == "zero"
                        && batch > slots
                        && n(8)? == slots
                        && n(9)? == 0
                        && v[15] == "blocked",
                    "unexpected incomplete run",
                )?;
                blocked += 1;
            }
            let excess = batch.saturating_sub(slots) * (1024 + width);
            ensure(
                v[0] != "group"
                    || copied == requested / batch * excess && peak == excess,
                "group lower-bound mismatch",
            )?;
            ensure(
                v[0] != "eager" || copied == requested * (1024 + width),
                "eager volume",
            )?;
            groups
                .entry((batch, width, v[0].into()))
                .or_default()
                .push(Run {
                    millis: millis(n(10)?),
                    copied,
                    peak,
                    outcome: v[15].into(),
                });
        }
        ::wasm_direct_core::tracing::info!(
            "{complete} complete sort streams and {blocked} blocked zero-copy \
             streams; every group run attains the copy lower bound and the \
             reserve threshold"
        );
        ::wasm_direct_core::tracing::info!(
            "batch second_view policy repetitions mean_ms sample_sd_ms \
             copied_bytes peak_copy_bytes outcome"
        );
        for ((batch, width, policy), runs) in groups {
            let first = &runs[0];
            ensure(
                runs.iter().all(|run| {
                    run.copied == first.copied
                        && run.peak == first.peak
                        && run.outcome == first.outcome
                }),
                "repetition outcome mismatch",
            )?;
            let times: Vec<_> = runs.iter().map(|run| run.millis).collect();
            let (mean, sd) = summary(&times);
            ::wasm_direct_core::tracing::info!(
                "{batch} {width} {policy} {} {mean} {sd} {} {} {}",
                runs.len(),
                first.copied,
                first.peak,
                first.outcome
            );
        }
        Ok(())
    }
}
