//! The batch-stream measurement: every batch and second view, the copying
//! policies rotated per repetition, and the summary of its measurement files
//! per batch, second view and policy.

use std::{collections::BTreeMap, path::PathBuf};

use crate::{
    consts::experiment::{BATCHES, POLICIES, VIEWS},
    record::{E, Target, millis, results, summary},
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
        for text in results(&self.output)? {
            let row = text.lines().nth(1).ok_or("result row")?;
            let v: Vec<_> = row.split(',').collect();
            let field = |i: usize| -> Result<&str, E> {
                Ok(v.get(i).copied().ok_or("result column")?)
            };
            let n = |i: usize| -> Result<usize, E> { Ok(field(i)?.parse()?) };
            let policy = field(0)?;
            let outcome = field(15)?;
            if outcome == "complete" {
                complete += 1;
            } else {
                blocked += 1;
            }
            groups
                .entry((n(1)?, n(2)?, policy.into()))
                .or_default()
                .push(Run {
                    millis: millis(n(10)?),
                    copied: n(11)?,
                    peak: n(12)?,
                    outcome: outcome.into(),
                });
        }
        ::wasm_direct_core::tracing::info!(
            "{complete} complete sort streams and {blocked} blocked streams"
        );
        ::wasm_direct_core::tracing::info!(
            "batch second_view policy repetitions mean_ms sample_sd_ms \
             copied_bytes peak_copy_bytes outcome"
        );
        for ((batch, width, policy), runs) in groups {
            let first = &runs[0];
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
