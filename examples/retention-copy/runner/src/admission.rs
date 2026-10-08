//! The heterogeneous admission measurement: every profile and reserve around
//! the exact feasibility boundary, the copying policies rotated per
//! repetition, and the summary of its measurement files per batch, profile,
//! reserve and policy.

use std::{collections::BTreeMap, fs, path::PathBuf};

use crate::{
    consts::admission::{BATCHES, POLICIES, PROFILES},
    record::{E, Target, ensure, millis, summary},
};

/// Answers whether input `i` of a batch carries a small second view under
/// `profile`, the order the guest's admission measurement follows.
fn small(profile: &str, i: usize, batch: usize) -> bool {
    match profile {
        "ascending" => i < batch / 2,
        "descending" => i >= batch / 2,
        "alternating" => i.is_multiple_of(2),
        _ => (i * 17 + 11) % batch < batch / 2,
    }
}

/// The processes and policies of the admission measurement.
#[derive(Debug, ::clap::Args)]
pub struct Run {
    /// The executable, the guest and the new output root.
    #[command(flatten)]
    target: Target,

    /// Comma-separated copying policies the measurement rotates.
    #[arg(env = "RETENTION_POLICIES", long, default_value = POLICIES)]
    policies: String,
}

impl Run {
    /// Records every admission measurement into the new output root.
    pub fn run(self, frames: usize, repetitions: usize) -> Result<(), E> {
        let Self { target, policies } = self;
        target.create()?;
        let policies: Vec<_> = policies.split(',').collect();
        for rep in 0..repetitions {
            for batch in BATCHES {
                for profile in PROFILES {
                    let mut costs: Vec<_> = (0..batch - 1)
                        .map(|i| {
                            1024 + if small(profile, i, batch) {
                                1024
                            } else {
                                8192
                            }
                        })
                        .collect();
                    costs.sort_unstable();
                    let boundary: usize = costs.iter().take(batch - 16).sum();
                    for (mode, reserve) in [
                        ("below", boundary - 1),
                        ("exact", boundary),
                        ("ample", 1_048_576),
                    ] {
                        for k in 0..policies.len() {
                            let policy = policies[(k + rep) % policies.len()];
                            target.record(
                                "admission",
                                &format!(
                                    "{batch}-{profile}-{mode}-{policy}-{rep}"
                                ),
                                [
                                    ("policy", policy.into()),
                                    ("batch", batch.to_string()),
                                    ("profile", profile.into()),
                                    ("reserve", reserve.to_string()),
                                    ("frames", frames.to_string()),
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

/// Runs and outcomes of one batch, profile, reserve and policy.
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
}

/// The output root the admission analyzer reads.
#[derive(Debug, ::clap::Args)]
pub struct Analyze {
    /// Output root of the admission measurements.
    #[arg(value_name = "MEASUREMENTS")]
    root: PathBuf,
}

impl Analyze {
    /// Reads every `result.csv` under the measurement root and reports the
    /// summary table.
    pub fn run(self) -> Result<(), E> {
        let mut summaries: BTreeMap<(usize, String, usize, String), Summary> =
            BTreeMap::new();
        let mut total = 0;
        for entry in fs::read_dir(self.root)? {
            let path = entry?.path().join("result.csv");
            if !path.is_file() {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            let fields: Vec<_> = text
                .lines()
                .nth(1)
                .ok_or("missing row")?
                .split(',')
                .collect();
            ensure(fields.len() == 17, format!("schema {}", path.display()))?;
            let value =
                |i: usize| -> Result<usize, E> { Ok(fields[i].parse()?) };
            let batch = value(1)?;
            let slots = value(4)?;
            let reserve = value(6)?;
            let frames = value(7)?;
            let produced = value(8)?;
            let consumed = value(9)?;
            let copied = value(11)?;
            let peak = value(12)?;
            let bound = value(16)?;
            let complete = fields[15] == "complete";
            ensure(
                slots == 16 && value(5)? == 2_097_152 && peak <= reserve,
                format!("pool {}", path.display()),
            )?;
            ensure(
                !complete || produced == frames && consumed == frames,
                format!("false completion {}", path.display()),
            )?;
            ensure(
                fields[0] != "group"
                    || complete == (reserve >= bound)
                        && (!complete
                            || copied == frames / batch * bound
                                && peak == bound),
                format!("group reserve boundary {}", path.display()),
            )?;
            ensure(
                fields[0] != "zero"
                    || !complete && produced == slots && consumed == 0,
                format!("zero-copy run {}", path.display()),
            )?;
            let row = summaries
                .entry((batch, fields[2].into(), reserve, fields[0].into()))
                .or_default();
            row.n += 1;
            row.complete += usize::from(complete);
            row.copied.push(copied);
            row.peak.push(peak);
            if complete {
                row.time.push(millis(value(10)?));
            }
            total += 1;
        }
        ::wasm_direct_core::tracing::info!(
            "{total} actual native runs; group completion matches the exact \
             heterogeneous reserve boundary"
        );
        ::wasm_direct_core::tracing::info!(
            "batch profile reserve policy repetitions completed \
             mean_completed_ms sample_sd_ms copied_bytes peak_copy_bytes"
        );
        for ((batch, profile, reserve, policy), r) in summaries {
            ensure(
                r.copied.iter().all(|x| *x == r.copied[0])
                    && r.peak.iter().all(|x| *x == r.peak[0]),
                "repetition outcome mismatch",
            )?;
            let (mean, sd) = summary(&r.time);
            ::wasm_direct_core::tracing::info!(
                "{batch} {profile} {reserve} {policy} {} {} {mean} {sd} {} {}",
                r.n,
                r.complete,
                r.copied[0],
                r.peak[0]
            );
        }
        Ok(())
    }
}
