//! The heterogeneous admission measurement: every profile and reserve around
//! the exact feasibility boundary, the copying policies rotated per
//! repetition, and the summary of its measurement files per batch, profile,
//! reserve and policy.

use std::{collections::BTreeMap, fmt, path::PathBuf};

use crate::{
    consts::admission::{BATCHES, PROFILES},
    record::{E, Target, millis, results, summary},
};

/// Answers whether input `i` of a batch carries a small second view under
/// `profile`, the order the guest's admission measurement follows.
fn small(profile: Profile, i: usize, batch: usize) -> bool {
    match profile {
        Profile::Ascending => i < batch / 2,
        Profile::Descending => i >= batch / 2,
        Profile::Alternating => i.is_multiple_of(2),
        Profile::Shuffled => (i * 17 + 11) % batch < batch / 2,
    }
}

/// Records every admission measurement into the target's new output root,
/// rotating the comma-separated `policies` per repetition.
pub fn run(
    target: &Target,
    policies: &str,
    frames: usize,
    repetitions: usize,
) -> Result<(), E> {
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
                            &format!("{batch}-{profile}-{mode}-{policy}-{rep}"),
                            [
                                ("policy", policy.into()),
                                ("batch", batch.to_string()),
                                ("profile", profile.name().into()),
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
        for text in results(&self.root)? {
            let fields: Vec<_> = text
                .lines()
                .nth(1)
                .ok_or("missing row")?
                .split(',')
                .collect();
            let field = |i: usize| -> Result<&str, E> {
                Ok(fields.get(i).copied().ok_or("result column")?)
            };
            let value =
                |i: usize| -> Result<usize, E> { Ok(field(i)?.parse()?) };
            let batch = value(1)?;
            let reserve = value(6)?;
            let copied = value(11)?;
            let peak = value(12)?;
            let complete = field(15)? == "complete";
            let row = summaries
                .entry((batch, field(2)?.into(), reserve, field(0)?.into()))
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
        ::wasm_direct_core::tracing::info!("{total} actual native runs");
        ::wasm_direct_core::tracing::info!(
            "batch profile reserve policy repetitions completed \
             mean_completed_ms sample_sd_ms copied_bytes peak_copy_bytes"
        );
        for ((batch, profile, reserve, policy), r) in summaries {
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

/// An order of small and large second views across one batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Profile {
    Ascending,
    Descending,
    Alternating,
    Shuffled,
}

impl Profile {
    /// The profile `text` names.
    pub fn of(text: &str) -> Option<Self> {
        match text {
            "ascending" => Some(Self::Ascending),
            "descending" => Some(Self::Descending),
            "alternating" => Some(Self::Alternating),
            "shuffled" => Some(Self::Shuffled),
            _ => None,
        }
    }

    /// The text of the profile.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ascending => "ascending",
            Self::Descending => "descending",
            Self::Alternating => "alternating",
            Self::Shuffled => "shuffled",
        }
    }
}

impl fmt::Display for Profile {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name().fmt(f)
    }
}
