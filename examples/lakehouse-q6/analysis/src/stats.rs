use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, anyhow, bail, ensure};
use lakehouse_q6_dossier::consts::CAPTURE_ADMISSION_SCHEMA;

use crate::{
    consts::{BIN_NS, T_975_DF5},
    model::{
        AdmittedRecord, Analysis, CaptureInfo, Condition, Estimate,
        ExactSignFlip, Gates, PairedContrast, RecordSummary, Reductions, Trace,
        TracePoint,
    },
};

/// The six cycles' samples recorded for one condition.
///
/// Both vectors carry one entry per cycle in the same order, so an index into
/// one names the same cycle in the other.
struct ConditionSamples {
    /// Bytes moved, one entry per cycle.
    traffic_bytes: Vec<u64>,
    /// Nanoseconds elapsed, one entry per cycle.
    elapsed_ns: Vec<u64>,
}

/// Every condition's samples, keyed by experiment name and path name.
type ConditionSampleIndex<'a> = HashMap<(&'a str, &'a str), ConditionSamples>;

/// Answers the samples recorded for one condition.
///
/// A missing key names the condition it looked for, which an index expression
/// would answer with a panic carrying nothing.
fn samples<'a, 'k>(
    index: &'a ConditionSampleIndex<'k>,
    experiment: &'k str,
    path: &'k str,
) -> Result<&'a ConditionSamples> {
    index
        .get(&(experiment, path))
        .ok_or_else(|| anyhow!("missing condition `{experiment}/{path}`"))
}

/// The batch campaign's core schedule: serial against batch eDMA, beside the
/// serial practical path.
struct CoreSchedule {
    /// The practical compute-pulls-data minus serial eDMA traffic contrast.
    serial: PairedContrast,
    /// The core serial minus batch eDMA elapsed-time contrast.
    scheduling: PairedContrast,
    /// The batch-to-serial core mean-traffic ratio.
    ratio: f64,
    /// Whether the core batch traffic stays within 1.01 of the serial one.
    traffic_guard: bool,
    /// Whether the scheduling trial falls below 0.05.
    scheduling_admitted: bool,
    /// The practical traffic reduction of serial eDMA.
    serial_fraction: f64,
    /// The core elapsed-time reduction of batch eDMA.
    scheduling_fraction: f64,
}

/// Answers the analysis of a capture's admitted records: the batch campaign of
/// thirty records or the offload campaign of twelve.
pub fn analyze(
    records: Vec<AdmittedRecord>,
    capture: CaptureInfo,
) -> Result<Analysis> {
    let offload = match records.len() {
        30 => false,
        12 => true,
        _ => bail!("analysis record count"),
    };
    admit_order(&records, &capture)?;
    let (specifications, c_path): (&[(&str, &str)], &str) = if offload {
        (
            &[
                ("practical", "A-compute-pulls-data"),
                ("practical", "C-wasm-edma"),
            ],
            "C-wasm-edma",
        )
    } else {
        (
            &[
                ("core", "B-wasm-serial"),
                ("core", "C-wasm-batch"),
                ("practical", "A-compute-pulls-data"),
                ("practical", "B-wasm-serial"),
                ("practical", "C-wasm-batch"),
            ],
            "C-wasm-batch",
        )
    };
    let (conditions, vectors) = condition_samples(&records, specifications)?;
    let a = samples(&vectors, "practical", "A-compute-pulls-data")?;
    let c = samples(&vectors, "practical", c_path)?;
    let (traffic, practical_traffic) = trial_contrast(
        "practical-A-minus-C-traffic",
        "byte",
        &differences(&a.traffic_bytes, &c.traffic_bytes),
        40,
    )?;
    let (elapsed, practical_elapsed) = trial_contrast(
        "practical-A-minus-C-elapsed",
        "ns",
        &differences(&a.elapsed_ns, &c.elapsed_ns),
        40,
    )?;
    let core = if offload {
        None
    } else {
        Some(core_schedule(&vectors, a)?)
    };

    let reductions = Reductions {
        complete_traffic_fraction: reduction(
            &c.traffic_bytes,
            &a.traffic_bytes,
        ),
        complete_elapsed_fraction: reduction(&c.elapsed_ns, &a.elapsed_ns),
        serial_offloading_traffic_fraction: core
            .as_ref()
            .map(|core| core.serial_fraction),
        batch_scheduling_elapsed_fraction: core
            .as_ref()
            .map(|core| core.scheduling_fraction),
    };
    ensure!(
        [
            reductions.complete_traffic_fraction,
            reductions.complete_elapsed_fraction,
        ]
        .into_iter()
        .chain(core.iter().flat_map(|core| {
            [core.serial_fraction, core.scheduling_fraction, core.ratio]
        }))
        .all(f64::is_finite),
        "non-finite reduction"
    );
    let gates = Gates {
        all_scalars_equal: true,
        bc_operation_identity: core.as_ref().map(|_| true),
        offload_operation_identity: offload.then_some(true),
        core_traffic_ratio_c_over_b: core.as_ref().map(|core| core.ratio),
        core_traffic_guard_at_most_1_01: core
            .as_ref()
            .map(|core| core.traffic_guard),
        core_elapsed_probability_below_0_05: core
            .as_ref()
            .map(|core| core.scheduling_admitted),
        practical_traffic_probability_below_0_025: practical_traffic,
        practical_elapsed_probability_below_0_025: practical_elapsed,
        complete_acceleration_admitted: practical_traffic
            && practical_elapsed
            && core.as_ref().is_none_or(|core| {
                core.traffic_guard && core.scheduling_admitted
            }),
    };
    let (serial, scheduling) =
        core.map(|core| (core.serial, core.scheduling)).unzip();
    let paired_contrasts = serial
        .into_iter()
        .chain([traffic, elapsed])
        .chain(scheduling)
        .collect();
    let practical_bandwidth = practical_trace(&records)?;
    Ok(Analysis {
        schema_version: "lakehouse.analysis.v1",
        source_capture_schema_version: CAPTURE_ADMISSION_SCHEMA,
        source_capture_created_at_utc: capture.created_at_utc,
        source_capture_admitted: true,
        run_sheet_row_count: records.len(),
        records: records
            .iter()
            .map(|record| RecordSummary {
                global_order: record.row.global_order,
                record_id: record.row.record_id.clone(),
                experiment: record.row.experiment.clone(),
                cycle: record.row.cycle,
                position: record.row.position,
                path: record.row.path.clone(),
                elapsed_ns: record.elapsed_ns,
                traffic_bytes: record.traffic_bytes,
            })
            .collect(),
        conditions,
        paired_contrasts,
        reductions,
        gates,
        practical_bandwidth,
    })
}

/// Holds the records to their capture: the analytical client's final
/// publications follow the last record, every record answers the first
/// record's scalar, and the records run in strict global order.
fn admit_order(
    records: &[AdmittedRecord],
    capture: &CaptureInfo,
) -> Result<()> {
    let (first, last) = records
        .first()
        .zip(records.last())
        .ok_or_else(|| anyhow!("no admitted records"))?;
    ensure!(
        capture.resource_final_observed_monotonic_ns > last.measurement_end_ns
            && capture.environment_final_observed_monotonic_ns
                > last.measurement_end_ns,
        "analytical-client final resource/environment publication predates capture completion"
    );
    ensure!(
        records.iter().all(|record| record.scalar == first.scalar),
        "scalar equivalence"
    );
    for pair in records.windows(2) {
        ensure!(
            pair[1].warmup_completed_ns > pair[0].measurement_end_ns
                && pair[1].timed_process_started_ns
                    > pair[1].warmup_completed_ns
                && pair[1].measurement_start_ns
                    >= pair[1].timed_process_started_ns
                && pair[1].measurement_end_ns > pair[1].measurement_start_ns,
            "records run in strict global order"
        );
    }
    Ok(())
}

/// Answers the condition estimates and the per-cycle samples of every
/// experiment and path in `specifications`, each over cycles one through
/// six.
fn condition_samples<'a>(
    records: &'a [AdmittedRecord],
    specifications: &[(&'a str, &'a str)],
) -> Result<(Vec<Condition>, ConditionSampleIndex<'a>)> {
    let mut index = HashMap::with_capacity(records.len());
    for record in records {
        ensure!(
            index
                .insert(
                    (
                        record.row.experiment.as_str(),
                        record.row.cycle,
                        record.row.path.as_str(),
                    ),
                    record,
                )
                .is_none(),
            "duplicate experiment/cycle/path"
        );
    }
    let mut conditions = Vec::with_capacity(specifications.len());
    let mut vectors = ConditionSampleIndex::with_capacity(specifications.len());
    for &(experiment, path) in specifications {
        let selected = (1..=6)
            .map(|cycle| {
                index
                    .get(&(experiment, cycle, path))
                    .copied()
                    .ok_or_else(|| anyhow!("missing condition cycle"))
            })
            .collect::<Result<Vec<_>>>()?;
        let traffic = selected
            .iter()
            .map(|record| record.traffic_bytes)
            .collect::<Vec<_>>();
        let elapsed = selected
            .iter()
            .map(|record| record.elapsed_ns)
            .collect::<Vec<_>>();
        conditions.push(Condition {
            experiment: experiment.to_owned(),
            path: path.to_owned(),
            traffic_bytes: estimate_u64(&traffic)?,
            elapsed_ns: estimate_u64(&elapsed)?,
        });
        vectors.insert(
            (experiment, path),
            ConditionSamples {
                traffic_bytes: traffic,
                elapsed_ns: elapsed,
            },
        );
    }
    Ok((conditions, vectors))
}

/// Answers the batch campaign's core schedule against the practical
/// compute-pulls-data samples `a`.
fn core_schedule(
    vectors: &ConditionSampleIndex<'_>,
    a: &ConditionSamples,
) -> Result<CoreSchedule> {
    let core_b = samples(vectors, "core", "B-wasm-serial")?;
    let core_c = samples(vectors, "core", "C-wasm-batch")?;
    let b = samples(vectors, "practical", "B-wasm-serial")?;
    let serial = paired(
        "practical-A-minus-B-traffic",
        "byte",
        &differences(&a.traffic_bytes, &b.traffic_bytes),
        None,
    )?;
    let (scheduling, scheduling_admitted) = trial_contrast(
        "core-B-minus-C-elapsed",
        "ns",
        &differences(&core_b.elapsed_ns, &core_c.elapsed_ns),
        20,
    )?;
    // This exact integer comparison is mean(C)/mean(B) <= 1.01 for equal n.
    let sum_b = sum_u128(&core_b.traffic_bytes);
    let sum_c = sum_u128(&core_c.traffic_bytes);
    ensure!(sum_b > 0, "zero core B traffic");
    let traffic_guard = sum_c
        .checked_mul(100)
        .ok_or_else(|| anyhow!("traffic guard overflow"))?
        <= sum_b
            .checked_mul(101)
            .ok_or_else(|| anyhow!("traffic guard overflow"))?;
    Ok(CoreSchedule {
        serial,
        scheduling,
        ratio: sum_c as f64 / sum_b as f64,
        traffic_guard,
        scheduling_admitted,
        serial_fraction: reduction(&b.traffic_bytes, &a.traffic_bytes),
        scheduling_fraction: reduction(&core_c.elapsed_ns, &core_b.elapsed_ns),
    })
}

/// Answers the paired contrast of `differences` with its exact one-sided
/// trial, and whether the trial probability falls below `1 / divisor`.
fn trial_contrast(
    name: &str,
    unit: &str,
    differences: &[i128],
    divisor: u32,
) -> Result<(PairedContrast, bool)> {
    let trial = sign_flip(differences)?;
    // Exact rational threshold checks avoid floating-point gate decisions.
    let admitted = trial.numerator * divisor < trial.denominator;
    Ok((paired(name, unit, differences, Some(trial))?, admitted))
}

/// Answers the fraction by which the mean of `treated` falls below the mean
/// of `baseline`.
fn reduction(treated: &[u64], baseline: &[u64]) -> f64 {
    1.0 - mean_u64(treated) / mean_u64(baseline)
}

fn estimate_u64(values: &[u64]) -> Result<Estimate> {
    estimate(&values.iter().map(|value| *value as f64).collect::<Vec<_>>())
}

fn estimate_i128(values: &[i128]) -> Result<Estimate> {
    estimate(&values.iter().map(|value| *value as f64).collect::<Vec<_>>())
}

fn estimate(values: &[f64]) -> Result<Estimate> {
    ensure!(values.len() == 6, "registered estimator requires n=6");
    ensure!(
        values.iter().all(|value| value.is_finite()),
        "non-finite input"
    );
    let n = values.len();
    let mean = values.iter().sum::<f64>() / n as f64;
    let variance = values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / (n - 1) as f64;
    let sample_sd_ddof1 = variance.sqrt();
    let half_width = T_975_DF5 * sample_sd_ddof1 / (n as f64).sqrt();
    Ok(Estimate {
        n,
        mean,
        sample_sd_ddof1,
        ci95_low: mean - half_width,
        ci95_high: mean + half_width,
    })
}

fn differences(left: &[u64], right: &[u64]) -> Vec<i128> {
    left.iter()
        .zip(right)
        .map(|(left, right)| i128::from(*left) - i128::from(*right))
        .collect()
}

fn sign_flip(differences: &[i128]) -> Result<ExactSignFlip> {
    ensure!(
        differences.len() == 6,
        "registered exact trial requires six pairs"
    );
    let observed = differences.iter().try_fold(0_i128, |sum, value| {
        sum.checked_add(*value)
            .ok_or_else(|| anyhow!("observed sum overflow"))
    })?;
    let mut numerator = 0_u32;
    for mask in 0_u32..64 {
        let permuted = differences.iter().enumerate().try_fold(
            0_i128,
            |sum, (index, value)| {
                let signed = if mask & (1 << index) == 0 {
                    value.checked_neg()
                } else {
                    Some(*value)
                }
                .ok_or_else(|| anyhow!("sign negation overflow"))?;
                sum.checked_add(signed)
                    .ok_or_else(|| anyhow!("sign-flip sum overflow"))
            },
        )?;
        if permuted >= observed {
            numerator += 1;
        }
    }
    Ok(ExactSignFlip {
        alternative: "mean_difference_greater_than_zero",
        ties_included: true,
        numerator,
        denominator: 64,
        probability: f64::from(numerator) / 64.0,
    })
}

fn paired(
    name: &str,
    unit: &str,
    differences: &[i128],
    trial: Option<ExactSignFlip>,
) -> Result<PairedContrast> {
    Ok(PairedContrast {
        name: name.to_owned(),
        unit: unit.to_owned(),
        cycle_order: (1..=6).collect(),
        differences: differences.iter().map(ToString::to_string).collect(),
        estimate: estimate_i128(differences)?,
        exact_one_sided_sign_flip: trial,
    })
}

fn mean_u64(values: &[u64]) -> f64 {
    values.iter().map(|value| *value as f64).sum::<f64>() / values.len() as f64
}

fn sum_u128(values: &[u64]) -> u128 {
    values.iter().map(|value| u128::from(*value)).sum()
}

fn practical_trace(records: &[AdmittedRecord]) -> Result<Trace> {
    let practical = records
        .iter()
        .filter(|record| record.row.experiment == "practical")
        .collect::<Vec<_>>();
    let expected_paths: &[&str] = match practical.len() {
        18 => &["A-compute-pulls-data", "B-wasm-serial", "C-wasm-batch"],
        12 => &["A-compute-pulls-data", "C-wasm-edma"],
        _ => bail!("practical trace record count"),
    };
    let longest = practical
        .iter()
        .map(|record| record.elapsed_ns)
        .max()
        .ok_or_else(|| anyhow!("no practical records"))?;
    // The registered axis extends to the next edge strictly after completion,
    // including when the longest record ends exactly on a 100 ms edge.
    let bins_u64 = trace_bin_count(longest)?;
    let bin_count = usize::try_from(bins_u64)
        .map_err(|_| anyhow!("too many trace bins"))?;
    ensure!(bin_count > 0, "zero trace bins");
    let padded = bins_u64
        .checked_mul(BIN_NS)
        .ok_or_else(|| anyhow!("trace extent overflow"))?;
    let mut paths = BTreeMap::new();
    for path in expected_paths {
        let selected = practical
            .iter()
            .filter(|record| record.row.path == *path)
            .copied()
            .collect::<Vec<_>>();
        ensure!(selected.len() == 6, "trace path count");
        let mut means = vec![0.0; bin_count];
        for record in selected {
            for (mean, value) in
                means.iter_mut().zip(bin_record(record, bin_count)?)
            {
                *mean += value;
            }
        }
        means.iter_mut().for_each(|value| *value /= 6.0);
        paths.insert(
            (*path).to_owned(),
            means
                .into_iter()
                .enumerate()
                .map(|(index, mean_gbps)| TracePoint {
                    bin_index: index,
                    start_ns: index as u64 * BIN_NS,
                    end_ns: (index as u64 + 1) * BIN_NS,
                    mean_gbps,
                })
                .collect(),
        );
    }
    Ok(Trace {
        bin_width_ns: BIN_NS,
        longest_practical_elapsed_ns: longest,
        zero_padded_through_ns: padded,
        paths,
    })
}

fn trace_bin_count(longest: u64) -> Result<u64> {
    longest
        .checked_div(BIN_NS)
        .and_then(|bins| bins.checked_add(1))
        .ok_or_else(|| anyhow!("trace-bin overflow"))
}

fn bin_record(record: &AdmittedRecord, bin_count: usize) -> Result<Vec<f64>> {
    let origin = record.samples[0].monotonic_ns;
    let mut bins = vec![0.0; bin_count];
    for pair in record.samples.windows(2) {
        let left = pair[0];
        let right = pair[1];
        let interval_start = left.monotonic_ns - origin;
        let interval_end = right.monotonic_ns - origin;
        let duration = interval_end - interval_start;
        let bytes = (right.rx_bytes - left.rx_bytes)
            .checked_add(right.tx_bytes - left.tx_bytes)
            .ok_or_else(|| anyhow!("trace traffic overflow"))?;
        // One gigabit/s is one bit/ns, so this quotient is directly Gbit/s.
        let rate_gbps = bytes as f64 * 8.0 / duration as f64;
        let first = interval_start / BIN_NS;
        let last = (interval_end - 1) / BIN_NS;
        for bin in first..=last {
            let index =
                usize::try_from(bin).map_err(|_| anyhow!("trace bin index"))?;
            ensure!(index < bin_count, "trace interval exceeds extent");
            let bin_start = bin * BIN_NS;
            let bin_end = bin_start + BIN_NS;
            let overlap =
                interval_end.min(bin_end) - interval_start.max(bin_start);
            bins[index] += rate_gbps * overlap as f64 / BIN_NS as f64;
        }
    }
    // A full-width denominator gives the registered zero padding. Its area must
    // still reconstruct exact boundary traffic before path averaging.
    let reconstructed = bins.iter().sum::<f64>() * BIN_NS as f64 / 8.0;
    let tolerance = (record.traffic_bytes as f64 * 1e-12).max(1e-3);
    ensure!(
        (reconstructed - record.traffic_bytes as f64).abs() <= tolerance,
        "trace area reconstructs boundary traffic"
    );
    Ok(bins)
}
