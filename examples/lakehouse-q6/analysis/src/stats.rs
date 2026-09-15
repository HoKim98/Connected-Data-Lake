use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, anyhow, bail, ensure};

use crate::model::{
    AdmittedRecord, Analysis, BIN_NS, CaptureInfo, Condition, Estimate,
    ExactSignFlip, Gates, PairedContrast, RecordSummary, Reductions, T_975_DF5,
    Trace, TracePoint,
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

pub fn analyze(
    records: Vec<AdmittedRecord>,
    capture: CaptureInfo,
) -> Result<Analysis> {
    if records.len() == 12 {
        return analyze_r10(records, capture);
    }
    ensure!(records.len() == 30, "analysis record count");
    let last_end = records
        .last()
        .ok_or_else(|| anyhow!("no admitted records"))?
        .measurement_end_ns;
    ensure!(
        capture.resource_final_observed_monotonic_ns > last_end
            && capture.environment_final_observed_monotonic_ns > last_end,
        "analytical-client final resource/environment publication predates capture completion"
    );
    ensure!(
        records
            .iter()
            .all(|record| record.scalar == records[0].scalar),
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
            "records were not executed in strict global order"
        );
    }
    let mut index = HashMap::new();
    for record in &records {
        ensure!(
            index
                .insert(
                    (
                        record.row.experiment.clone(),
                        record.row.cycle,
                        record.row.path.clone(),
                    ),
                    record,
                )
                .is_none(),
            "duplicate experiment/cycle/path"
        );
    }

    let specifications = [
        ("core", "B-wasm-serial"),
        ("core", "C-wasm-batch"),
        ("practical", "A-compute-pulls-data"),
        ("practical", "B-wasm-serial"),
        ("practical", "C-wasm-batch"),
    ];
    let mut conditions = Vec::new();
    let mut vectors = ConditionSampleIndex::new();
    for (experiment, path) in specifications {
        let selected = (1..=6)
            .map(|cycle| {
                index
                    .get(&(experiment.to_owned(), cycle, path.to_owned()))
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

    let core_b = samples(&vectors, "core", "B-wasm-serial")?;
    let core_c = samples(&vectors, "core", "C-wasm-batch")?;
    let a = samples(&vectors, "practical", "A-compute-pulls-data")?;
    let b = samples(&vectors, "practical", "B-wasm-serial")?;
    let c = samples(&vectors, "practical", "C-wasm-batch")?;

    let core_b_traffic = &core_b.traffic_bytes;
    let core_b_elapsed = &core_b.elapsed_ns;
    let core_c_traffic = &core_c.traffic_bytes;
    let core_c_elapsed = &core_c.elapsed_ns;
    let a_traffic = &a.traffic_bytes;
    let a_elapsed = &a.elapsed_ns;
    let b_traffic = &b.traffic_bytes;
    let c_traffic = &c.traffic_bytes;
    let c_elapsed = &c.elapsed_ns;

    let ab_traffic = differences(a_traffic, b_traffic);
    let ac_traffic = differences(a_traffic, c_traffic);
    let ac_elapsed = differences(a_elapsed, c_elapsed);
    let bc_elapsed = differences(core_b_elapsed, core_c_elapsed);
    let core_test = sign_flip(&bc_elapsed)?;
    let traffic_test = sign_flip(&ac_traffic)?;
    let elapsed_test = sign_flip(&ac_elapsed)?;
    let paired_contrasts = vec![
        paired("practical-A-minus-B-traffic", "byte", &ab_traffic, None)?,
        paired(
            "practical-A-minus-C-traffic",
            "byte",
            &ac_traffic,
            Some(traffic_test.clone()),
        )?,
        paired(
            "practical-A-minus-C-elapsed",
            "ns",
            &ac_elapsed,
            Some(elapsed_test.clone()),
        )?,
        paired(
            "core-B-minus-C-elapsed",
            "ns",
            &bc_elapsed,
            Some(core_test.clone()),
        )?,
    ];

    // This exact integer comparison is mean(C)/mean(B) <= 1.01 for equal n.
    let sum_b = sum_u128(core_b_traffic);
    let sum_c = sum_u128(core_c_traffic);
    ensure!(sum_b > 0, "zero core B traffic");
    let traffic_guard = sum_c
        .checked_mul(100)
        .ok_or_else(|| anyhow!("traffic guard overflow"))?
        <= sum_b
            .checked_mul(101)
            .ok_or_else(|| anyhow!("traffic guard overflow"))?;
    let ratio = sum_c as f64 / sum_b as f64;
    // Exact rational threshold checks avoid floating-point gate decisions.
    let scheduling = core_test.numerator * 20 < core_test.denominator;
    let practical_traffic =
        traffic_test.numerator * 40 < traffic_test.denominator;
    let practical_elapsed =
        elapsed_test.numerator * 40 < elapsed_test.denominator;
    let complete =
        traffic_guard && scheduling && practical_traffic && practical_elapsed;

    let reductions = Reductions {
        complete_traffic_fraction: 1.0
            - mean_u64(c_traffic) / mean_u64(a_traffic),
        complete_elapsed_fraction: 1.0
            - mean_u64(c_elapsed) / mean_u64(a_elapsed),
        serial_offloading_traffic_fraction: Some(
            1.0 - mean_u64(b_traffic) / mean_u64(a_traffic),
        ),
        batch_scheduling_elapsed_fraction: Some(
            1.0 - mean_u64(core_c_elapsed) / mean_u64(core_b_elapsed),
        ),
    };
    ensure!(
        [
            reductions.complete_traffic_fraction,
            reductions.complete_elapsed_fraction,
            reductions.serial_offloading_traffic_fraction.unwrap(),
            reductions.batch_scheduling_elapsed_fraction.unwrap(),
            ratio,
        ]
        .iter()
        .all(|value| value.is_finite()),
        "non-finite reduction"
    );
    let practical_bandwidth = practical_trace(&records)?;
    let summaries = records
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
        .collect();
    Ok(Analysis {
        schema_version: "lakehouse.analysis.v1",
        source_capture_schema_version: "lakehouse.capture-admission.v1",
        source_capture_created_at_utc: capture.created_at_utc,
        source_capture_admitted: true,
        run_sheet_row_count: records.len(),
        records: summaries,
        conditions,
        paired_contrasts,
        reductions,
        gates: Gates {
            all_scalars_equal: true,
            bc_operation_identity: Some(true),
            offload_operation_identity: None,
            core_traffic_ratio_c_over_b: Some(ratio),
            core_traffic_guard_at_most_1_01: Some(traffic_guard),
            core_elapsed_probability_below_0_05: Some(scheduling),
            practical_traffic_probability_below_0_025: practical_traffic,
            practical_elapsed_probability_below_0_025: practical_elapsed,
            complete_acceleration_admitted: complete,
        },
        practical_bandwidth,
    })
}

fn analyze_r10(
    records: Vec<AdmittedRecord>,
    capture: CaptureInfo,
) -> Result<Analysis> {
    ensure!(records.len() == 12, "r10 analysis record count");
    let last_end = records
        .last()
        .ok_or_else(|| anyhow!("no admitted records"))?
        .measurement_end_ns;
    ensure!(
        capture.resource_final_observed_monotonic_ns > last_end
            && capture.environment_final_observed_monotonic_ns > last_end,
        "analytical-client final resource/environment publication predates capture completion"
    );
    ensure!(
        records
            .iter()
            .all(|record| record.scalar == records[0].scalar),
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
            "records were not executed in strict global order"
        );
    }
    let mut index = HashMap::new();
    for record in &records {
        ensure!(
            index
                .insert(
                    (
                        record.row.experiment.clone(),
                        record.row.cycle,
                        record.row.path.clone(),
                    ),
                    record,
                )
                .is_none(),
            "duplicate experiment/cycle/path"
        );
    }

    let specifications = [
        ("practical", "A-compute-pulls-data"),
        ("practical", "C-wasm-edma"),
    ];
    let mut conditions = Vec::new();
    let mut vectors = ConditionSampleIndex::new();
    for (experiment, path) in specifications {
        let selected = (1..=6)
            .map(|cycle| {
                index
                    .get(&(experiment.to_owned(), cycle, path.to_owned()))
                    .copied()
                    .ok_or_else(|| anyhow!("missing r10 condition cycle"))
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

    let a = samples(&vectors, "practical", "A-compute-pulls-data")?;
    let c = samples(&vectors, "practical", "C-wasm-edma")?;

    let a_traffic = &a.traffic_bytes;
    let a_elapsed = &a.elapsed_ns;
    let c_traffic = &c.traffic_bytes;
    let c_elapsed = &c.elapsed_ns;
    let ac_traffic = differences(a_traffic, c_traffic);
    let ac_elapsed = differences(a_elapsed, c_elapsed);
    let traffic_test = sign_flip(&ac_traffic)?;
    let elapsed_test = sign_flip(&ac_elapsed)?;
    let paired_contrasts = vec![
        paired(
            "practical-A-minus-C-traffic",
            "byte",
            &ac_traffic,
            Some(traffic_test.clone()),
        )?,
        paired(
            "practical-A-minus-C-elapsed",
            "ns",
            &ac_elapsed,
            Some(elapsed_test.clone()),
        )?,
    ];

    // Exact rational threshold checks avoid floating-point gate decisions.
    let practical_traffic =
        traffic_test.numerator * 40 < traffic_test.denominator;
    let practical_elapsed =
        elapsed_test.numerator * 40 < elapsed_test.denominator;
    let complete = practical_traffic && practical_elapsed;
    ensure!(mean_u64(a_traffic) > 0.0, "zero r10 A traffic mean");
    ensure!(mean_u64(a_elapsed) > 0.0, "zero r10 A elapsed mean");
    let reductions = Reductions {
        complete_traffic_fraction: 1.0
            - mean_u64(c_traffic) / mean_u64(a_traffic),
        complete_elapsed_fraction: 1.0
            - mean_u64(c_elapsed) / mean_u64(a_elapsed),
        serial_offloading_traffic_fraction: None,
        batch_scheduling_elapsed_fraction: None,
    };
    ensure!(
        reductions.complete_traffic_fraction.is_finite()
            && reductions.complete_elapsed_fraction.is_finite(),
        "non-finite r10 reduction"
    );
    let practical_bandwidth = practical_trace(&records)?;
    let summaries = records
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
        .collect();
    Ok(Analysis {
        schema_version: "lakehouse.analysis.v1",
        source_capture_schema_version: "lakehouse.capture-admission.v1",
        source_capture_created_at_utc: capture.created_at_utc,
        source_capture_admitted: true,
        run_sheet_row_count: records.len(),
        records: summaries,
        conditions,
        paired_contrasts,
        reductions,
        gates: Gates {
            all_scalars_equal: true,
            bc_operation_identity: None,
            offload_operation_identity: Some(true),
            core_traffic_ratio_c_over_b: None,
            core_traffic_guard_at_most_1_01: None,
            core_elapsed_probability_below_0_05: None,
            practical_traffic_probability_below_0_025: practical_traffic,
            practical_elapsed_probability_below_0_025: practical_elapsed,
            complete_acceleration_admitted: complete,
        },
        practical_bandwidth,
    })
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
        "registered exact test requires six pairs"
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
    test: Option<ExactSignFlip>,
) -> Result<PairedContrast> {
    Ok(PairedContrast {
        name: name.to_owned(),
        unit: unit.to_owned(),
        cycle_order: (1..=6).collect(),
        differences: differences.iter().map(ToString::to_string).collect(),
        estimate: estimate_i128(differences)?,
        exact_one_sided_sign_flip: test,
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
        "trace area does not reconstruct boundary traffic"
    );
    Ok(bins)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::model::{AdmittedRecord, BIN_NS, CaptureInfo, RunRow, Sample};
    use crate::stats::{analyze, estimate, sign_flip, trace_bin_count};

    #[test]
    fn exact_sign_flip_includes_ties() {
        let test = sign_flip(&[0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(test.numerator, 64);
        assert_eq!(test.denominator, 64);
    }

    #[test]
    fn uniformly_positive_has_minimum_probability() {
        let test = sign_flip(&[1, 1, 1, 1, 1, 1]).unwrap();
        assert_eq!(test.numerator, 1);
        assert_eq!(test.denominator, 64);
    }

    #[test]
    fn confidence_interval_uses_sample_sd_ddof_one() {
        let estimate = estimate(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0]).unwrap();
        assert_eq!(estimate.mean, 3.5);
        assert!((estimate.sample_sd_ddof1 - 3.5_f64.sqrt()).abs() < 1e-15);
        let half_width =
            2.570_581_835_636_314 * 3.5_f64.sqrt() / 6.0_f64.sqrt();
        assert!((estimate.ci95_low - (3.5 - half_width)).abs() < 1e-15);
        assert!((estimate.ci95_high - (3.5 + half_width)).abs() < 1e-15);
    }

    #[test]
    fn exact_bin_edge_gets_one_zero_padding_bin() {
        assert_eq!(trace_bin_count(99_999_999).unwrap(), 1);
        assert_eq!(trace_bin_count(100_000_000).unwrap(), 2);
        assert_eq!(trace_bin_count(100_000_001).unwrap(), 2);
    }

    #[test]
    fn r10_analysis_reconstructs_joint_gate_reductions_ci_and_traces() {
        let (records, capture) = r10_fixture();
        let analysis = analyze(records, capture).unwrap();
        assert_eq!(analysis.run_sheet_row_count, 12);
        assert_eq!(analysis.conditions.len(), 2);
        assert!(analysis.conditions.iter().all(|condition| {
            condition.traffic_bytes.n == 6 && condition.elapsed_ns.n == 6
        }));
        assert_eq!(analysis.paired_contrasts.len(), 2);
        for contrast in &analysis.paired_contrasts {
            let exact = contrast.exact_one_sided_sign_flip.as_ref().unwrap();
            assert_eq!((exact.numerator, exact.denominator), (1, 64));
            assert!(exact.probability < 0.025);
        }
        assert!(
            (analysis.reductions.complete_traffic_fraction - 0.9).abs() < 1e-15
        );
        assert!(
            (analysis.reductions.complete_elapsed_fraction - 0.5).abs() < 1e-15
        );
        assert!(analysis.gates.complete_acceleration_admitted);
        assert_eq!(analysis.gates.offload_operation_identity, Some(true));
        assert_eq!(analysis.gates.bc_operation_identity, None);
        assert_eq!(analysis.practical_bandwidth.bin_width_ns, BIN_NS);
        assert_eq!(analysis.practical_bandwidth.paths.len(), 2);
        assert!(
            analysis
                .practical_bandwidth
                .paths
                .contains_key("A-compute-pulls-data")
        );
        assert!(
            analysis
                .practical_bandwidth
                .paths
                .contains_key("C-wasm-edma")
        );
        let json = ::serde_json::to_value(&analysis).unwrap();
        assert_eq!(json["gates"]["offload_operation_identity"], true);
        assert!(json["gates"].get("core_traffic_ratio_c_over_b").is_none());
        assert!(
            json["reductions"]
                .get("batch_scheduling_elapsed_fraction")
                .is_none()
        );
    }

    #[test]
    fn r10_analysis_rejects_scalar_inequality() {
        let (mut records, capture) = r10_fixture();
        records[11].scalar = "123304268884638".to_owned();
        assert!(analyze(records, capture).is_err());
    }

    fn r10_fixture() -> (Vec<AdmittedRecord>, CaptureInfo) {
        let schedule = [
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
        ];
        let mut records = Vec::new();
        let mut cursor = 1_000_000_000_u64;
        for (cycle, paths) in schedule.iter().enumerate() {
            for (position, path) in paths.iter().enumerate() {
                let global_order = (cycle * 2 + position + 1) as u32;
                let elapsed_ns = if *path == "A-compute-pulls-data" {
                    1_000_000_000
                } else {
                    500_000_000
                };
                let traffic_bytes = if *path == "A-compute-pulls-data" {
                    1_000_000
                } else {
                    100_000
                };
                let warmup_completed_ns = cursor;
                let timed_process_started_ns = cursor + 1;
                let measurement_start_ns = cursor + 2;
                let measurement_end_ns = measurement_start_ns + elapsed_ns;
                records.push(AdmittedRecord {
                    row: RunRow {
                        global_order,
                        record_id: format!("R{global_order:03}"),
                        experiment: "practical".to_owned(),
                        cycle: cycle as u32 + 1,
                        position: position as u32 + 1,
                        path: (*path).to_owned(),
                        max_in_flight_depth: (*path == "C-wasm-edma")
                            .then_some(8),
                        warmup_id: format!("W{global_order:03}"),
                    },
                    warmup_completed_ns,
                    timed_process_started_ns,
                    measurement_start_ns,
                    measurement_end_ns,
                    elapsed_ns,
                    traffic_bytes,
                    samples: vec![
                        Sample {
                            sequence: 0,
                            monotonic_ns: measurement_start_ns,
                            rx_bytes: 0,
                            tx_bytes: 0,
                        },
                        Sample {
                            sequence: 1,
                            monotonic_ns: measurement_end_ns,
                            rx_bytes: traffic_bytes,
                            tx_bytes: 0,
                        },
                    ],
                    scalar: "123304268884637".to_owned(),
                });
                cursor = measurement_end_ns + 10;
            }
        }
        let final_observation = records.last().unwrap().measurement_end_ns + 1;
        (
            records,
            CaptureInfo {
                created_at_utc: "2026-07-25T00:00:00Z".to_owned(),
                rounds: BTreeMap::new(),
                resource_final_observed_monotonic_ns: final_observation,
                environment_final_observed_monotonic_ns: final_observation,
            },
        )
    }
}
