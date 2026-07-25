use anyhow::{Result, anyhow, ensure};

use crate::model::{
    Analysis, Condition, Estimate, ExactSignFlip, GIB, NSEC_PER_SEC,
    PairedContrast, Trace,
};

pub fn bandwidth_csv(trace: &Trace) -> Result<Vec<u8>> {
    let a = &trace.paths["A-compute-pulls-data"];
    let b = &trace.paths["B-wasm-serial"];
    let c = &trace.paths["C-wasm-batch"];
    ensure!(a.len() == b.len() && b.len() == c.len(), "trace lengths");
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record([
        "bin_index",
        "bin_start_seconds",
        "bin_end_seconds",
        "A_compute_pulls_data_mean_gbps",
        "B_wasm_serial_mean_gbps",
        "C_wasm_batch_mean_gbps",
    ])?;
    for index in 0..a.len() {
        writer.serialize((
            index,
            a[index].start_ns as f64 / NSEC_PER_SEC,
            a[index].end_ns as f64 / NSEC_PER_SEC,
            a[index].mean_gbps,
            b[index].mean_gbps,
            c[index].mean_gbps,
        ))?;
    }
    writer.flush()?;
    writer
        .into_inner()
        .map_err(|error| anyhow!(error.into_error()))
}

pub fn latex(analysis: &Analysis) -> Result<String> {
    let practical_a = condition(analysis, "practical", "A-compute-pulls-data")?;
    let practical_b = condition(analysis, "practical", "B-wasm-serial")?;
    let practical_c = condition(analysis, "practical", "C-wasm-batch")?;
    let core_b = condition(analysis, "core", "B-wasm-serial")?;
    let core_c = condition(analysis, "core", "C-wasm-batch")?;
    let ab = contrast(analysis, "practical-A-minus-B-traffic")?;
    let ac_traffic = contrast(analysis, "practical-A-minus-C-traffic")?;
    let ac_elapsed = contrast(analysis, "practical-A-minus-C-elapsed")?;
    let bc_elapsed = contrast(analysis, "core-B-minus-C-elapsed")?;
    let p_traffic = exact_test(ac_traffic)?;
    let p_elapsed = exact_test(ac_elapsed)?;
    let p_core = exact_test(bc_elapsed)?;

    let trace = &analysis.practical_bandwidth;
    let max_rate = trace
        .paths
        .values()
        .flatten()
        .map(|point| point.mean_gbps)
        .fold(0.0_f64, f64::max);
    ensure!(
        max_rate.is_finite() && max_rate > 0.0,
        "empty bandwidth plot"
    );
    let y_max = (max_rate * 1.10 * 100.0).ceil() / 100.0;

    let mut output = String::new();
    output.push_str(
        "% Generated only from an admitted, fully reconstructed capture.\n",
    );
    output.push_str("\\def\\MeasuredResultBindings{1}\n");
    command(
        &mut output,
        "AbstractResultSentence",
        &format!(
            "The batch storage-side path reduced mean client-link traffic by {}\\% and mean end-to-end elapsed time by {}\\% relative to compute-pulls-data.",
            percent(analysis.reductions.complete_traffic_fraction),
            percent(analysis.reductions.complete_elapsed_fraction)
        ),
    );
    command(
        &mut output,
        "BandwidthTimeMax",
        &fixed(trace.zero_padded_through_ns as f64 / NSEC_PER_SEC, 3),
    );
    command(&mut output, "BandwidthYMax", &fixed(y_max, 2));
    command(
        &mut output,
        "ConventionalBandwidthCoordinates",
        &coordinates(trace, "A-compute-pulls-data")?,
    );
    command(
        &mut output,
        "SerialBandwidthCoordinates",
        &coordinates(trace, "B-wasm-serial")?,
    );
    command(
        &mut output,
        "BatchBandwidthCoordinates",
        &coordinates(trace, "C-wasm-batch")?,
    );
    numeric(
        &mut output,
        "ConventionalMeanCompletion",
        practical_a.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "SerialMeanCompletion",
        practical_b.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "BatchMeanCompletion",
        practical_c.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    command(
        &mut output,
        "ConventionalMeanTraffic",
        &format!("{}\\,GiB", fixed(practical_a.traffic_bytes.mean / GIB, 3)),
    );
    command(
        &mut output,
        "SerialMeanTraffic",
        &format!("{}\\,GiB", fixed(practical_b.traffic_bytes.mean / GIB, 3)),
    );
    command(
        &mut output,
        "BatchMeanTraffic",
        &format!("{}\\,GiB", fixed(practical_c.traffic_bytes.mean / GIB, 3)),
    );
    command(
        &mut output,
        "FigureResultCaption",
        &format!(
            "Mean traffic is {}, {}, and {}\\,GiB; mean completion is {}, {}, and {}\\,s for compute-pulls-data, serial eDMA, and batch eDMA, respectively.",
            fixed(practical_a.traffic_bytes.mean / GIB, 3),
            fixed(practical_b.traffic_bytes.mean / GIB, 3),
            fixed(practical_c.traffic_bytes.mean / GIB, 3),
            fixed(practical_a.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(practical_b.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(practical_c.elapsed_ns.mean / NSEC_PER_SEC, 3)
        ),
    );

    let rows = format!(
        "{}\n{}\n{}\n{}\n{}",
        condition_row("Compute-pulls-data", practical_a),
        condition_row("Wasm serial eDMA", practical_b),
        condition_row("Wasm batch eDMA", practical_c),
        format!(
            "Serial-offloading traffic difference (DataFusion minus serial eDMA) & {} & \\multicolumn{{2}}{{l}}{{Descriptive paired traffic contrast; identical scalar}} \\\\",
            interval(&ab.estimate, GIB, "GiB")
        ),
        format!(
            "Complete-path paired difference (DataFusion minus batch eDMA) & {} & {} & identical scalar; traffic one-sided probability {}; elapsed-time one-sided probability {} \\\\",
            interval(&ac_traffic.estimate, GIB, "GiB"),
            interval(&ac_elapsed.estimate, NSEC_PER_SEC, "s"),
            exact_p(p_traffic),
            exact_p(p_elapsed)
        )
    );
    command(&mut output, "PracticalResultRows", &rows);
    command(
        &mut output,
        "CoreContrastRow",
        &format!(
            "Scheduling difference (serial minus batch eDMA) & Batch-to-serial mean-traffic ratio {} ($\\leq 1.01$) & {} & identical scalar; elapsed-time one-sided probability {} \\\\",
            fixed(analysis.gates.core_traffic_ratio_c_over_b, 3),
            interval(&bc_elapsed.estimate, NSEC_PER_SEC, "s"),
            exact_p(p_core)
        ),
    );
    command(
        &mut output,
        "NetworkResultParagraph",
        &format!(
            "Compute-pulls-data transferred a mean {}\\,GiB and completed in a mean {}\\,s. Serial storage-side execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Batch storage-side execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Relative to compute-pulls-data, the complete batch path reduced mean traffic by {}\\% and mean elapsed time by {}\\%, with paired exact probabilities {} and {}, respectively. Both components therefore passed the joint practical decision. In the disjoint core schedule, batch eDMA reduced mean elapsed time by {}\\% with exact probability {}, while the batch-to-serial mean-traffic ratio was {}.",
            fixed(practical_a.traffic_bytes.mean / GIB, 3),
            fixed(practical_a.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(practical_b.traffic_bytes.mean / GIB, 3),
            fixed(practical_b.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(practical_c.traffic_bytes.mean / GIB, 3),
            fixed(practical_c.elapsed_ns.mean / NSEC_PER_SEC, 3),
            percent(analysis.reductions.complete_traffic_fraction),
            percent(analysis.reductions.complete_elapsed_fraction),
            exact_p(p_traffic),
            exact_p(p_elapsed),
            percent(analysis.reductions.batch_scheduling_elapsed_fraction),
            exact_p(p_core),
            fixed(analysis.gates.core_traffic_ratio_c_over_b, 3)
        ),
    );
    command(
        &mut output,
        "StorageResultSentence",
        "The provisioned physical storage space, immutable snapshot, and storage placement remained unchanged throughout all thirty records.",
    );
    command(
        &mut output,
        "DiscussionResultParagraph",
        &format!(
            "The joint practical result shows that moving the fixed operation beside the provisioned data reduces both traffic crossing the client link and complete query time. Its {}\\% mean traffic reduction follows from returning the scalar instead of the remotely scanned Parquet ranges. The simultaneous {}\\% mean elapsed-time reduction shows that this network reduction remains visible in the complete Iceberg/Parquet path. Serial storage-side execution reduces mean traffic by {}\\%, showing the network effect of storage-node operation placement. The disjoint core schedule measures serial-to-batch eDMA scheduling and yields a {}\\% mean elapsed-time reduction with exact probability {}. Together, the practical and core results connect data-operation placement to traffic and complete query time, and asynchronous input/output submission to storage-node execution time.",
            percent(analysis.reductions.complete_traffic_fraction),
            percent(analysis.reductions.complete_elapsed_fraction),
            percent(analysis.reductions.serial_offloading_traffic_fraction),
            percent(analysis.reductions.batch_scheduling_elapsed_fraction),
            exact_p(p_core)
        ),
    );
    command(
        &mut output,
        "ConclusionResultSentence",
        &format!(
            "The admitted complete batch path reduced mean client-link traffic by {}\\% and mean end-to-end elapsed time by {}\\% relative to compute-pulls-data.",
            percent(analysis.reductions.complete_traffic_fraction),
            percent(analysis.reductions.complete_elapsed_fraction)
        ),
    );

    numeric(
        &mut output,
        "SerialTrafficDifferenceMeanGiB",
        ab.estimate.mean / GIB,
        3,
    );
    numeric(
        &mut output,
        "CompleteTrafficDifferenceMeanGiB",
        ac_traffic.estimate.mean / GIB,
        3,
    );
    numeric(
        &mut output,
        "CompleteElapsedDifferenceMeanSeconds",
        ac_elapsed.estimate.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "CoreElapsedDifferenceMeanSeconds",
        bc_elapsed.estimate.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "CoreSerialMeanElapsedSeconds",
        core_b.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "CoreBatchMeanElapsedSeconds",
        core_c.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    Ok(output)
}

fn condition<'a>(
    analysis: &'a Analysis,
    experiment: &str,
    path: &str,
) -> Result<&'a Condition> {
    analysis
        .conditions
        .iter()
        .find(|value| value.experiment == experiment && value.path == path)
        .ok_or_else(|| anyhow!("missing condition"))
}

fn contrast<'a>(
    analysis: &'a Analysis,
    name: &str,
) -> Result<&'a PairedContrast> {
    analysis
        .paired_contrasts
        .iter()
        .find(|value| value.name == name)
        .ok_or_else(|| anyhow!("missing contrast"))
}

fn exact_test(contrast: &PairedContrast) -> Result<&ExactSignFlip> {
    contrast
        .exact_one_sided_sign_flip
        .as_ref()
        .ok_or_else(|| anyhow!("missing exact test"))
}

fn command(output: &mut String, name: &str, content: &str) {
    output.push_str(&format!("\\newcommand{{\\{name}}}{{{content}}}\n"));
}

fn numeric(output: &mut String, name: &str, value: f64, digits: usize) {
    command(output, name, &fixed(value, digits));
}

fn fixed(value: f64, digits: usize) -> String {
    // Rust's formatter performs correctly rounded decimal conversion and uses
    // ties-to-even, matching the registered publication-only rule.
    format!("{value:.digits$}")
}

fn percent(fraction: f64) -> String {
    fixed(fraction * 100.0, 1)
}

fn exact_p(test: &ExactSignFlip) -> String {
    format!(
        "{}/{}={}",
        test.numerator,
        test.denominator,
        fixed(test.probability, 4)
    )
}

fn interval(estimate: &Estimate, divisor: f64, unit: &str) -> String {
    format!(
        "{} {} [95\\% Student interval {}, {}]",
        fixed(estimate.mean / divisor, 3),
        unit,
        fixed(estimate.ci95_low / divisor, 3),
        fixed(estimate.ci95_high / divisor, 3)
    )
}

fn condition_row(label: &str, condition: &Condition) -> String {
    format!(
        "{} & {} & {} & identical scalar \\\\",
        label,
        interval(&condition.traffic_bytes, GIB, "GiB"),
        interval(&condition.elapsed_ns, NSEC_PER_SEC, "s")
    )
}

fn coordinates(trace: &Trace, path: &str) -> Result<String> {
    let points = trace
        .paths
        .get(path)
        .ok_or_else(|| anyhow!("missing trace path"))?;
    let mut output = points
        .iter()
        .map(|point| {
            format!(
                "({},{})",
                fixed(point.start_ns as f64 / NSEC_PER_SEC, 3),
                fixed(point.mean_gbps, 2)
            )
        })
        .collect::<Vec<_>>();
    output.push(format!(
        "({},0.00)",
        fixed(trace.zero_padded_through_ns as f64 / NSEC_PER_SEC, 3)
    ));
    Ok(output.join(" "))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{fixed, latex};
    use crate::model::{
        Analysis, BIN_NS, Condition, Estimate, ExactSignFlip, GIB, Gates,
        NSEC_PER_SEC, PairedContrast, Reductions, Trace, TracePoint,
    };

    #[test]
    fn publication_formatting_uses_ties_to_even() {
        assert_eq!(fixed(2.5, 0), "2");
        assert_eq!(fixed(3.5, 0), "4");
        assert_eq!(fixed(1.25, 1), "1.2");
        assert_eq!(fixed(1.35, 1), "1.4");
    }

    #[test]
    fn practical_result_binding_has_three_conditions_and_two_contrasts() {
        let output = latex(&fixture()).unwrap();
        let body = command_body(&output, "PracticalResultRows");
        let lines = body.lines().collect::<Vec<_>>();

        assert_eq!(lines.len(), 5);
        assert!(lines[0].starts_with("Compute-pulls-data &"));
        assert!(lines[1].starts_with("Wasm serial eDMA &"));
        assert!(lines[2].starts_with("Wasm batch eDMA &"));
        assert!(lines[3].starts_with(
            "Serial-offloading traffic difference (DataFusion minus serial eDMA) &"
        ));
        assert!(
            lines[3]
                .contains("2.000 GiB [95\\% Student interval 1.000, 3.000]")
        );
        assert!(lines[3].contains("Descriptive paired traffic contrast"));
        assert!(!lines[3].contains("---"));
        assert!(lines[4].starts_with(
            "Complete-path paired difference (DataFusion minus batch eDMA) &"
        ));
        assert_eq!(lines[4].matches("one-sided probability").count(), 2);
    }

    #[test]
    fn result_language_uses_self_contained_probability_and_ratio_terms() {
        let output = latex(&fixture()).unwrap();

        assert!(!output.contains("C/B"));
        assert!(!output.contains("$p="));
        assert!(!output.contains(" p="));
        assert!(
            !output
                .contains("Connected's input/output-versus-computing question")
        );
        assert!(output.contains("Batch-to-serial mean-traffic ratio"));
        assert!(output.contains("batch-to-serial mean-traffic ratio"));
        assert!(
            command_body(&output, "CoreContrastRow")
                .contains("elapsed-time one-sided probability")
        );
    }

    fn command_body<'a>(output: &'a str, name: &str) -> &'a str {
        let prefix = format!("\\newcommand{{\\{name}}}{{");
        output
            .split_once(&prefix)
            .unwrap()
            .1
            .split_once("}\n")
            .unwrap()
            .0
    }

    fn fixture() -> Analysis {
        let mut paths = BTreeMap::new();
        for path in ["A-compute-pulls-data", "B-wasm-serial", "C-wasm-batch"] {
            paths.insert(
                path.to_owned(),
                vec![TracePoint {
                    bin_index: 0,
                    start_ns: 0,
                    end_ns: BIN_NS,
                    mean_gbps: 1.0,
                }],
            );
        }

        Analysis {
            schema_version: "indis26.analysis.v1",
            source_capture_schema_version: "indis26.capture-admission.v1",
            source_capture_created_at_utc: "2026-07-24T00:00:00Z".to_owned(),
            source_capture_admitted: true,
            run_sheet_row_count: 30,
            records: Vec::new(),
            conditions: vec![
                condition("practical", "A-compute-pulls-data", 5.0, 5.0),
                condition("practical", "B-wasm-serial", 3.0, 4.0),
                condition("practical", "C-wasm-batch", 2.0, 3.0),
                condition("core", "B-wasm-serial", 1.0, 2.0),
                condition("core", "C-wasm-batch", 1.0, 1.0),
            ],
            paired_contrasts: vec![
                contrast(
                    "practical-A-minus-B-traffic",
                    2.0 * GIB,
                    1.0 * GIB,
                    3.0 * GIB,
                    None,
                ),
                contrast(
                    "practical-A-minus-C-traffic",
                    3.0 * GIB,
                    2.0 * GIB,
                    4.0 * GIB,
                    Some(exact_probability()),
                ),
                contrast(
                    "practical-A-minus-C-elapsed",
                    2.0 * NSEC_PER_SEC,
                    1.0 * NSEC_PER_SEC,
                    3.0 * NSEC_PER_SEC,
                    Some(exact_probability()),
                ),
                contrast(
                    "core-B-minus-C-elapsed",
                    1.0 * NSEC_PER_SEC,
                    0.5 * NSEC_PER_SEC,
                    1.5 * NSEC_PER_SEC,
                    Some(exact_probability()),
                ),
            ],
            reductions: Reductions {
                complete_traffic_fraction: 0.6,
                complete_elapsed_fraction: 0.4,
                serial_offloading_traffic_fraction: 0.4,
                batch_scheduling_elapsed_fraction: 0.5,
            },
            gates: Gates {
                all_scalars_equal: true,
                bc_operation_identity: true,
                core_traffic_ratio_c_over_b: 1.0,
                core_traffic_guard_at_most_1_01: true,
                core_elapsed_probability_below_0_05: true,
                practical_traffic_probability_below_0_025: true,
                practical_elapsed_probability_below_0_025: true,
                complete_acceleration_admitted: true,
            },
            practical_bandwidth: Trace {
                bin_width_ns: BIN_NS,
                longest_practical_elapsed_ns: BIN_NS - 1,
                zero_padded_through_ns: BIN_NS,
                paths,
            },
        }
    }

    fn condition(
        experiment: &str,
        path: &str,
        traffic_gib: f64,
        elapsed_seconds: f64,
    ) -> Condition {
        Condition {
            experiment: experiment.to_owned(),
            path: path.to_owned(),
            traffic_bytes: estimate(traffic_gib * GIB),
            elapsed_ns: estimate(elapsed_seconds * NSEC_PER_SEC),
        }
    }

    fn contrast(
        name: &str,
        mean: f64,
        ci95_low: f64,
        ci95_high: f64,
        exact_one_sided_sign_flip: Option<ExactSignFlip>,
    ) -> PairedContrast {
        PairedContrast {
            name: name.to_owned(),
            unit: "fixture".to_owned(),
            cycle_order: (1..=6).collect(),
            differences: Vec::new(),
            estimate: Estimate {
                n: 6,
                mean,
                sample_sd_ddof1: 1.0,
                ci95_low,
                ci95_high,
            },
            exact_one_sided_sign_flip,
        }
    }

    fn estimate(mean: f64) -> Estimate {
        Estimate {
            n: 6,
            mean,
            sample_sd_ddof1: 1.0,
            ci95_low: mean * 0.9,
            ci95_high: mean * 1.1,
        }
    }

    fn exact_probability() -> ExactSignFlip {
        ExactSignFlip {
            alternative: "mean_difference_greater_than_zero",
            ties_included: true,
            numerator: 1,
            denominator: 64,
            probability: 1.0 / 64.0,
        }
    }
}
