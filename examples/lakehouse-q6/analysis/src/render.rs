use anyhow::{Result, anyhow, ensure};

use crate::model::{
    Analysis, Condition, Estimate, ExactSignFlip, GIB, NSEC_PER_SEC,
    PairedContrast, Trace,
};

const KIB: f64 = 1024.0;

pub fn bandwidth_csv(trace: &Trace) -> Result<Vec<u8>> {
    let a = &trace.paths["A-compute-pulls-data"];
    if let Some(c) = trace.paths.get("C-wasm-edma") {
        ensure!(a.len() == c.len(), "r10 trace lengths");
        let mut writer = ::csv::Writer::from_writer(Vec::new());
        writer.write_record([
            "bin_index",
            "bin_start_seconds",
            "bin_end_seconds",
            "A_compute_pulls_data_mean_gbps",
            "C_wasm_edma_mean_gbps",
        ])?;
        for index in 0..a.len() {
            writer.serialize((
                index,
                a[index].start_ns as f64 / NSEC_PER_SEC,
                a[index].end_ns as f64 / NSEC_PER_SEC,
                a[index].mean_gbps,
                c[index].mean_gbps,
            ))?;
        }
        writer.flush()?;
        return writer
            .into_inner()
            .map_err(|error| anyhow!(error.into_error()));
    }
    let b = &trace.paths["B-wasm-serial"];
    let c = &trace.paths["C-wasm-batch"];
    ensure!(a.len() == b.len() && b.len() == c.len(), "trace lengths");
    let mut writer = ::csv::Writer::from_writer(Vec::new());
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
    if analysis.run_sheet_row_count == 12 {
        return latex_r10(analysis);
    }
    ensure!(
        analysis.run_sheet_row_count == 30,
        "unknown analysis design"
    );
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
    let core_ratio = analysis
        .gates
        .core_traffic_ratio_c_over_b
        .ok_or_else(|| anyhow!("missing legacy core traffic ratio"))?;
    let serial_reduction = analysis
        .reductions
        .serial_offloading_traffic_fraction
        .ok_or_else(|| anyhow!("missing legacy serial-offloading reduction"))?;
    let scheduling_reduction = analysis
        .reductions
        .batch_scheduling_elapsed_fraction
        .ok_or_else(|| anyhow!("missing legacy scheduling reduction"))?;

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
    output.push_str("% Generated result bindings.\n");
    output.push_str("\\def\\MeasuredResultBindings{1}\n");
    command(
        &mut output,
        "AbstractResultSentence",
        &format!(
            "The batch storage-node path reduced mean client-link traffic by {}\\% and mean end-to-end elapsed time by {}\\% relative to compute-pulls-data.",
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

    let serial_row = format!(
        "Serial-offloading traffic difference (DataFusion minus serial eDMA) & {} & \\multicolumn{{2}}{{l}}{{Paired traffic difference; identical scalar}} \\\\",
        interval(&ab.estimate, GIB, "GiB")
    );
    let complete_row = format!(
        "Complete-path paired difference (DataFusion minus batch eDMA) & {} & {} & identical scalar; traffic one-sided probability {}; elapsed-time one-sided probability {} \\\\",
        interval(&ac_traffic.estimate, GIB, "GiB"),
        interval(&ac_elapsed.estimate, NSEC_PER_SEC, "s"),
        exact_p(p_traffic),
        exact_p(p_elapsed)
    );
    let rows = format!(
        "{}\n{}\n{}\n{}\n{}",
        condition_row("Compute-pulls-data", practical_a),
        condition_row("Wasm serial eDMA", practical_b),
        condition_row("Wasm batch eDMA", practical_c),
        serial_row,
        complete_row,
    );
    command(&mut output, "PracticalResultRows", &rows);
    command(
        &mut output,
        "CoreContrastRow",
        &format!(
            "Scheduling difference (serial minus batch eDMA) & Batch-to-serial mean-traffic ratio {} ($\\leq 1.01$) & {} & identical scalar; elapsed-time one-sided probability {} \\\\",
            fixed(core_ratio, 3),
            interval(&bc_elapsed.estimate, NSEC_PER_SEC, "s"),
            exact_p(p_core)
        ),
    );
    command(
        &mut output,
        "NetworkResultParagraph",
        &format!(
            "Compute-pulls-data transferred a mean {}\\,GiB and completed in a mean {}\\,s. Serial storage-node execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Batch storage-node execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Relative to compute-pulls-data, the complete batch path reduced mean traffic by {}\\% and mean elapsed time by {}\\%, with paired exact probabilities {} and {}, respectively. This joint reduction establishes network acceleration. In the disjoint core schedule, batch eDMA reduced mean elapsed time by {}\\% with exact probability {}, while the batch-to-serial mean-traffic ratio was {}.",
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
            percent(scheduling_reduction),
            exact_p(p_core),
            fixed(core_ratio, 3)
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
            "The joint practical result shows that moving the fixed operation beside the provisioned data reduces both traffic crossing the client link and complete query time. Its {}\\% mean traffic reduction corresponds to replacing the remote Parquet scan with an operation request and scalar Result Return. The complete Iceberg/Parquet path reduced mean elapsed time by {}\\%. Serial storage-node execution reduces mean traffic by {}\\%, showing the network effect of storage-node operation placement. The disjoint core schedule measures serial-to-batch eDMA scheduling and yields a {}\\% mean elapsed-time reduction with exact probability {}. Together, the practical and core results connect data-operation placement to traffic and complete query time, and asynchronous input/output submission to storage-node execution time.",
            percent(analysis.reductions.complete_traffic_fraction),
            percent(analysis.reductions.complete_elapsed_fraction),
            percent(serial_reduction),
            percent(scheduling_reduction),
            exact_p(p_core)
        ),
    );
    command(
        &mut output,
        "ConclusionResultSentence",
        &format!(
            "The complete batch path reduced mean client-link traffic by {}\\% and mean end-to-end elapsed time by {}\\% relative to compute-pulls-data.",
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

fn latex_r10(analysis: &Analysis) -> Result<String> {
    ensure!(
        analysis.gates.offload_operation_identity == Some(true),
        "r10 offload operation identity was not admitted"
    );
    let conventional =
        condition(analysis, "practical", "A-compute-pulls-data")?;
    let offload = condition(analysis, "practical", "C-wasm-edma")?;
    let traffic = contrast(analysis, "practical-A-minus-C-traffic")?;
    let elapsed = contrast(analysis, "practical-A-minus-C-elapsed")?;
    let p_traffic = exact_test(traffic)?;
    let p_elapsed = exact_test(elapsed)?;
    ensure!(
        analysis.gates.practical_traffic_probability_below_0_025
            && analysis.gates.practical_elapsed_probability_below_0_025
            && analysis.gates.complete_acceleration_admitted,
        "r10 joint acceleration gate was not admitted"
    );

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
    let traffic_reduction =
        fixed(analysis.reductions.complete_traffic_fraction * 100.0, 3);
    let elapsed_reduction =
        percent(analysis.reductions.complete_elapsed_fraction);

    let mut output = String::new();
    output.push_str("\\def\\MeasuredResultBindings{1}\n");
    command(
        &mut output,
        "AbstractResultSentence",
        &format!(
            "Across the complete data-lake query path, Wasm+eDMA data operation offloading reduced mean client-link traffic by {traffic_reduction}\\% and mean end-to-end elapsed time by {elapsed_reduction}\\% relative to compute-pulls-data, with Result Return carrying the completed scalar across the client link."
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
        "OffloadBandwidthCoordinates",
        &coordinates_with_digits(trace, "C-wasm-edma", 6)?,
    );
    numeric(
        &mut output,
        "ConventionalMeanCompletion",
        conventional.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    numeric(
        &mut output,
        "OffloadMeanCompletion",
        offload.elapsed_ns.mean / NSEC_PER_SEC,
        3,
    );
    command(
        &mut output,
        "ConventionalMeanTraffic",
        &format!("{}\\,GiB", fixed(conventional.traffic_bytes.mean / GIB, 3)),
    );
    command(
        &mut output,
        "OffloadMeanTraffic",
        &format!("{}\\,KiB", fixed(offload.traffic_bytes.mean / KIB, 1)),
    );
    command(
        &mut output,
        "FigureResultCaption",
        &format!(
            "Mean client-link traffic is {}\\,GiB for compute-pulls-data and {}\\,KiB for Wasm+eDMA, while mean completion is {} and {}\\,s, respectively.",
            fixed(conventional.traffic_bytes.mean / GIB, 3),
            fixed(offload.traffic_bytes.mean / KIB, 1),
            fixed(conventional.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(offload.elapsed_ns.mean / NSEC_PER_SEC, 3),
        ),
    );
    let paired_row = format!(
        "Paired difference (compute-pulls-data minus Wasm+eDMA) & {} & {} & identical scalar; traffic one-sided probability {}; elapsed-time one-sided probability {} \\\\",
        interval(&traffic.estimate, GIB, "GiB"),
        interval(&elapsed.estimate, NSEC_PER_SEC, "s"),
        exact_p(p_traffic),
        exact_p(p_elapsed),
    );
    let rows = format!(
        "{}\n{}\n{}",
        condition_row("Compute-pulls-data", conventional),
        condition_row_with_traffic_unit("Wasm+eDMA", offload, KIB, "KiB", 1),
        paired_row,
    );
    command(&mut output, "PracticalResultRows", &rows);
    command(
        &mut output,
        "NetworkResultParagraph",
        &format!(
            "Compute-pulls-data transferred a mean {}\\,GiB and completed in a mean {}\\,s. Wasm+eDMA transferred a mean {}\\,KiB and completed in a mean {}\\,s. The paired traffic reduction is {traffic_reduction}\\%, with exact one-sided probability {}. The paired elapsed-time reduction is {elapsed_reduction}\\%, with exact one-sided probability {}. Together, the reductions establish end-to-end network acceleration.",
            fixed(conventional.traffic_bytes.mean / GIB, 3),
            fixed(conventional.elapsed_ns.mean / NSEC_PER_SEC, 3),
            fixed(offload.traffic_bytes.mean / KIB, 1),
            fixed(offload.elapsed_ns.mean / NSEC_PER_SEC, 3),
            exact_p(p_traffic),
            exact_p(p_elapsed),
        ),
    );
    command(
        &mut output,
        "StorageResultSentence",
        &format!(
            "With one Ops-provisioned storage path, moving the Dev operation to Wasm+eDMA reduced mean client-link traffic by {traffic_reduction}\\% and mean end-to-end elapsed time by {elapsed_reduction}\\%."
        ),
    );
    command(
        &mut output,
        "DiscussionResultParagraph",
        &format!(
            "Wasm+eDMA data operation offloading turns operation placement into a measured network advantage. The client link carries Iceberg planning traffic, an operation request, and scalar Result Return instead of the remote Parquet scan. This path reduces mean traffic by {traffic_reduction}\\%. Executing the same Iceberg/Parquet operation beside the provisioned data reduces complete query time by {elapsed_reduction}\\%. The paired bandwidth traces place the traffic and elapsed-time effects on the same complete-query timeline."
        ),
    );
    command(
        &mut output,
        "ConclusionResultSentence",
        &format!(
            "Wasm+eDMA data operation offloading reduced mean client-link traffic by {traffic_reduction}\\% and mean end-to-end elapsed time by {elapsed_reduction}\\% relative to compute-pulls-data."
        ),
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
    interval_with_digits(estimate, divisor, unit, 3)
}

fn interval_with_digits(
    estimate: &Estimate,
    divisor: f64,
    unit: &str,
    digits: usize,
) -> String {
    format!(
        "{} {} [95\\% Student interval {}, {}]",
        fixed(estimate.mean / divisor, digits),
        unit,
        fixed(estimate.ci95_low / divisor, digits),
        fixed(estimate.ci95_high / divisor, digits)
    )
}

fn condition_row(label: &str, condition: &Condition) -> String {
    condition_row_with_traffic_unit(label, condition, GIB, "GiB", 3)
}

fn condition_row_with_traffic_unit(
    label: &str,
    condition: &Condition,
    traffic_divisor: f64,
    traffic_unit: &str,
    traffic_digits: usize,
) -> String {
    format!(
        "{} & {} & {} & identical scalar \\\\",
        label,
        interval_with_digits(
            &condition.traffic_bytes,
            traffic_divisor,
            traffic_unit,
            traffic_digits,
        ),
        interval(&condition.elapsed_ns, NSEC_PER_SEC, "s")
    )
}

fn coordinates(trace: &Trace, path: &str) -> Result<String> {
    coordinates_with_digits(trace, path, 2)
}

fn coordinates_with_digits(
    trace: &Trace,
    path: &str,
    digits: usize,
) -> Result<String> {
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
                fixed(point.mean_gbps, digits)
            )
        })
        .collect::<Vec<_>>();
    output.push(format!(
        "({},{})",
        fixed(trace.zero_padded_through_ns as f64 / NSEC_PER_SEC, 3),
        fixed(0.0, digits)
    ));
    Ok(output.join(" "))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::model::{
        Analysis, BIN_NS, Condition, Estimate, ExactSignFlip, GIB, Gates,
        NSEC_PER_SEC, PairedContrast, Reductions, Trace, TracePoint,
    };
    use crate::render::{bandwidth_csv, fixed, latex};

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
        assert!(lines[3].contains("Paired traffic difference"));
        assert!(!lines[3].contains("---"));
        assert!(lines[4].starts_with(
            "Complete-path paired difference (DataFusion minus batch eDMA) &"
        ));
        assert_eq!(lines[4].matches("one-sided probability").count(), 2);
    }

    #[test]
    fn result_language_uses_self_contained_probability_and_ratio_terms() {
        let analysis = fixture();
        let output = latex(&analysis).unwrap();

        assert!(!output.contains("storage-side"));
        assert!(output.contains("storage-node"));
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
        let json = ::serde_json::to_value(&analysis).unwrap();
        assert_eq!(json["gates"]["bc_operation_identity"], true);
        assert_eq!(json["gates"]["core_traffic_ratio_c_over_b"], 1.0);
        assert!(json["gates"].get("offload_operation_identity").is_none());
        assert!(
            json["reductions"]["serial_offloading_traffic_fraction"]
                .is_number()
        );
    }

    #[test]
    fn r10_bindings_use_only_the_registered_two_path_macros() {
        let analysis = fixture_r10();
        let output = latex(&analysis).unwrap();
        for name in [
            "AbstractResultSentence",
            "BandwidthTimeMax",
            "BandwidthYMax",
            "ConventionalBandwidthCoordinates",
            "OffloadBandwidthCoordinates",
            "ConventionalMeanCompletion",
            "OffloadMeanCompletion",
            "ConventionalMeanTraffic",
            "OffloadMeanTraffic",
            "FigureResultCaption",
            "PracticalResultRows",
            "NetworkResultParagraph",
            "StorageResultSentence",
            "DiscussionResultParagraph",
            "ConclusionResultSentence",
        ] {
            assert!(
                output.contains(&format!("\\newcommand{{\\{name}}}")),
                "missing r10 binding {name}"
            );
        }
        assert!(output.contains("\\def\\MeasuredResultBindings{1}"));
        for legacy in [
            "SerialBandwidthCoordinates",
            "BatchBandwidthCoordinates",
            "CoreContrastRow",
            "SerialMeanCompletion",
            "BatchMeanCompletion",
        ] {
            assert!(
                !output.contains(legacy),
                "legacy binding leaked: {legacy}"
            );
        }
        let rows = command_body(&output, "PracticalResultRows")
            .lines()
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        assert!(rows[0].starts_with("Compute-pulls-data &"));
        assert!(rows[1].starts_with("Wasm+eDMA &"));
        assert!(rows[1].contains("KiB [95\\% Student interval"));
        assert!(
            command_body(&output, "OffloadMeanTraffic").ends_with("\\,KiB")
        );
        assert_eq!(rows[2].matches("one-sided probability").count(), 2);
        assert!(
            !command_body(&output, "AbstractResultSentence")
                .contains("probability")
        );
        let abstract_words = command_body(&output, "AbstractResultSentence")
            .split_whitespace()
            .count();
        assert!((28..=78).contains(&abstract_words));
        assert!(!output.starts_with('%'));
        let storage = command_body(&output, "StorageResultSentence");
        assert!(storage.contains("client-link traffic"));
        assert!(storage.contains("end-to-end elapsed time"));
        assert!(!storage.contains("remained unchanged"));

        let csv = String::from_utf8(
            bandwidth_csv(&analysis.practical_bandwidth).unwrap(),
        )
        .unwrap();
        let header = csv.lines().next().unwrap();
        assert_eq!(
            header,
            "bin_index,bin_start_seconds,bin_end_seconds,A_compute_pulls_data_mean_gbps,C_wasm_edma_mean_gbps"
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
            schema_version: "lakehouse.analysis.v1",
            source_capture_schema_version: "lakehouse.capture-admission.v1",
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
                serial_offloading_traffic_fraction: Some(0.4),
                batch_scheduling_elapsed_fraction: Some(0.5),
            },
            gates: Gates {
                all_scalars_equal: true,
                bc_operation_identity: Some(true),
                offload_operation_identity: None,
                core_traffic_ratio_c_over_b: Some(1.0),
                core_traffic_guard_at_most_1_01: Some(true),
                core_elapsed_probability_below_0_05: Some(true),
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

    fn fixture_r10() -> Analysis {
        let mut paths = BTreeMap::new();
        for (path, mean_gbps) in
            [("A-compute-pulls-data", 8.0), ("C-wasm-edma", 0.8)]
        {
            paths.insert(
                path.to_owned(),
                vec![TracePoint {
                    bin_index: 0,
                    start_ns: 0,
                    end_ns: BIN_NS,
                    mean_gbps,
                }],
            );
        }
        Analysis {
            schema_version: "lakehouse.analysis.v1",
            source_capture_schema_version: "lakehouse.capture-admission.v1",
            source_capture_created_at_utc: "2026-07-25T00:00:00Z".to_owned(),
            source_capture_admitted: true,
            run_sheet_row_count: 12,
            records: Vec::new(),
            conditions: vec![
                condition("practical", "A-compute-pulls-data", 10.0, 10.0),
                condition("practical", "C-wasm-edma", 1.0, 5.0),
            ],
            paired_contrasts: vec![
                contrast(
                    "practical-A-minus-C-traffic",
                    9.0 * GIB,
                    8.0 * GIB,
                    10.0 * GIB,
                    Some(exact_probability()),
                ),
                contrast(
                    "practical-A-minus-C-elapsed",
                    5.0 * NSEC_PER_SEC,
                    4.0 * NSEC_PER_SEC,
                    6.0 * NSEC_PER_SEC,
                    Some(exact_probability()),
                ),
            ],
            reductions: Reductions {
                complete_traffic_fraction: 0.9,
                complete_elapsed_fraction: 0.5,
                serial_offloading_traffic_fraction: None,
                batch_scheduling_elapsed_fraction: None,
            },
            gates: Gates {
                all_scalars_equal: true,
                bc_operation_identity: None,
                offload_operation_identity: Some(true),
                core_traffic_ratio_c_over_b: None,
                core_traffic_guard_at_most_1_01: None,
                core_elapsed_probability_below_0_05: None,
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
