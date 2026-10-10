use anyhow::{Result, anyhow, ensure};

use crate::{
    consts::{GIB, KIB, NSEC_PER_SEC},
    model::{
        Analysis, Condition, Estimate, ExactSignFlip, PairedContrast, Trace,
    },
};

/// Answers the practical bandwidth trace as CSV: one row per bin, one mean
/// rate column per path of the capture's design.
pub fn bandwidth_csv(trace: &Trace) -> Result<Vec<u8>> {
    let columns: &[(&str, &str)] = if trace.paths.contains_key("C-wasm-edma") {
        &[
            ("A-compute-pulls-data", "A_compute_pulls_data_mean_gbps"),
            ("C-wasm-edma", "C_wasm_edma_mean_gbps"),
        ]
    } else {
        &[
            ("A-compute-pulls-data", "A_compute_pulls_data_mean_gbps"),
            ("B-wasm-serial", "B_wasm_serial_mean_gbps"),
            ("C-wasm-batch", "C_wasm_batch_mean_gbps"),
        ]
    };
    let paths = columns
        .iter()
        .map(|(path, _)| {
            trace
                .paths
                .get(*path)
                .ok_or_else(|| anyhow!("missing trace path {path}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let first = paths[0];
    ensure!(
        paths.iter().all(|points| points.len() == first.len()),
        "trace lengths"
    );
    let mut writer = ::csv::Writer::from_writer(Vec::new());
    writer.write_record(
        ["bin_index", "bin_start_seconds", "bin_end_seconds"]
            .into_iter()
            .chain(columns.iter().map(|(_, header)| *header)),
    )?;
    for (index, point) in first.iter().enumerate() {
        writer.serialize((
            index,
            point.start_ns as f64 / NSEC_PER_SEC,
            point.end_ns as f64 / NSEC_PER_SEC,
            paths
                .iter()
                .map(|points| points[index].mean_gbps)
                .collect::<Vec<_>>(),
        ))?;
    }
    writer.flush()?;
    writer
        .into_inner()
        .map_err(|error| anyhow!(error.into_error()))
}

/// Answers the y-axis ceiling of the bandwidth plot: the highest mean rate
/// with a tenth of headroom, rounded up to hundredths.
fn y_max(trace: &Trace) -> Result<f64> {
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
    Ok((max_rate * 1.10 * 100.0).ceil() / 100.0)
}

/// Binds the time and rate ceilings of the bandwidth plot of `trace` and its
/// compute-pulls-data coordinates.
fn bandwidth_axes(output: &mut String, trace: &Trace) -> Result<()> {
    command(
        output,
        "BandwidthTimeMax",
        &fixed(trace.zero_padded_through_ns as f64 / NSEC_PER_SEC, 3),
    );
    command(output, "BandwidthYMax", &fixed(y_max(trace)?, 2));
    command(
        output,
        "ConventionalBandwidthCoordinates",
        &coordinates(trace, "A-compute-pulls-data")?,
    );
    Ok(())
}

pub fn latex(analysis: &Analysis) -> Result<String> {
    if analysis.run_sheet_row_count == 12 {
        return latex_offload(analysis);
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
    let p_traffic = exact_trial(ac_traffic)?;
    let p_elapsed = exact_trial(ac_elapsed)?;
    let p_core = exact_trial(bc_elapsed)?;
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
    bandwidth_axes(&mut output, trace)?;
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

fn latex_offload(analysis: &Analysis) -> Result<String> {
    ensure!(
        analysis.gates.offload_operation_identity == Some(true),
        "r10 offload operation identity awaits admission"
    );
    let conventional =
        condition(analysis, "practical", "A-compute-pulls-data")?;
    let offload = condition(analysis, "practical", "C-wasm-edma")?;
    let traffic = contrast(analysis, "practical-A-minus-C-traffic")?;
    let elapsed = contrast(analysis, "practical-A-minus-C-elapsed")?;
    let p_traffic = exact_trial(traffic)?;
    let p_elapsed = exact_trial(elapsed)?;
    ensure!(
        analysis.gates.practical_traffic_probability_below_0_025
            && analysis.gates.practical_elapsed_probability_below_0_025
            && analysis.gates.complete_acceleration_admitted,
        "r10 joint acceleration gate awaits admission"
    );

    let trace = &analysis.practical_bandwidth;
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
    bandwidth_axes(&mut output, trace)?;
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

fn exact_trial(contrast: &PairedContrast) -> Result<&ExactSignFlip> {
    contrast
        .exact_one_sided_sign_flip
        .as_ref()
        .ok_or_else(|| anyhow!("missing exact trial"))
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

fn exact_p(trial: &ExactSignFlip) -> String {
    format!(
        "{}/{}={}",
        trial.numerator,
        trial.denominator,
        fixed(trial.probability, 4)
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
