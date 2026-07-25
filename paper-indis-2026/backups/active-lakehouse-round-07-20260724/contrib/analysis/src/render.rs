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
            "Paired serial-offloading A--B difference & {} & descriptive condition values above & identical scalar \\\\",
            interval(&ab.estimate, GIB, "GiB")
        ),
        format!(
            "Paired complete-path A--C difference & {} & {} & identical scalar; traffic $p={}$; time $p={}$ \\\\",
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
            "Core serial-to-batch B--C difference & C/B traffic guard ratio {} ($\\leq 1.01$) & {} & identical scalar; $p={}$ \\\\",
            fixed(analysis.gates.core_traffic_ratio_c_over_b, 3),
            interval(&bc_elapsed.estimate, NSEC_PER_SEC, "s"),
            exact_p(p_core)
        ),
    );
    command(
        &mut output,
        "NetworkResultParagraph",
        &format!(
            "Compute-pulls-data transferred a mean {}\\,GiB and completed in a mean {}\\,s. Serial storage-side execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Batch storage-side execution transferred a mean {}\\,GiB and completed in a mean {}\\,s. Relative to compute-pulls-data, the complete batch path reduced mean traffic by {}\\% and mean elapsed time by {}\\%, with paired exact probabilities {} and {}, respectively. Both components therefore passed the joint practical decision. In the disjoint core schedule, batch eDMA reduced mean elapsed time by {}\\% with exact probability {}, while the C/B mean-traffic ratio was {}.",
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
        "The provisioned namespace, volume, immutable snapshot, and storage placement remained unchanged throughout all thirty admitted records.",
    );
    command(
        &mut output,
        "DiscussionResultParagraph",
        &format!(
            "The joint practical result shows that moving the registered operation beside the provisioned data reduces both traffic crossing the client link and complete query time. Its {}\\% mean traffic reduction follows from returning the scalar instead of the remotely scanned Parquet ranges. The simultaneous {}\\% mean elapsed-time reduction shows that this network reduction remains visible in the complete Iceberg/Parquet path. The descriptive serial-offloading A--B mean-traffic contrast is {}\\% and is kept separate from the registered directional decisions. The disjoint core schedule isolates the serial-to-batch eDMA scheduling contrast and yields a {}\\% mean elapsed-time reduction with exact probability {}. Together, the practical and core results answer Connected's input/output-versus-computing question by pairing data-operation placement with the registered asynchronous schedule.",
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
        "{} {} [95\\% CI {}, {}]",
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
    use super::fixed;

    #[test]
    fn publication_formatting_uses_ties_to_even() {
        assert_eq!(fixed(2.5, 0), "2");
        assert_eq!(fixed(3.5, 0), "4");
        assert_eq!(fixed(1.25, 1), "1.2");
        assert_eq!(fixed(1.35, 1), "1.4");
    }
}
