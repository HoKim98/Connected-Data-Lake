use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, BufWriter, Write},
    path::Path,
    process,
};

#[derive(Clone)]
struct Sample {
    sequence: u64,
    unix_ns: u128,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
}

#[derive(Default)]
struct Phase {
    intervals: u64,
    elapsed_ns: u128,
    rx_bytes: u64,
    tx_bytes: u64,
    max_rx_gbps: f64,
    max_tx_mbps: f64,
}

fn fail(message: impl AsRef<str>) -> ! {
    eprintln!("{}", message.as_ref());
    process::exit(2);
}

fn parse_u64(value: &str, name: &str) -> u64 {
    value
        .parse()
        .unwrap_or_else(|_| fail(format!("invalid {name}: {value}")))
}

fn parse_u128(value: &str, name: &str) -> u128 {
    value
        .parse()
        .unwrap_or_else(|_| fail(format!("invalid {name}: {value}")))
}

fn read_samples(path: &Path, expected_interface: &str) -> Vec<Sample> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| fail(e.to_string()));
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_else(|| fail("empty sample file"));
    if !header.starts_with("schema,host,interface,sequence,unix_ns,") {
        fail("unexpected sample header");
    }
    let mut samples = Vec::new();
    for line in lines {
        let values: Vec<_> = line.split(',').collect();
        if values.len() != 14
            || values[0] != "netdev-bandwidth-v1"
            || values[2] != expected_interface
        {
            fail(format!("invalid sample row: {line}"));
        }
        samples.push(Sample {
            sequence: parse_u64(values[3], "sequence"),
            unix_ns: parse_u128(values[4], "unix_ns"),
            rx_bytes: parse_u64(values[6], "rx_bytes"),
            tx_bytes: parse_u64(values[7], "tx_bytes"),
            rx_packets: parse_u64(values[8], "rx_packets"),
            tx_packets: parse_u64(values[9], "tx_packets"),
            rx_errors: parse_u64(values[10], "rx_errors"),
            tx_errors: parse_u64(values[11], "tx_errors"),
            rx_dropped: parse_u64(values[12], "rx_dropped"),
            tx_dropped: parse_u64(values[13], "tx_dropped"),
        });
    }
    if samples.len() < 2 {
        fail("fewer than two samples");
    }
    samples
}

fn read_markers(path: &Path) -> BTreeMap<String, u128> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| fail(e.to_string()));
    let mut lines = text.lines();
    if lines.next() != Some("schema,stage,event,unix_ns") {
        fail("unexpected marker header");
    }
    let mut markers = BTreeMap::new();
    for line in lines {
        let values: Vec<_> = line.split(',').collect();
        if values.len() != 4 || values[0] != "indis26-bandwidth-marker-v1" {
            fail(format!("invalid marker row: {line}"));
        }
        markers.insert(
            format!("{}-{}", values[1], values[2]),
            parse_u128(values[3], "marker unix_ns"),
        );
    }
    for required in [
        "sampler-start",
        "T1-start",
        "T1-end",
        "T2-start",
        "T2-transfer-end",
        "T2-target-present",
        "T3-start",
        "T3-end",
        "sampler-stop",
    ] {
        if !markers.contains_key(required) {
            fail(format!("missing marker {required}"));
        }
    }
    markers
}

fn marker(markers: &BTreeMap<String, u128>, name: &str) -> u128 {
    *markers.get(name).unwrap_or_else(|| fail(name))
}

fn phase(markers: &BTreeMap<String, u128>, time: u128) -> &'static str {
    if time >= marker(markers, "T1-start") && time < marker(markers, "T1-end") {
        "T1-remote-before"
    } else if time >= marker(markers, "T2-start")
        && time < marker(markers, "T2-transfer-end")
    {
        "T2-full-object-ingress"
    } else if time >= marker(markers, "T2-transfer-end")
        && time < marker(markers, "T2-target-present")
    {
        "T2-digest-validation"
    } else if time >= marker(markers, "T3-start")
        && time < marker(markers, "T3-end")
    {
        "T3-local-after"
    } else {
        "idle-or-interstage"
    }
}

fn checked_delta(current: u64, previous: u64, name: &str) -> u64 {
    current
        .checked_sub(previous)
        .unwrap_or_else(|| fail(format!("{name} counter decreased")))
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 6 {
        fail(
            "usage: analyze TARGET_CSV MARKERS_CSV PLOT_CSV SUMMARY_CSV EXPECTED_INTERFACE",
        );
    }
    let samples = read_samples(Path::new(&args[1]), &args[5]);
    let markers = read_markers(Path::new(&args[2]));
    let origin = marker(&markers, "sampler-start");
    let mut plot = BufWriter::new(fs::File::create(&args[3])?);
    writeln!(
        plot,
        "seconds,rx_gbps,tx_mbps,rx_packets_per_second,tx_packets_per_second,phase"
    )?;
    let mut phases: BTreeMap<&'static str, Phase> = BTreeMap::new();
    let mut max_gap_ns = 0_u128;

    for pair in samples.windows(2) {
        let previous = &pair[0];
        let current = &pair[1];
        if current.sequence != previous.sequence + 1 {
            fail("non-consecutive sample sequence");
        }
        let elapsed_ns = current
            .unix_ns
            .checked_sub(previous.unix_ns)
            .unwrap_or_else(|| fail("sample time decreased"));
        if elapsed_ns == 0 || elapsed_ns > 1_000_000_000 {
            fail(format!("invalid adjacent sample gap: {elapsed_ns} ns"));
        }
        max_gap_ns = max_gap_ns.max(elapsed_ns);
        let rx_bytes =
            checked_delta(current.rx_bytes, previous.rx_bytes, "rx_bytes");
        let tx_bytes =
            checked_delta(current.tx_bytes, previous.tx_bytes, "tx_bytes");
        let rx_packets = checked_delta(
            current.rx_packets,
            previous.rx_packets,
            "rx_packets",
        );
        let tx_packets = checked_delta(
            current.tx_packets,
            previous.tx_packets,
            "tx_packets",
        );
        for (name, current_value, previous_value) in [
            ("rx_errors", current.rx_errors, previous.rx_errors),
            ("tx_errors", current.tx_errors, previous.tx_errors),
            ("rx_dropped", current.rx_dropped, previous.rx_dropped),
            ("tx_dropped", current.tx_dropped, previous.tx_dropped),
        ] {
            if checked_delta(current_value, previous_value, name) != 0 {
                fail(format!("{name} increased"));
            }
        }
        let rx_gbps = 8.0 * rx_bytes as f64 / elapsed_ns as f64;
        let tx_mbps = 8_000.0 * tx_bytes as f64 / elapsed_ns as f64;
        let rx_pps = 1_000_000_000.0 * rx_packets as f64 / elapsed_ns as f64;
        let tx_pps = 1_000_000_000.0 * tx_packets as f64 / elapsed_ns as f64;
        let midpoint = (previous.unix_ns + current.unix_ns) / 2;
        let phase_name = phase(&markers, midpoint);
        let record = phases.entry(phase_name).or_default();
        record.intervals += 1;
        record.elapsed_ns += elapsed_ns;
        record.rx_bytes += rx_bytes;
        record.tx_bytes += tx_bytes;
        record.max_rx_gbps = record.max_rx_gbps.max(rx_gbps);
        record.max_tx_mbps = record.max_tx_mbps.max(tx_mbps);
        let seconds = (midpoint as i128 - origin as i128) as f64 / 1e9;
        writeln!(
            plot,
            "{seconds:.6},{rx_gbps:.9},{tx_mbps:.9},{rx_pps:.3},{tx_pps:.3},{phase_name}"
        )?;
    }
    plot.flush()?;

    let mut summary = BufWriter::new(fs::File::create(&args[4])?);
    writeln!(
        summary,
        "phase,intervals,elapsed_seconds,rx_bytes,tx_bytes,mean_rx_gbps,mean_tx_mbps,max_rx_gbps,max_tx_mbps"
    )?;
    for (name, record) in phases {
        let mean_rx = 8.0 * record.rx_bytes as f64 / record.elapsed_ns as f64;
        let mean_tx =
            8_000.0 * record.tx_bytes as f64 / record.elapsed_ns as f64;
        writeln!(
            summary,
            "{name},{},{:.9},{},{},{mean_rx:.9},{mean_tx:.9},{:.9},{:.9}",
            record.intervals,
            record.elapsed_ns as f64 / 1e9,
            record.rx_bytes,
            record.tx_bytes,
            record.max_rx_gbps,
            record.max_tx_mbps
        )?;
    }
    writeln!(summary, "validation-max-gap-ns,{max_gap_ns}")?;
    writeln!(summary, "validation-result,pass")?;
    summary.flush()?;
    Ok(())
}
