use std::{
    env,
    fs,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FIELDS: [&str; 8] = [
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
];

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    process::exit(2);
}

fn parse_u64(value: Option<String>, name: &str) -> u64 {
    value
        .unwrap_or_else(|| fail(&format!("missing {name}")))
        .parse()
        .unwrap_or_else(|_| fail(&format!("invalid {name}")))
}

fn read_counter(base: &Path, field: &str) -> io::Result<u64> {
    fs::read_to_string(base.join(field))?
        .trim()
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let interface = args.next().unwrap_or_else(|| {
        fail("usage: network-bandwidth-sampler INTERFACE INTERVAL_MS MAX_SAMPLES STOP_PATH")
    });
    let interval_ms = parse_u64(args.next(), "INTERVAL_MS");
    let max_samples = parse_u64(args.next(), "MAX_SAMPLES");
    let stop_path = PathBuf::from(
        args.next()
            .unwrap_or_else(|| fail("missing STOP_PATH")),
    );
    if args.next().is_some() || interval_ms == 0 || max_samples < 2 {
        fail("invalid sampler arguments");
    }

    let base = PathBuf::from("/sys/class/net")
        .join(&interface)
        .join("statistics");
    if !base.is_dir() {
        fail("interface statistics directory is absent");
    }
    let host = fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "unknown".to_owned())
        .trim()
        .to_owned();
    let interval = Duration::from_millis(interval_ms);
    let origin = Instant::now();
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    writeln!(
        writer,
        "schema,host,interface,sequence,unix_ns,monotonic_elapsed_ns,rx_bytes,tx_bytes,rx_packets,tx_packets,rx_errors,tx_errors,rx_dropped,tx_dropped"
    )?;

    for sequence in 0..max_samples {
        let deadline = origin + interval.saturating_mul(sequence as u32);
        if let Some(delay) = deadline.checked_duration_since(Instant::now()) {
            thread::sleep(delay);
        }
        let unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let elapsed_ns = origin.elapsed().as_nanos();
        let mut values = [0_u64; FIELDS.len()];
        for (value, field) in values.iter_mut().zip(FIELDS) {
            *value = read_counter(&base, field)?;
        }
        writeln!(
            writer,
            "netdev-bandwidth-v1,{host},{interface},{sequence},{unix_ns},{elapsed_ns},{},{},{},{},{},{},{},{}",
            values[0],
            values[1],
            values[2],
            values[3],
            values[4],
            values[5],
            values[6],
            values[7]
        )?;
        writer.flush()?;
        if sequence > 0 && stop_path.exists() {
            break;
        }
    }
    Ok(())
}
