//! Read existing Criterion results; this program executes no guest or timer.
//! Usage: report CRITERION_DIR EXPECTED_SCENARIOS RUNNER_LOG OUTPUT_JSON
use std::{collections::BTreeMap, fmt::Write as _, fs, io, path::Path};

type Result<T> = io::Result<T>;
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// Extract one complete JSON value from Criterion's fixed, named schema.
// Quoted strings and nested arrays/objects are skipped as complete tokens.
fn end(value: &str) -> Result<usize> {
    let bytes = value.as_bytes();
    let first = *bytes.first().ok_or_else(|| invalid("empty JSON value"))?;
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0_usize;
    for (i, &byte) in bytes.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
                if first == b'"' && depth == 0 {
                    return Ok(i + 1);
                }
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            b',' | b'}' | b']' if depth == 0 => return Ok(i),
            b' ' | b'\n' | b'\r' | b'\t' if depth == 0 => return Ok(i),
            _ => {}
        }
    }
    if quoted || depth != 0 {
        Err(invalid("unfinished JSON value"))
    } else {
        Ok(bytes.len())
    }
}

fn field<'a>(object: &'a str, key: &str) -> Result<&'a str> {
    let mut rest = object
        .trim()
        .strip_prefix('{')
        .ok_or_else(|| invalid("expected object"))?
        .trim_start();
    while !rest.starts_with('}') {
        let key_end = end(rest)?;
        let name = &rest[..key_end];
        let value = rest[key_end..]
            .trim_start()
            .strip_prefix(':')
            .ok_or_else(|| invalid("expected key separator"))?
            .trim_start();
        let value_end = end(value)?;
        if name == quote(key) {
            return Ok(&value[..value_end]);
        }
        rest = value[value_end..].trim_start();
        if let Some(next) = rest.strip_prefix(',') {
            rest = next.trim_start();
        } else if !rest.starts_with('}') {
            return Err(invalid("expected field separator"));
        }
    }
    Err(invalid(format!("missing field {key}")))
}

fn number(object: &str, key: &str) -> Result<f64> {
    let value = field(object, key)?
        .parse::<f64>()
        .map_err(|_| invalid(format!("invalid number {key}")))?;
    if value.is_finite() && value >= 0.0 {
        Ok(value)
    } else {
        Err(invalid(format!("invalid nonnegative estimate {key}")))
    }
}

fn quote(text: &str) -> String {
    let mut output = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch < ' ' => {
                write!(output, "\\u{:04x}", ch as u32).unwrap();
            }
            ch => output.push(ch),
        }
    }
    output.push('"');
    output
}

fn identity(token: &str) -> Result<&str> {
    let value = token
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| invalid("benchmark identity must be a string"))?;
    if value.contains('\\') {
        return Err(invalid(
            "escaped benchmark identity requires explicit review",
        ));
    }
    Ok(value)
}

#[derive(Debug)]
struct Row {
    mean: f64,
    low: f64,
    high: f64,
    confidence: f64,
    samples: usize,
    source: String,
    id: String,
}
fn row(directory: &Path) -> Result<Row> {
    let source = directory.join("estimates.json");
    let estimates = fs::read_to_string(&source)?;
    let mean = field(&estimates, "mean")?;
    let interval = field(mean, "confidence_interval")?;
    let samples = fs::read_to_string(directory.join("sample.json"))?;
    let iterations = field(&samples, "iters")?
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| invalid("expected sample array"))?;
    let times = field(&samples, "times")?
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| invalid("expected times array"))?;
    let sample_count = if iterations.trim().is_empty() {
        0
    } else {
        iterations.split(',').count()
    };
    if sample_count == 0 || times.split(',').count() != sample_count {
        return Err(invalid("invalid sample count"));
    }
    for pair in iterations.split(',').zip(times.split(',')) {
        let count: f64 = pair
            .0
            .trim()
            .parse()
            .map_err(|_| invalid("invalid iteration count"))?;
        let time: f64 = pair
            .1
            .trim()
            .parse()
            .map_err(|_| invalid("invalid elapsed sample"))?;
        if !count.is_finite() || count <= 0.0 || !time.is_finite() || time < 0.0
        {
            return Err(invalid("invalid sample"));
        }
    }
    let metadata = fs::read_to_string(directory.join("benchmark.json"))?;
    let result = Row {
        mean: number(mean, "point_estimate")?,
        low: number(interval, "lower_bound")?,
        high: number(interval, "upper_bound")?,
        confidence: number(interval, "confidence_level")?,
        samples: sample_count,
        source: source.display().to_string(),
        id: identity(field(&metadata, "full_id")?)?.into(),
    };
    if result.low > result.high || result.confidence > 1.0 {
        return Err(invalid("invalid confidence interval"));
    }
    Ok(result)
}

fn read_rows(root: &Path) -> Result<BTreeMap<(String, String), Row>> {
    let mut rows = BTreeMap::new();
    for item in fs::read_dir(root)? {
        let path = item?.path().join("new");
        if !path.join("estimates.json").is_file() {
            continue;
        }
        let row = row(&path)?;
        let parts: Vec<_> = row.id.split("::").collect();
        let lane = match parts.first().copied() {
            Some("wasm_direct_example_polyasm_bench_guest.wasm") => "wasmtime",
            Some("libpolyasm_bench_guest.so") => "native",
            Some("wasm_direct_example_polyasm_bench_guest.poly")
                if parts.last() == Some(&"aot") =>
            {
                "polytime"
            }
            _ => {
                return Err(invalid(format!(
                    "unrecognized lane identity {}",
                    row.id
                )));
            }
        };
        if parts.get(1) != Some(&"yield") || parts.len() < 4 {
            return Err(invalid("unrecognized work identity"));
        }
        let key = (parts[2].to_string(), lane.to_string());
        if rows.insert(key, row).is_some() {
            return Err(invalid("duplicate scenario/lane result"));
        }
    }
    Ok(rows)
}

fn comparison_ratio(before: f64, after: f64) -> Option<f64> {
    (before > 0.0 && before.is_finite() && after.is_finite())
        .then(|| after / before)
        .filter(|ratio| ratio.is_finite())
}

fn compare(args: &[std::ffi::OsString]) -> Result<()> {
    if args.len() != 6 {
        return Err(invalid(
            "usage: report --compare BEFORE_CRITERION AFTER_CRITERION EXPECTED_SCENARIOS OUTPUT_JSON",
        ));
    }
    let mut before = read_rows(Path::new(&args[2]))?;
    let mut after = read_rows(Path::new(&args[3]))?;
    let catalog = fs::read_to_string(&args[4])?;
    let expected: Vec<_> = catalog
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    let unique: std::collections::BTreeSet<_> = expected.iter().collect();
    if expected.is_empty() || unique.len() != expected.len() {
        return Err(invalid("empty or duplicate scenario catalog"));
    }
    let mut output = String::from(
        "{\"schema\":1,\"unit\":\"ns\",\"comparison_note\":\"after/before is a ratio of arithmetic point means. The two individual bootstrap intervals do not establish an interval for their ratio, process independence, or causal attribution. Lane status remains in the individual run reports.\",\"comparisons\":[\n",
    );
    let mut first = true;
    println!("workload\tlane\tbefore_mean_ns\tafter_mean_ns\tchange_percent");
    for workload in expected {
        for lane in ["wasmtime", "native", "polytime"] {
            if !first {
                output.push_str(",\n");
            }
            first = false;
            write!(
                output,
                "{{\"workload\":{},\"lane\":{},",
                quote(workload),
                quote(lane)
            )
            .unwrap();
            let key = (workload.to_owned(), lane.to_owned());
            match (before.remove(&key), after.remove(&key)) {
                (Some(old), Some(new)) => {
                    let ratio = comparison_ratio(old.mean, new.mean);
                    let ratio_text =
                        ratio.map_or("null".into(), |value| value.to_string());
                    let change_text = ratio.map_or("null".into(), |value| {
                        ((value - 1.0) * 100.0).to_string()
                    });
                    write!(output, "\"status\":\"point_comparison\",\"before_mean\":{},\"after_mean\":{},\"ratio\":{},\"change_percent\":{},\"before_ci_lower\":{},\"before_ci_upper\":{},\"after_ci_lower\":{},\"after_ci_upper\":{},\"before_samples\":{},\"after_samples\":{},\"before_source\":{},\"after_source\":{}}}", old.mean, new.mean, ratio_text, change_text, old.low, old.high, new.low, new.high, old.samples, new.samples, quote(&old.source), quote(&new.source)).unwrap();
                    println!(
                        "{workload}\t{lane}\t{}\t{}\t{change_text}",
                        old.mean, new.mean
                    );
                }
                (old, new) => {
                    write!(output, "\"status\":\"missing_observation\",\"before_mean\":{},\"after_mean\":{},\"ratio\":null,\"change_percent\":null}}", old.map_or("null".into(), |row| row.mean.to_string()), new.map_or("null".into(), |row| row.mean.to_string())).unwrap();
                }
            }
        }
    }
    if !before.is_empty() || !after.is_empty() {
        return Err(invalid(
            "unexpected comparison rows require catalog review",
        ));
    }
    output.push_str("\n]}\n");
    fs::write(&args[5], output)
}

fn run() -> Result<()> {
    let args: Vec<_> = wasm_direct_example_base::arguments()
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    if args.get(1).is_some_and(|arg| arg == "--compare") {
        return compare(&args);
    }
    if args.len() != 5 {
        return Err(invalid(
            "usage: report CRITERION_DIR EXPECTED_SCENARIOS RUNNER_LOG OUTPUT_JSON",
        ));
    }
    let mut rows = read_rows(Path::new(&args[1]))?;
    let catalog = fs::read_to_string(&args[2])?;
    let expected: Vec<_> = catalog
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    let unique: std::collections::BTreeSet<_> = expected.iter().collect();
    if unique.len() != expected.len() || expected.is_empty() {
        return Err(invalid("empty or duplicate scenario catalog"));
    }
    let log = fs::read_to_string(&args[3])?;
    let mut output = String::from(
        "{\n\"schema\":1,\"metric\":\"Criterion arithmetic mean per invocation\",\"unit\":\"ns\",\"comparison_note\":\"Means and individual bootstrap confidence intervals are copied from each lane. No confidence interval for their ratio or statistical independence between lanes is asserted.\",\n\"measurements\":[\n",
    );
    let mut measured = 0;
    let mut missing = 0;
    let mut losses = 0;
    let mut wasmtime_losses = 0;
    for (i, workload) in expected.iter().enumerate() {
        let native = rows
            .get(&(workload.to_string(), "native".into()))
            .map(|r| r.mean);
        let poly = rows
            .get(&(workload.to_string(), "polytime".into()))
            .map(|r| r.mean);
        let wasmtime = rows
            .get(&(workload.to_string(), "wasmtime".into()))
            .map(|r| r.mean);
        if let (Some(native), Some(poly)) = (native, poly) {
            if poly > native {
                losses += 1;
            }
            println!("{workload}\tpoly/native={:.6}", poly / native);
        }
        if let (Some(wasmtime), Some(poly)) = (wasmtime, poly) {
            if poly > wasmtime {
                wasmtime_losses += 1;
            }
            println!("{workload}\tpoly/wasmtime={:.6}", poly / wasmtime);
        }
        for (j, lane) in
            ["wasmtime", "native", "polytime"].into_iter().enumerate()
        {
            if i != 0 || j != 0 {
                output.push_str(",\n");
            }
            let key = format!("bench_{lane}_exit\t");
            let exit = log
                .lines()
                .rev()
                .find_map(|line| line.strip_prefix(&key))
                .and_then(|s| s.parse::<i32>().ok());
            write!(
                output,
                "{{\"workload\":{},\"lane\":{},\"lane_exit\":{},",
                quote(workload),
                quote(lane),
                exit.map_or("null".into(), |s| s.to_string())
            )
            .unwrap();
            match rows.remove(&(workload.to_string(), lane.to_string())) {
                Some(row) => {
                    measured += 1;
                    write!(output, "\"status\":{},\"mean\":{},\"ci_lower\":{},\"ci_upper\":{},\"confidence\":{},\"samples\":{},\"unit\":\"ns\",\"scope\":\"repeated work invocation\",\"source\":{},\"id\":{}}}", quote(if exit == Some(0) { "measured" } else { "measured_with_lane_failure" }), row.mean, row.low, row.high, row.confidence, row.samples, quote(&row.source), quote(&row.id)).unwrap();
                }
                None => {
                    missing += 1;
                    output.push_str("\"status\":\"missing_or_failed\",\"mean\":null,\"ci_lower\":null,\"ci_upper\":null,\"samples\":0,\"unit\":\"ns\"}");
                }
            }
        }
    }
    if !rows.is_empty() {
        return Err(invalid(format!(
            "{} unexpected rows require catalog review; output was not written",
            rows.len()
        )));
    }
    write!(output, "\n],\"expected_rows\":{},\"measured_rows\":{measured},\"missing_rows\":{missing},\"polytime_mean_slower_than_native\":{losses},\"polytime_mean_slower_than_wasmtime\":{wasmtime_losses}\n}}\n", expected.len() * 3).unwrap();
    fs::write(&args[4], output)?;
    println!(
        "rows\t{measured}\nmissing\t{missing}\npolytime_mean_slower_than_native\t{losses}\npolytime_mean_slower_than_wasmtime\t{wasmtime_losses}"
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("report: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comparison_has_an_explicit_denominator_and_no_missing_zero() {
        assert_eq!(comparison_ratio(10.0, 12.0), Some(1.2));
        assert_eq!(comparison_ratio(0.0, 12.0), None);
        assert_eq!(comparison_ratio(f64::NAN, 12.0), None);
    }
    #[test]
    fn reads_nested_values_without_confusing_strings() {
        let input = r#"{ "meta": {"point_estimate":99}, "mean": {"point_estimate":1.25,"label":"brace } quote \""}, "a":[1,2]}"#;
        assert_eq!(
            number(field(input, "mean").unwrap(), "point_estimate").unwrap(),
            1.25
        );
        assert_eq!(field(input, "a").unwrap(), "[1,2]");
        assert!(field(input, "absent").is_err());
    }
    #[test]
    fn rejects_invalid_numbers_and_preserves_unicode() {
        assert!(number(r#"{"n":null}"#, "n").is_err());
        assert!(number(r#"{"n":-1}"#, "n").is_err());
        assert!(end("{\"x\":1").is_err());
        assert_eq!(quote("한글\n\""), "\"한글\\n\\\"\"");
    }
}
