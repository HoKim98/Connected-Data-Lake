use std::{collections::BTreeMap, fs, path::PathBuf};
#[derive(Default)]
struct Summary {
    n: usize,
    complete: usize,
    time: Vec<f64>,
    copied: Vec<usize>,
    peak: Vec<usize>,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(
        wasm_direct_example_base::arguments()
            .into_iter()
            .nth(1)
            .ok_or("measurement root")?,
    );
    let mut summaries: BTreeMap<(usize, String, usize, String), Summary> =
        BTreeMap::new();
    let mut total = 0;
    for entry in fs::read_dir(root)? {
        let path = entry?.path().join("result.csv");
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        let fields: Vec<_> = text
            .lines()
            .nth(1)
            .ok_or("missing row")?
            .split(',')
            .collect();
        if fields.len() != 17 {
            return Err(format!("schema {}", path.display()).into());
        }
        let value = |i: usize| -> Result<usize, Box<dyn std::error::Error>> {
            Ok(fields[i].parse()?)
        };
        let (
            batch,
            slots,
            reserve,
            frames,
            produced,
            consumed,
            copied,
            peak,
            bound,
        ) = (
            value(1)?,
            value(4)?,
            value(6)?,
            value(7)?,
            value(8)?,
            value(9)?,
            value(11)?,
            value(12)?,
            value(16)?,
        );
        assert_eq!(slots, 16);
        assert_eq!(value(5)?, 2097152);
        assert!(peak <= reserve);
        let complete = fields[15] == "complete";
        if complete {
            assert_eq!(produced, frames);
            assert_eq!(consumed, frames);
        }
        if fields[0] == "group" {
            assert_eq!(complete, reserve >= bound, "{}", path.display());
            if complete {
                assert_eq!(copied, frames / batch * bound);
                assert_eq!(peak, bound);
            }
        }
        if fields[0] == "zero" {
            assert!(!complete);
            assert_eq!(produced, slots);
            assert_eq!(consumed, 0);
        }
        let row = summaries
            .entry((batch, fields[2].into(), reserve, fields[0].into()))
            .or_default();
        row.n += 1;
        row.complete += usize::from(complete);
        row.copied.push(copied);
        row.peak.push(peak);
        if complete {
            row.time.push(value(10)? as f64 / 1e6);
        }
        total += 1;
    }
    println!(
        "Validated {total} actual native runs; group completion matches the exact heterogeneous reserve boundary."
    );
    println!(
        "batch profile reserve policy repetitions completed mean_completed_ms sample_sd_ms copied_bytes peak_copy_bytes"
    );
    for ((batch, profile, reserve, policy), r) in summaries {
        assert!(r.copied.iter().all(|x| *x == r.copied[0]));
        assert!(r.peak.iter().all(|x| *x == r.peak[0]));
        let (mean, sd) = if r.time.is_empty() {
            (String::from("NA"), String::from("NA"))
        } else {
            let mean = r.time.iter().sum::<f64>() / r.time.len() as f64;
            let sd = if r.time.len() > 1 {
                (r.time.iter().map(|v| (v - mean).powi(2)).sum::<f64>()
                    / (r.time.len() - 1) as f64)
                    .sqrt()
            } else {
                0.0
            };
            (format!("{mean:.6}"), format!("{sd:.6}"))
        };
        println!(
            "{batch} {profile} {reserve} {policy} {} {} {mean} {sd} {} {}",
            r.n, r.complete, r.copied[0], r.peak[0]
        );
    }
    Ok(())
}
