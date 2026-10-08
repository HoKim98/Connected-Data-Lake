use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
fn hash(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let o = Command::new("sha256sum").arg(path).output()?;
    if !o.status.success() {
        return Err("sha256sum failed".into());
    }
    Ok(String::from_utf8(o.stdout)?
        .split_whitespace()
        .next()
        .ok_or("hash output")?
        .into())
}
#[derive(Default)]
struct Summary {
    n: usize,
    complete: usize,
    time: Vec<f64>,
    copied: Vec<usize>,
    peak: Vec<usize>,
    rows: usize,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = wasm_direct_example_base::arguments();
    if a.len() != 3 {
        return Err(
            "usage: retention-dataset-analyze MEASUREMENTS SQL_ORACLES".into(),
        );
    }
    let root = PathBuf::from(&a[1]);
    let oracle = PathBuf::from(&a[2]);
    let mut hashes = BTreeMap::new();
    let mut summaries: BTreeMap<(usize, i64, String, String), Summary> =
        BTreeMap::new();
    let mut total = 0;
    let mut complete_count = 0;
    for e in fs::read_dir(root)? {
        let folder = e?.path();
        let path = folder.join("result.csv");
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        let f: Vec<_> = text
            .lines()
            .nth(1)
            .ok_or("result row")?
            .split(',')
            .collect();
        if f.len() != 18 {
            return Err("result schema".into());
        }
        let u = |i: usize| -> Result<usize, Box<dyn std::error::Error>> {
            Ok(f[i].parse()?)
        };
        let batch = u(1)?;
        let minimum: i64 = f[2].parse()?;
        let complete = f[14] == "complete";
        assert_eq!(u(4)?, 16);
        assert_eq!(u(5)?, 2097152);
        assert_eq!(u(7)?, 2401);
        assert_eq!(u(17)?, 156031590);
        assert!(u(12)? <= u(6)?);
        if complete {
            assert_eq!(u(8)?, u(7)?);
            assert_eq!(u(9)?, u(7)?);
            let key = (batch, minimum);
            if !hashes.contains_key(&key) {
                hashes.insert(
                    key,
                    hash(&oracle.join(format!("{batch}-{minimum}.csv")))?,
                );
            }
            assert_eq!(
                hash(&folder.join("rows.csv"))?,
                hashes[&key],
                "full SQL output mismatch {}",
                folder.display()
            );
            complete_count += 1;
        }
        if f[0] == "group" {
            assert!(complete);
            assert_eq!(u(11)?, u(16)?);
            assert_eq!(u(12)?, u(15)?);
        }
        let r = summaries
            .entry((batch, minimum, f[3].into(), f[0].into()))
            .or_default();
        r.n += 1;
        r.complete += usize::from(complete);
        r.copied.push(u(11)?);
        r.peak.push(u(12)?);
        r.rows = u(13)?;
        if complete {
            r.time.push(u(10)? as f64 / 1e6)
        }
        total += 1;
    }
    println!(
        "Validated {total} actual native runs; {complete_count} completed outputs match independent DuckDB CSV files byte for byte through SHA-256; group copy and reserve attain the bound."
    );
    println!(
        "batch minimum mode policy repetitions completed mean_completed_ms sample_sd_ms copied_bytes peak_copy_bytes selected_rows"
    );
    for ((batch, minimum, mode, policy), r) in summaries {
        assert!(r.copied.iter().all(|c| *c == r.copied[0]));
        assert!(r.peak.iter().all(|c| *c == r.peak[0]));
        let (mean, sd) = if r.time.is_empty() {
            ("NA".into(), "NA".into())
        } else {
            let m = r.time.iter().sum::<f64>() / r.time.len() as f64;
            let sd = if r.time.len() > 1 {
                (r.time.iter().map(|v| (v - m).powi(2)).sum::<f64>()
                    / (r.time.len() - 1) as f64)
                    .sqrt()
            } else {
                0.
            };
            (format!("{m:.6}"), format!("{sd:.6}"))
        };
        println!(
            "{batch} {minimum} {mode} {policy} {} {} {mean} {sd} {} {} {}",
            r.n, r.complete, r.copied[0], r.peak[0], r.rows
        );
    }
    Ok(())
}
