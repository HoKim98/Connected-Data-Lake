use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::PathBuf,
};
#[derive(Clone)]
struct Row {
    q: usize,
    path: String,
    cursor: usize,
    ns: u64,
    tx: u64,
    rx: u64,
    rows: u64,
    sum: i128,
    refresh: u64,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = wasm_direct_example_base::arguments().into_iter().collect();
    if a.len() != 3 {
        return Err("usage: analyze MEASUREMENTS NEW_SUMMARY_CSV".into());
    }
    let root = PathBuf::from(&a[1]);
    let mut all: BTreeMap<(String, usize, String), Vec<Row>> = BTreeMap::new();
    for e in fs::read_dir(&root)? {
        let p = e?.path();
        if !p.is_dir() {
            continue;
        }
        let name = p.file_name().unwrap().to_str().ok_or("path")?;
        let f: Vec<_> = name.split('-').collect();
        if f.len() != 3 {
            return Err("directory name".into());
        }
        if fs::read_to_string(p.join("status.txt"))? != "complete\n" {
            return Err("incomplete observation directory".into());
        }
        let text = fs::read_to_string(p.join("observations.csv"))?;
        let mut rows = Vec::new();
        for line in text.lines().skip(1) {
            let v: Vec<_> = line.split(',').collect();
            if v.len() != 18 || v[17] != "true" {
                return Err("failed correctness record".into());
            }
            rows.push(Row {
                q: v[2].parse()?,
                path: v[4].into(),
                cursor: v[5].parse()?,
                refresh: v[8].parse()?,
                ns: v[10].parse()?,
                tx: v[13].parse()?,
                rx: v[14].parse()?,
                rows: v[15].parse()?,
                sum: v[16].parse()?,
            });
        }
        if rows.is_empty() || rows.iter().enumerate().any(|(i, r)| i != r.q) {
            return Err("query sequence".into());
        }
        all.insert((f[0].into(), f[2].parse()?, f[1].into()), rows);
    }
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&a[2])?;
    writeln!(
        out,
        "scenario,repetition,policy,seconds,bytes,offline_minimum_bytes,byte_ratio_to_offline,sync_queries,expired_refreshes"
    )?;
    let mut totals: BTreeMap<(String, String), Vec<(f64, u64)>> =
        BTreeMap::new();
    let mut count = 0;
    for ((scenario, rep, policy), rows) in &all {
        let remote = all
            .get(&(scenario.clone(), *rep, "offload".into()))
            .ok_or("missing offload")?;
        let pull = all
            .get(&(scenario.clone(), *rep, "pull".into()))
            .ok_or("missing pull")?;
        if rows.len() != remote.len() || rows.len() != pull.len() {
            return Err("mismatched query count".into());
        }
        // State 0 is empty; state j>0 contains source version j.
        let n = rows.len();
        let mut dp = vec![u64::MAX; n + 1];
        dp[0] = 0;
        for q in 0..n {
            if rows[q].rows != remote[q].rows || rows[q].sum != remote[q].sum {
                return Err("cross-policy answer mismatch".into());
            }
            let common = remote[q].tx - 25 + 41;
            let result = remote[q].tx + remote[q].rx - common;
            let bootstrap = pull[q].tx + pull[q].rx - common;
            let cost = |state: usize| -> u64 {
                if state == 0 {
                    bootstrap
                } else if q + 1 - state > 4 {
                    bootstrap + 8
                } else {
                    34 + remote[state..=q]
                        .iter()
                        .map(|r| r.tx - 25)
                        .sum::<u64>()
                }
            };
            let r = &rows[q];
            let actual = r.tx + r.rx - common;
            let expected = match r.path.as_str() {
                "Offload" => result,
                "Pull" => bootstrap,
                "Sync" => cost(r.cursor),
                _ => return Err("path".into()),
            };
            if actual != expected {
                return Err(io::Error::other(format!("transition model mismatch {scenario} {policy} {q}: actual {actual}, expected {expected}")).into());
            }
            if r.path == "Sync" && r.refresh != actual {
                return Err("refresh prediction mismatch".into());
            }
            let mut next = vec![u64::MAX; n + 1];
            for state in 0..=q {
                if dp[state] == u64::MAX {
                    continue;
                }
                next[state] = next[state].min(dp[state] + common + result);
                next[q + 1] = next[q + 1].min(dp[state] + common + cost(state));
            }
            dp = next;
        }
        let oracle = *dp.iter().min().unwrap();
        let bytes: u64 = rows.iter().map(|r| r.tx + r.rx).sum();
        if bytes < oracle {
            return Err("observed path below exact oracle".into());
        }
        let seconds = rows.iter().map(|r| r.ns as f64 / 1e9).sum::<f64>();
        let sync = rows.iter().filter(|r| r.path == "Sync").count();
        let expired = rows
            .iter()
            .filter(|r| {
                r.path == "Sync" && r.cursor > 0 && r.q + 1 - r.cursor > 4
            })
            .count();
        writeln!(
            out,
            "{scenario},{rep},{policy},{seconds:.9},{bytes},{oracle},{:.9},{sync},{expired}",
            bytes as f64 / oracle as f64
        )?;
        totals
            .entry((scenario.clone(), policy.clone()))
            .or_default()
            .push((seconds, bytes));
        count += n;
    }
    println!(
        "Validated {count} query observations; exact row checks, cross-policy answers, byte transitions and offline dynamic program."
    );
    println!(
        "scenario policy repetitions mean_seconds sample_sd_seconds mean_bytes"
    );
    for ((s, p), v) in totals {
        let mean = v.iter().map(|x| x.0).sum::<f64>() / v.len() as f64;
        let sd = if v.len() > 1 {
            (v.iter().map(|x| (x.0 - mean).powi(2)).sum::<f64>()
                / (v.len() - 1) as f64)
                .sqrt()
        } else {
            0.0
        };
        let b = v.iter().map(|x| x.1 as f64).sum::<f64>() / v.len() as f64;
        println!("{s} {p} {} {mean:.6} {sd:.6} {b:.0}", v.len());
    }
    Ok(())
}
