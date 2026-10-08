use std::{collections::BTreeMap, fs};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = wasm_direct_example_base::arguments();
    if a.len() != 2 {
        return Err("usage: retention-analyze OUTPUT_ROOT".into());
    }
    let mut groups: BTreeMap<
        (usize, usize, String),
        Vec<(f64, usize, usize, String)>,
    > = BTreeMap::new();
    let mut complete = 0;
    let mut blocked = 0;
    for e in fs::read_dir(&a[1])? {
        let p = e?.path();
        if !p.is_dir() {
            continue;
        }
        let text = fs::read_to_string(p.join("result.csv"))?;
        let lines: Vec<_> = text.lines().collect();
        if lines.len() != 2 {
            return Err("record count".into());
        }
        let v: Vec<_> = lines[1].split(',').collect();
        if v.len() != 16 {
            return Err("columns".into());
        }
        let n = |i: usize| -> Result<usize, Box<dyn std::error::Error>> {
            Ok(v[i].parse()?)
        };
        let batch = n(1)?;
        let width = n(2)?;
        let slots = n(4)?;
        let requested = n(7)?;
        let copied = n(11)?;
        let peak = n(12)?;
        if n(3)? != 2 || n(5)? != 2 * 1024 * 1024 || peak > n(6)? {
            return Err("memory contract".into());
        }
        if v[15] == "complete" {
            if n(8)? != requested || n(9)? != requested {
                return Err("false completion".into());
            }
            complete += 1;
        } else {
            if v[0] != "zero"
                || batch <= slots
                || n(8)? != slots
                || n(9)? != 0
                || v[15] != "blocked"
            {
                return Err("unexpected incomplete run".into());
            }
            blocked += 1;
        }
        if v[0] == "group" {
            let lower = requested / batch
                * batch.saturating_sub(slots)
                * (1024 + width);
            if copied != lower
                || peak != batch.saturating_sub(slots) * (1024 + width)
            {
                return Err("group lower-bound mismatch".into());
            }
        }
        if v[0] == "eager" && copied != requested * (1024 + width) {
            return Err("eager volume".into());
        }
        groups
            .entry((batch, width, v[0].into()))
            .or_default()
            .push((n(10)? as f64 / 1e6, copied, peak, v[15].into()));
    }
    println!(
        "Validated {complete} complete sort streams and {blocked} blocked zero-copy streams; every group run attains the proved copy lower bound and reserve threshold."
    );
    println!(
        "batch second_view policy repetitions mean_ms sample_sd_ms copied_bytes peak_copy_bytes outcome"
    );
    for ((batch, width, p), v) in groups {
        let mean = v.iter().map(|x| x.0).sum::<f64>() / v.len() as f64;
        let sd = (v.iter().map(|x| (x.0 - mean).powi(2)).sum::<f64>()
            / (v.len() - 1) as f64)
            .sqrt();
        if v.iter()
            .any(|x| x.1 != v[0].1 || x.2 != v[0].2 || x.3 != v[0].3)
        {
            return Err("repetition outcome mismatch".into());
        }
        println!(
            "{batch} {width} {p} {} {mean:.6} {sd:.6} {} {} {}",
            v.len(),
            v[0].1,
            v[0].2,
            v[0].3
        );
    }
    Ok(())
}
