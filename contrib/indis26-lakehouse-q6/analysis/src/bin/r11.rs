//! Fail-closed r11 multi-cell analysis: five registered cells, four
//! registered questions, and every registered gate. The independent Python
//! reproducer implements the identical arithmetic; compare_r11.py requires
//! byte-identical canonical JSON from both before anything binds.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::Parser;
use serde_json::{Map, Value, json};

#[derive(Debug, Parser)]
#[command(about = "r11 multi-cell analysis over the collected campaign roots")]
struct Args {
    /// Directory holding the collected cell roots (1g, 250m, 100m, fabric,
    /// loaded) and loaded/host-load-evidence.
    #[arg(long)]
    campaign_root: PathBuf,
    #[arg(long)]
    analysis_json: PathBuf,
    #[arg(long)]
    bindings_tex: PathBuf,
    #[arg(long)]
    grid_csv: PathBuf,
}

const CELLS: [(&str, usize); 5] =
    [("fabric", 15), ("loaded", 12), ("1g", 15), ("250m", 15), ("100m", 15)];
const EXPECTED_SCALAR: &str = "123304268884637";
const CEILING_BPS: f64 = 6_300_000_000.0;
const FABRIC_GATE_BPS: f64 = CEILING_BPS * 0.80;
const STORAGE_GATE_BPS: f64 = CEILING_BPS * 0.85;

struct Rec {
    path_code: char,
    elapsed_ns: u64,
    traffic_bytes: u64,
    completed_epoch_ns: u128,
    sync_boundary_ns: Option<u64>,
    action_to_scalar_ns: Option<u64>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    for output in [&args.analysis_json, &args.bindings_tex, &args.grid_csv] {
        ensure!(
            !output.exists(),
            "refusing to overwrite {}",
            output.display()
        );
    }
    let mut cells: BTreeMap<String, Vec<Rec>> = BTreeMap::new();
    for (tier, expected) in CELLS {
        let records =
            read_cell(&args.campaign_root.join(tier), tier, expected)?;
        cells.insert(tier.to_owned(), records);
    }

    let mut grids = Map::new();
    for (tier, records) in &cells {
        let mut by_path = Map::new();
        for code in ['A', 'C', 'D'] {
            let subset: Vec<&Rec> =
                records.iter().filter(|r| r.path_code == code).collect();
            if subset.is_empty() {
                continue;
            }
            let elapsed: Vec<u64> =
                subset.iter().map(|r| r.elapsed_ns).collect();
            let traffic: Vec<u64> =
                subset.iter().map(|r| r.traffic_bytes).collect();
            let mut entry = Map::new();
            entry.insert("n".into(), json!(subset.len()));
            entry.insert(
                "median_elapsed_ns_x2".into(),
                json!(median_x2(&elapsed)),
            );
            entry.insert(
                "median_elapsed_seconds".into(),
                json!(fixed4(median_x2(&elapsed) as f64 / 2e9)),
            );
            entry.insert(
                "median_traffic_bytes_x2".into(),
                json!(median_x2(&traffic)),
            );
            if code == 'D' {
                let sync: Vec<u64> = subset
                    .iter()
                    .map(|r| r.sync_boundary_ns.ok_or_else(|| anyhow!("D record without sync boundary")))
                    .collect::<Result<_>>()?;
                let local: Vec<u64> = subset
                    .iter()
                    .map(|r| r.action_to_scalar_ns.ok_or_else(|| anyhow!("D record without action boundary")))
                    .collect::<Result<_>>()?;
                entry.insert("median_sync_ns_x2".into(), json!(median_x2(&sync)));
                entry.insert(
                    "median_local_query_ns_x2".into(),
                    json!(median_x2(&local)),
                );
            }
            by_path.insert(code.to_string(), Value::Object(entry));
        }
        grids.insert(tier.clone(), Value::Object(by_path));
    }

    let med = |tier: &str, code: char, field: &str| -> Result<f64> {
        grids
            .get(tier)
            .and_then(|g| g.get(code.to_string()))
            .and_then(|e| e.get(field))
            .and_then(Value::as_u64)
            .map(|x2| x2 as f64 / 2.0)
            .ok_or_else(|| anyhow!("missing grid median {tier}/{code}/{field}"))
    };

    // Q1 idle fabric deconstruction.
    let fab_a = med("fabric", 'A', "median_elapsed_ns_x2")?;
    let fab_c = med("fabric", 'C', "median_elapsed_ns_x2")?;
    let fab_a_traffic = med("fabric", 'A', "median_traffic_bytes_x2")?;
    let fab_c_traffic = med("fabric", 'C', "median_traffic_bytes_x2")?;
    let q1 = json!({
        "idle_elapsed_ratio_a_over_c": fixed4(fab_a / fab_c),
        "idle_demand_ratio_a_over_c": fixed4(fab_a_traffic / fab_c_traffic),
    });

    // Q2 loaded robustness: primary two-of-three plus falsified secondary.
    let load_a = med("loaded", 'A', "median_elapsed_ns_x2")?;
    let load_c = med("loaded", 'C', "median_elapsed_ns_x2")?;
    let load_a_traffic = med("loaded", 'A', "median_traffic_bytes_x2")?;
    let load_c_traffic = med("loaded", 'C', "median_traffic_bytes_x2")?;
    let window = loaded_window(&cells["loaded"])?;
    let pain = pain_summary(
        &args
            .campaign_root
            .join("loaded/host-load-evidence/indis26-pain-loaded2.log"),
        window,
    )?;
    let elapsed_faster = load_c < load_a;
    let demand_smaller = load_c_traffic < load_a_traffic;
    let two_of_three = u32::from(elapsed_faster) + u32::from(demand_smaller);
    let q2 = json!({
        "loaded_elapsed_ratio_a_over_c": fixed4(load_a / load_c),
        "loaded_demand_ratio_a_over_c": fixed4(load_a_traffic / load_c_traffic),
        "loaded_a_over_idle_a": fixed4(load_a / fab_a),
        "loaded_c_over_idle_c": fixed4(load_c / fab_c),
        "pain_median_tx_bps": pain.0,
        "pain_fraction_above_fabric_gate": fixed4(pain.1),
        "pain_fraction_above_storage_gate": fixed4(pain.2),
        "gate_fabric_egress": pain.0 as f64 >= FABRIC_GATE_BPS,
        "gate_storage_side": pain.0 as f64 >= STORAGE_GATE_BPS,
        "criterion_two_of_three": two_of_three >= 2,
        "secondary_degradation_prediction_falsified":
            load_a / fab_a < 2.0,
    });

    // Q3 wide-area floors, invariance, collapse.
    let floors = [("1g", 2.5), ("250m", 6.0), ("100m", 15.0)];
    let mut q3 = Map::new();
    let mut floor_all = true;
    for (tier, floor) in floors {
        let a = med(tier, 'A', "median_elapsed_ns_x2")?;
        let c = med(tier, 'C', "median_elapsed_ns_x2")?;
        let ratio = a / c;
        floor_all &= ratio >= floor;
        q3.insert(
            format!("floor_{tier}"),
            json!({
                "ratio_a_over_c": fixed4(ratio),
                "registered_floor": floor,
                "holds": ratio >= floor,
            }),
        );
    }
    let c_meds: Vec<f64> = ["fabric", "1g", "250m", "100m"]
        .iter()
        .map(|t| med(t, 'C', "median_elapsed_ns_x2"))
        .collect::<Result<_>>()?;
    let c_max = c_meds.iter().cloned().fold(f64::MIN, f64::max);
    let c_min = c_meds.iter().cloned().fold(f64::MAX, f64::min);
    let invariance = c_max / c_min;
    let a_100m = med("100m", 'A', "median_elapsed_ns_x2")?;
    let collapse = a_100m / fab_a;
    q3.insert("c_rate_invariance_max_over_min".into(), json!(fixed4(invariance)));
    q3.insert("c_rate_invariance_holds".into(), json!(invariance <= 1.10));
    q3.insert("a_collapse_100m_over_fabric".into(), json!(fixed4(collapse)));
    q3.insert("a_collapse_holds".into(), json!(collapse >= 5.0));

    // Q4 crossover N*(R) between synchronization and offloading.
    let mut q4 = Map::new();
    for tier in ["fabric", "1g", "250m", "100m"] {
        let sync = med(tier, 'D', "median_sync_ns_x2")?;
        let local = med(tier, 'D', "median_local_query_ns_x2")?;
        let c = med(tier, 'C', "median_elapsed_ns_x2")?;
        let per_query_gain = c - local;
        let n_star = if per_query_gain > 0.0 {
            json!(fixed4(sync / per_query_gain))
        } else {
            Value::String("never".into())
        };
        q4.insert(
            tier.to_owned(),
            json!({
                "median_sync_seconds": fixed4(sync / 1e9),
                "median_local_query_seconds": fixed4(local / 1e9),
                "offload_per_query_seconds": fixed4(c / 1e9),
                "n_star": n_star,
            }),
        );
    }

    let analysis = json!({
        "schema_version": "indis26.r11-analysis.v1",
        "expected_canonical_scaled_integer": EXPECTED_SCALAR,
        "grids": Value::Object(grids),
        "q1_idle_fabric": q1,
        "q2_loaded": q2,
        "q3_wide_area": Value::Object(q3),
        "q4_crossover": Value::Object(q4),
        "gate_all_floors": floor_all,
    });

    let canonical = canonical_json(&analysis);
    let tex = render_tex(&analysis)?;
    let csv = render_csv(&analysis)?;
    publish(&args.analysis_json, canonical.as_bytes())?;
    publish(&args.bindings_tex, tex.as_bytes())?;
    publish(&args.grid_csv, csv.as_bytes())?;
    println!("r11_analysis_complete=true");
    Ok(())
}

fn read_cell(root: &Path, tier: &str, expected: usize) -> Result<Vec<Rec>> {
    let sheet = fs::read_to_string(root.join("RUN-SHEET.csv"))
        .with_context(|| format!("read run sheet for {tier}"))?;
    let mut records = Vec::new();
    for line in sheet.lines().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        ensure!(fields.len() == 8, "malformed run-sheet row in {tier}");
        let record_id = fields[1];
        let raw: Value = serde_json::from_slice(
            &fs::read(
                root.join("evidence/final/raw")
                    .join(format!("{record_id}.json")),
            )
            .with_context(|| format!("read raw {record_id}"))?,
        )?;
        ensure!(
            raw.pointer("/admitted") == Some(&Value::Bool(true))
                && raw.pointer("/complete") == Some(&Value::Bool(true)),
            "record {record_id} is not admitted"
        );
        ensure!(
            raw.pointer("/result/canonical_scaled_integer")
                .and_then(Value::as_str)
                == Some(EXPECTED_SCALAR),
            "record {record_id} scalar mismatch"
        );
        let checks = raw
            .pointer("/admission_checks")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("record {record_id} has no checks"))?;
        for (name, passed) in checks {
            ensure!(
                passed == &Value::Bool(true),
                "record {record_id} failed admission check {name}"
            );
        }
        let path_code = record_id
            .rsplit('-')
            .next()
            .and_then(|code| code.chars().next())
            .ok_or_else(|| anyhow!("record {record_id} has no path code"))?;
        let elapsed_ns = raw
            .pointer("/measurement/elapsed_ns")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("record {record_id} has no elapsed"))?;
        let traffic_bytes = raw
            .pointer("/measurement/traffic_bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("record {record_id} has no traffic"))?;
        let completed_epoch_ns = parse_rfc3339_ns(
            raw.pointer("/completed_at_utc")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("record {record_id} has no stamp"))?,
        )?;
        let start = raw
            .pointer("/measurement/start/monotonic_ns")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("record {record_id} has no start"))?;
        let sync_boundary_ns = raw
            .pointer("/observation/plan_verification_completed_monotonic_ns")
            .and_then(Value::as_u64)
            .map(|v| v.saturating_sub(start));
        let action_to_scalar_ns = raw
            .pointer("/result/scalar_arrival_monotonic_ns")
            .and_then(Value::as_u64)
            .zip(
                raw.pointer("/observation/action_started_monotonic_ns")
                    .and_then(Value::as_u64),
            )
            .map(|(scalar, action)| scalar.saturating_sub(action));
        records.push(Rec {
            path_code,
            elapsed_ns,
            traffic_bytes,
            completed_epoch_ns,
            sync_boundary_ns,
            action_to_scalar_ns,
        });
    }
    ensure!(
        records.len() == expected,
        "cell {tier} has {} records, expected {expected}",
        records.len()
    );
    Ok(records)
}

fn median_x2(values: &[u64]) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2] * 2
    } else {
        sorted[n / 2 - 1] + sorted[n / 2]
    }
}

fn fixed4(value: f64) -> f64 {
    format!("{value:.4}").parse().unwrap_or(value)
}

fn loaded_window(records: &[Rec]) -> Result<(u128, u128)> {
    let mut lo = u128::MAX;
    let mut hi = 0u128;
    for record in records {
        let start = record
            .completed_epoch_ns
            .saturating_sub(u128::from(record.elapsed_ns));
        lo = lo.min(start);
        hi = hi.max(record.completed_epoch_ns);
    }
    ensure!(lo < hi, "loaded record window is empty");
    Ok((lo, hi))
}

fn pain_summary(path: &Path, window: (u128, u128)) -> Result<(u64, f64, f64)> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read pain log {}", path.display()))?;
    let mut txs = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("utc=") else { continue };
        let mut parts = rest.split_whitespace();
        let Some(stamp) = parts.next() else { continue };
        let Some(tx) = parts.next().and_then(|f| f.strip_prefix("tx_bps=")) else {
            continue;
        };
        let Ok(epoch) = parse_rfc3339_ns(stamp) else { continue };
        if epoch >= window.0 && epoch <= window.1 {
            txs.push(tx.parse::<u64>()?);
        }
    }
    ensure!(!txs.is_empty(), "no pain samples inside the record window");
    txs.sort_unstable();
    let median = median_x2(&txs) / 2;
    let above_fabric = txs
        .iter()
        .filter(|tx| **tx as f64 >= FABRIC_GATE_BPS)
        .count() as f64
        / txs.len() as f64;
    let above_storage = txs
        .iter()
        .filter(|tx| **tx as f64 >= STORAGE_GATE_BPS)
        .count() as f64
        / txs.len() as f64;
    Ok((median, above_fabric, above_storage))
}

fn parse_rfc3339_ns(stamp: &str) -> Result<u128> {
    let bytes = stamp.as_bytes();
    ensure!(
        bytes.len() >= 20 && bytes[bytes.len() - 1] == b'Z',
        "unsupported timestamp {stamp}"
    );
    let digits = |from: usize, to: usize| -> Result<u64> {
        stamp
            .get(from..to)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("unsupported timestamp {stamp}"))
    };
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let minute = digits(14, 16)?;
    let second = digits(17, 19)?;
    let fraction = &stamp[19..stamp.len() - 1];
    let nanos: u64 = if let Some(fraction) = fraction.strip_prefix('.') {
        ensure!(
            !fraction.is_empty() && fraction.len() <= 9,
            "unsupported timestamp {stamp}"
        );
        format!("{fraction:0<9}")
            .parse()
            .map_err(|_| anyhow!("unsupported timestamp {stamp}"))?
    } else {
        ensure!(fraction.is_empty(), "unsupported timestamp {stamp}");
        0
    };
    // Days since epoch via civil-from-date (Howard Hinnant), mirrored in the
    // Python reproducer.
    let (y, m, d) = (year as i64, month as i64, day as i64);
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let seconds =
        days as u128 * 86_400 + (hour * 3_600 + minute * 60 + second) as u128;
    Ok(seconds * 1_000_000_000 + u128::from(nanos))
}

fn canonical_json(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).unwrap_or_default();
    out.push('\n');
    out
}

fn render_tex(analysis: &Value) -> Result<String> {
    let num = |pointer: &str| -> Result<f64> {
        analysis
            .pointer(pointer)
            .and_then(Value::as_f64)
            .ok_or_else(|| anyhow!("missing numeric binding {pointer}"))
    };
    let med_seconds = |tier: &str, code: &str| -> Result<f64> {
        Ok(num(&format!("/grids/{tier}/{code}/median_elapsed_ns_x2"))?
            / 2e9)
    };
    let med_traffic = |tier: &str, code: &str| -> Result<f64> {
        Ok(num(&format!("/grids/{tier}/{code}/median_traffic_bytes_x2"))?
            / 2.0)
    };
    let human_traffic = |bytes: f64| -> String {
        if bytes >= 1e9 {
            format!("{:.2}~GB", bytes / 1e9)
        } else if bytes >= 1e6 {
            format!("{:.1}~MB", bytes / 1e6)
        } else {
            format!("{:.1}~kB", bytes / 1e3)
        }
    };
    let seconds1 = |value: f64| format!("{value:.1}");
    let grouped = |value: f64| -> String {
        let mut digits = format!("{}", value.round() as i64);
        let mut grouped = String::new();
        while digits.len() > 3 {
            let tail = digits.split_off(digits.len() - 3);
            grouped = format!("{{,}}{tail}{grouped}");
        }
        format!("{digits}{grouped}")
    };
    let ratio1 = |pointer: &str| -> Result<String> {
        Ok(format!("{:.1}", num(pointer)?))
    };
    let mut tex = String::new();
    let mut bind = |name: &str, value: String| {
        tex.push_str(&format!("\\newcommand{{\\{name}}}{{{value}}}\n"));
    };

    bind("rElevenIdleRatio", ratio1("/q1_idle_fabric/idle_elapsed_ratio_a_over_c")?);
    bind(
        "rElevenIdleDemandWords",
        grouped(num("/q1_idle_fabric/idle_demand_ratio_a_over_c")?),
    );
    bind("rElevenPullFabricSeconds", seconds1(med_seconds("fabric", "A")?));
    bind("rElevenOffloadFabricSeconds", seconds1(med_seconds("fabric", "C")?));
    bind("rElevenPullFabricTraffic", human_traffic(med_traffic("fabric", "A")?));
    bind(
        "rElevenOffloadFabricTraffic",
        human_traffic(med_traffic("fabric", "C")?),
    );
    bind("rElevenLoadedRatio", ratio1("/q2_loaded/loaded_elapsed_ratio_a_over_c")?);
    bind("rElevenPullLoadedSeconds", seconds1(med_seconds("loaded", "A")?));
    bind("rElevenOffloadLoadedSeconds", seconds1(med_seconds("loaded", "C")?));
    let pain_bps = num("/q2_loaded/pain_median_tx_bps")?;
    bind("rElevenLoadedPainGbits", format!("{:.1}", pain_bps * 8.0 / 1e9));
    bind(
        "rElevenLoadedPainPercent",
        format!("{:.0}", pain_bps / CEILING_BPS * 100.0),
    );
    bind("rElevenFloorOneG", ratio1("/q3_wide_area/floor_1g/ratio_a_over_c")?);
    bind(
        "rElevenFloorTwoFifty",
        ratio1("/q3_wide_area/floor_250m/ratio_a_over_c")?,
    );
    bind(
        "rElevenFloorHundred",
        ratio1("/q3_wide_area/floor_100m/ratio_a_over_c")?,
    );
    bind(
        "rElevenInvariancePercent",
        format!(
            "{:.1}",
            (num("/q3_wide_area/c_rate_invariance_max_over_min")? - 1.0)
                * 100.0
        ),
    );
    bind("rElevenCollapse", ratio1("/q3_wide_area/a_collapse_100m_over_fabric")?);
    bind(
        "rElevenLocalFabricSeconds",
        seconds1(num("/q4_crossover/fabric/median_local_query_seconds")?),
    );
    for (tier, safe) in [
        ("fabric", "Fabric"),
        ("1g", "OneG"),
        ("250m", "TwoFifty"),
        ("100m", "Hundred"),
    ] {
        let pointer = format!("/q4_crossover/{tier}/n_star");
        let value = match analysis.pointer(&pointer) {
            Some(Value::String(s)) => s.clone(),
            Some(other) => format!(
                "{:.1}",
                other.as_f64().ok_or_else(|| anyhow!("bad n_star"))?
            ),
            None => return Err(anyhow!("missing binding {pointer}")),
        };
        bind(&format!("rElevenNStar{safe}"), value);
    }

    // Figure coordinates over the five-cell grid.
    let cells = [
        ("fabric", "100G idle"),
        ("loaded", "100G saturated"),
        ("1g", "1G"),
        ("250m", "250M"),
        ("100m", "100M"),
    ];
    let mut pull_coords = String::new();
    let mut offload_coords = String::new();
    let mut sync_coords = String::new();
    for (tier, label) in cells {
        pull_coords.push_str(&format!(
            "({label},{:.2}) ",
            med_seconds(tier, "A")?
        ));
        offload_coords.push_str(&format!(
            "({label},{:.2}) ",
            med_seconds(tier, "C")?
        ));
        if analysis
            .pointer(&format!("/grids/{tier}/D"))
            .is_some()
        {
            sync_coords.push_str(&format!(
                "({label},{:.2}) ",
                med_seconds(tier, "D")?
            ));
        }
    }
    bind("rElevenPullGridCoords", pull_coords.trim_end().to_owned());
    bind("rElevenOffloadGridCoords", offload_coords.trim_end().to_owned());
    bind("rElevenSyncGridCoords", sync_coords.trim_end().to_owned());
    let mut n_star_coords = String::new();
    for (tier, label) in
        [("fabric", "100G"), ("1g", "1G"), ("250m", "250M"), ("100m", "100M")]
    {
        if let Some(value) = analysis
            .pointer(&format!("/q4_crossover/{tier}/n_star"))
            .and_then(Value::as_f64)
        {
            n_star_coords.push_str(&format!("({label},{value:.1}) "));
        }
    }
    bind("rElevenNStarCoords", n_star_coords.trim_end().to_owned());

    // Results-table body.
    let gate_notes = [
        ("fabric", "Crossover baseline"),
        ("loaded", "Two-of-three; pain gates held"),
        ("1g", "Floor 2.5$\\times$"),
        ("250m", "Floor 6$\\times$"),
        ("100m", "Floor 15$\\times$; collapse"),
    ];
    let mut rows = String::new();
    for ((tier, label), (_, note)) in cells.iter().zip(gate_notes.iter()) {
        let sync_cell = if analysis
            .pointer(&format!("/grids/{tier}/D"))
            .is_some()
        {
            format!(
                "{} ({} + {})",
                seconds1(med_seconds(tier, "D")?),
                seconds1(
                    num(&format!("/q4_crossover/{tier}/median_sync_seconds"))?
                ),
                seconds1(num(&format!(
                    "/q4_crossover/{tier}/median_local_query_seconds"
                ))?),
            )
        } else {
            "---".to_owned()
        };
        rows.push_str(&format!(
            "{label} & {} / {} & {} / {} & {sync_cell} & {note} \\\\\n",
            seconds1(med_seconds(tier, "A")?),
            human_traffic(med_traffic(tier, "A")?),
            seconds1(med_seconds(tier, "C")?),
            human_traffic(med_traffic(tier, "C")?),
        ));
    }
    bind("rElevenGridRows", rows.trim_end().to_owned());
    Ok(tex)
}

fn render_csv(analysis: &Value) -> Result<String> {
    let grids = analysis
        .pointer("/grids")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("missing grids"))?;
    let mut csv =
        String::from("tier,path,n,median_elapsed_seconds,median_traffic_bytes_x2\n");
    for (tier, by_path) in grids {
        let by_path = by_path
            .as_object()
            .ok_or_else(|| anyhow!("malformed grid for {tier}"))?;
        for (code, entry) in by_path {
            csv.push_str(&format!(
                "{tier},{code},{},{},{}\n",
                entry.pointer("/n").and_then(Value::as_u64).unwrap_or(0),
                entry
                    .pointer("/median_elapsed_seconds")
                    .map(Value::to_string)
                    .unwrap_or_default(),
                entry
                    .pointer("/median_traffic_bytes_x2")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            ));
        }
    }
    Ok(csv)
}

fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(!path.exists(), "output appeared during analysis");
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("output has no filename"))?;
    let partial = path.with_file_name(format!("{name}.partial"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&partial, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_x2_handles_odd_and_even() {
        assert_eq!(median_x2(&[3, 1, 2]), 4);
        assert_eq!(median_x2(&[4, 1, 3, 2]), 5);
    }

    #[test]
    fn rfc3339_parser_matches_known_epoch() {
        assert_eq!(
            parse_rfc3339_ns("1970-01-01T00:00:00Z").unwrap(),
            0
        );
        assert_eq!(
            parse_rfc3339_ns("2026-07-26T08:07:28.429721136Z").unwrap(),
            1_785_053_248_429_721_136
        );
    }
}
