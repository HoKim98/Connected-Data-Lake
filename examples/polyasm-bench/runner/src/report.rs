//! Reads criterion's records of one run, or of two runs side by side, per
//! scenario and lane.
//!
//! Each row carries criterion's arithmetic mean per work invocation, the
//! bootstrap interval around it and the samples behind it, all copied from the
//! lane that measured it. A ratio between two rows is a ratio of two point
//! means: the two intervals bound each mean on its own.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    consts::{
        BASELINES, BENCHMARK_JSON, ESTIMATES_JSON, ID_SEPARATOR, LANES, NEW,
        OUTPUT, PACKAGE, SAMPLE_JSON, SCENARIOS, UNIT,
    },
    lane::Lane,
    output, scenarios,
};

/// Which rows a report reads.
#[derive(Debug, Args)]
pub(crate) struct Selection {
    /// The scenario lists whose works the report reads
    #[arg(
        long,
        value_name = "PATH",
        value_delimiter = ',',
        default_value = SCENARIOS,
    )]
    scenarios: Vec<PathBuf>,

    /// The lanes the report reads
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = LANES)]
    lane: Vec<Lane>,

    /// The guest package the lanes measured
    #[arg(long, value_name = "PACKAGE", default_value = PACKAGE)]
    package: String,
}

/// Summarize one run's criterion records per scenario and lane
#[derive(Debug, Args)]
pub(crate) struct ReportArgs {
    /// The criterion records of the run
    #[arg(long, value_name = "DIR")]
    criterion: PathBuf,

    /// The facts the run wrote, which carry each lane's exit status
    #[arg(long, value_name = "PATH")]
    facts: Option<PathBuf>,

    #[command(flatten)]
    selection: Selection,

    /// Where the report is written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// Compare two runs' criterion records per scenario and lane
#[derive(Debug, Args)]
pub(crate) struct CompareArgs {
    /// The criterion records of the earlier run
    #[arg(long, value_name = "DIR")]
    before: PathBuf,

    /// The criterion records of the later run
    #[arg(long, value_name = "DIR")]
    after: PathBuf,

    #[command(flatten)]
    selection: Selection,

    /// Where the comparison is written
    #[arg(long, value_name = "PATH", default_value = OUTPUT)]
    output: PathBuf,
}

/// The identity criterion records for one benchmark.
#[derive(Clone, Debug, Deserialize)]
struct Benchmark {
    /// The benchmarker's name for the row.
    full_id: String,
}

/// The estimates criterion records for one benchmark.
#[derive(Copy, Clone, Debug, Deserialize)]
struct Estimates {
    /// The arithmetic mean per invocation.
    mean: Estimate,
}

/// One estimate and its interval.
#[derive(Copy, Clone, Debug, Deserialize)]
struct Estimate {
    /// The bootstrap interval around the estimate.
    confidence_interval: Interval,

    /// The estimate itself.
    point_estimate: f64,
}

/// One bootstrap interval.
#[derive(Copy, Clone, Debug, Deserialize)]
struct Interval {
    /// The confidence the interval is taken at.
    confidence_level: f64,

    /// The interval's lower edge.
    lower_bound: f64,

    /// The interval's upper edge.
    upper_bound: f64,
}

/// The samples criterion records for one benchmark.
#[derive(Clone, Debug, Deserialize)]
struct Sample {
    /// The invocations each sample timed.
    iters: Vec<f64>,
}

/// One scenario measured on one lane.
#[derive(Clone, Debug, Serialize)]
struct Measured {
    /// The arithmetic mean per invocation.
    mean: f64,

    /// The interval's lower edge.
    ci_lower: f64,

    /// The interval's upper edge.
    ci_upper: f64,

    /// The confidence the interval is taken at.
    confidence: f64,

    /// The samples behind the estimate.
    samples: usize,

    /// The benchmarker's name for the row.
    id: String,

    /// The criterion directory the row is read from.
    source: PathBuf,
}

/// One row of a report.
#[derive(Clone, Debug, Serialize)]
struct Row<'a> {
    /// The scenario.
    scenario: &'a str,

    /// The lane.
    lane: Lane,

    /// The exit status of the lane's benchmarker, where the facts carry it.
    lane_exit: Option<i32>,

    /// The measurement, where the lane recorded one.
    measured: Option<Measured>,
}

/// One PolyASM row over one other lane's row of the same scenario.
#[derive(Clone, Debug, Serialize)]
struct Ratio<'a> {
    /// The scenario.
    scenario: &'a str,

    /// The PolyASM lane.
    lane: Lane,

    /// The lane it is divided by.
    over: Lane,

    /// The PolyASM mean over the other mean.
    ratio: f64,
}

/// One report of one run.
#[derive(Clone, Debug, Serialize)]
struct Report<'a> {
    /// The unit of every mean and interval.
    unit: &'static str,

    /// Every scenario on every lane.
    rows: Vec<Row<'a>>,

    /// Every PolyASM row over every other lane's row of its scenario.
    ratios: Vec<Ratio<'a>>,

    /// The rows the selection names.
    expected_rows: usize,

    /// The rows criterion recorded.
    measured_rows: usize,

    /// The ratios above one: PolyASM rows slower than the other lane.
    slower_ratios: usize,
}

/// One scenario on one lane, in two runs.
#[derive(Clone, Debug, Serialize)]
struct Comparison<'a> {
    /// The scenario.
    scenario: &'a str,

    /// The lane.
    lane: Lane,

    /// The earlier run's measurement.
    before: Option<Measured>,

    /// The later run's measurement.
    after: Option<Measured>,

    /// The later mean over the earlier mean.
    ratio: Option<f64>,

    /// The change of the mean, in percent.
    change_percent: Option<f64>,
}

/// Every comparison of two runs.
#[derive(Clone, Debug, Serialize)]
struct Comparisons<'a> {
    /// The unit of every mean and interval.
    unit: &'static str,

    /// Every scenario on every lane.
    comparisons: Vec<Comparison<'a>>,
}

/// Reads one JSON file.
fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let text = fs::read_to_string(path)?;
    ::serde_json::from_str(&text).map_err(io::Error::other)
}

/// Reads every criterion row under `root` that one of `lanes` recorded,
/// keyed by scenario and lane.
fn read_rows(
    root: &Path,
    stem: &str,
    lanes: &[Lane],
) -> io::Result<BTreeMap<(String, Lane), Measured>> {
    let mut rows = BTreeMap::new();
    for entry in fs::read_dir(root)? {
        let directory = entry?.path().join(NEW);
        let Ok(benchmark) =
            read_json::<Benchmark>(&directory.join(BENCHMARK_JSON))
        else {
            continue;
        };
        let id = benchmark.full_id;
        let Some(lane) = Lane::of(&id, stem, lanes) else {
            continue;
        };
        let Some(name) = id.split(ID_SEPARATOR).nth(2) else {
            continue;
        };
        let Estimates { mean } = read_json(&directory.join(ESTIMATES_JSON))?;
        let Sample { iters } = read_json(&directory.join(SAMPLE_JSON))?;
        let key = (name.to_owned(), lane);
        rows.insert(
            key,
            Measured {
                mean: mean.point_estimate,
                ci_lower: mean.confidence_interval.lower_bound,
                ci_upper: mean.confidence_interval.upper_bound,
                confidence: mean.confidence_interval.confidence_level,
                samples: iters.len(),
                id,
                source: directory,
            },
        );
    }
    Ok(rows)
}

/// Reads each lane's exit status from a run's facts; the last line of a lane
/// wins.
fn read_exits(path: Option<&Path>) -> io::Result<BTreeMap<String, i32>> {
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    let text = fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('\t')?;
            let lane = key.strip_prefix("bench_")?.strip_suffix("_exit")?;
            Some((lane.to_owned(), value.trim().parse().ok()?))
        })
        .collect())
}

/// Writes one JSON value and a closing newline.
fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let mut sink = output::open(path)?;
    ::serde_json::to_writer_pretty(&mut sink, value)
        .map_err(io::Error::other)?;
    writeln!(sink)?;
    sink.flush()
}

/// Summarizes one run.
pub(crate) fn report(args: &ReportArgs) -> io::Result<()> {
    let Selection {
        ref scenarios,
        lane: ref lanes,
        ref package,
    } = args.selection;
    let scenarios = scenarios::read(scenarios)?;
    let stem = package.replace('-', "_");
    let mut measured = read_rows(&args.criterion, &stem, lanes)?;
    let exits = read_exits(args.facts.as_deref())?;

    let mut rows = Vec::new();
    let mut ratios = Vec::new();
    for scenario in &scenarios {
        for &lane in lanes {
            for &over in baselines(lane) {
                let key = |lane| (scenario.clone(), lane);
                let (Some(top), Some(bottom)) =
                    (measured.get(&key(lane)), measured.get(&key(over)))
                else {
                    continue;
                };
                ratios.push(Ratio {
                    scenario,
                    lane,
                    over,
                    ratio: top.mean / bottom.mean,
                });
            }
        }
        for &lane in lanes {
            rows.push(Row {
                scenario,
                lane,
                lane_exit: exits.get(lane.name()).copied(),
                measured: measured.remove(&(scenario.clone(), lane)),
            });
        }
    }
    let report = Report {
        unit: UNIT,
        expected_rows: rows.len(),
        measured_rows: rows.iter().filter(|row| row.measured.is_some()).count(),
        slower_ratios: ratios.iter().filter(|ratio| ratio.ratio > 1.0).count(),
        rows,
        ratios,
    };
    write_json(&args.output, &report)
}

/// Answers the lanes a lane's rows are divided by: the native and Wasmtime
/// lanes for a PolyASM lane, and an empty list for the others.
fn baselines(lane: Lane) -> &'static [Lane] {
    match lane.mode() {
        Some(_) => &BASELINES,
        None => &[],
    }
}

/// Compares two runs.
pub(crate) fn compare(args: &CompareArgs) -> io::Result<()> {
    let Selection {
        ref scenarios,
        lane: ref lanes,
        ref package,
    } = args.selection;
    let scenarios = scenarios::read(scenarios)?;
    let stem = package.replace('-', "_");
    let mut before = read_rows(&args.before, &stem, lanes)?;
    let mut after = read_rows(&args.after, &stem, lanes)?;

    let mut comparisons = Vec::new();
    for scenario in &scenarios {
        for &lane in lanes {
            let key = (scenario.clone(), lane);
            let before = before.remove(&key);
            let after = after.remove(&key);
            let ratio = match (&before, &after) {
                (Some(before), Some(after)) if before.mean > 0.0 => {
                    Some(after.mean / before.mean)
                }
                _ => None,
            };
            comparisons.push(Comparison {
                scenario,
                lane,
                before,
                after,
                ratio,
                change_percent: ratio.map(|ratio| (ratio - 1.0) * 100.0),
            });
        }
    }
    write_json(
        &args.output,
        &Comparisons {
            unit: UNIT,
            comparisons,
        },
    )
}
