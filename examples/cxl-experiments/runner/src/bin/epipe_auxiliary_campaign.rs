//! Auxiliary campaign of the WebAssembly-originated ePipe, in four phases:
//!
//! - `profile`: the peak resident memory and the CPU time of every ePipe peer
//!   across stream sizes, through GNU time, with the least-squares memory slope
//!   per fold, arm and peer;
//! - `futex`: the futex calls of every ePipe consumer, through `strace -c`;
//! - `size`: the guest ratio of every arm across stream sizes;
//! - `geometry`: the guest ratio of every arm across chunk sizes and credits.
//!
//! Each phase writes its CSV files into the result directory, and every peer
//! writes its output to `arms.log` there.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::{Args, Parser, ValueEnum};
use wasm_direct_core::primitive::Primitive;
use wasm_direct_example_cxl_experiments::{
    Arm, Fold,
    campaign::{
        Geometry, Launcher, Row, Tools, bytes, decimal, generate_input,
        run_slots, schedule, slope, write_summary,
    },
    consts::{
        ARMS, FOLDS, TRIAL_HEADER,
        auxiliary::{
            EPIPE_ARMS, EPIPE_ROLES, FUTEX_HEADER, PROFILE_HEADER,
            SLOPE_HEADER, TRACED_ROLE,
        },
    },
    execute,
};

/// One phase of the auxiliary campaign.
#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum Phase {
    /// Peak resident memory and CPU time of the ePipe peers.
    Profile,
    /// Futex calls of the ePipe consumers.
    Futex,
    /// Guest ratio across stream sizes.
    Size,
    /// Guest ratio across chunk sizes and credits.
    Geometry,
}

/// Command line of the auxiliary campaign.
#[derive(Parser)]
#[command(
    name = "exp-epipe-auxiliary",
    about = "Profile, trace and sweep the guest ePipe arm"
)]
struct Arguments {
    /// The settings of every phase.
    #[command(flatten)]
    settings: Settings,

    /// The log level and export of every event the campaign records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// The settings of every phase.
#[derive(Args)]
struct Settings {
    /// Phases to run, comma separated.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "profile,futex,size,geometry"
    )]
    phases: Vec<Phase>,
    /// Cargo executable that builds the tools.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path names a repository child.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Result directory; `experiments/epipe-auxiliary` under the target
    /// directory by default.
    #[arg(long)]
    output: Option<PathBuf>,
    /// The geometry and the grant of every arm; the geometry phase replaces
    /// the chunk size and the credits per cell.
    #[command(flatten)]
    geometry: Geometry,
    /// Seed of the schedules and the input streams.
    #[arg(long, default_value_t = 2525)]
    seed: u64,
    /// Measured rotations per block and fold of the size and geometry
    /// phases.
    #[arg(long, default_value_t = 5)]
    rotations: usize,
    /// Warmup rotations per block and fold of the size and geometry phases.
    #[arg(long, default_value_t = 1)]
    warmups: usize,
    /// Bound of one arm run, in milliseconds.
    #[arg(long, default_value_t = 300_000)]
    arm_timeout_ms: u64,
    /// Stream sizes of the profile phase, comma separated.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "1M,64M,1G",
        value_parser = bytes
    )]
    profile_streams: Vec<u64>,
    /// Blocks of the profile phase.
    #[arg(long, default_value_t = 2)]
    profile_blocks: usize,
    /// Stream bytes of the futex phase.
    #[arg(long, default_value = "256M", value_parser = bytes)]
    futex_stream_bytes: u64,
    /// Blocks of the futex phase.
    #[arg(long, default_value_t = 2)]
    futex_blocks: usize,
    /// Stream sizes of the size phase, comma separated.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "1M,16M,64M,256M,1G",
        value_parser = bytes
    )]
    size_streams: Vec<u64>,
    /// Blocks of the size phase.
    #[arg(long, default_value_t = 12)]
    size_blocks: usize,
    /// Stream bytes of the geometry phase.
    #[arg(long, default_value = "256M", value_parser = bytes)]
    geometry_stream_bytes: u64,
    /// Chunk sizes of the geometry phase, comma separated.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "16K,64K,256K",
        value_parser = bytes
    )]
    geometry_chunks: Vec<u64>,
    /// Credits of the geometry phase, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "4,16,64")]
    geometry_credits: Vec<u64>,
    /// Blocks of the geometry phase.
    #[arg(long, default_value_t = 2)]
    geometry_blocks: usize,
    /// GNU time executable of the profile phase, resolved on PATH by default.
    #[arg(long, default_value = "time")]
    time_tool: PathBuf,
    /// strace executable of the futex phase, resolved on PATH by default.
    #[arg(long, default_value = "strace")]
    strace_tool: PathBuf,
}

/// The (stream MiB, peak resident KiB) points per fold, arm and peer.
type MemoryPoints = BTreeMap<(Fold, Arm, &'static str), Vec<(f64, f64)>>;

/// The state every phase shares.
struct Campaign {
    settings: Settings,
    tools: Tools,
    output: PathBuf,
    work: PathBuf,
    log: File,
}

impl Campaign {
    /// Answers a launcher over `input` with `geometry`.
    fn launcher<'a>(
        &'a self,
        geometry: &'a Geometry,
        input: &'a Path,
    ) -> Launcher<'a> {
        Launcher {
            tools: &self.tools,
            geometry,
            input,
            work: &self.work,
            deadline: Duration::from_millis(self.settings.arm_timeout_ms),
            log: &self.log,
        }
    }

    /// Writes a fresh seeded input stream of `bytes` bytes and answers its
    /// path.
    fn input(&self, bytes: u64) -> io::Result<PathBuf> {
        let path = self.work.join(format!("input-{bytes}"));
        generate_input(&path, bytes, self.settings.seed ^ bytes)?;
        Ok(path)
    }

    /// Opens the CSV file `name` of the result directory with `header`.
    fn csv(&self, name: &str, header: &str) -> io::Result<BufWriter<File>> {
        let mut output = BufWriter::new(File::create(self.output.join(name))?);
        writeln!(output, "{header}")?;
        Ok(output)
    }

    /// Runs the peak memory profile across stream sizes.
    fn profile(&self) -> io::Result<()> {
        let settings = &self.settings;
        let mut rows = self.csv("profile.csv", PROFILE_HEADER)?;
        let mut points = MemoryPoints::new();
        let time_file = |role: &str| self.work.join(format!("time-{role}"));
        let wrap = |role: &str| -> Vec<OsString> {
            vec![
                settings.time_tool.clone().into(),
                "-f".into(),
                "%M %U %S".into(),
                "-o".into(),
                time_file(role).into(),
            ]
        };
        for &stream_bytes in &settings.profile_streams {
            let input = self.input(stream_bytes)?;
            let launcher = self.launcher(&settings.geometry, &input);
            let slots = schedule(
                settings.seed ^ stream_bytes,
                settings.profile_blocks,
                &FOLDS,
                &EPIPE_ARMS,
                0,
                1,
            );
            for slot in slots {
                let outcome =
                    launcher.run(slot.arm, slot.fold, slot.run_tag, &wrap)?;
                for role in EPIPE_ROLES {
                    let [rss, user, system] = read_time(&time_file(role))?;
                    writeln!(
                        rows,
                        "{stream_bytes},{},{},{},{role},{},{},{},{},{}",
                        slot.block,
                        slot.fold,
                        slot.arm,
                        outcome.status,
                        outcome.elapsed_ns,
                        rss.map_or_else(String::new, |rss| format!("{rss:.0}")),
                        decimal(user),
                        decimal(system),
                    )?;
                    if let Some(rss) = rss {
                        points
                            .entry((slot.fold, slot.arm, role))
                            .or_default()
                            .push((megabytes(stream_bytes), rss));
                    }
                }
            }
            fs::remove_file(&input)?;
        }
        rows.flush()?;
        let mut slopes = self.csv("profile-slope.csv", SLOPE_HEADER)?;
        for ((fold, arm, role), points) in points {
            writeln!(
                slopes,
                "{fold},{arm},{role},{},{}",
                points.len(),
                decimal(slope(&points)),
            )?;
        }
        slopes.flush()
    }

    /// Runs the futex trace of every ePipe consumer.
    fn futex(&self) -> io::Result<()> {
        let settings = &self.settings;
        let mut rows = self.csv("futex.csv", FUTEX_HEADER)?;
        let trace = self.work.join("futex-trace");
        let wrap = |role: &str| -> Vec<OsString> {
            if role == TRACED_ROLE {
                vec![
                    settings.strace_tool.clone().into(),
                    "-f".into(),
                    "-c".into(),
                    "-e".into(),
                    "trace=futex".into(),
                    "-o".into(),
                    trace.clone().into(),
                ]
            } else {
                Vec::new()
            }
        };
        let input = self.input(settings.futex_stream_bytes)?;
        let launcher = self.launcher(&settings.geometry, &input);
        let slots = schedule(
            settings.seed,
            settings.futex_blocks,
            &FOLDS,
            &EPIPE_ARMS,
            0,
            1,
        );
        for slot in slots {
            let outcome =
                launcher.run(slot.arm, slot.fold, slot.run_tag, &wrap)?;
            let (calls, errors) = read_futex(&trace)?;
            writeln!(
                rows,
                "{},{},{},{},{},{calls},{errors}",
                slot.block,
                slot.fold,
                slot.arm,
                outcome.status,
                outcome.elapsed_ns,
            )?;
        }
        fs::remove_file(&input)?;
        rows.flush()
    }

    /// Runs the full arm schedule across stream sizes.
    fn size(&self) -> io::Result<()> {
        let settings = &self.settings;
        let mut trials = self.csv("size-trials.csv", TRIAL_HEADER)?;
        let mut rows: Vec<Row> = Vec::new();
        for &stream_bytes in &settings.size_streams {
            let input = self.input(stream_bytes)?;
            let launcher = self.launcher(&settings.geometry, &input);
            let slots = schedule(
                settings.seed ^ stream_bytes,
                settings.size_blocks,
                &FOLDS,
                &ARMS,
                settings.warmups,
                settings.rotations,
            );
            rows.extend(run_slots(
                &launcher,
                &stream_bytes.to_string(),
                stream_bytes,
                &slots,
                &mut trials,
            )?);
            fs::remove_file(&input)?;
        }
        write_summary(&self.output.join("size-summary.csv"), &rows)
    }

    /// Runs the full arm schedule across chunk sizes and credits; each cell
    /// takes a region of twice its in-flight bytes at least.
    fn geometry(&self) -> io::Result<()> {
        let settings = &self.settings;
        let mut trials = self.csv("geometry-trials.csv", TRIAL_HEADER)?;
        let mut rows: Vec<Row> = Vec::new();
        let stream_bytes = settings.geometry_stream_bytes;
        let input = self.input(stream_bytes)?;
        for &chunk_bytes in &settings.geometry_chunks {
            for &credits in &settings.geometry_credits {
                let in_flight = chunk_bytes.saturating_mul(credits);
                let geometry = Geometry {
                    region_bytes: settings
                        .geometry
                        .region_bytes
                        .max(in_flight.saturating_mul(2).next_power_of_two()),
                    chunk_bytes,
                    credits,
                    ..settings.geometry.clone()
                };
                let launcher = self.launcher(&geometry, &input);
                let slots = schedule(
                    settings.seed ^ in_flight,
                    settings.geometry_blocks,
                    &FOLDS,
                    &ARMS,
                    settings.warmups,
                    settings.rotations,
                );
                rows.extend(run_slots(
                    &launcher,
                    &format!("{chunk_bytes}x{credits}"),
                    stream_bytes,
                    &slots,
                    &mut trials,
                )?);
            }
        }
        fs::remove_file(&input)?;
        write_summary(&self.output.join("geometry-summary.csv"), &rows)
    }
}

/// Answers `bytes` in mebibytes.
fn megabytes(bytes: u64) -> f64 {
    (bytes >> 10).to_f64_rounded() / 1024.0
}

/// Answers the peak resident KiB, the user seconds and the system seconds
/// the GNU time file `path` holds on its last line; a missing file answers
/// empty fields.
fn read_time(path: &Path) -> io::Result<[Option<f64>; 3]> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok([None; 3]);
        }
        Err(error) => return Err(error),
    };
    fs::remove_file(path)?;
    let mut fields = text
        .lines()
        .last()
        .unwrap_or_default()
        .split_whitespace()
        .map(|field| field.parse().ok());
    Ok([(); 3].map(|()| fields.next().flatten()))
}

/// Answers the futex calls and errors of the `strace -c` summary `path`
/// holds; a missing summary answers zero calls.
fn read_futex(path: &Path) -> io::Result<(u64, u64)> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((0, 0));
        }
        Err(error) => return Err(error),
    };
    fs::remove_file(path)?;
    let counts = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.last() == Some(&"futex"))
        .map_or((0, 0), |fields| {
            let number = |index: usize| {
                fields.get(index).and_then(|field| field.parse().ok())
            };
            let calls = number(3).unwrap_or_default();
            let errors = if fields.len() == 6 {
                number(4).unwrap_or_default()
            } else {
                0
            };
            (calls, errors)
        });
    Ok(counts)
}

fn main() -> ExitCode {
    let Arguments {
        settings,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    execute(|| {
        let target = wasm_direct_example_base::target(&settings.target_dir);
        let output = settings.output.clone().unwrap_or_else(|| {
            target.join("experiments").join("epipe-auxiliary")
        });
        let work = output.join("work");
        fs::create_dir_all(&work)?;
        let tools = Tools::build(&settings.cargo, &target, &work)?;
        let log = File::create(output.join("arms.log"))?;
        let phases = settings.phases.clone();
        let campaign = Campaign {
            settings,
            tools,
            output,
            work,
            log,
        };
        for phase in phases {
            match phase {
                Phase::Profile => campaign.profile()?,
                Phase::Futex => campaign.futex()?,
                Phase::Size => campaign.size()?,
                Phase::Geometry => campaign.geometry()?,
            }
        }
        ::wasm_direct_core::tracing::info!(
            "auxiliary campaign results: {}",
            campaign.output.display()
        );
        fs::remove_dir_all(&campaign.work)
    })
}
