//! Capability campaign of the WebAssembly ePipe path: the guest arm over a
//! granted region, then guest graphs that name an unknown capability, an
//! extent past the grant, an unregistered element, a malformed command, a
//! wait past the grant, budgets past the policy and a truncated backing.
//!
//! Each case writes one row to `cases.csv` in the result directory: how it
//! ends, its elapsed time and the record line the runner logs for a graph it
//! turns away; `<case>.log` there holds the whole output of the case.

use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::PathBuf,
    process::{Command, ExitCode},
    time::Duration,
};

use clap::{Args, Parser};
use wasm_direct_example_cxl_experiments::{
    Arm, Fold,
    campaign::{
        Geometry, Launcher, Tools, bare, bytes, generate_input, quoted,
    },
    consts::capability::{CASE_HEADER, RECORD_MARKER},
    execute,
};

/// Command line of the capability campaign.
#[derive(Parser)]
#[command(
    name = "epipe-capability-campaign",
    about = "Run the guest ePipe graph inside and outside its grant"
)]
struct Arguments {
    /// The settings of every case.
    #[command(flatten)]
    settings: Settings,

    /// The log level and export of every event the campaign records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// The settings of every case.
#[derive(Args)]
struct Settings {
    /// Cargo executable that builds the tools.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path names a repository child.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Result directory; `experiments/epipe-capability` under the target
    /// directory by default.
    #[arg(long)]
    output: Option<PathBuf>,
    /// The geometry and the grant of every case.
    #[command(flatten)]
    geometry: Geometry,
    /// Bytes of the input stream of the granted case.
    #[arg(long, default_value = "64M", value_parser = bytes)]
    stream_bytes: u64,
    /// Payload fold of every region graph.
    #[arg(long, value_enum, default_value = "crc32c")]
    fold: Fold,
    /// Capability the unknown-capability case names.
    #[arg(long, default_value_t = 24)]
    unknown_capability: u64,
    /// Wait the wait-budget case requests, in milliseconds.
    #[arg(long, default_value_t = 600_000)]
    excess_wait_ms: u64,
    /// Seed of the input stream.
    #[arg(long, default_value_t = 2401)]
    seed: u64,
    /// Bound of one case, in milliseconds.
    #[arg(long, default_value_t = 300_000)]
    arm_timeout_ms: u64,
}

/// One guest graph the runner evaluates over a granted region.
struct Case {
    /// The case name.
    name: &'static str,
    /// The guest ePipe command.
    command: String,
    /// Further runner options, such as admission budgets.
    options: &'static [&'static str],
    /// Whether the backing file holds half the granted extent.
    truncated: bool,
}

impl Settings {
    /// Answers the `regionsrc ! noop` graph over `capability` with an
    /// `offset`, a `size` and a wait of `timeout_ms`.
    fn region(
        &self,
        capability: u64,
        offset: u64,
        size: u64,
        timeout_ms: u64,
    ) -> String {
        let Geometry {
            chunk_bytes,
            credits,
            ..
        } = self.geometry;
        format!(
            "regionsrc capability={capability} offset={offset} size={size} chunk-size={chunk_bytes} ring-capacity={credits} pool-min-chunks={credits} timeout-ms={timeout_ms} fold={} ! noop",
            self.fold,
        )
    }

    /// Answers every case outside the grant or the policy.
    fn cases(&self) -> Vec<Case> {
        let Geometry {
            region_bytes,
            peer_timeout_ms,
            capability,
            ..
        } = self.geometry;
        let case = |name: &'static str,
                    command: String,
                    options: &'static [&'static str],
                    truncated: bool| Case {
            name,
            command,
            options,
            truncated,
        };
        vec![
            case(
                "unknown_capability",
                self.region(
                    self.unknown_capability,
                    0,
                    region_bytes,
                    peer_timeout_ms,
                ),
                &[],
                false,
            ),
            case(
                "extent_exceeded",
                self.region(
                    capability,
                    0,
                    region_bytes.saturating_add(1),
                    peer_timeout_ms,
                ),
                &[],
                false,
            ),
            case(
                "raw_filesrc",
                "filesrc path=ambient-host-path ! noop".into(),
                &[],
                false,
            ),
            case(
                "unregistered_element",
                "unregistered-element ! noop".into(),
                &[],
                false,
            ),
            case(
                "malformed_command",
                format!("regionsrc capability={capability} offset='open"),
                &[],
                false,
            ),
            case("reference_syntax", "noop.".into(), &[], false),
            case(
                "zero_size",
                self.region(capability, 0, 0, peer_timeout_ms),
                &[],
                false,
            ),
            case(
                "relative_offset_overflow",
                self.region(capability, u64::MAX, 1, peer_timeout_ms),
                &[],
                false,
            ),
            case(
                "wait_budget_exceeded",
                self.region(capability, 0, region_bytes, self.excess_wait_ms),
                &[],
                false,
            ),
            case(
                "command_byte_budget",
                "noop".into(),
                &["--max-command-bytes", "3"],
                false,
            ),
            case(
                "parsed_node_budget",
                "noop ! noop".into(),
                &["--max-parsed-nodes", "1"],
                false,
            ),
            case(
                "queue_entry_budget",
                "noop ! noop".into(),
                &["--max-queue-entries", "1"],
                false,
            ),
            case(
                "truncated_backing",
                self.region(capability, 0, region_bytes, peer_timeout_ms),
                &[],
                true,
            ),
        ]
    }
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
            target.join("experiments").join("epipe-capability")
        });
        let work = output.join("work");
        fs::create_dir_all(&work)?;
        let tools = Tools::build(&settings.cargo, &target, &work)?;
        let input = work.join("input");
        generate_input(&input, settings.stream_bytes, settings.seed)?;
        let geometry = &settings.geometry;
        let deadline = Duration::from_millis(settings.arm_timeout_ms);
        let mut cases = BufWriter::new(File::create(output.join("cases.csv"))?);
        writeln!(cases, "{CASE_HEADER}")?;

        let path = output.join("granted.log");
        let log = File::create(&path)?;
        let launcher = Launcher {
            tools: &tools,
            geometry,
            input: &input,
            work: &work,
            deadline,
            log: &log,
        };
        let outcome = launcher.run(
            Arm::Guest,
            settings.fold,
            settings.seed | 1,
            &bare,
        )?;
        writeln!(
            cases,
            "granted,{},{},{}",
            outcome.status,
            outcome.elapsed_ns,
            quoted(""),
        )?;

        for case in settings.cases() {
            let path = output.join(format!("{}.log", case.name));
            let log = File::create(&path)?;
            let region = work.join(case.name);
            let backing = if case.truncated {
                geometry.region_bytes / 2
            } else {
                geometry.region_bytes
            };
            File::create_new(&region)?.set_len(backing)?;
            let mut base = Command::new(&tools.runner);
            base.arg("guest-pipe")
                .arg("--path")
                .arg(&region)
                .arg("--size")
                .arg(geometry.region_bytes.to_string())
                .arg("--cmd")
                .arg(&case.command)
                .arg("--max-wait-ms")
                .arg(geometry.peer_timeout_ms.to_string())
                .arg("--guest")
                .arg(&tools.wasm)
                .arg("--guest-aot")
                .arg(&tools.aot)
                .arg("--capability")
                .arg(geometry.capability.to_string())
                .args(case.options);
            let launcher = Launcher {
                log: &log,
                ..launcher
            };
            let outcome =
                launcher.launch(vec![launcher.peer("guest", &base, &bare)?])?;
            fs::remove_file(&region)?;
            let text = fs::read_to_string(&path)?;
            let record = text
                .lines()
                .find_map(|line| {
                    line.find(RECORD_MARKER).map(|start| &line[start..])
                })
                .unwrap_or_default();
            writeln!(
                cases,
                "{},{},{},{}",
                case.name,
                outcome.status,
                outcome.elapsed_ns,
                quoted(record),
            )?;
            ::wasm_direct_core::tracing::info!(
                "{}: {} {record}",
                case.name,
                outcome.status,
            );
        }
        cases.flush()?;
        ::wasm_direct_core::tracing::info!(
            "capability campaign results: {}",
            output.display()
        );
        fs::remove_dir_all(&work)
    })
}
