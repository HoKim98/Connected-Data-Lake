//! `polylogy-claim`: one claim on the global namespace from the command line.
//!
//! ```sh
//! polylogy-claim [--config FILE] [--class-file FILE]... --class NAME
//!     [--count N | --count A..=B] [--numa-local] [--peer-direct]
//!     [--on SELECTOR] [--label KEY=VALUE]... [--vfio] [--hold-ms N] [--release]
//!     [--output FILE] [--failure FILE]
//! polylogy-claim --return RETURN [--output FILE] [--failure FILE]
//! ```
//!
//! It opens the namespace, reports what every peer gateway serves, claims the
//! demand, reports the ring-ordered devices, holds them, and returns them by
//! dropping the claim (or by awaiting `release` with `--release`), then
//! reports whether the lease stays on file and the timings in milliseconds.
//! The report appends to `--output` (standard output by default).
//!
//! `--return` releases one lease: `RETURN` is the JSON
//! [`polylogy::namespace::Return`] a claim dropped inside a module the
//! runtime loads hands over (the lease and its owner: this machine's ledger,
//! a peer gateway, or a holder Pod and its ledger record). It reports the
//! release and exits 0, or appends the failure to `--failure` (standard
//! error by default) and exits 1.

use std::{
    fmt::Display,
    fs::{File, OpenOptions},
    io::{self, Write},
    ops::RangeInclusive,
    process::ExitCode,
    time::Instant,
};

use clap::Parser;
use polylogy::{
    AcceleratorClass, Demand, LeaseMode, Namespace, namespace::Return,
    node::Node,
};

/// One claim on the global namespace, or one release with `--return`
#[derive(Debug, Parser)]
#[command(args_override_self = true)]
struct Arguments {
    /// The node configuration file
    #[arg(
        long,
        value_name = "FILE",
        default_value = polylogy::settings::CONFIG_PATH
    )]
    config: String,

    /// An accelerator class file (JSON) the node takes beside its own
    #[arg(long = "class-file", value_name = "FILE")]
    class_files: Vec<String>,

    /// The accelerator class name
    #[arg(long, value_name = "NAME", required_unless_present = "order")]
    class: Option<String>,

    /// The card count: `N` or `A..=B`
    #[arg(long, value_name = "N", value_parser = count)]
    count: Option<RangeInclusive<u32>>,

    /// Every device on one NUMA node
    #[arg(long)]
    numa_local: bool,

    /// Every ring hop turns inside a PCIe switch
    #[arg(long)]
    peer_direct: bool,

    /// The lease hands the devices over through VFIO
    #[arg(long)]
    vfio: bool,

    /// Only devices below the vertex this selector names
    #[arg(long, value_name = "SELECTOR")]
    on: Option<String>,

    /// One label every device or its machine carries
    #[arg(long = "label", value_name = "KEY=VALUE", value_parser = label)]
    labels: Vec<(String, String)>,

    /// Milliseconds the claim holds the devices
    #[arg(long, value_name = "N", default_value_t = 0)]
    hold_ms: u64,

    /// Returns the devices by awaiting `release` in place of a drop
    #[arg(long)]
    release: bool,

    /// The one release this run performs: the JSON `Return` of a dropped
    /// claim
    #[arg(long = "return", value_name = "RETURN")]
    order: Option<String>,

    /// The file the report appends to
    #[arg(long, value_name = "FILE", default_value = "/dev/stdout")]
    output: String,

    /// The file a failure appends to
    #[arg(long, value_name = "FILE", default_value = "/dev/stderr")]
    failure: String,
}

/// One run: a claim, or the release `--return` names.
struct Args {
    config: String,
    classes: Vec<AcceleratorClass>,
    demand: Demand,
    hold_ms: u64,
    release: bool,
    /// `--return`: the one release this run performs.
    order: Option<Return>,
    /// `--output`: the file the report appends to.
    output: File,
}

impl Arguments {
    /// Reads the class files and the release, opens the report file, and
    /// builds the demand.
    fn build(self) -> Result<Args, String> {
        let classes = self
            .class_files
            .iter()
            .map(|path| {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("{path}: {error}"))?;
                serde_json::from_str(&text)
                    .map_err(|error| format!("{path}: {error}"))
            })
            .collect::<Result<_, String>>()?;
        let order = self
            .order
            .map(|text| {
                Return::parse(&text).map_err(|failure| {
                    format!("--return: {}", failure.message())
                })
            })
            .transpose()?;
        let output = append(&self.output)
            .map_err(|error| format!("{}: {error}", self.output))?;
        let mut demand = Demand::default();
        if let Some(class) = self.class {
            demand = Demand { class, ..demand }.count(1);
        }
        if let Some(count) = self.count {
            demand = demand.count(count);
        }
        if self.numa_local {
            demand = demand.numa_local();
        }
        if self.peer_direct {
            demand = demand.peer_direct();
        }
        if self.vfio {
            demand = demand.mode(LeaseMode::Vfio);
        }
        if let Some(selector) = self.on {
            demand = demand.on(selector);
        }
        for (label, wanted) in self.labels {
            demand = demand.label(label, wanted);
        }
        Ok(Args {
            config: self.config,
            classes,
            demand,
            hold_ms: self.hold_ms,
            release: self.release,
            order,
            output,
        })
    }
}

/// Reads a card count: `N` or `A..=B`.
fn count(text: &str) -> Result<RangeInclusive<u32>, String> {
    let number = |part: &str| {
        part.parse::<u32>()
            .map_err(|error| format!("{text}: {error}"))
    };
    match text.split_once("..=") {
        Some((low, high)) => Ok(number(low)?..=number(high)?),
        None => number(text).map(|count| count..=count),
    }
}

/// Reads one `KEY=VALUE` label.
fn label(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| format!("{text}: KEY=VALUE"))
}

/// Opens `path` for appending, creating it when absent.
fn append(path: &str) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).open(path)
}

/// The milliseconds since `since`.
fn millis(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

/// Ends the run with `message` appended to the `failure` file.
fn fail(failure: &str, message: impl Display) -> ExitCode {
    append(failure)
        .and_then(|mut file| writeln!(file, "{message}"))
        .expect("the failure file takes the failure");
    ExitCode::FAILURE
}

async fn run(args: Args) -> polylogy::Result<()> {
    let mut output = args.output;
    let mut say = |line: ::core::fmt::Arguments<'_>| {
        writeln!(output, "{line}").expect("the output file takes the report");
    };
    if let Some(order) = args.order {
        let report = order.run().await?;
        say(format_args!("{}", serde_json::to_string(&report)?));
        return Ok(());
    }
    let start = Instant::now();
    let node = Node::load_from(&args.config)
        .await?
        .with_classes(&args.classes);
    let namespace = Namespace::over(node).await?;
    let opened = millis(start);
    for peer in namespace.peers() {
        match &peer.error {
            Some(error) => {
                say(format_args!("peer {} answers {error}", peer.peer))
            }
            None => say(format_args!(
                "peer {} serves {}",
                peer.peer,
                peer.machines.join(" ")
            )),
        }
    }
    let phase = Instant::now();
    let claim = namespace.claim(args.demand).await?;
    let claimed = millis(phase);
    let lease = claim.lease().id.clone();
    say(format_args!(
        "lease {lease} on {} with {} hardware changes",
        claim.lease().machine,
        claim
            .outcomes()
            .iter()
            .filter(|outcome| outcome.changed)
            .count(),
    ));
    for device in claim.devices() {
        say(format_args!("{}", serde_json::to_string(device)?));
    }
    std::thread::sleep(std::time::Duration::from_millis(args.hold_ms));
    let phase = Instant::now();
    let by = if args.release {
        let report = claim.release().await?;
        say(format_args!(
            "release changes {}",
            report
                .outcomes
                .iter()
                .filter(|outcome| outcome.changed)
                .count(),
        ));
        "release"
    } else {
        drop(claim);
        "drop"
    };
    let returned = millis(phase);
    let on_file = namespace.node().ledger().lease(&lease).await.is_ok();
    say(format_args!(
        "returned by {by}; lease on file {on_file}; ms open {opened:.1} claim \
         {claimed:.1} return {returned:.1}"
    ));
    Ok(())
}

fn main() -> ExitCode {
    let mut arguments = Arguments::parse();
    let failure = ::core::mem::take(&mut arguments.failure);
    let args = match arguments.build() {
        Ok(args) => args,
        Err(message) => return fail(&failure, message),
    };
    let mut answer = None;
    if let Err(error) = wasm_direct_core::try_block_on(async {
        answer = Some(run(args).await);
        Ok(())
    }) {
        return fail(&failure, format_args!("runtime: {error}"));
    }
    match answer {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(fault)) => fail(&failure, fault),
        None => ExitCode::FAILURE,
    }
}
