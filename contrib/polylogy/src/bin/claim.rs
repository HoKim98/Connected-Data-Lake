//! `polylogy-claim`: one claim on the global namespace from the command line.
//!
//! ```sh
//! polylogy-claim [--config FILE] [--class-file FILE]... --class NAME
//!     [--count N | --count A..=B] [--numa-local] [--peer-direct]
//!     [--on SELECTOR] [--label KEY=VALUE]... [--vfio] [--hold-ms N] [--release]
//! polylogy-claim --return RETURN
//! ```
//!
//! It opens the namespace, prints what every peer gateway serves, claims the
//! demand, prints the ring-ordered devices, holds them, and returns them by
//! dropping the claim (or by awaiting `release` with `--release`), then
//! prints whether the lease is still on file and the timings in
//! milliseconds.
//!
//! `--return` releases one lease: `RETURN` is the JSON
//! [`polylogy::namespace::Return`] a claim dropped inside a module the
//! runtime loads hands over (the lease and its owner: this machine's ledger,
//! a peer gateway, or a holder Pod and its ledger record). It prints the
//! release report and exits 0, or prints the failure on standard error and
//! exits 1.

use std::{
    fmt::Display,
    io::{self, Write},
    process::ExitCode,
    time::Instant,
};

use polylogy::{
    AcceleratorClass, Demand, LeaseMode, Namespace, namespace::Return,
    node::Node,
};

struct Args {
    config: String,
    classes: Vec<AcceleratorClass>,
    demand: Demand,
    hold_ms: u64,
    release: bool,
    /// `--return`: the one release this run performs.
    order: Option<Return>,
}

fn parse() -> Result<Args, String> {
    let mut args = Args {
        config: String::from(polylogy::settings::CONFIG_PATH),
        classes: Vec::new(),
        demand: Demand::default(),
        hold_ms: 0,
        release: false,
        order: None,
    };
    let mut words = std::env::args().skip(1);
    while let Some(key) = words.next() {
        let mut value =
            || words.next().ok_or_else(|| format!("{key} takes a value"));
        match key.as_str() {
            "--config" => args.config = value()?,
            "--class-file" => {
                let path = value()?;
                let text = std::fs::read_to_string(&path)
                    .map_err(|error| format!("{path}: {error}"))?;
                args.classes.push(
                    serde_json::from_str(&text)
                        .map_err(|error| format!("{path}: {error}"))?,
                );
            }
            "--class" => {
                args.demand = Demand {
                    class: value()?,
                    ..args.demand
                }
                .count(1)
            }
            "--count" => {
                let text = value()?;
                args.demand = match text.split_once("..=") {
                    Some((low, high)) => args.demand.count(
                        low.parse::<u32>().map_err(|error| {
                            format!("--count {text}: {error}")
                        })?
                            ..=high.parse::<u32>().map_err(|error| {
                                format!("--count {text}: {error}")
                            })?,
                    ),
                    None => {
                        args.demand.count(text.parse::<u32>().map_err(
                            |error| format!("--count {text}: {error}"),
                        )?)
                    }
                };
            }
            "--numa-local" => args.demand = args.demand.numa_local(),
            "--peer-direct" => args.demand = args.demand.peer_direct(),
            "--vfio" => args.demand = args.demand.mode(LeaseMode::Vfio),
            "--on" => args.demand = args.demand.on(value()?),
            "--label" => {
                let text = value()?;
                let (label, wanted) = text
                    .split_once('=')
                    .ok_or_else(|| format!("--label {text}: KEY=VALUE"))?;
                args.demand = args.demand.label(label, wanted);
            }
            "--hold-ms" => {
                args.hold_ms = value()?
                    .parse()
                    .map_err(|error| format!("--hold-ms: {error}"))?
            }
            "--release" => args.release = true,
            "--return" => {
                let text = value()?;
                args.order = Some(Return::parse(&text).map_err(|failure| {
                    format!("--return: {}", failure.message())
                })?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if args.order.is_some() {
        return Ok(args);
    }
    if args.demand.class.is_empty() {
        return Err(String::from("--class NAME names the accelerator class"));
    }
    Ok(args)
}

fn millis(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

/// Ends the run with `message` on standard error.
fn fail(message: impl Display) -> ExitCode {
    writeln!(io::stderr().lock(), "{message}")
        .expect("standard error takes the failure");
    ExitCode::FAILURE
}

async fn run(args: Args) -> polylogy::Result<()> {
    let say = |line: ::core::fmt::Arguments<'_>| {
        writeln!(io::stdout().lock(), "{line}")
            .expect("standard output takes the report");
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
    let args = match parse() {
        Ok(args) => args,
        Err(message) => return fail(message),
    };
    let mut answer = None;
    if let Err(error) = wasm_direct_core::try_block_on(async {
        answer = Some(run(args).await);
        Ok(())
    }) {
        return fail(format_args!("runtime: {error}"));
    }
    match answer {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(failure)) => fail(failure),
        None => ExitCode::FAILURE,
    }
}
