//! Per-stage command counts of RNGD device stages as the machine crate's
//! lowering reports them in a gateway log: each stage's clusters, steps,
//! batches, commands, cells, run-time fields and program text bytes.
//!
//! `--guest` compiles a model's stages on this machine: the runner builds
//! the gateway and the fs works image, stages a gateway root over a local
//! wasm-direct-fs root, starts the gateway on it and sends the warm-up
//! requests of the shapes it names until the gateway's phase reads `cpu` or
//! `serving`. The gateway profiles, traces, plans and lowers the stages
//! itself; on a machine without cards its deployment ends in the CPU phase
//! once the stages stand compiled. The gateway logs of goal-2 and goal-3
//! experiment blocks read the same way.

use std::{
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    Fault, Layout, Outcome,
    consts::experiment::PORT,
    copy_file,
    experiment::{
        Staging, capacity, fs_works, gateway, gateway_command, plain,
        read_json, ready_gateway, stage_root, vocabulary,
    },
    make_directory,
};

/// One `plan` run.
#[derive(Clone, Debug, clap::Args)]
pub struct Plan {
    /// Gateway logs to read, such as the `*-server.log` files an
    /// experiment keeps for its gateway blocks.
    pub logs: Vec<PathBuf>,
    /// The PolyASM guest image whose stages the gateway compiles on this
    /// machine.
    #[arg(long)]
    pub guest: Option<PathBuf>,
    /// The model directory the guest serves, under `--models-root`.
    #[arg(long)]
    pub model: Option<PathBuf>,
    /// The wasm-direct-fs root on this machine whose `models/` mirrors
    /// `--models-root`.
    #[arg(long, env = "RNGD_FS_ROOT", default_value = "fs-origins/fs")]
    pub fs_root: PathBuf,
    /// The directory the fs root's `models/` mirrors.
    #[arg(long, env = "RNGD_MODELS_ROOT", default_value = "models")]
    pub models_root: PathBuf,
    /// The wasm-direct-fs works image; by default the runner builds it on
    /// the current PolyASM lane under `--gateway-target`.
    #[arg(long)]
    pub fs_works: Option<PathBuf>,
    /// The gateway's cargo target directory.
    #[arg(
        long,
        env = "RNGD_GATEWAY_TARGET",
        default_value = "target/rngd-gateway"
    )]
    pub gateway_target: PathBuf,
    /// Prompt lengths of the warm-up requests, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "128")]
    pub prompt_length: Vec<u64>,
    /// Tokens each warm-up request generates, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "16")]
    pub max_tokens: Vec<u64>,
    /// Seconds the gateway is given to compile its stages.
    #[arg(long, default_value_t = 2400)]
    pub load_seconds: u64,
    /// The port the gateway listens on and the warm-up requests reach.
    #[arg(long, default_value_t = PORT)]
    pub port: u16,
    /// One word the gateway's command line carries after its own options,
    /// repeatable.
    #[arg(
        long = "gateway-argument",
        value_name = "ARGUMENT",
        allow_hyphen_values = true
    )]
    pub gateway_arguments: Vec<String>,
}

/// The number written right before `word` in `text`.
fn before(text: &str, word: &str) -> u64 {
    text.split_once(word)
        .and_then(|(head, _)| head.split_whitespace().last())
        .and_then(|number| number.parse().ok())
        .unwrap_or_default()
}

/// Every stage's command schedules in a gateway log: per stage the clusters
/// and, summed over them, the steps, batches, commands, cells, run-time
/// fields and text bytes. A stage compiled again keeps its latest schedule
/// per cluster.
pub fn schedules(text: &str) -> Value {
    let mut stages = std::collections::BTreeMap::<
        String,
        std::collections::BTreeMap<u64, [u64; 6]>,
    >::new();
    for line in text.lines().map(plain) {
        let Some((head, tail)) =
            line.split_once(": command schedule of cluster ")
        else {
            continue;
        };
        let name = head.rsplit(": ").next().unwrap_or(head).trim().to_owned();
        let cluster = tail
            .split_whitespace()
            .next()
            .and_then(|number| number.parse().ok())
            .unwrap_or_default();
        let counts = [
            before(tail, " steps"),
            before(tail, " batches,"),
            before(tail, " commands,"),
            before(tail, " cells,"),
            before(tail, " run-time fields"),
            before(tail, " bytes"),
        ];
        stages.entry(name).or_default().insert(cluster, counts);
    }
    stages
        .into_iter()
        .map(|(name, clusters)| {
            let mut sums = [0u64; 6];
            for counts in clusters.values() {
                for (sum, count) in sums.iter_mut().zip(counts) {
                    *sum += count;
                }
            }
            (
                name,
                json!({"clusters": clusters.len(), "steps": sums[0], "batches": sums[1],
                    "commands": sums[2], "cells": sums[3], "fields": sums[4], "text_bytes": sums[5]}),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Compiles the guest's stages through a gateway on this machine and
/// answers the gateway's log.
fn compile(
    layout: &Layout,
    arguments: &Plan,
    guest: &std::path::Path,
) -> Outcome<PathBuf> {
    let model = arguments.model.as_ref().ok_or_else(|| {
        Fault::new("--guest compiles for the model directory --model names")
    })?;
    let directory = layout.work.join("plan");
    if directory.exists() {
        std::fs::remove_dir_all(&directory).map_err(|source| {
            Fault::new(format!("{}: {source}", directory.display()))
        })?;
    }
    make_directory(&directory)?;
    copy_file(
        &gateway(layout, &arguments.gateway_target)?,
        &directory.join("gateway/wasm-direct"),
    )?;
    let works = match &arguments.fs_works {
        Some(works) => works.clone(),
        None => fs_works(layout, &arguments.gateway_target)?,
    };
    copy_file(&works, &directory.join("wasm_direct_fs.poly"))?;
    copy_file(guest, &directory.join("guest.poly"))?;
    let staged = stage_root(
        &directory,
        &Staging {
            fs_root: &arguments.fs_root,
            model,
            models_root: &arguments.models_root,
            capacity: capacity(&arguments.prompt_length, &arguments.max_tokens),
        },
    )?;
    ::wasm_direct_core::tracing::info!(
        staged = %staged,
        "the gateway root stands",
    );
    let log = directory.join("gateway.log");
    let file = std::fs::File::create(&log)
        .map_err(|source| Fault::new(format!("{}: {source}", log.display())))?;
    let output = file
        .try_clone()
        .map_err(|source| Fault::new(format!("{}: {source}", log.display())))?;
    // The gateway watches its watcher directory from its start.
    make_directory(&directory.join("watch"))?;
    let mut words =
        gateway_command(&directory, &directory, "127.0.0.1", arguments.port);
    words.extend(arguments.gateway_arguments.iter().cloned());
    let mut server = Command::new(&words[0])
        .args(&words[1..])
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(file)
        .spawn()
        .map_err(|source| Fault::new(format!("{}: {source}", words[0])))?;
    let served = model
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let plan = json!({"served": served,
        "vocabulary": vocabulary(&read_json(&model.join("config.json"))?),
        "prompt": [], "endpoint": "completions",
        "prompt_lengths": arguments.prompt_length,
        "max_tokens": arguments.max_tokens,
        "request_seconds": arguments.load_seconds, "port": arguments.port});
    let deadline = Instant::now() + Duration::from_secs(arguments.load_seconds);
    let sent = ready_gateway(&mut server, &log, &plan, deadline);
    if let Err(error) = server.kill() {
        ::wasm_direct_core::tracing::warn!(
            "failed to kill the server: {error}"
        );
    }
    if let Err(error) = server.wait() {
        ::wasm_direct_core::tracing::warn!(
            "failed to wait for the server: {error}"
        );
    }
    ::wasm_direct_core::tracing::info!(
        requests = sent?.len(),
        log = %log.display(),
        "the gateway compiled the guest's stages",
    );
    Ok(log)
}

/// Reports every stage's command schedules of each log `plan` names, and
/// of the gateway that compiles `--guest`.
pub fn plan(layout: &Layout, arguments: &Plan) -> Outcome<()> {
    let mut logs = arguments.logs.clone();
    if let Some(guest) = &arguments.guest {
        logs.push(compile(layout, arguments, guest)?);
    }
    if logs.is_empty() {
        return Err(Fault::new(
            "plan reads gateway logs, or compiles the image --guest names",
        ));
    }
    for log in &logs {
        let text = std::fs::read_to_string(log).map_err(|source| {
            Fault::new(format!("{}: {source}", log.display()))
        })?;
        let stages = schedules(&text);
        let mut commands = 0;
        for (name, counts) in stages.as_object().into_iter().flatten() {
            commands += counts["commands"].as_u64().unwrap_or_default();
            ::wasm_direct_core::tracing::info!(
                stage = name,
                clusters = %counts["clusters"],
                steps = %counts["steps"],
                batches = %counts["batches"],
                commands = %counts["commands"],
                cells = %counts["cells"],
                fields = %counts["fields"],
                text_bytes = %counts["text_bytes"],
                "the stage's command schedules",
            );
        }
        ::wasm_direct_core::tracing::info!(
            log = %log.display(),
            stages = stages.as_object().map_or(0, serde_json::Map::len),
            commands,
            "the log's command schedules",
        );
    }
    Ok(())
}
