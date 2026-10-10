//! The fail-closed analyses of the LAKEHOUSE Q6 captures: the registered
//! capture and the multi-cell bandwidth sweep.

mod consts;
mod model;
mod multi_cell;
mod render;
mod stats;
mod vet;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Args, Parser, Subcommand};
use lakehouse_q6_dossier::{
    SiteArgs,
    shared::{
        read_json, read_run_sheet, rename_noreplace, sync_parent, write_partial,
    },
};

/// Command-line arguments of the LAKEHOUSE Q6 analyses.
#[derive(Debug, Parser)]
#[command(about = "Fail-closed analyses of the LAKEHOUSE Q6 captures")]
struct Cli {
    /// The analysis to run.
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One analysis of the LAKEHOUSE Q6 captures.
#[derive(Debug, Subcommand)]
enum Command {
    /// Analyzes the registered capture.
    Capture(Box<CaptureArgs>),
    /// Analyzes the five registered cells of the bandwidth sweep.
    MultiCell(multi_cell::Args),
}

/// Command-line arguments of the registered-capture analysis.
#[derive(Debug, Args)]
struct CaptureArgs {
    #[arg(long)]
    run_sheet: PathBuf,
    /// Directory containing raw/ and warmup/.
    #[arg(long)]
    dossier_root: PathBuf,
    /// Directory containing capture-round TIME-LEDGER files.
    #[arg(long)]
    ledger_root: PathBuf,
    /// Immutable pre-analysis capture admission.
    #[arg(long)]
    capture_admission: PathBuf,
    /// Immutable dossier config published before the first warm-up.
    #[arg(long)]
    frozen_config: PathBuf,
    /// Outputs take new paths; an existing path stops the run.
    #[arg(long)]
    analysis_json: PathBuf,
    #[arg(long)]
    bindings_tex: PathBuf,
    #[arg(long)]
    bandwidth_csv: PathBuf,
    /// The registered cluster: its nodes and frozen software identities.
    #[command(flatten)]
    site: SiteArgs,
}

impl CaptureArgs {
    /// Answers the registered cluster the capture answers against.
    fn site(&self) -> Result<model::Site> {
        Ok(model::Site {
            client_node: self
                .site
                .client_node
                .clone()
                .context("configure Q6_CLIENT_NODE in .env")?,
            storage_node: self
                .site
                .storage_node
                .clone()
                .context("configure Q6_STORAGE_NODE in .env")?,
            identities: self.site.identities().context(
                "configure the Q6_IDENTITY_* software identities in .env",
            )?,
        })
    }
}

fn main() -> Result<()> {
    let Cli { command, runtime } = Cli::parse();
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    match command {
        Command::Capture(args) => capture(&args),
        Command::MultiCell(args) => multi_cell::run(&args),
    }
}

/// Analyzes the registered capture and publishes its three outputs.
fn capture(args: &CaptureArgs) -> Result<()> {
    let site = args.site()?;
    claim_new_outputs(&[
        &args.analysis_json,
        &args.bindings_tex,
        &args.bandwidth_csv,
    ])?;
    vet::input_layout(
        &args.run_sheet,
        &args.dossier_root,
        &args.ledger_root,
        &args.capture_admission,
        &args.frozen_config,
    )?;
    let rows = read_run_sheet(&args.run_sheet)?;
    vet::registered_schedule(&rows)?;
    let capture_admission =
        read_json::<::serde_json::Value>(&args.capture_admission)?;
    let capture_info = vet::capture_admission(
        &capture_admission,
        &rows,
        &args.dossier_root,
        &args.ledger_root,
    )?;
    let frozen_config = read_json::<::serde_json::Value>(&args.frozen_config)?;
    let frozen = vet::frozen_oracle(
        &frozen_config,
        &args.frozen_config,
        &args.dossier_root,
        &capture_admission,
        &site,
    )?;
    vet::final_file_sets(&args.dossier_root, &rows, &capture_info)?;

    let mut records = Vec::with_capacity(rows.len());
    let mut fixed = vet::FixedValues::default();
    let mut used_capture_rounds = ::std::collections::BTreeSet::new();
    for row in &rows {
        let raw_path = args
            .dossier_root
            .join("raw")
            .join(format!("{}.json", row.record_id));
        let warmup_path = args
            .dossier_root
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        let raw = read_json::<::serde_json::Value>(&raw_path)?;
        let warmup = read_json::<::serde_json::Value>(&warmup_path)?;
        records.push(
            vet::record_and_warmup(
                row,
                &raw,
                &warmup,
                &args.dossier_root,
                &mut fixed,
                &capture_info,
                &frozen,
                &site,
            )
            .with_context(|| {
                format!("record admission failed: {}", row.record_id)
            })?,
        );
        used_capture_rounds.insert(
            raw.pointer("/round/round_id")
                .and_then(::serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("raw record has no round_id"))?
                .to_owned(),
        );
    }
    vet::capture_round_coverage(&capture_info, &used_capture_rounds)?;
    let analysis = stats::analyze(records, capture_info)?;
    ensure!(
        analysis.gates.complete_acceleration_admitted,
        "reconstructed statistical gates reject the captured measurements: gates={:?}; reductions={:?}; contrasts={:?}",
        analysis.gates,
        analysis.reductions,
        analysis.paired_contrasts
    );

    let json = ::serde_json::to_vec_pretty(&analysis)?;
    let tex = render::latex(&analysis)?;
    let csv = render::bandwidth_csv(&analysis.practical_bandwidth)?;
    publish(&[
        (&args.analysis_json, &json),
        (&args.bindings_tex, tex.as_bytes()),
        (&args.bandwidth_csv, &csv),
    ])
}

/// Claims each of `outputs` as a new path in an existing directory, every
/// one apart from the others.
fn claim_new_outputs(outputs: &[&Path]) -> Result<()> {
    for (index, output) in outputs.iter().enumerate() {
        ensure!(
            !outputs[..index].contains(output),
            "output paths must be distinct"
        );
        ensure!(
            !output.exists(),
            "output {} exists; outputs take new paths",
            output.display()
        );
        let parent = output
            .parent()
            .ok_or_else(|| anyhow!("output takes a parent directory"))?;
        ensure!(parent.is_dir(), "output parent is an existing directory");
    }
    Ok(())
}

/// Publishes each `(path, bytes)` at its new path: every synced partial file
/// lands beside its path first, then each one moves into place and its
/// parent directory syncs.
fn publish(outputs: &[(&Path, &[u8])]) -> Result<()> {
    let partials = outputs
        .iter()
        .map(|&(path, bytes)| Ok((write_partial(path, bytes)?, path)))
        .collect::<Result<Vec<_>>>()?;
    for (partial, path) in partials {
        rename_noreplace(&partial, path)?;
        sync_parent(path)?;
    }
    Ok(())
}
