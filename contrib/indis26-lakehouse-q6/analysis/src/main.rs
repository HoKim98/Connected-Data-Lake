mod model;
mod render;
mod stats;
mod validate;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, ensure};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(about = "Fail-closed analysis for the registered INDIS26 Q6 capture")]
struct Args {
    #[arg(long)]
    run_sheet: PathBuf,
    /// Directory containing raw/ and warmup/.
    #[arg(long)]
    evidence_root: PathBuf,
    /// Directory containing capture-round TIME-LEDGER files.
    #[arg(long)]
    ledger_root: PathBuf,
    /// Immutable pre-analysis capture admission.
    #[arg(long)]
    capture_admission: PathBuf,
    /// Immutable evidence config published before the first warm-up.
    #[arg(long)]
    frozen_config: PathBuf,
    /// Outputs must be new paths; overwriting is refused.
    #[arg(long)]
    analysis_json: PathBuf,
    #[arg(long)]
    bindings_tex: PathBuf,
    #[arg(long)]
    bandwidth_csv: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();
    refuse_output_aliases(&args)?;
    validate::input_layout(
        &args.run_sheet,
        &args.evidence_root,
        &args.ledger_root,
        &args.capture_admission,
        &args.frozen_config,
    )?;
    let rows = validate::read_run_sheet(&args.run_sheet)?;
    validate::registered_schedule(&rows)?;
    let capture_admission = validate::read_json(&args.capture_admission)?;
    let capture_info = validate::capture_admission(
        &capture_admission,
        &rows,
        &args.evidence_root,
        &args.ledger_root,
    )?;
    let frozen_config = validate::read_json(&args.frozen_config)?;
    let frozen = validate::frozen_oracle(
        &frozen_config,
        &args.frozen_config,
        &args.evidence_root,
        &capture_admission,
    )?;
    validate::final_file_sets(&args.evidence_root, &rows, &capture_info)?;

    let mut records = Vec::with_capacity(rows.len());
    let mut fixed_plan = None;
    let mut fixed_bc_operation = None;
    let mut fixed_common_operation = None;
    let mut fixed_scalar = None;
    let mut fixed_route = None;
    let mut used_capture_rounds = ::std::collections::BTreeSet::new();
    for row in &rows {
        let raw_path = args
            .evidence_root
            .join("raw")
            .join(format!("{}.json", row.record_id));
        let warmup_path = args
            .evidence_root
            .join("warmup")
            .join(format!("{}.json", row.warmup_id));
        let raw = validate::read_json(&raw_path)?;
        let warmup = validate::read_json(&warmup_path)?;
        records.push(
            validate::record_and_warmup(
                row,
                &raw,
                &warmup,
                &args.evidence_root,
                &mut fixed_plan,
                &mut fixed_bc_operation,
                &mut fixed_common_operation,
                &mut fixed_scalar,
                &mut fixed_route,
                &capture_info,
                &frozen,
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
    validate::capture_round_coverage(&capture_info, &used_capture_rounds)?;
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
    publish_three(
        (&args.analysis_json, &json),
        (&args.bindings_tex, tex.as_bytes()),
        (&args.bandwidth_csv, &csv),
    )
}

fn refuse_output_aliases(args: &Args) -> Result<()> {
    let outputs =
        [&args.analysis_json, &args.bindings_tex, &args.bandwidth_csv];
    ensure!(
        outputs[0] != outputs[1]
            && outputs[0] != outputs[2]
            && outputs[1] != outputs[2],
        "output paths must be distinct"
    );
    for output in outputs {
        ensure!(
            !output.exists(),
            "refusing to overwrite {}",
            output.display()
        );
        let parent = output
            .parent()
            .ok_or_else(|| anyhow!("output has no parent"))?;
        ensure!(parent.is_dir(), "output parent does not exist");
    }
    Ok(())
}

fn publish_three(
    first: (&Path, &[u8]),
    second: (&Path, &[u8]),
    third: (&Path, &[u8]),
) -> Result<()> {
    let artifacts = [first, second, third];
    let mut partials = Vec::new();
    for (path, bytes) in artifacts {
        ensure!(!path.exists(), "output appeared during analysis");
        let partial = partial_path(path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)
            .with_context(|| format!("create {}", partial.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        partials.push((partial, path));
    }
    for (partial, final_path) in partials {
        ensure!(!final_path.exists(), "output appeared before publication");
        fs::rename(&partial, final_path).with_context(|| {
            format!("publish {} as {}", partial.display(), final_path.display())
        })?;
    }
    Ok(())
}

fn partial_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("output has no filename"))?
        .to_str()
        .ok_or_else(|| anyhow!("output filename is not UTF-8"))?;
    Ok(path.with_file_name(format!("{name}.partial")))
}
