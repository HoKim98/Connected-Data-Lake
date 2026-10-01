use std::{collections::BTreeMap, path::Path, process::ExitCode};

use polytime_fxb_compiler::{compile::compile_to_fxb,
    artifact_export::export_kernelwise_artifact,
    checkpoint::CheckpointCatalog, checkpoint_export::export_checkpoint,
    descriptor::DescriptorLowering, manifest::read_manifest_identity};

const USAGE: &str = "usage: polytime-fxb compile --polyasm MODEL.poly --model MODEL_DIRECTORY --layout DEPLOYMENT.json --loader-identity LOADER.json --output MODEL.fxb [--export-model DIRECTORY]\n       polytime-fxb derive --polyasm MODEL.poly --layout DEPLOYMENT.json";

/// Write the kernelwise layout the image's NPU hints and the model files its
/// constants name derive, the one `wasm-direct gateway` lowers.
fn derive(options: &BTreeMap<String, String>) -> Result<(), String> {
    let path = |key: &str| options.get(key).map(|v| Path::new(v))
        .ok_or_else(|| format!("missing {key}"));
    let source_path = path("--polyasm")?;
    let source = std::fs::read(source_path)
        .map_err(|e| format!("{}: {e}", source_path.display()))?;
    let image = polytime_fxb_compiler::decode_image(&source)?;
    let plan = polytime_fxb_compiler::source::SourcePlan::discover(&image)?;
    let deployment = polytime_fxb_compiler::hinted::HintedDeployment::derive(&image, &plan)?;
    let bytes = serde_json::to_vec_pretty(&deployment.layout).map_err(|e| e.to_string())?;
    std::fs::write(path("--layout")?, bytes).map_err(|e| e.to_string())?;
    println!("{}: {} roles from {}", path("--layout")?.display(), deployment.roles.len(),
        deployment.model_directory.display());
    Ok(())
}

fn compile() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next();
    if !matches!(command.as_deref(), Some("compile" | "derive")) {
        return Err(USAGE.into());
    }
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {key}"))?;
        options.insert(key, value);
    }
    if command.as_deref() == Some("derive") {
        return derive(&options);
    }
    let path = |key: &str| options.get(key).map(|v| Path::new(v))
        .ok_or_else(|| format!("missing {key}"));
    let source_path = path("--polyasm")?;
    let source = std::fs::read(source_path)
        .map_err(|e| format!("{}: {e}", source_path.display()))?;
    let identity = read_manifest_identity(path("--loader-identity")?)?;
    let lowerer = DescriptorLowering::read(path("--layout")?)?;
    let output = path("--output")?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let result = compile_to_fxb(&source, path("--model")?, output, &identity, &lowerer)?;
    if let Some(directory) = options.get("--export-model") {
        let layout: serde_json::Value = serde_json::from_slice(
            &std::fs::read(path("--layout")?).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let empty = serde_json::json!({"transforms": []});
        let object_mode = layout.get("pe_object_link").is_some();
        let artifact_mode = layout.pointer("/artifact/template").is_some();
        let transforms = if object_mode { &empty }
            else { layout.get("checkpoint").unwrap_or(&empty) };
        let catalog = CheckpointCatalog::discover(path("--model")?)?;
        export_checkpoint(&catalog, path("--model")?, Path::new(directory), transforms)?;
        if artifact_mode {
            let layout_directory = path("--layout")?.parent().unwrap_or_else(|| Path::new("."));
            let exported = export_kernelwise_artifact(&result.bundle, &catalog, &layout,
                layout_directory, Path::new(directory))?;
            println!("compiled artifact: {directory}: {} EDFs, {} dense parameters",
                exported.edf_count, exported.parameter_count);
        }
        println!("compiled checkpoint: {directory}");
    }
    println!("{}: {} source callables, {} scheduler entries, {} checkpoint tensors",
        output.display(), result.source_roots.len(), result.fx_buckets, result.checkpoint_tensors);
    // The FXB and the exported bundle now hold every EDF member.
    std::fs::remove_dir_all(&result.scratch_directory)
        .map_err(|e| format!("{}: {e}", result.scratch_directory.display()))
}

fn main() -> ExitCode {
    match compile() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
