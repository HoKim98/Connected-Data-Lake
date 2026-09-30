//! Export source-linked EDF members with the kernelwise serving contract.

use std::{collections::BTreeSet, fs::File, io::Write, path::Path};

use polytime_machine_npu::model_binary::{EdfArchiveSource, write_edf_bundle_file_streaming};
use serde_json::Value;

use crate::{bundle::FxbBundle, checkpoint::CheckpointCatalog};

pub struct ExportedArtifact {
    pub edf_count: usize,
    pub parameter_count: usize,
}

/// Artifact metadata owns scheduler tensor bindings. Generated FXB members
/// supply every device program, renamed to the metadata's original blob IDs.
pub fn export_kernelwise_artifact(
    bundle: &FxbBundle, catalog: &CheckpointCatalog, layout: &Value,
    layout_directory: &Path, output_directory: &Path,
) -> Result<ExportedArtifact, String> {
    let template = layout.pointer("/artifact/template").and_then(Value::as_str)
        .ok_or("PE object artifact export requires artifact.template")?;
    let template_path = layout_directory.join(template);
    let mut artifact: Value = serde_json::from_reader(File::open(&template_path)
        .map_err(|error| format!("{}: {error}", template_path.display()))?)
        .map_err(|error| format!("{}: {error}", template_path.display()))?;
    let stages = layout.get("stages").and_then(Value::as_array)
        .ok_or("artifact export requires deployment stages")?;
    if stages.len() != bundle.edfs().len() {
        return Err(String::from("artifact stages require one compiled EDF each"));
    }
    let mut supplied = BTreeSet::new();
    let mut members = Vec::with_capacity(stages.len());
    for (stage, edf) in stages.iter().zip(bundle.edfs()) {
        let id = stage.get("artifact_blob").and_then(Value::as_str)
            .filter(|id| !id.is_empty() && !id.contains('/') && !id.contains('\\'))
            .ok_or("artifact stage requires artifact_blob")?;
        if !supplied.insert(id.to_owned()) {
            return Err(format!("artifact blob {id} requires a unique compiled stage"));
        }
        let mut member = edf.clone();
        let name = format!("{id}.edf");
        match &mut member {
            EdfArchiveSource::Inline(image) => image.path = name,
            EdfArchiveSource::File(image) => image.path = name,
        }
        members.push(member);
    }
    let metadata = artifact.pointer_mut("/model/pipeline_metadata_list")
        .and_then(Value::as_array_mut).ok_or("artifact pipeline metadata list")?;
    for pipeline in metadata {
        if pipeline.get("composition_type").and_then(Value::as_str) != Some("kernelwise") {
            return Err(String::from("artifact export requires kernelwise composition"));
        }
    }
    let pipelines = artifact.pointer_mut("/model/pipelines")
        .and_then(Value::as_array_mut).ok_or("artifact pipelines")?;
    let mut required = BTreeSet::new();
    let mut parameters = BTreeSet::new();
    for pipeline in pipelines {
        let blobs = pipeline.get_mut("blobs").and_then(Value::as_object_mut)
            .ok_or("artifact pipeline blobs")?;
        for (id, value) in blobs {
            required.insert(id.to_owned());
            *value = Value::Null;
        }
        if let Some(composable) = pipeline.get_mut("composable_blobs") {
            *composable = serde_json::json!({});
        }
        let tensors = pipeline.get("tensors").and_then(Value::as_object)
            .ok_or("artifact pipeline tensors")?;
        for tensor in tensors.values() {
            let Some(parameter) = tensor.get("value") else { continue };
            let Some(name) = parameter.get("name").and_then(Value::as_str) else { continue };
            let source = catalog.get(name)
                .ok_or_else(|| format!("artifact checkpoint tensor {name}"))?;
            let dimensions = tensor.get("shape").and_then(Value::as_array)
                .ok_or("artifact parameter shape")?.iter().map(|dimension|
                    dimension.as_u64().ok_or("artifact parameter dimension"))
                .collect::<Result<Vec<_>, _>>()?;
            if source.shape != dimensions {
                return Err(format!("artifact parameter {name} requires {:?}", dimensions));
            }
            parameters.insert(name.to_owned());
        }
        let files = pipeline.get_mut("param_files").and_then(Value::as_object_mut)
            .ok_or("artifact parameter files")?;
        for file in files.values_mut() {
            file["path"] = Value::String("model.safetensors".into());
            file["format"] = Value::String("safetensors".into());
        }
    }
    if supplied != required {
        return Err(format!("artifact compiled blob IDs require {:?}", required));
    }
    artifact["metadata"]["artifact_id"] = Value::String(bundle.manifest().uuid.clone());
    artifact["metadata"]["furiosa_compiler_version"] = Value::String(
        format!("polytime-fxb/{}", env!("CARGO_PKG_VERSION")));
    artifact["metadata"]["includes_composable_ir"] = Value::Bool(false);
    let bundle_path = output_directory.join("binary_bundle.zip");
    write_edf_bundle_file_streaming(&bundle_path, &bundle.manifest().created_at, &members)
        .map_err(|error| format!("artifact EDF bundle: {error}"))?;
    let artifact_path = output_directory.join("artifact.json");
    let mut output = File::create(&artifact_path)
        .map_err(|error| format!("{}: {error}", artifact_path.display()))?;
    serde_json::to_writer_pretty(&mut output, &artifact)
        .map_err(|error| format!("artifact metadata writer: {error}"))?;
    output.write_all(b"\n").map_err(|error| error.to_string())?;
    Ok(ExportedArtifact { edf_count: members.len(), parameter_count: parameters.len() })
}
